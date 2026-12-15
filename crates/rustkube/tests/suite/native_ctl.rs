//! `rustkube ctl pods|ps|logs|exec` against an in-process fake `rustkube-rt`: a
//! `SOCK_SEQPACKET` listener answering the real rt API frames (`rustkube_rt::api`
//! codec + `rustkube_rt::transport`), so the CLI runs the very client the kubelet
//! links. Pins the `test-crictl` native contract (`tools/crictl/test_crictl.py`):
//! JSON shapes, stream separation, `--tail`/`--timestamps`, verbatim exec exit codes
//! and clean non-zero failures; plus the Astra R1 regressions: `exec` returns after
//! the command exits even while a background child keeps writing, `exec -it` with
//! piped stdin delivers EOF through the pty, and `logs` refuses (never follows or
//! blocks on) symlinks and FIFOs.

use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use rustkube::native::{LogOpts, write_logs as replay_logs};
use rustkube_rt::api::{
    self, ContainerState, ContainerStatus, ErrorCode, ExitInfo, ExitReason, ExitVia, Frame,
    Request, Response, SandboxSpec, SandboxState, SandboxStatus,
};
use rustkube_rt::exitinfo::{self, ExitInfoSupport};
use rustkube_rt::ids::{ContainerId, PodUid};
use rustkube_rt::{crilog, transport};
use serde_json::Value;

// `ctl` takes no file lock, and `ctl exec` waits on the fake runtime's gated spawns.
use super::{Gated, Out, cli_ungated as cli, fork_gate};

const POD_A: &str = "0f0e7a52-9a2d-4c1e-8f3b-aaaaaaaaaaaa";
const POD_B: &str = "1e1d6b41-8b3c-4d2f-9e4c-bbbbbbbbbbbb";

struct FakeRt {
    dir: PathBuf,
    sock: PathBuf,
}

impl Drop for FakeRt {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.dir));
    }
}

impl FakeRt {
    fn sock(&self) -> &str {
        self.sock.to_str().unwrap()
    }
}

fn sandbox(uid: &str, name: &str, state: SandboxState, created_ns: u64) -> SandboxStatus {
    SandboxStatus {
        spec: SandboxSpec {
            pod_uid: PodUid::new(uid).unwrap(),
            name: name.to_owned(),
            namespace: "default".to_owned(),
            hostname: name.to_owned(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        },
        state,
        created_ns,
    }
}

fn container(
    id: &str,
    pod: &str,
    name: &str,
    state: ContainerState,
    log_path: &Path,
) -> ContainerStatus {
    let exited = state == ContainerState::Exited;
    ContainerStatus {
        id: ContainerId::new(id).unwrap(),
        pod_uid: PodUid::new(pod).unwrap(),
        name: name.to_owned(),
        state,
        pid: if state == ContainerState::Running {
            4242
        } else {
            0
        },
        created_ns: 1_765_000_000_000_000_000,
        started_ns: 1_765_000_001_000_000_000,
        exit: exited.then_some(ExitInfo {
            code: 3,
            signal: 0,
            reason: ExitReason::Error,
            via: ExitVia::PidfdInfoExit,
            oom_kills: 0,
            finished_ns: 1_765_000_002_000_000_000,
        }),
        log_path: log_path.to_str().unwrap().to_owned(),
        log_incomplete: false,
        logs_drained: Some(exited),
    }
}

/// Writes the CRI log of `c-run-1`: one rotated file plus the live file (with a
/// `P` + `F` split line), the default `test-crictl` log lines.
fn write_logs(dir: &Path) -> PathBuf {
    let logs = dir.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let live = logs.join("app.log");
    let rotated = logs.join(format!(
        "app.log.{}",
        crilog::rotation_suffix(SystemTime::now())
    ));
    fs::write(
        &rotated,
        "2026-12-06T00:00:01.000000100Z stdout F rk-crictl-stdout-line-1\n\
         2026-12-06T00:00:02.000000200Z stderr F rk-crictl-stderr-line-2\n",
    )
    .unwrap();
    fs::write(
        &live,
        "2026-12-06T00:00:03.000000300Z stdout P rk-crictl-stdout-\n\
         not a cri record\n\
         2026-12-06T00:00:03.500000000Z stdout F line-3\n\
         2026-12-06T00:00:04.000000400Z stderr F rk-crictl-stderr-line-4\n",
    )
    .unwrap();
    live
}

fn start(tag: &str) -> FakeRt {
    // Short path: `sun_path` is 108 bytes.
    let dir = std::env::temp_dir().join(format!("rkctl-{tag}-{}", std::process::id()));
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).unwrap();
    // `ctl logs` refuses symlinks anywhere on the log path (e.g. a linked TMPDIR).
    let dir = fs::canonicalize(&dir).unwrap();
    let live = write_logs(&dir);
    let sandboxes = vec![
        sandbox(POD_A, "web", SandboxState::Ready, 2),
        sandbox(POD_B, "old", SandboxState::NotReady, 1),
    ];
    let containers = vec![
        container("c-run-1", POD_A, "app", ContainerState::Running, &live),
        container("c-exit-2", POD_A, "init", ContainerState::Exited, &live),
        container(
            "c-run-3",
            POD_B,
            "side",
            ContainerState::Running,
            Path::new(""),
        ),
    ];
    let sock = dir.join("rt.sock");
    let listener = transport::listen(&sock).unwrap();
    std::thread::spawn(move || {
        while rustkube_rt::util::wait_readable(&listener, Duration::from_secs(300)) {
            let Ok(conn) = rustix::net::accept(&listener) else {
                continue;
            };
            let (sb, cs) = (sandboxes.clone(), containers.clone());
            std::thread::spawn(move || serve(&conn, &sb, &cs));
        }
    });
    FakeRt { dir, sock }
}

/// Spawns `argv` on the host for `ExecOwned`: `(pid, [pidfd, stdin, stdout, stderr])`,
/// or `(pid, [pidfd, pty_master])` with `tty` (stdio on a fresh pty slave, like rt);
/// a reaper thread publishes the exit status on the pidfd.
fn spawn_exec(argv: &[String], tty: bool) -> (i32, Vec<OwnedFd>) {
    let (prog, args) = argv.split_first().unwrap();
    let mut cmd = Command::new(prog);
    cmd.args(args);
    let master = if tty {
        use rustix::pty::OpenptFlags;
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = rustix::pty::openpt(flags).unwrap();
        rustix::pty::grantpt(&master).unwrap();
        rustix::pty::unlockpt(&master).unwrap();
        let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).unwrap();
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        Some(master)
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        None
    };
    // F-329-A2-R8-7: behind the fork gate like every other spawn (its `ctl exec`
    // caller holds no read side).
    let mut child = {
        let _gate = fork_gate();
        cmd.spawn().unwrap()
    };
    // Our slave copies: the master must see EOF once the command's side closes.
    drop(cmd);
    let pid = rustix::process::Pid::from_child(&child);
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
    let mut fds = vec![pidfd];
    match master {
        Some(m) => fds.push(m),
        None => fds.extend([
            OwnedFd::from(child.stdin.take().unwrap()),
            OwnedFd::from(child.stdout.take().unwrap()),
            OwnedFd::from(child.stderr.take().unwrap()),
        ]),
    }
    std::thread::spawn(move || drop(child.wait()));
    (pid.as_raw_nonzero().get(), fds)
}

fn answer(
    req: Request,
    cs: &[ContainerStatus],
    sb: &[SandboxStatus],
) -> (Vec<Response>, Vec<OwnedFd>) {
    let err = |code, m: &str| Response::Error {
        code,
        message: m.to_owned(),
    };
    let r = match req {
        Request::Version => Response::Version {
            api: api::API_VERSION,
            anchor_proto: 1,
            generation: 1,
            pid: 1,
            exit_info: "PIDFD_INFO_EXIT".to_owned(),
            resource_update: false,
        },
        Request::ListSandboxes => Response::Sandboxes {
            list: sb.to_vec(),
            more: false,
        },
        // A v3 rt serves the v2 list (the client never falls back to v1
        // against one).
        Request::ListSandboxesV2 => Response::SandboxesV2 {
            list: sb.to_vec(),
            more: false,
        },
        // Two chunks: the CLI must read every `more` chunk.
        Request::ListContainers(pod) => {
            let mut list: Vec<ContainerStatus> = cs
                .iter()
                .filter(|c| pod.as_ref().is_none_or(|p| *p == c.pod_uid))
                .cloned()
                .collect();
            let tail = list.split_off(list.len().min(1));
            return (
                vec![
                    Response::Containers { list, more: true },
                    Response::Containers {
                        list: tail,
                        more: false,
                    },
                ],
                Vec::new(),
            );
        }
        Request::ExecAck { exec_req_id: 0 } => err(ErrorCode::NotFound, "probe"),
        Request::ExecAck { .. } => Response::Ok,
        Request::ExecOwned { id, argv, tty } => {
            if cs.iter().any(|c| c.id == id) {
                let (pid, fds) = spawn_exec(&argv, tty);
                return (vec![Response::Exec { pid, tty }], fds);
            }
            err(ErrorCode::NotFound, "no such container")
        }
        _ => err(ErrorCode::Unsupported, "fake rt"),
    };
    (vec![r], Vec::new())
}

fn serve(conn: &OwnedFd, sb: &[SandboxStatus], cs: &[ContainerStatus]) {
    let (mut buf, mut out) = (Vec::new(), Vec::new());
    while let Ok(Some((n, _))) = transport::recv_frame(conn, &mut buf) {
        let Ok((ver, Frame::Request { req_id, req })) = api::decode_frame_version(&buf[..n]) else {
            return;
        };
        let (resps, fds) = answer(req, cs, sb);
        let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(AsFd::as_fd).collect();
        for resp in resps {
            assert!(api::encode_frame_version(
                &mut out,
                ver,
                &Frame::Response { req_id, resp }
            ));
            if transport::send_frame(conn, &out, &borrowed).is_err() {
                return;
            }
        }
    }
}

fn json(o: &Out) -> Value {
    assert!(
        o.stderr.is_empty(),
        "JSON mode must keep stderr empty: {:?}",
        o.stderr
    );
    serde_json::from_str(o.stdout.trim()).unwrap()
}

#[test]
fn help_documents_native_subcommands_and_flags() {
    let top = cli(&["--help"]);
    assert_eq!(top.code, 0);
    for w in ["pods", "ps", "logs", "exec", "--runtime-socket", "rt.sock"] {
        assert!(top.stdout.contains(w), "top-level help lacks {w}");
    }
    for (sub, flags) in [
        ("pods", &["--runtime-socket", "-o"][..]),
        ("ps", &["--runtime-socket", "-o", "--all"][..]),
        ("logs", &["--runtime-socket", "--tail", "--timestamps"][..]),
        ("exec", &["--runtime-socket"][..]),
    ] {
        let h = cli(&["ctl", sub, "--help"]);
        assert_eq!(h.code, 0, "{sub}: {h:?}");
        for f in flags {
            assert!(h.stdout.contains(f), "`ctl {sub} --help` lacks {f}");
        }
    }
    let bin = env!("CARGO_BIN_EXE_rustkube");
    let st = Command::new(bin)
        .args(["ctl", "--help"])
        .gated_output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&st.stdout).contains("ctl pods|ps|logs|exec"));
}

#[test]
fn usage_errors_are_exit_2_and_json_when_asked() {
    let u = cli(&["ctl", "--unknown-gate-probe-flag", "-o", "json"]);
    assert_eq!(u.code, 2);
    let v = json(&u);
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["kind"], "usage");
    assert_eq!(v["error"]["exit_code"], 2);
    for args in [
        &["ctl", "pods", "--bogus", "-o", "json"][..],
        &["ctl", "ps", "--pod", "../etc", "-o", "json"][..],
        &["ctl", "pods", "-o", "yaml", "--output=json"][..],
    ] {
        let o = cli(args);
        assert_eq!(o.code, 2, "{args:?}: {o:?}");
        assert_eq!(json(&o)["error"]["kind"], "usage", "{args:?}");
    }
    for args in [
        &["ctl", "logs"][..],
        &["ctl", "logs", "a", "b"][..],
        &["ctl", "logs", "--tail", "x", "c"][..],
        &["ctl", "exec", "c-run-1"][..],
        &["ctl", "exec"][..],
    ] {
        let o = cli(args);
        assert_eq!(o.code, 2, "{args:?}: {o:?}");
        assert!(
            o.stdout.is_empty() && o.stderr.contains("usage:"),
            "{args:?}"
        );
    }
}

#[test]
fn unreachable_socket_is_a_clean_runtime_failure() {
    let missing = std::env::temp_dir().join("rkctl-definitely-missing.sock");
    let o = cli(&[
        "ctl",
        "pods",
        "--runtime-socket",
        missing.to_str().unwrap(),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 1);
    let v = json(&o);
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["kind"], "unavailable");
    assert_eq!(v["error"]["exit_code"], 1);
    let o = cli(&["ctl", "ps", "--runtime-socket", missing.to_str().unwrap()]);
    assert_eq!(o.code, 1);
    assert!(
        o.stdout.is_empty() && o.stderr.contains("rustkube-rt"),
        "{o:?}"
    );
}

#[test]
fn pods_and_ps_list_the_native_runtime() {
    let rt = start("list");
    let pods = cli(&["ctl", "pods", "--runtime-socket", rt.sock(), "-o", "json"]);
    assert_eq!(pods.code, 0, "{pods:?}");
    let v = json(&pods);
    assert_eq!(v["ok"], true);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["pod_uid"], POD_A);
    assert_eq!(items[0]["name"], "web");
    assert_eq!(items[0]["namespace"], "default");
    assert_eq!(items[0]["ready"], true);
    assert_eq!(items[0]["state"], "SANDBOX_READY");
    assert_eq!(items[1]["ready"], false);

    let text = cli(&["ctl", "pods", "--runtime-socket", rt.sock()]);
    assert_eq!(text.code, 0);
    let lines: Vec<&str> = text.stdout.lines().collect();
    assert!(lines[0].starts_with("POD UID") && lines[0].contains("NAMESPACE"));
    assert!(lines[1].starts_with(POD_A) && lines[1].contains("SANDBOX_READY"));
    let q = cli(&["ctl", "pods", "-q", "--runtime-socket", rt.sock()]);
    assert_eq!(q.stdout, format!("{POD_A}\n{POD_B}\n"));

    // Running only by default; `--all` adds the exited one (both list chunks read).
    let ps = json(&cli(&[
        "ctl",
        "ps",
        "--runtime-socket",
        rt.sock(),
        "-o",
        "json",
    ]));
    let ids: Vec<&str> = ps["containers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["c-run-1", "c-run-3"]);
    let all = json(&cli(&[
        "ctl",
        "ps",
        "--all",
        "--runtime-socket",
        rt.sock(),
        "-o",
        "json",
    ]));
    let cs = all["containers"].as_array().unwrap();
    assert_eq!(cs.len(), 3);
    let app = cs.iter().find(|c| c["id"] == "c-run-1").unwrap();
    assert_eq!(app["pod_uid"], POD_A);
    assert_eq!(app["name"], "app");
    assert_eq!(app["state"], "CONTAINER_RUNNING");
    assert_eq!(app["exit"], Value::Null);
    let init = cs.iter().find(|c| c["id"] == "c-exit-2").unwrap();
    assert_eq!(init["state"], "CONTAINER_EXITED");
    assert_eq!(init["exit"]["code"], 3);
    assert_eq!(init["exit"]["reason"], "Error");

    let by_pod = cli(&[
        "ctl",
        "ps",
        "-a",
        "-q",
        "--pod",
        POD_B,
        "--runtime-socket",
        rt.sock(),
    ]);
    assert_eq!(by_pod.stdout, "c-run-3\n");
    let table = cli(&["ctl", "ps", "-a", "--runtime-socket", rt.sock()]);
    assert!(
        table
            .stdout
            .lines()
            .next()
            .unwrap()
            .starts_with("CONTAINER")
    );
    assert!(table.stdout.contains("CONTAINER_EXITED"));
}

#[test]
fn logs_split_streams_tail_and_timestamps() {
    let rt = start("logs");
    let s = rt.sock();
    let full = cli(&["ctl", "logs", "--runtime-socket", s, "c-run-1"]);
    assert_eq!(full.code, 0, "{full:?}");
    assert_eq!(
        full.stdout,
        "rk-crictl-stdout-line-1\nrk-crictl-stdout-line-3\n"
    );
    assert_eq!(
        full.stderr,
        "rk-crictl-stderr-line-2\nrk-crictl-stderr-line-4\n"
    );

    let tail = cli(&["ctl", "logs", "--runtime-socket", s, "--tail", "3", "c-run"]);
    assert_eq!(tail.code, 1, "ambiguous prefix must fail: {tail:?}");
    let tail = cli(&[
        "ctl",
        "logs",
        "--runtime-socket",
        s,
        "--tail",
        "3",
        "c-run-1",
    ]);
    assert_eq!(tail.stdout, "rk-crictl-stdout-line-3\n");
    assert_eq!(
        tail.stderr,
        "rk-crictl-stderr-line-2\nrk-crictl-stderr-line-4\n"
    );
    let zero = cli(&["ctl", "logs", "--runtime-socket", s, "--tail=0", "c-run-1"]);
    assert_eq!(
        (zero.code, zero.stdout.as_str(), zero.stderr.as_str()),
        (0, "", "")
    );
    let all = cli(&["ctl", "logs", "--runtime-socket", s, "--tail=-1", "c-run-1"]);
    assert_eq!(all.stdout, full.stdout);

    let ts = cli(&[
        "ctl",
        "logs",
        "--runtime-socket",
        s,
        "--timestamps",
        "--tail",
        "2",
        "c-run-1",
    ]);
    assert_eq!(ts.code, 0);
    assert_eq!(
        ts.stdout,
        "2026-12-06T00:00:03.000000300Z rk-crictl-stdout-line-3\n"
    );
    assert_eq!(
        ts.stderr,
        "2026-12-06T00:00:04.000000400Z rk-crictl-stderr-line-4\n"
    );
    let short = cli(&["ctl", "logs", "-t", "--runtime-socket", s, "c-run-1"]);
    assert!(
        short
            .stdout
            .starts_with("2026-12-06T00:00:01.000000100Z rk-crictl-stdout-line-1\n")
    );

    // Unique prefix resolves; unknown IDs and log-less containers fail cleanly.
    let pre = cli(&["ctl", "logs", "--runtime-socket", s, "c-exit"]);
    assert_eq!(pre.code, 0);
    let bogus = cli(&[
        "ctl",
        "logs",
        "--runtime-socket",
        s,
        "nonexistent-native-cid",
    ]);
    assert_eq!(bogus.code, 1);
    assert!(
        bogus.stdout.is_empty() && bogus.stderr.contains("not found"),
        "{bogus:?}"
    );
    let nolog = cli(&["ctl", "logs", "--runtime-socket", s, "c-run-3"]);
    assert_eq!(nolog.code, 1);
}

#[test]
fn exec_separates_streams_and_propagates_the_exit_code() {
    let rt = start("exec");
    let s = rt.sock();
    let ok_cmd = "printf '%s\\n' RK_OUT_OK; printf '%s\\n' RK_ERR_OK >&2";
    let fail_cmd = "printf '%s\\n' RK_OUT_FAIL; printf '%s\\n' RK_ERR_FAIL >&2; exit 42";
    let supported = exit_info_supported();

    let ok = cli(&[
        "ctl",
        "exec",
        "--runtime-socket",
        s,
        "c-run-1",
        "--",
        "sh",
        "-c",
        ok_cmd,
    ]);
    assert_eq!(ok.stdout, "RK_OUT_OK\n", "{ok:?}");
    let fail = cli(&[
        "ctl",
        "exec",
        "--runtime-socket",
        s,
        "c-run-1",
        "sh",
        "-c",
        fail_cmd,
    ]);
    assert_eq!(fail.stdout, "RK_OUT_FAIL\n", "{fail:?}");
    if supported {
        assert_eq!((ok.code, ok.stderr.as_str()), (0, "RK_ERR_OK\n"));
        // Verbatim: rc 42 and exactly the remote stderr, no CLI diagnostic.
        assert_eq!((fail.code, fail.stderr.as_str()), (42, "RK_ERR_FAIL\n"));
    } else {
        assert!(
            ok.stderr.starts_with("RK_ERR_OK\n") && ok.code == 1,
            "{ok:?}"
        );
    }

    let bogus = cli(&[
        "ctl",
        "exec",
        "--runtime-socket",
        s,
        "nonexistent-native-cid",
        "--",
        "true",
    ]);
    assert_eq!(bogus.code, 1);
    assert!(
        bogus.stdout.is_empty() && bogus.stderr.contains("not found"),
        "{bogus:?}"
    );
    let exited = cli(&[
        "ctl",
        "exec",
        "--runtime-socket",
        s,
        "c-exit-2",
        "--",
        "true",
    ]);
    assert_eq!(exited.code, 1);
    assert!(exited.stderr.contains("not running"), "{exited:?}");

    // The real binary maps the remote code onto its own exit status.
    if supported {
        let st = Command::new(env!("CARGO_BIN_EXE_rustkube"))
            .args([
                "ctl",
                "exec",
                "--runtime-socket",
                s,
                "c-run-1",
                "--",
                "sh",
                "-c",
                fail_cmd,
            ])
            .gated_output()
            .unwrap();
        assert_eq!(st.status.code(), Some(42), "{st:?}");
        assert_eq!(st.stdout, b"RK_OUT_FAIL\n");
        assert_eq!(st.stderr, b"RK_ERR_FAIL\n");
    }
}

fn exit_info_supported() -> bool {
    // The probe spawns: behind the fork gate.
    let _gate = fork_gate();
    exitinfo::probe(Command::new("sh").args(["-c", "exit 7"]), 7)
        .is_ok_and(|p| p.support == ExitInfoSupport::Supported)
}

/// Runs the real `rustkube` binary with `stdin` piped in; `None` (after killing it)
/// when it is still running after `limit`.
fn run_bin(args: &[&str], stdin: &[u8], limit: Duration) -> Option<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .gated_spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin).unwrap();
    drop(input); // local EOF
    let deadline = Instant::now() + limit;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(child.wait_with_output().unwrap())
}

/// Astra R1 BLOCKER #1: the drain deadline is checked on every chunk, so `exec`
/// returns ~`EXIT_DRAIN_GRACE` (2 s) after the command exits even though a
/// background child keeps the output busy (a write every 20 ms for >= 30 s, never
/// pausing the 100 ms the old code waited for). The limit allows ~4 s more for the
/// exit-status probe on kernels without `PIDFD_INFO_EXIT`.
#[test]
fn exec_returns_after_exit_while_a_background_child_keeps_writing() {
    let rt = start("chatty");
    let script = "(i=0; while [ $i -lt 1500 ]; do echo rk-bg-tick; sleep 0.02; \
                  i=$((i+1)); done) & echo RK_MAIN_DONE; exit 0";
    let t0 = Instant::now();
    let o = cli(&[
        "ctl",
        "exec",
        "--runtime-socket",
        rt.sock(),
        "c-run-1",
        "--",
        "sh",
        "-c",
        script,
    ]);
    let took = t0.elapsed();
    assert!(
        took < Duration::from_secs(15),
        "exec stayed open {took:?} after the command exited"
    );
    assert!(o.stdout.contains("RK_MAIN_DONE\n"), "{o:?}");
    assert!(o.stdout.contains("rk-bg-tick"), "{o:?}");
    if exit_info_supported() {
        assert_eq!(o.code, 0, "{o:?}");
    }
}

/// Astra R1 BLOCKER #2: `exec -it` with piped stdin forwards the end of input as
/// the terminal's VEOF (twice after an unterminated partial line), so a command
/// reading to EOF finishes instead of hanging on the still-open pty master.
#[test]
fn exec_tty_forwards_piped_stdin_eof() {
    let rt = start("ttyeof");
    let s = rt.sock();
    for input in [&b"line-1\npartial"[..], &b"line-1\nline-2\n"[..], &b""[..]] {
        let o = run_bin(
            &[
                "ctl",
                "exec",
                "-it",
                "--runtime-socket",
                s,
                "c-run-1",
                "--",
                "sh",
                "-c",
                "n=$(wc -l); echo RK_EOF_SEEN lines=$n",
            ],
            input,
            Duration::from_secs(15),
        )
        .unwrap_or_else(|| {
            panic!(
                "`ctl exec -it` hung after stdin EOF (input {:?})",
                String::from_utf8_lossy(input)
            )
        });
        let out = String::from_utf8_lossy(&o.stdout);
        // `wc -l` counts newlines: the partial line arrives without one.
        let lines = input.iter().filter(|&&b| b == b'\n').count();
        assert!(
            out.contains(&format!("RK_EOF_SEEN lines={lines}")),
            "input {input:?}: {o:?}"
        );
        if exit_info_supported() {
            assert_eq!(o.status.code(), Some(0), "{o:?}");
        }
    }
}

/// `ctl logs` replay with a watchdog: `Err` rather than a hang when it blocks.
fn logs_or_hang(live: &Path) -> (io::Result<()>, String, String) {
    let (tx, rx) = mpsc::sync_channel(1);
    let path = live.to_path_buf();
    std::thread::spawn(move || {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let r = replay_logs(&path, LogOpts::default(), &mut o, &mut e);
        drop(tx.send((r, o, e)));
    });
    let (r, o, e) = rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("`ctl logs` blocked on {}", live.display()));
    (
        r,
        String::from_utf8(o).unwrap(),
        String::from_utf8(e).unwrap(),
    )
}

fn mkfifo(p: &Path) {
    let st = Command::new("mkfifo").arg(p).gated_status().unwrap();
    assert!(st.success(), "mkfifo {}", p.display());
}

/// Astra R1 BLOCKER #3: the log directory is pinned with no symlink on its path and
/// every file is opened `O_NOFOLLOW | O_NONBLOCK` + `fstat` S_IFREG: symlinks are
/// refused (never followed to their target) and FIFOs are refused without blocking.
#[test]
fn logs_refuse_symlinks_and_fifos_without_following_or_blocking() {
    let root = std::env::temp_dir().join(format!("rkctl-logsafe-{}", std::process::id()));
    drop(fs::remove_dir_all(&root));
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    let secret = root.join("secret");
    fs::write(
        &secret,
        "2026-12-06T00:00:01.000000100Z stdout F RK_SECRET_LEAKED\n",
    )
    .unwrap();
    let ok_line = "2026-12-06T00:00:02.000000200Z stdout F rk-ok\n";
    let suffix = crilog::rotation_suffix(SystemTime::now());

    // Sanity: a regular live file replays.
    let good = root.join("good");
    fs::create_dir_all(&good).unwrap();
    fs::write(good.join("0.log"), ok_line).unwrap();
    let (r, o, _) = logs_or_hang(&good.join("0.log"));
    r.unwrap();
    assert_eq!(o, "rk-ok\n");

    // The live file is a symlink to another file.
    let d = root.join("live-link");
    fs::create_dir_all(&d).unwrap();
    std::os::unix::fs::symlink(&secret, d.join("0.log")).unwrap();
    // A rotated sibling is a symlink (live file regular).
    let d2 = root.join("rot-link");
    fs::create_dir_all(&d2).unwrap();
    fs::write(d2.join("0.log"), ok_line).unwrap();
    std::os::unix::fs::symlink(&secret, d2.join(format!("0.log.{suffix}"))).unwrap();
    // The log directory itself is reached through a symlink.
    std::os::unix::fs::symlink(&good, root.join("dir-link")).unwrap();
    for live in [
        d.join("0.log"),
        d2.join("0.log"),
        root.join("dir-link").join("0.log"),
    ] {
        let (r, o, e) = logs_or_hang(&live);
        let Err(msg) = r else {
            panic!("{} must be refused: {o:?}", live.display());
        };
        assert!(
            !o.contains("RK_SECRET") && !e.contains("RK_SECRET"),
            "{}: symlink followed: {o:?}",
            live.display()
        );
        assert!(
            msg.to_string().contains("refusing"),
            "{}: {msg}",
            live.display()
        );
    }

    // A FIFO as the live file, and as a rotated sibling: refused, never opened
    // blocking (a FIFO with no writer would stall a plain `open` forever).
    let f = root.join("live-fifo");
    fs::create_dir_all(&f).unwrap();
    mkfifo(&f.join("0.log"));
    let f2 = root.join("rot-fifo");
    fs::create_dir_all(&f2).unwrap();
    fs::write(f2.join("0.log"), ok_line).unwrap();
    mkfifo(&f2.join(format!("0.log.{suffix}")));
    for live in [f.join("0.log"), f2.join("0.log")] {
        let (r, _, _) = logs_or_hang(&live);
        let Err(msg) = r else {
            panic!("{} must be refused", live.display());
        };
        assert!(msg.to_string().contains("not a regular file"), "{msg}");
    }
    drop(fs::remove_dir_all(&root));
}
