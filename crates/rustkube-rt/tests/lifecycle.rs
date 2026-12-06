//! Unprivileged end-to-end lifecycle (`--isolation none`: plain host processes, but the
//! real anchor + rt + launch + journal + CRI logs + API). Runs in the default test
//! suite on any Linux ≥ 5.10 host (exit codes via `PIDFD_INFO_EXIT` on 6.15+, the
//! anchor-waitid fallback below).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    unreachable_pub
)]

mod common;

use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;
use std::time::Duration;

use common::{Opts, Stack, wait_exit, wait_until};
use rustkube_rt::api::{
    ContainerSpec, ContainerState, EventKind, ExitReason, Frame, MAX_FRAME, Request, Response,
};
use rustkube_rt::client::Client;
use rustkube_rt::crilog::parse_cri_line;
use rustkube_rt::ids::ContainerId;
use rustkube_rt::supervise::MAX_ATTACH;
use rustkube_rt::transport;

fn stack(tag: &str, extra: &[&str]) -> Stack {
    Stack::start(
        tag,
        Opts {
            isolation: "none",
            extra_rt: extra.iter().map(|s| (*s).to_owned()).collect(),
            cgroup: false,
        },
    )
}

fn lifecycle_exit_codes_logs_stop_exec() {
    let mut s = stack("life", &[]);
    let mut c = s.client();
    let v = c.version().unwrap();
    assert_eq!((v.api, v.generation), (1, 1));
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p1", "p1");

    // exit 3 with stdout + stderr + an unterminated tail.
    let a = s.run_sh(
        &mut c,
        &pod,
        "a",
        "echo hello; echo oops >&2; printf tail; exit 3",
        |_| {},
    );
    let e = wait_exit(&mut ev, a, Duration::from_secs(5));
    let EventKind::ContainerExited { exit, .. } = e.kind else {
        panic!()
    };
    assert_eq!((exit.code, exit.reason), (3, ExitReason::Error));
    let st = c.container_status(a).unwrap();
    assert_eq!(st.state, ContainerState::Exited);
    assert!(wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&st.log_path).is_ok_and(|l| l.contains("tail"))
    }));
    let log = std::fs::read(&st.log_path).unwrap();
    let recs: Vec<_> = log
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| parse_cri_line(l).unwrap())
        .collect();
    assert!(recs.iter().any(|(_, full, m)| *full && *m == b"hello"));
    assert!(recs.iter().any(|(_, full, m)| *full && *m == b"oops"));
    assert!(recs.iter().any(|(_, full, m)| *full && *m == b"tail"));
    let mode = std::fs::metadata(&st.log_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o640);

    // Graceful stop: SIGTERM handler exits 42.
    let b = s.run_sh(
        &mut c,
        &pod,
        "b",
        "trap 'exit 42' TERM; echo trap-ready; while :; do sleep 0.05; done",
        |_| {},
    );
    Stack::wait_log(&mut c, b, "trap-ready");
    c.stop_container(b, 5000).unwrap();
    let st = c.container_status(b).unwrap();
    assert_eq!(st.exit.map(|e| e.code), Some(42));

    // Grace expiry: TERM ignored ⇒ SIGKILL ⇒ 137.
    let k = s.run_sh(
        &mut c,
        &pod,
        "k",
        "trap '' TERM; echo trap-ready; exec sleep 30",
        |_| {},
    );
    Stack::wait_log(&mut c, k, "trap-ready");
    c.stop_container(k, 100).unwrap();
    assert_eq!(
        c.container_status(k)
            .unwrap()
            .exit
            .map(|e| (e.code, e.signal)),
        Some((137, 9))
    );

    // Exec into a running container (pipes) and read the exit code via PIDFD_INFO_EXIT.
    let l = s.run_sh(&mut c, &pod, "l", "while :; do sleep 0.05; done", |_| {});
    let mut x = c
        .exec(
            l,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo from-exec; exit 5".into(),
            ],
            false,
        )
        .unwrap();
    assert_eq!(x.stdio.len(), 3);
    let mut out = String::new();
    std::fs::File::from(x.stdio.remove(1))
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, "from-exec\n");
    if v.exit_info == "supported" {
        assert_eq!(x.wait(Duration::from_secs(5)), Some(5));
    }

    // Attach sees raw output.
    let at = c.attach(l).ok();
    c.stop_container(l, 0).unwrap();
    drop(at);

    // Attach keeps stdout and stderr apart (R1 P1-4).
    let m = s.run_sh(
        &mut c,
        &pod,
        "m",
        "while :; do echo out-tick; echo err-tick >&2; sleep 0.05; done",
        |_| {},
    );
    assert_attach_streams_separate(&mut c, m);
    c.stop_container(m, 0).unwrap();

    // Remove + idempotence + list.
    for id in [a, b, k, l, m] {
        c.remove_container(id).unwrap();
        c.remove_container(id).unwrap();
    }
    assert!(c.list_containers(None).unwrap().is_empty());
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    assert!(c.list_sandboxes().unwrap().is_empty());
    assert!(
        c.create_container(rustkube_rt::api::ContainerSpec::default())
            .is_err()
    );
}

/// Attach (R1 P1-4): stdout and stderr each arrive on their own pipe, never
/// merged, and a reader that closed one stream keeps receiving the other.
fn assert_attach_streams_separate(c: &mut rustkube_rt::client::Client, m: ContainerId) {
    let at = c.attach(m).unwrap();
    let stderr = at
        .stderr
        .expect("rt answers attach with separate stdout/stderr pipes");
    let read_ticks = |fd: std::os::fd::OwnedFd| {
        let mut f = std::fs::File::from(fd);
        let mut got = Vec::new();
        let mut buf = [0_u8; 256];
        while got.len() < 64 {
            let n = f.read(&mut buf).unwrap();
            assert!(n > 0, "attach pipe closed early");
            got.extend_from_slice(buf.get(..n).unwrap());
        }
        String::from_utf8(got).unwrap()
    };
    let out = read_ticks(at.stdout);
    let errs = read_ticks(stderr);
    assert!(
        out.contains("out-tick") && !out.contains("err-tick"),
        "{out:?}"
    );
    assert!(
        errs.contains("err-tick") && !errs.contains("out-tick"),
        "{errs:?}"
    );
    // A reader that closed one stream keeps receiving the other.
    let at = c.attach(m).unwrap();
    drop(at.stderr);
    let out = read_ticks(at.stdout);
    assert!(
        out.contains("out-tick") && !out.contains("err-tick"),
        "{out:?}"
    );
}

/// kill -9 rt with one container running and one exiting inside the crash window; the
/// respawned rt recovers both and the journal continues the same seq stream.
fn crash_recovery_and_replay() {
    let mut s = stack("crash", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let run = s.run_sh(
        &mut c,
        &pod,
        "run",
        "i=0; while :; do echo t$i; i=$((i+1)); sleep 0.05; done",
        |_| {},
    );
    let win = s.run_sh(
        &mut c,
        &pod,
        "win",
        "while [ ! -e \"$RK_DIR/go\" ]; do sleep 0.02; done; exit 7",
        |_| {},
    );
    let head_before = c.snapshot().unwrap().2;
    let go = s.dir.join("go");
    let (old, ready) = s.kill_rt_with(&mut c, || {
        std::fs::write(&go, "").unwrap();
        std::thread::sleep(Duration::from_millis(60));
    });
    assert_ne!(common::field(&ready, "pid").unwrap(), old.to_string());
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(head_before).unwrap();
    let e = wait_exit(&mut ev, win, Duration::from_secs(5));
    let EventKind::ContainerExited { exit, .. } = e.kind else {
        panic!()
    };
    assert_eq!(exit.code, 7, "{exit:?}");
    assert_eq!(
        c.container_status(run).unwrap().state,
        ContainerState::Running
    );
    // The surviving container keeps logging through the recovered pipe.
    let path = c.container_status(run).unwrap().log_path;
    let n0 = std::fs::read_to_string(&path).unwrap().lines().count();
    assert!(wait_until(
        Duration::from_secs(3),
        || std::fs::read_to_string(&path).unwrap().lines().count() > n0 + 3
    ));
    // Full replay from 0 is contiguous and strictly increasing.
    let mut all = s.client();
    let head = all.subscribe(0).unwrap();
    let mut seqs = Vec::new();
    while seqs.len() < usize::try_from(head).unwrap() {
        seqs.push(all.next_event().unwrap().unwrap().seq);
    }
    assert_eq!(seqs, (1..=head).collect::<Vec<_>>());
    c.stop_container(run, 0).unwrap();
}

/// Rotation under `--max-log-size`: every retained file is `0640`, at most
/// `max_log_files` files, every line is a valid CRI record, and the newest lines are
/// contiguous.
fn log_rotation() {
    let mut s = stack("rot", &["--max-log-size", "16384", "--max-log-files", "3"]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let id = s.run_sh(
        &mut c,
        &pod,
        "r",
        "i=0; while [ $i -lt 3000 ]; do echo line-$i; i=$((i+1)); done",
        |_| {},
    );
    wait_exit(&mut ev, id, Duration::from_secs(10));
    let live = std::path::PathBuf::from(c.container_status(id).unwrap().log_path);
    assert!(wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&live).is_ok_and(|l| l.contains("line-2999"))
    }));
    let mut files = rustkube_rt::crilog::rotated_files(&live).unwrap();
    assert!(!files.is_empty() && files.len() <= 2, "{files:?}");
    files.push(live);
    let mut nums = Vec::new();
    for f in &files {
        assert_eq!(
            std::fs::metadata(f).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(std::fs::metadata(f).unwrap().len() <= 16384);
        for l in std::fs::read(f)
            .unwrap()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let (_, full, m) = parse_cri_line(l).unwrap();
            assert!(full);
            nums.push(
                std::str::from_utf8(m)
                    .unwrap()
                    .trim_start_matches("line-")
                    .parse::<u32>()
                    .unwrap(),
            );
        }
    }
    let first = nums[0];
    assert_eq!(
        nums,
        (first..3000).collect::<Vec<_>>(),
        "retained window is contiguous"
    );
}

/// A `CreateContainer` whose request fits `MAX_FRAME` but whose journal event (the spec
/// plus the defaulted `log_path`, seq and timestamp) does not is refused with
/// `InvalidArgument` — never clamped, never a half-written record — and the journal
/// stays appendable and replayable across an rt restart.
fn near_max_frame_create() {
    let mut s = stack("frame", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let id = ContainerId::new("big").unwrap();
    let spec = |pad: usize| ContainerSpec {
        id: Some(id),
        pod_uid: Some(pod.clone()),
        name: "big".into(),
        argv: vec!["/bin/true".into()],
        // 1 KiB entries (each far below `MAX_STR`): only the frame limit binds.
        env: (0..pad / 1024)
            .map(|k| format!("P{k:03}={}", "x".repeat(1018)))
            .chain(std::iter::once(format!("TAIL={}", "x".repeat(pad % 1024))))
            .collect(),
        ..ContainerSpec::default()
    };
    // The client refuses (never clamps) a request that does not fit one frame.
    let local = |e: &std::io::Error| e.to_string() == "request exceeds MAX_FRAME";
    let invalid = |e: &std::io::Error| e.to_string().starts_with("InvalidArgument");
    // Coarse: the largest request the client sends at all (exact and <= MAX_FRAME).
    let mut pad = MAX_FRAME;
    loop {
        match c.create_container(spec(pad)) {
            Err(e) if local(&e) => pad -= 16,
            Err(e) => {
                assert!(invalid(&e), "{e}");
                break;
            }
            Ok(()) => panic!("event at the request limit must not fit (pad={pad})"),
        }
    }
    // Fine: walk down to the largest event the journal accepts.
    let mut rejected = 1;
    let ok_pad = loop {
        pad -= 4;
        match c.create_container(spec(pad)) {
            Ok(()) => break pad,
            Err(e) => {
                assert!(!local(&e) && invalid(&e), "{e}");
                rejected += 1;
            }
        }
    };
    println!("RK lifecycle near_max_frame rejected={rejected} accepted_pad={ok_pad}");
    let list = c.list_containers(None).unwrap();
    assert_eq!(list.len(), 1, "rejected creates left no state");
    assert_eq!(list[0].state, ContainerState::Created);
    let small = s.run_sh(&mut c, &pod, "small", "exit 0", |_| {});
    s.kill_rt(&mut c);
    let mut c = s.client();
    assert_eq!(
        c.container_status(id).unwrap().state,
        ContainerState::Created
    );
    assert!(c.container_status(small).is_ok());
    c.remove_container(id).unwrap();
    assert!(c.container_status(id).is_err());
}

/// `RemoveContainer` on an exited container whose stdout is still held by a leftover
/// process drains in-line (bounded) and only then removes the record; the same id can
/// be re-created and run immediately, and the new incarnation's exit is its own.
fn id_reuse_after_drain() {
    let mut s = stack("reuse", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let a = s.run_sh(&mut c, &pod, "r", "sleep 0.4 & echo first; exit 0", |_| {});
    let e = wait_exit(&mut ev, a, Duration::from_secs(5));
    assert!(matches!(e.kind, EventKind::ContainerExited { .. }));
    c.remove_container(a).unwrap();
    assert!(c.container_status(a).is_err());
    let b = s.run_sh(&mut c, &pod, "r", "echo second; exit 7", |_| {});
    assert_eq!(a, b);
    let e = wait_exit(&mut ev, b, Duration::from_secs(5));
    let EventKind::ContainerExited { exit, .. } = e.kind else {
        panic!()
    };
    assert_eq!(exit.code, 7, "the new incarnation's own exit");
    Stack::wait_log(&mut c, b, "second");
    assert_eq!(c.container_status(b).unwrap().state, ContainerState::Exited);
    c.remove_container(b).unwrap();
}

/// P0-1 (unprivileged half): teardown refuses `remove_dir_all` whenever
/// `mountinfo` lists a mount point at or beneath the tree (component-wise,
/// octal escapes decoded), or `mountinfo` is unreadable; only a mount-free
/// tree is deleted. An empty [`common::MountGuard`] releases nothing.
fn teardown_refuses_mounted_trees() {
    // P0 (R4): exclusive `0700` scratch (a space in the name exercises the
    // `\040` mountinfo escape); never `remove_dir_all` at startup.
    let dir = common::private_tempdir("guard unit");
    std::fs::create_dir_all(dir.join("rootfs/usr")).unwrap();
    std::fs::write(dir.join("rootfs/usr/keep"), b"keep").unwrap();
    let canon = std::fs::canonicalize(&dir).unwrap();
    let esc = canon.to_str().unwrap().replace(' ', "\\040");
    let mi = format!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
         36 1 8:1 /usr {esc}/rootfs/usr ro,nosuid - ext4 /dev/sda1 rw\n\
         37 1 0:31 / {esc}x rw - tmpfs t rw\n"
    );
    assert_eq!(
        common::mounts_beneath(&mi, &canon),
        [canon.join("rootfs/usr")]
    );
    let live = common::remove_tree_unless_mounted_with(&dir, || Ok(mi.clone())).unwrap_err();
    assert_eq!(live, [canon.join("rootfs/usr")]);
    assert!(dir.join("rootfs/usr/keep").exists(), "nothing deleted");
    // The tree root itself being a mount point refuses too.
    let at_root = format!("40 1 0:40 / {esc} rw - tmpfs t rw\n");
    assert!(common::remove_tree_unless_mounted_with(&dir, || Ok(at_root)).is_err());
    // Unreadable mountinfo: refuse.
    assert!(
        common::remove_tree_unless_mounted_with(&dir, || Err(std::io::Error::other("eperm")))
            .is_err()
    );
    assert!(dir.join("rootfs/usr/keep").exists());
    // Only a sibling (`<dir>x`) is mounted: the tree is deleted.
    let sibling = format!("37 1 0:31 / {esc}x rw - tmpfs t rw\n");
    common::remove_tree_unless_mounted_with(&dir, || Ok(sibling)).unwrap();
    assert!(!dir.exists());
    // Already gone: nothing to do.
    common::remove_tree_unless_mounted_with(&dir, || Ok(String::new())).unwrap();
    let mut g = common::MountGuard::new();
    assert!(g.tracked().is_empty());
    g.release();
    println!("RK lifecycle teardown_refuses_mounted_trees ok");
}

/// R2 P1-2: disconnected attach sessions are reclaimed independently of
/// container output, so > `MAX_ATTACH` (12) repeated attach/disconnect cycles
/// succeed on both a completely quiet container and a stdout-only container,
/// while `MAX_ATTACH` simultaneously live sessions still enforce the cap.
fn attach_reclaims_disconnected_slots() {
    let mut s = stack("attach-reclaim", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");

    // 1. Completely quiet container: 12 sequential attach/disconnect cycles.
    let quiet = s.run_sh(&mut c, &pod, "quiet", "exec sleep 60", |_| {});
    for round in 0..(MAX_ATTACH + 4) {
        let at = c
            .attach(quiet)
            .unwrap_or_else(|e| panic!("quiet attach round {round} failed: {e}"));
        assert!(at.stderr.is_some());
        drop(at);
    }
    // Live sessions still enforce the MAX_ATTACH cap, then free immediately on drop.
    let mut held = Vec::new();
    for _ in 0..MAX_ATTACH {
        held.push(c.attach(quiet).unwrap());
    }
    let err = c.attach(quiet).unwrap_err();
    assert!(
        err.to_string().contains("ResourceExhausted"),
        "expected ResourceExhausted at cap, got: {err}"
    );
    held.pop();
    let replacement = c
        .attach(quiet)
        .expect("dropping one live attach must free a slot immediately");
    drop(replacement);
    drop(held);

    // 2. Stdout-only container (silent stderr): 12 sequential attach/disconnect cycles.
    let out_only = s.run_sh(
        &mut c,
        &pod,
        "outonly",
        "while :; do echo only-stdout; sleep 0.02; done",
        |_| {},
    );
    for round in 0..(MAX_ATTACH + 4) {
        let at = c
            .attach(out_only)
            .unwrap_or_else(|e| panic!("stdout-only attach round {round} failed: {e}"));
        assert!(at.stderr.is_some());
        let mut f = std::fs::File::from(at.stdout);
        let mut buf = [0_u8; 64];
        let n = f.read(&mut buf).unwrap();
        assert!(n > 0, "stdout-only round {round} received data");
        drop(f);
        drop(at.stderr);
    }

    c.stop_container(quiet, 0).unwrap();
    c.stop_container(out_only, 0).unwrap();
    println!("RK lifecycle attach_reclaims_disconnected_slots ok");
}

/// R2 P1-3: if the client drops its connection before acknowledging an exec
/// reply (simulating a lost reply / client timeout after launch), rt retains
/// kill ownership and SIGKILLs the exec'd process, and the anchor reaps it
/// (never orphaned, never zombie).
fn lost_exec_reply_kills_and_reaps_exec_process() {
    let mut s = stack("exec-lost", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let ctr = s.run_sh(&mut c, &pod, "host", "exec sleep 60", |_| {});

    let pidfile = s.dir.join("exec.pid");
    let sock = transport::connect(&s.run_dir.join("rt.sock")).unwrap();
    let mut frame = Vec::new();
    let req = Frame::Request {
        req_id: 77,
        req: Request::ExecOwned {
            id: ctr,
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("echo $$ > {}; exec sleep 60", pidfile.display()),
            ],
            tty: false,
        },
    };
    assert!(rustkube_rt::api::encode_frame(&mut frame, &req));
    transport::send_frame(&sock, &frame, &[]).unwrap();

    // Wait until the exec'd process has actually started and recorded its PID.
    assert!(
        wait_until(Duration::from_secs(10), || {
            std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .is_some()
        }),
        "exec process never wrote its pidfile"
    );
    let exec_pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let proc_dir = std::path::PathBuf::from(format!("/proc/{exec_pid}"));
    assert!(proc_dir.exists(), "exec process should be running");

    // Simulate a lost reply: drop the client socket without reading Response::Exec
    // or sending Request::ExecAck.
    drop(sock);

    // rt kills the exec process via its pidfd and the anchor reaps it cleanly.
    assert!(
        wait_until(Duration::from_secs(10), || !proc_dir.exists()),
        "exec process {exec_pid} remained alive or zombie after lost reply"
    );
    c.stop_container(ctr, 0).unwrap();
    println!("RK lifecycle lost_exec_reply_kills_and_reaps_exec_process ok pid={exec_pid}");
}

/// R2 P1-4: containers with `stdin: true` receive attached stdin bytes;
/// `stdin_once: false` keeps stdin open across multiple attach sessions while
/// `stdin_once: true` delivers EOF as soon as the first stdin attach disconnects.
fn attach_delivers_stdin_and_honors_stdin_once() {
    let mut s = stack("attach-stdin", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p1", "p1");

    // 1. stdin: true, stdin_once: false -> stays open across two attaches.
    let multi = s.run_sh(
        &mut c,
        &pod,
        "multi",
        "while IFS= read -r line; do echo got:$line; done; echo closed",
        |sp| {
            sp.stdin = true;
            sp.stdin_once = false;
        },
    );
    let read_until = |fd: std::os::fd::OwnedFd, needle: &str| {
        let mut f = std::fs::File::from(fd);
        let mut got = String::new();
        let mut buf = [0_u8; 256];
        while !got.contains(needle) {
            let n = f.read(&mut buf).unwrap();
            assert!(
                n > 0,
                "attach stdout closed before seeing {needle:?} (got {got:?})"
            );
            got.push_str(std::str::from_utf8(buf.get(..n).unwrap()).unwrap());
        }
        got
    };
    let at1 = c.attach_streams(multi, true).unwrap();
    let mut in1 = std::fs::File::from(at1.stdin.expect("stdin: true must return stdin fd"));
    in1.write_all(b"first-msg\n").unwrap();
    let out1 = read_until(at1.stdout, "got:first-msg");
    assert!(out1.contains("got:first-msg"), "{out1:?}");
    drop(in1);
    drop(at1.stderr);

    // Container must still be running (stdin stays open) and accept a second attach.
    assert_eq!(
        c.container_status(multi).unwrap().state,
        ContainerState::Running
    );
    let at2 = c.attach_streams(multi, true).unwrap();
    let mut in2 = std::fs::File::from(
        at2.stdin
            .expect("stdinOnce: false must keep stdin open for second attach"),
    );
    in2.write_all(b"second-msg\n").unwrap();
    let out2 = read_until(at2.stdout, "got:second-msg");
    assert!(out2.contains("got:second-msg"), "{out2:?}");
    drop(in2);
    drop(at2.stderr);
    c.stop_container(multi, 0).unwrap();

    // 2. stdin: true, stdin_once: true -> EOF immediately when first attach disconnects.
    let once = s.run_sh(&mut c, &pod, "once", "cat; echo stdin-eof; exit 0", |sp| {
        sp.stdin = true;
        sp.stdin_once = true;
    });
    // An output-only attach (stdin=false) must NOT consume stdinOnce.
    let peek = c.attach_streams(once, false).unwrap();
    assert!(peek.stdin.is_none());
    drop(peek);

    let at = c.attach_streams(once, true).unwrap();
    let mut stdin_f = std::fs::File::from(at.stdin.expect("first stdin attach gets stdin fd"));
    stdin_f.write_all(b"hello-once\n").unwrap();
    drop(stdin_f); // disconnect stdin -> container must see EOF and exit 0
    let mut out = String::new();
    std::fs::File::from(at.stdout)
        .read_to_string(&mut out)
        .unwrap();
    drop(at.stderr);
    assert!(
        out.contains("hello-once") && out.contains("stdin-eof"),
        "{out:?}"
    );
    let e = wait_exit(&mut ev, once, Duration::from_secs(5));
    let EventKind::ContainerExited { exit, .. } = e.kind else {
        panic!()
    };
    assert_eq!(exit.code, 0);

    // 3. stdin: false container returns no stdin fd on attach.
    let no_in = s.run_sh(&mut c, &pod, "noin", "exec sleep 60", |_| {});
    let at = c.attach_streams(no_in, true).unwrap();
    assert!(at.stdin.is_none());
    drop(at);
    c.stop_container(no_in, 0).unwrap();
    println!("RK lifecycle attach_delivers_stdin_and_honors_stdin_once ok");
}

/// R2 P1-5: both upgrade orders work cleanly without losing stderr:
/// 1. New runtime + old single-FD client (`Request::Attach`) receives merged
///    stdout + stderr on FD 0.
/// 2. New client (`Client::attach_streams`) + old runtime (drops connection on
///    unknown `AttachStreams`, serves 1-FD merged `Attach`) falls back cleanly.
fn attach_upgrade_compatibility_both_orders() {
    let mut s = stack("attach-compat", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");

    // Order 1: new runtime + old single-FD client.
    let ctr = s.run_sh(
        &mut c,
        &pod,
        "both",
        "while :; do echo out-line; echo err-line >&2; sleep 0.02; done",
        |_| {},
    );
    let merged = c.attach_legacy(ctr).unwrap();
    let mut f = std::fs::File::from(merged);
    let mut got = String::new();
    let mut buf = [0_u8; 256];
    while !(got.contains("out-line") && got.contains("err-line")) {
        let n = f.read(&mut buf).unwrap();
        assert!(n > 0, "legacy attach closed early: {got:?}");
        got.push_str(std::str::from_utf8(buf.get(..n).unwrap()).unwrap());
    }
    drop(f);
    c.stop_container(ctr, 0).unwrap();

    // Order 2: new client + simulated old runtime (closes on AttachStreams op 17,
    // serves legacy 1-FD merged Attach op 16).
    let old_sock = s.dir.join("old-rt.sock");
    let listener = transport::listen(&old_sock).unwrap();
    rustix::io::ioctl_fionbio(&listener, false).unwrap();
    let srv = std::thread::spawn(move || {
        let mut writers = Vec::new();
        for _ in 0..2 {
            let Ok(conn) = rustix::net::accept(&listener) else {
                break;
            };
            let mut rbuf = Vec::new();
            let mut wbuf = Vec::new();
            while let Ok(Some((n, _))) = transport::recv_frame(&conn, &mut rbuf) {
                let Ok(Frame::Request { req_id, req }) =
                    rustkube_rt::api::decode_frame(rbuf.get(..n).unwrap())
                else {
                    break;
                };
                match req {
                    Request::AttachStreams { .. } => {
                        // Old runtime rejects unknown op 17 by closing the socket.
                        break;
                    }
                    Request::Attach(_) => {
                        let (r, w) = rustix::pipe::pipe().unwrap();
                        rustix::io::write(&w, b"old-out\nold-err\n").unwrap();
                        writers.push(w);
                        assert!(rustkube_rt::api::encode_frame(
                            &mut wbuf,
                            &Frame::Response {
                                req_id,
                                resp: Response::Ok,
                            },
                        ));
                        transport::send_frame(&conn, &wbuf, &[r.as_fd()]).unwrap();
                    }
                    _ => break,
                }
            }
        }
    });
    let mut new_client = Client::connect(&old_sock).unwrap();
    let streams = new_client
        .attach_streams(ContainerId::new("c1").unwrap(), true)
        .expect("new client must fall back cleanly against old runtime");
    assert!(streams.stdin.is_none());
    assert!(streams.stderr.is_none());
    let mut out = [0_u8; 64];
    let n = rustix::io::read(&streams.stdout, &mut out).unwrap();
    assert_eq!(out.get(..n).unwrap(), b"old-out\nold-err\n");
    drop(streams);
    drop(new_client);
    srv.join().unwrap();
    println!("RK lifecycle attach_upgrade_compatibility_both_orders ok");
}

fn main() -> ExitCode {
    if let Some(code) = common::maybe_run_anchor() {
        return code;
    }
    common::run_cases(&[
        (
            "teardown_refuses_mounted_trees",
            teardown_refuses_mounted_trees,
        ),
        (
            "lifecycle_exit_codes_logs_stop_exec",
            lifecycle_exit_codes_logs_stop_exec,
        ),
        ("crash_recovery_and_replay", crash_recovery_and_replay),
        ("log_rotation", log_rotation),
        ("near_max_frame_create", near_max_frame_create),
        ("id_reuse_after_drain", id_reuse_after_drain),
        (
            "attach_reclaims_disconnected_slots",
            attach_reclaims_disconnected_slots,
        ),
        (
            "lost_exec_reply_kills_and_reaps_exec_process",
            lost_exec_reply_kills_and_reaps_exec_process,
        ),
        (
            "attach_delivers_stdin_and_honors_stdin_once",
            attach_delivers_stdin_and_honors_stdin_once,
        ),
        (
            "attach_upgrade_compatibility_both_orders",
            attach_upgrade_compatibility_both_orders,
        ),
    ])
}
