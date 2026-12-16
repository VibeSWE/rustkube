//! Unprivileged end-to-end lifecycle (`--isolation none`: plain host processes, but the
//! real anchor + rt + launch + journal + CRI logs + API). Runs in the default test
//! suite on any Linux ≥ 5.10 host (exit codes via `PIDFD_INFO_EXIT` on 6.15+, the
//! anchor-waitid fallback below).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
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
    ContainerSpec, ContainerState, ErrorCode, EventKind, ExitReason, Frame, MAX_FRAME, Request,
    Response,
};
use rustkube_rt::client::Client;
use rustkube_rt::crilog::parse_cri_line;
use rustkube_rt::ids::ContainerId;
use rustkube_rt::supervise::MAX_ATTACH;
use rustkube_rt::transport;

fn stack(tag: &str, extra: &[&str]) -> Stack {
    stack_with(tag, extra, false)
}

/// Like [`stack`], with `in_tree_anchor` (see [`Opts::in_tree_anchor`]).
fn stack_with(tag: &str, extra: &[&str], in_tree_anchor: bool) -> Stack {
    Stack::start(
        tag,
        Opts {
            isolation: "none",
            extra_rt: extra.iter().map(|s| (*s).to_owned()).collect(),
            cgroup: false,
            in_tree_anchor,
        },
    )
}

fn lifecycle_exit_codes_logs_stop_exec() {
    let mut s = stack("life", &[]);
    let mut c = s.client();
    let v = c.version().unwrap();
    assert_eq!((v.api, v.generation), (rustkube_rt::api::API_VERSION, 1));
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
    // The unterminated tail is a partial record (containerd CRI semantics).
    assert!(recs.iter().any(|(_, full, m)| !*full && *m == b"tail"));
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

    // Forced stop (grace 0): SIGKILL at once — the TERM handler never runs,
    // even though it would exit cooperatively (Astra R4 P1: isolation-refusal
    // teardown never honours a workload's grace / TERM handling).
    let f = assert_forced_stop_skips_term_handler(&mut s, &mut c, &pod);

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
    // The 6.15 path is unchanged: with a trusted `PIDFD_INFO_EXIT` rt never
    // asks for the exit-status relay (classic launcher, no extra fd) and the
    // code comes from the kernel; only without it is the relay attached.
    assert_eq!(
        x.exit_relay.is_some(),
        v.exit_info != "supported",
        "exit relay iff PIDFD_INFO_EXIT is not trusted (exit_info={})",
        v.exit_info
    );
    assert_eq!(x.wait(Duration::from_secs(5)), Some(5));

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
    for id in [a, b, k, f, l, m] {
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

/// An exited child of ours that is **not reaped**: the kernel publishes
/// `PIDFD_INFO_EXIT` only at reap time, so on every kernel its (readable)
/// pidfd answers "no exit info" — exactly what a `< 6.15` kernel answers for
/// every pidfd.
fn unreaped_exited_child() -> (std::process::Child, std::os::fd::OwnedFd) {
    let child = std::process::Command::new("/bin/true").spawn().unwrap();
    let fd = common::pidfd(i32::try_from(child.id()).unwrap());
    assert!(rustkube_rt::util::wait_readable(
        &fd,
        Duration::from_secs(5)
    ));
    assert!(!matches!(
        rustkube_rt::exitinfo::query_exit(&fd),
        rustkube_rt::exitinfo::IoctlOutcome::Exit(_)
    ));
    (child, fd)
}

/// `< 6.15` exec exit codes (forced with `--exit-info fallback`, so it runs
/// on any kernel): the session's launcher stays its parent and relays the
/// `waitpid` status. Each session's pidfd is swapped for one that never
/// publishes `PIDFD_INFO_EXIT` (an unreaped zombie of ours), so the client
/// cannot fall back on the kernel: before the relay, `wait` answered `None`
/// here on every kernel. Covers a plain exit, a signal (`128 + 9`) and a
/// session that outlives rt's 5 s launcher-exit wait (the relay is not rt's
/// child and the status reader is the client, so neither vanishes at 5 s).
fn exec_exit_code_forced_fallback() {
    let mut s = stack("exec-fallback", &["--exit-info", "fallback"]);
    let mut c = s.client();
    let v = c.version().unwrap();
    assert_ne!(v.exit_info, "supported", "--exit-info fallback");
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let l = s.run_sh(&mut c, &pod, "l", "while :; do sleep 0.05; done", |_| {});
    for (script, want, out_want) in [
        ("echo from-exec; exit 5", 5, "from-exec\n"),
        ("echo bye; kill -9 $$", 137, "bye\n"),
        ("sleep 6; echo late; exit 7", 7, "late\n"),
    ] {
        let mut x = c
            .exec(l, vec!["/bin/sh".into(), "-c".into(), script.into()], false)
            .unwrap();
        assert_eq!(x.stdio.len(), 3, "{script}");
        drop(x.stdio.remove(0)); // stdin: EOF
        let mut out = String::new();
        std::fs::File::from(x.stdio.remove(0))
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, out_want, "{script}");
        assert!(
            rustkube_rt::util::wait_readable(&x.pidfd, Duration::from_secs(20)),
            "{script}: session never exited"
        );
        let (mut zombie, stand_in) = unreaped_exited_child();
        x.pidfd = stand_in;
        assert_eq!(x.wait(Duration::from_secs(5)), Some(want), "{script}");
        zombie.wait().unwrap();
    }
    // A TTY session (`[pty_master]`): the relay fd never shifts the stdio.
    let mut x = c
        .exec(
            l,
            vec!["/bin/sh".into(), "-c".into(), "echo tty-out; exit 4".into()],
            true,
        )
        .unwrap();
    assert_eq!(x.stdio.len(), 1, "[pty_master]");
    let mut master = std::fs::File::from(x.stdio.remove(0));
    let mut out = Vec::new();
    let mut buf = [0_u8; 256];
    // EIO once the slave side is gone: end of output.
    while let Ok(n @ 1..) = master.read(&mut buf) {
        out.extend_from_slice(buf.get(..n).unwrap());
    }
    assert!(String::from_utf8_lossy(&out).contains("tty-out"), "{out:?}");
    assert!(rustkube_rt::util::wait_readable(
        &x.pidfd,
        Duration::from_secs(20)
    ));
    let (mut zombie, stand_in) = unreaped_exited_child();
    x.pidfd = stand_in;
    assert_eq!(x.wait(Duration::from_secs(5)), Some(4), "tty");
    zombie.wait().unwrap();
    c.stop_container(l, 0).unwrap();
    c.remove_container(l).unwrap();
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    println!("RK lifecycle exec_exit_code_forced_fallback ok");
}

/// Forced stop (grace 0): `SIGKILL` at once — the `TERM` handler never runs,
/// even though it would exit cooperatively (Astra R4 P1).
fn assert_forced_stop_skips_term_handler(
    s: &mut Stack,
    c: &mut rustkube_rt::client::Client,
    pod: &rustkube_rt::ids::PodUid,
) -> ContainerId {
    let f = s.run_sh(
        c,
        pod,
        "f",
        "trap 'exit 42' TERM; echo trap-ready; while :; do :; done",
        |_| {},
    );
    Stack::wait_log(c, f, "trap-ready");
    c.stop_container(f, 0).unwrap();
    assert_eq!(
        c.container_status(f)
            .unwrap()
            .exit
            .map(|e| (e.code, e.signal)),
        Some((137, 9)),
        "grace-0 stop is a SIGKILL, never a SIGTERM"
    );
    f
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
        // The dropped AttachStreams is sent again once on a fresh
        // connection (F-295: only the same rt dropping it twice predates
        // it); the legacy Attach then follows on that third connection.
        for _ in 0..3 {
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
                    Request::Version => {
                        assert!(rustkube_rt::api::encode_frame(
                            &mut wbuf,
                            &Frame::Response {
                                req_id,
                                resp: old_rt_version(),
                            },
                        ));
                        transport::send_frame(&conn, &wbuf, &[]).unwrap();
                    }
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

/// `Version` as every rt answers it (op 1 predates every other request):
/// one fixed rt identity, so a request dropped twice is dropped by the same
/// rt (F-295: only that predates the request; a changed `generation`/`pid`
/// means the rt restarted under the client).
fn old_rt_version() -> Response {
    Response::Version {
        api: rustkube_rt::api::API_VERSION_V1,
        anchor_proto: 0,
        generation: 1,
        pid: 1,
        exit_info: String::new(),
        resource_update: false,
    }
}

/// Requests a [`fake_rt`] saw, in order (their `Debug` form).
type Seen = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// A scripted rt on its own socket for client-side contracts. Each decoded
/// request is recorded; `Version` is answered with [`old_rt_version`] (a real
/// rt always answers it), any other request goes to `answer`, which returns
/// `Some((resp, fds))` to reply or
/// `None` to drop the connection right there (an old rt rejecting an unknown
/// op, or a transport failure after the request was sent). Connections are
/// served one at a time; the thread exits once no client connects for 3 s.
fn fake_rt(
    sock: &std::path::Path,
    answer: impl FnMut(&Request) -> Option<(Response, Vec<std::os::fd::OwnedFd>)> + Send + 'static,
) -> Seen {
    fake_rt_with(sock, old_rt_version, answer)
}

/// [`fake_rt`] answering `Version` with `version()` (e.g. a new generation
/// each time, for an rt that restarts on every dropped connection).
fn fake_rt_with(
    sock: &std::path::Path,
    mut version: impl FnMut() -> Response + Send + 'static,
    mut answer: impl FnMut(&Request) -> Option<(Response, Vec<std::os::fd::OwnedFd>)> + Send + 'static,
) -> Seen {
    let listener = transport::listen(sock).unwrap();
    let seen = Seen::default();
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        loop {
            let mut p = [rustix::event::PollFd::new(
                &listener,
                rustix::event::PollFlags::IN,
            )];
            let idle = rustix::event::Timespec {
                tv_sec: 3,
                tv_nsec: 0,
            };
            if rustix::event::poll(&mut p, Some(&idle)).unwrap_or(0) == 0 {
                return;
            }
            let Ok(conn) = rustix::net::accept(&listener) else {
                continue;
            };
            let (mut rbuf, mut wbuf) = (Vec::new(), Vec::new());
            while let Ok(Some((n, _))) = transport::recv_frame(&conn, &mut rbuf) {
                let Ok(Frame::Request { req_id, req }) =
                    rustkube_rt::api::decode_frame(rbuf.get(..n).unwrap())
                else {
                    break;
                };
                log.lock().unwrap().push(format!("{req:?}"));
                let scripted = match req {
                    Request::Version => Some((version(), Vec::new())),
                    _ => answer(&req),
                };
                let Some((resp, fds)) = scripted else {
                    break;
                };
                assert!(rustkube_rt::api::encode_frame(
                    &mut wbuf,
                    &Frame::Response { req_id, resp }
                ));
                let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
                if transport::send_frame(&conn, &wbuf, &borrowed).is_err() {
                    break;
                }
            }
        }
    });
    seen
}

/// Spawns `sh -c script` with piped stdio and answers it the way rt answers
/// an exec: `Response::Exec` + `[pidfd, stdin_w, stdout_r, stderr_r]`.
fn fake_exec(script: &str) -> (std::process::Child, Response, Vec<std::os::fd::OwnedFd>) {
    use std::process::Stdio;
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    let fds = vec![
        common::pidfd(pid),
        child.stdin.take().unwrap().into(),
        child.stdout.take().unwrap().into(),
        child.stderr.take().unwrap().into(),
    ];
    (child, Response::Exec { pid, tty: false }, fds)
}

fn count(seen: &Seen, prefix: &str) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|r| r.starts_with(prefix))
        .count()
}

/// R3 P1-1 / P1-3 / legacy-attach note, against scripted peers:
/// * EOF right after `ExecOwned` is sent is an "outcome unknown" error and the
///   command is never sent again (no legacy `Exec` resend).
/// * An rt predating `ExecOwned` (drops the side-effect-free probe) gets
///   exactly one legacy `Exec` and never an `ExecOwned`.
/// * An `ExecAck` refused with `NotFound` is an error and the client kills
///   the process through its pidfd.
/// * A legacy `Attach` answered with `[stdout_r, stderr_r]` keeps stderr.
fn client_exec_and_attach_contracts() {
    let dir = common::private_tempdir("client-contracts");
    let id = ContainerId::new("c1").unwrap();
    let argv = || vec!["/bin/true".to_owned()];
    let not_found = |what: &str| Response::Error {
        code: ErrorCode::NotFound,
        message: what.to_owned(),
    };

    // 1. EOF after ExecOwned: one execution request, never resent.
    let sock = dir.join("eof.sock");
    let seen = fake_rt(&sock, move |req| match req {
        Request::ExecAck { exec_req_id: 0 } => Some((not_found("probe"), Vec::new())),
        _ => None,
    });
    let mut c = Client::connect(&sock).unwrap();
    let e = c.exec(id, argv(), false).unwrap_err();
    assert!(e.to_string().contains("outcome unknown"), "{e}");
    assert_eq!(count(&seen, "ExecOwned"), 1, "{:?}", seen.lock().unwrap());
    assert_eq!(count(&seen, "Exec {"), 0, "{:?}", seen.lock().unwrap());
    drop(c);

    // 2. An rt predating ExecOwned: the probe is dropped (twice: a restart
    // mid-probe must not downgrade), then exactly one legacy Exec runs.
    let sock = dir.join("old.sock");
    let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kids = std::sync::Arc::clone(&children);
    let seen = fake_rt(&sock, move |req| match req {
        Request::Exec { .. } => {
            let (child, resp, fds) = fake_exec("exit 0");
            kids.lock().unwrap().push(child);
            Some((resp, fds))
        }
        _ => None,
    });
    let mut c = Client::connect(&sock).unwrap();
    let session = c.exec(id, argv(), false).unwrap();
    assert!(session.pid > 0);
    assert_eq!(count(&seen, "ExecAck"), 2, "{:?}", seen.lock().unwrap());
    assert_eq!(count(&seen, "ExecOwned"), 0, "{:?}", seen.lock().unwrap());
    assert_eq!(count(&seen, "Exec {"), 1, "{:?}", seen.lock().unwrap());
    for mut child in children.lock().unwrap().drain(..) {
        child.wait().unwrap();
    }
    drop(c);

    // 3. ExecAck refused (deadline passed): an error, and the client kills
    // the process it was handed.
    let sock = dir.join("late-ack.sock");
    let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kids = std::sync::Arc::clone(&children);
    let seen = fake_rt(&sock, move |req| match req {
        Request::ExecAck { .. } => Some((not_found("not awaiting an ack"), Vec::new())),
        Request::ExecOwned { .. } => {
            let (child, resp, fds) = fake_exec("exec sleep 60");
            kids.lock().unwrap().push(child);
            Some((resp, fds))
        }
        _ => None,
    });
    let mut c = Client::connect(&sock).unwrap();
    let e = c.exec(id, argv(), false).unwrap_err();
    assert!(e.to_string().contains("not acknowledged"), "{e}");
    assert_eq!(count(&seen, "ExecOwned"), 1, "{:?}", seen.lock().unwrap());
    let mut child = children.lock().unwrap().pop().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9),
        "a refused ack must kill the exec'd process: {status:?}"
    );
    drop(c);

    // 4. Legacy Attach answered with two fds keeps stderr separate.
    let sock = dir.join("attach2.sock");
    let _seen = fake_rt(&sock, |req| match req {
        Request::Attach(_) => {
            let (out_r, out_w) = rustix::pipe::pipe().unwrap();
            let (err_r, err_w) = rustix::pipe::pipe().unwrap();
            rustix::io::write(&out_w, b"r1-out\n").unwrap();
            rustix::io::write(&err_w, b"r1-err\n").unwrap();
            Some((Response::Ok, vec![out_r, err_r]))
        }
        _ => None,
    });
    let mut c = Client::connect(&sock).unwrap();
    let streams = c.attach_streams(id, false).unwrap();
    let mut buf = [0_u8; 64];
    let n = rustix::io::read(&streams.stdout, &mut buf).unwrap();
    assert_eq!(buf.get(..n).unwrap(), b"r1-out\n");
    let stderr = streams
        .stderr
        .expect("a 2-fd legacy Attach answer keeps stderr");
    let n = rustix::io::read(&stderr, &mut buf).unwrap();
    assert_eq!(buf.get(..n).unwrap(), b"r1-err\n");
    drop(c);
    std::fs::remove_dir_all(&dir).unwrap();
    println!("RK lifecycle client_exec_and_attach_contracts ok");
}

/// R3 P1-2: `Reexec` kills every exec whose handoff was never acknowledged
/// (`execve` would otherwise close its kill-on-drop pidfd without a kill).
fn reexec_kills_unacknowledged_exec() {
    let mut s = stack("reexec-exec", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let ctr = s.run_sh(&mut c, &pod, "host", "exec sleep 60", |_| {});

    let pidfile = s.dir.join("exec.pid");
    let sock = transport::connect(&s.socket()).unwrap();
    let mut frame = Vec::new();
    let req = Frame::Request {
        req_id: 91,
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
    assert!(proc_dir.exists());

    // The connection stays open and never acks; rt is upgraded under it.
    let mark = s.lines.mark();
    c.reexec().unwrap();
    s.lines
        .wait_from(mark, "reexec line", Duration::from_secs(10), |l| {
            l.starts_with("RK rt reexec") && common::field(l, "aborted_unacked_execs") == Some("1")
        });
    assert!(
        wait_until(Duration::from_secs(3), || !proc_dir.exists()),
        "unacknowledged exec {exec_pid} survived Reexec"
    );
    let ready = s
        .lines
        .wait_from(mark, "re-exec'd rt ready", Duration::from_secs(20), |l| {
            l.starts_with("RK rt ready")
        });
    s.track(common::field(&ready, "pid").unwrap().parse().unwrap());
    drop(sock);
    let mut c = s.client();
    c.stop_container(ctr, 0).unwrap();
    println!("RK lifecycle reexec_kills_unacknowledged_exec ok pid={exec_pid}");
}

/// R3 P1-4: the anchor parks the container's stdin writer, so a `stdin:
/// true, stdinOnce: false` container keeps its stdin across an rt crash and a
/// later attach still delivers input; `stdinOnce` closes the parked writer
/// too (the container sees EOF), and that close survives a restart.
fn stdin_survives_rt_restart() {
    // The anchor under test must be this tree's: a stale sibling
    // `rustkube-anchor` binary rejects the 4-fd `Store` (`BAD_FDS`), rt then
    // correctly falls back to not parking stdin, and the container would see
    // EOF the moment rt dies.
    let mut s = stack_with("stdin-restart", &[], true);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let multi = s.run_sh(
        &mut c,
        &pod,
        "multi",
        "while IFS= read -r line; do echo got:$line; done; echo closed",
        |sp| sp.stdin = true,
    );
    let once_after = s.run_sh(
        &mut c,
        &pod,
        "onceafter",
        "cat; echo eof-after; exec sleep 60",
        |sp| {
            sp.stdin = true;
            sp.stdin_once = true;
        },
    );
    let once_before = s.run_sh(
        &mut c,
        &pod,
        "oncebefore",
        "cat; echo eof-before; exec sleep 60",
        |sp| {
            sp.stdin = true;
            sp.stdin_once = true;
        },
    );
    let write = |fd: std::os::fd::OwnedFd, bytes: &[u8]| {
        std::fs::File::from(fd).write_all(bytes).unwrap();
    };

    let at = c.attach_streams(multi, true).unwrap();
    write(
        at.stdin.expect("stdin: true attach gets stdin"),
        b"before\n",
    );
    Stack::wait_log(&mut c, multi, "got:before");
    // stdinOnce consumed before the crash: the container must see EOF even
    // though the anchor parked a copy of the writer.
    let at = c.attach_streams(once_before, true).unwrap();
    write(at.stdin.expect("first stdinOnce attach gets stdin"), b"x\n");
    Stack::wait_log(&mut c, once_before, "eof-before");
    s.lines.mark();
    let unparked: Vec<_> = s
        .lines
        .all
        .iter()
        .filter(|l| l.starts_with("RK rt anchor_stdin_unparked"))
        .cloned()
        .collect();
    assert!(
        unparked.is_empty(),
        "the anchor ({}) refused to park the stdin writers: {unparked:?}",
        s.anchor_bin
    );

    s.kill_rt(&mut c);
    let mut c = s.client();

    let at = c.attach_streams(multi, true).unwrap();
    write(
        at.stdin
            .expect("stdin survives an rt restart (anchor-parked writer)"),
        b"after\n",
    );
    Stack::wait_log(&mut c, multi, "got:after");
    assert_eq!(
        c.container_status(multi).unwrap().state,
        ContainerState::Running
    );
    let at = c.attach_streams(once_after, true).unwrap();
    write(
        at.stdin
            .expect("an unconsumed stdinOnce stdin survives an rt restart"),
        b"y\n",
    );
    Stack::wait_log(&mut c, once_after, "eof-after");
    let at = c.attach_streams(once_before, true).unwrap();
    assert!(
        at.stdin.is_none(),
        "a stdinOnce stdin closed before the restart is never handed out again"
    );
    for id in [multi, once_after, once_before] {
        c.stop_container(id, 0).unwrap();
    }
    println!("RK lifecycle stdin_survives_rt_restart ok");
}

/// R3 P1-5: a `tty: true, stdin: true` container runs on a real terminal;
/// attach hands out the master (input + resize) and the output fan-out, the
/// terminal echoes, `TIOCSWINSZ` reaches the container, stderr is empty, and
/// the CRI log records the terminal output.
fn tty_container_attach_echo_and_resize() {
    let mut s = stack("tty-attach", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "p1");
    let tty = s.run_sh(
        &mut c,
        &pod,
        "tty",
        "[ -t 0 ] && [ -t 1 ] && echo is-a-tty; \
         while IFS= read -r l; do echo \"got:$l size:$(stty size)\"; done",
        |sp| {
            sp.tty = true;
            sp.stdin = true;
        },
    );
    Stack::wait_log(&mut c, tty, "is-a-tty");
    let at = c.attach_streams(tty, true).unwrap();
    let master = at
        .tty_master
        .expect("a tty container's attach has the master");
    let stdin = at.stdin.expect("tty + stdin: true attach gets input");
    let mut buf = [0_u8; 256];
    let stderr = at.stderr.expect("tty attach answers a (dead) stderr pipe");
    assert_eq!(
        rustix::io::read(&stderr, &mut buf).unwrap(),
        0,
        "a terminal has no separate stderr"
    );
    let size = rustix::termios::Winsize {
        ws_row: 37,
        ws_col: 101,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(&master, size).unwrap();
    std::fs::File::from(stdin).write_all(b"hello\n").unwrap();
    let mut out = std::fs::File::from(at.stdout);
    let mut got = String::new();
    while !got.contains("got:hello size:37 101") {
        let n = out.read(&mut buf).unwrap();
        assert!(n > 0, "tty output closed early: {got:?}");
        got.push_str(&String::from_utf8_lossy(buf.get(..n).unwrap()));
    }
    let echo = got.find("hello").unwrap();
    assert!(
        echo < got.find("got:hello").unwrap(),
        "the terminal echoes input before the program answers: {got:?}"
    );
    Stack::wait_log(&mut c, tty, "got:hello size:37 101");
    drop(master);
    c.stop_container(tty, 0).unwrap();
    println!("RK lifecycle tty_container_attach_echo_and_resize ok");
}

/// `UpdateContainerResources` preconditions (the cgroup rewrite itself needs
/// `--isolation full`: `e2e.rs` `resize_in_place`): an unknown id, a container
/// without a cgroup leaf and an exited container are all refused, and nothing
/// about the running container changes.
fn update_resources_preconditions() {
    let mut s = stack("resize", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p7", "p7");
    let ghost = ContainerId::new("ghost").unwrap();
    let e = c
        .update_container_resources(ghost, 1 << 20, 0, 0, 0)
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");

    let a = s.run_sh(
        &mut c,
        &pod,
        "a",
        "trap 'exit 0' TERM; sleep 30 & wait",
        |_| {},
    );
    let pid = c.container_status(a).unwrap().pid;
    let e = c
        .update_container_resources(a, 1 << 20, 0, 0, 0)
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::Unsupported, "{e}");
    assert!(e.to_string().contains("no cgroup leaf"), "{e}");
    let st = c.container_status(a).unwrap();
    assert_eq!((st.state, st.pid), (ContainerState::Running, pid));

    c.stop_container(a, 2000).unwrap();
    wait_exit(&mut ev, a, Duration::from_secs(5));
    let e = c
        .update_container_resources(a, 1 << 20, 0, 0, 0)
        .unwrap_err();
    assert!(e.to_string().contains("container is not running"), "{e}");
    println!("RK lifecycle update_resources_preconditions ok");
}

/// B3 (Astra R1 P1): runtime-first rolling upgrade compatibility when a
/// surviving pre-upgrade `rustkube-anchor` launches/respawns the new
/// `rustkube-rt` binary with the legacy `--allow-host-path <kubelet-dir>`
/// argument from base `managed_rt`:
/// * `rustkube-rt` starts cleanly (never crash-loops with `unknown rt argument`),
///   emits a `deprecated_flag` notice, and serves `Version` (API v3);
/// * after killing `rt` so the surviving anchor respawns it with the exact same
///   legacy argv, `Version` (gen 2) and an ordinary container start/exit succeed;
/// * path-only `hostPath` (`host_path: true, source_fd: false`) inside that
///   legacy `--allow-host-path` directory remains denied.
fn runtime_upgrade_accepts_legacy_allow_host_path_flag_as_noop() {
    use rustkube_rt::api::MountSpec;

    let tmp = common::private_tempdir("legacy-ahp-roots");
    let vroot = tmp.join("pods");
    let legacy_host = tmp.join("kubelet");
    std::fs::create_dir_all(&vroot).unwrap();
    std::fs::create_dir_all(&legacy_host).unwrap();
    let vr = vroot.to_string_lossy().into_owned();
    let lh = legacy_host.to_string_lossy().into_owned();

    let mut s = stack(
        "legacy-ahp",
        &["--volume-root", &vr, "--allow-host-path", &lh],
    );
    let _ = s.lines.mark();
    assert!(
        s.lines
            .all
            .iter()
            .any(|l| l.contains("deprecated_flag") && l.contains("--allow-host-path")),
        "expected deprecated_flag log line in:\n{}",
        s.lines.all.join("\n")
    );

    let mut c = s.client();
    let v1 = c.version().unwrap();
    assert_eq!((v1.api, v1.generation), (rustkube_rt::api::API_VERSION, 1));

    // Surviving anchor respawns rt with the same legacy `--allow-host-path` argv.
    s.kill_rt(&mut c);
    let mut c = s.client();
    let v2 = c.version().unwrap();
    assert_eq!((v2.api, v2.generation), (rustkube_rt::api::API_VERSION, 2));

    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p-legacy-ahp", "legacy-ahp");
    let cid = s.run_sh(&mut c, &pod, "ok-c", "echo upgrade-ok; exit 0", |_| {});
    let e = wait_exit(&mut ev, cid, Duration::from_secs(5));
    let EventKind::ContainerExited { exit, .. } = e.kind else {
        panic!("expected ContainerExited: {e:?}");
    };
    assert_eq!((exit.code, exit.reason), (0, ExitReason::Completed));
    Stack::wait_log(&mut c, cid, "upgrade-ok");

    // Path-only hostPath inside the ignored `--allow-host-path` dir is STILL denied.
    let path_only_spec = ContainerSpec {
        id: Some(ContainerId::new("hp-denied").unwrap()),
        pod_uid: Some(pod),
        name: "hp-denied".into(),
        argv: vec!["/bin/true".into()],
        rootfs: "/rootfs".into(),
        mounts: vec![MountSpec {
            source_root: lh,
            sub_path: String::new(),
            container_path: "/host".into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: true,
            propagation: rk_mount::MountPropagation::None,
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        }],
        ..ContainerSpec::default()
    };
    let (code, msg) =
        rustkube_rt::handlers::validate_mount_roots(&path_only_spec, Some(&vroot), 0).unwrap_err();
    assert_eq!(code, ErrorCode::InvalidArgument);
    assert!(msg.contains("passed source fd"), "{msg}");

    std::fs::remove_dir_all(&tmp).ok();
    println!("RK lifecycle runtime_upgrade_accepts_legacy_allow_host_path_flag_as_noop ok");
}

/// F-303: `Client::apparmor_localhost_support` against fake rts of each
/// release (an answer of `None` drops the connection, as an rt that cannot
/// decode the frame does) and against the real rt.
fn apparmor_localhost_capability_probe() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let dir = common::private_tempdir("aa-cap");
    let version = |generation: u32| Response::Version {
        api: rustkube_rt::api::API_VERSION,
        anchor_proto: 1,
        generation,
        pid: 4242,
        exit_info: String::new(),
        resource_update: true,
    };
    let refused = || Response::Error {
        code: ErrorCode::InvalidArgument,
        message: "id and pod_uid are required".to_owned(),
    };

    // rc11: knows neither `Capabilities` nor the AppArmor spec tag, and the
    // same rt drops every resent probe: a definitive "predates".
    let sock = dir.join("rc11.sock");
    let seen = fake_rt(&sock, |_| None);
    let mut c = Client::connect(&sock).unwrap();
    assert!(!c.apparmor_localhost_support().unwrap());
    assert_eq!(
        count(&seen, "CreateContainer"),
        2,
        "{:?}",
        seen.lock().unwrap()
    );
    drop(c);

    // rc12: drops `Capabilities`, but decodes the tagged create and refuses
    // it: applies `Localhost`.
    let sock = dir.join("rc12.sock");
    fake_rt(&sock, move |req| match req {
        Request::CreateContainer(spec) => {
            assert_eq!(spec.id, None, "the probe must never name a container");
            assert_eq!(spec.pod_uid, None, "the probe must never name a pod");
            Some((refused(), Vec::new()))
        }
        _ => None,
    });
    let mut c = Client::connect(&sock).unwrap();
    assert!(c.apparmor_localhost_support().unwrap());
    drop(c);

    // An rt that restarts (new generation) on every drop: undecided, an
    // error, never "predates".
    let sock = dir.join("restarting.sock");
    let generation = std::sync::Arc::new(AtomicU32::new(1));
    fake_rt_with(
        &sock,
        move || version(generation.fetch_add(1, Ordering::SeqCst)),
        |_| None,
    );
    let mut c = Client::connect(&sock).unwrap();
    assert!(c.apparmor_localhost_support().is_err());
    drop(c);

    // This rt says so explicitly, and the probe never creates anything.
    let s = stack("aa-cap", &[]);
    let mut c = s.client();
    assert!(c.apparmor_localhost_support().unwrap());
    let e = c
        .create_container(rustkube_rt::client::apparmor_probe_spec())
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
    assert!(c.list_containers(None).unwrap().is_empty());
}

/// F-301: `Client::device_cgroup_support` reads [`CAP_DEVICE_CGROUP`]; an rt
/// that predates `Capabilities` (drops it) predates F-301: `false`. The
/// lifecycle rt runs `--isolation none` (no leaf, no program): `false`.
///
/// [`CAP_DEVICE_CGROUP`]: rustkube_rt::api::CAP_DEVICE_CGROUP
fn device_cgroup_capability() {
    let dir = common::private_tempdir("devcg-cap");
    fn caps(
        bits: u64,
    ) -> impl FnMut(&Request) -> Option<(Response, Vec<std::os::fd::OwnedFd>)> + Send + 'static
    {
        move |req| match req {
            Request::Capabilities => Some((Response::Capabilities { bits }, Vec::new())),
            _ => None,
        }
    }
    let sock = dir.join("attaches.sock");
    fake_rt(&sock, caps(rustkube_rt::api::CAP_DEVICE_CGROUP | 1));
    let mut c = Client::connect(&sock).unwrap();
    assert!(c.device_cgroup_support().unwrap());
    drop(c);
    let sock = dir.join("refused.sock");
    fake_rt(&sock, caps(rustkube_rt::api::CAP_APPARMOR_LOCALHOST));
    let mut c = Client::connect(&sock).unwrap();
    assert!(!c.device_cgroup_support().unwrap());
    drop(c);
    let sock = dir.join("rc12.sock");
    fake_rt(&sock, |_| None);
    let mut c = Client::connect(&sock).unwrap();
    assert!(!c.device_cgroup_support().unwrap());
    drop(c);
    let s = stack("devcg-cap", &[]);
    let mut c = s.client();
    assert!(
        !c.device_cgroup_support().unwrap(),
        "--isolation none attaches nothing"
    );
}

/// F-300: `Client::device_mappings_support` is `true` only for an rt that
/// answers `Capabilities` with [`rustkube_rt::api::CAP_DEVICE_MAPPINGS`]:
/// an rt that predates the op (the same rt drops the resent request), one
/// that answers without the bit or `Unsupported` is `false`, and an rt that
/// restarts on every drop is undecided (an error, never "creates devices").
fn device_mappings_capability_probe() {
    use rustkube_rt::api::{CAP_APPARMOR_LOCALHOST, CAP_DEVICE_CGROUP, CAP_DEVICE_MAPPINGS};
    use std::sync::atomic::{AtomicU32, Ordering};
    let dir = common::private_tempdir("dev-cap");
    let sock = dir.join("predates.sock");
    fake_rt(&sock, |_| None);
    let mut c = Client::connect(&sock).unwrap();
    assert!(!c.device_mappings_support().unwrap());
    drop(c);
    for (name, resp, want) in [
        (
            "rc13",
            Response::Capabilities {
                bits: CAP_APPARMOR_LOCALHOST,
            },
            false,
        ),
        (
            "unsupported",
            Response::Error {
                code: ErrorCode::Unsupported,
                message: "unknown request".to_owned(),
            },
            false,
        ),
        (
            "cgroup_only",
            Response::Capabilities {
                bits: CAP_APPARMOR_LOCALHOST | CAP_DEVICE_CGROUP,
            },
            false,
        ),
        (
            "both",
            Response::Capabilities {
                bits: CAP_APPARMOR_LOCALHOST | CAP_DEVICE_CGROUP | CAP_DEVICE_MAPPINGS,
            },
            true,
        ),
        (
            "devices",
            Response::Capabilities {
                bits: CAP_APPARMOR_LOCALHOST | CAP_DEVICE_MAPPINGS,
            },
            true,
        ),
    ] {
        let sock = dir.join(format!("{name}.sock"));
        fake_rt(&sock, move |req| match req {
            Request::Capabilities => Some((resp.clone(), Vec::new())),
            _ => None,
        });
        let mut c = Client::connect(&sock).unwrap();
        assert_eq!(c.device_mappings_support().unwrap(), want, "{name}");
        drop(c);
    }
    let sock = dir.join("restarting.sock");
    let generation = std::sync::Arc::new(AtomicU32::new(1));
    fake_rt_with(
        &sock,
        move || Response::Version {
            api: rustkube_rt::api::API_VERSION,
            anchor_proto: 1,
            generation: generation.fetch_add(1, Ordering::SeqCst),
            pid: 4242,
            exit_info: String::new(),
            resource_update: true,
        },
        |_| None,
    );
    let mut c = Client::connect(&sock).unwrap();
    assert!(c.device_mappings_support().is_err());
    drop(c);
    // The real rt answers definitively.
    let s = stack("dev-cap", &[]);
    let mut c = s.client();
    assert!(!c.device_mappings_support().unwrap(), "--isolation none");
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
        (
            "exec_exit_code_forced_fallback",
            exec_exit_code_forced_fallback,
        ),
        ("crash_recovery_and_replay", crash_recovery_and_replay),
        (
            "apparmor_localhost_capability_probe",
            apparmor_localhost_capability_probe,
        ),
        (
            "device_mappings_capability_probe",
            device_mappings_capability_probe,
        ),
        ("device_cgroup_capability", device_cgroup_capability),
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
        (
            "client_exec_and_attach_contracts",
            client_exec_and_attach_contracts,
        ),
        (
            "reexec_kills_unacknowledged_exec",
            reexec_kills_unacknowledged_exec,
        ),
        ("stdin_survives_rt_restart", stdin_survives_rt_restart),
        (
            "tty_container_attach_echo_and_resize",
            tty_container_attach_echo_and_resize,
        ),
        (
            "update_resources_preconditions",
            update_resources_preconditions,
        ),
        (
            "runtime_upgrade_accepts_legacy_allow_host_path_flag_as_noop",
            runtime_upgrade_accepts_legacy_allow_host_path_flag_as_noop,
        ),
    ])
}
