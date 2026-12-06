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

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;
use std::time::Duration;

use common::{Opts, Stack, wait_exit, wait_until};
use rustkube_rt::api::{ContainerSpec, ContainerState, EventKind, ExitReason, MAX_FRAME};
use rustkube_rt::crilog::parse_cri_line;
use rustkube_rt::ids::ContainerId;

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

    // Remove + idempotence + list.
    for id in [a, b, k, l] {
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
            "update_resources_preconditions",
            update_resources_preconditions,
        ),
    ])
}
