use super::*;
use crate::api::ContainerState as S;

/// Astra R2 P2-2 (source guard): restart recovery runs the FULL
/// stopped-sandbox teardown (`finish_stop_sandbox`: reaper + pins) and
/// queues each failure for the background retry, which `retry_busy`
/// (every tick) drives.
#[test]
fn recovery_runs_full_stopped_sandbox_teardown_with_retry() {
    let src = include_str!("rt.rs");
    let src = src.split("#[cfg(test)]").next().unwrap_or_default();
    let recovery = src
        .split("R2 P2-2: a `StopPodSandbox` that crashed")
        .nth(1)
        .and_then(|s| s.split("Crash-window exits").next())
        .unwrap_or_default();
    assert!(recovery.contains("self.finish_stop_sandbox(&pod)"));
    assert!(recovery.contains("self.stop_retry_pods.insert(pod)"));
    assert!(!recovery.contains("teardown_pidns_init"));
    let retry = src
        .split("fn retry_busy(&mut self)")
        .nth(1)
        .unwrap_or_default();
    assert!(retry.contains("self.retry_stopped_sandboxes();"));
}

#[test]
fn tags_roundtrip() {
    for (k, i, g) in [
        (K_PIDFD, 0usize, 0u32),
        (K_STDERR, 12_345, u32::MAX),
        (K_CONN, 63, 7),
    ] {
        assert_eq!(untag(tag(k, i, g)), (k, i, g));
    }
}

#[test]
fn reconcile_matrix() {
    assert_eq!(
        reconcile_entry(Some((S::Running, 10)), 10),
        Reconcile::Adopt
    );
    assert_eq!(
        reconcile_entry(Some((S::Running, 11)), 10),
        Reconcile::KillUntracked
    );
    assert_eq!(
        reconcile_entry(Some((S::Created, 0)), 10),
        Reconcile::RollbackUncommitted
    );
    assert_eq!(reconcile_entry(Some((S::Exited, 10)), 10), Reconcile::Drain);
    assert_eq!(reconcile_entry(None, 10), Reconcile::KillUntracked);
}

#[test]
fn config_parse() {
    let a: Vec<OsString> = [
        "--anchor",
        "a",
        "--run-dir",
        "/run/rk",
        "--isolation",
        "none",
        "--allow-uid",
        "7",
        "--max-log-size",
        "4096",
        "--max-log-files",
        "2",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let c = RtConfig::parse(a, 3).unwrap();
    assert_eq!(
        (
            c.isolation,
            c.allow_uids.as_slice(),
            c.rotation.max_size,
            c.rotation.max_files
        ),
        (Isolation::None, &[7][..], 4096, 2)
    );
    assert_eq!(c.socket_path(), PathBuf::from("/run/rk/rt.sock"));
    assert!(RtConfig::parse(vec!["--anchor".into(), "a".into()], 1).is_err());
    assert!(RtConfig::parse(vec!["--bogus".into(), "x".into()], 1).is_err());
    // Astra R3 P2-4: `--cgroup-parent` must be normalized + absolute.
    for bad_parent in ["rel/cg", "/sys/fs/cgroup/../x", "/sys/fs/cgroup/./x", "/"] {
        let a: Vec<OsString> = [
            "--anchor",
            "a",
            "--run-dir",
            "/run/rk",
            "--cgroup-parent",
            bad_parent,
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert!(RtConfig::parse(a, 1).is_err(), "{bad_parent}");
    }
    // B3: legacy `--allow-host-path` is accepted as a deprecated no-op so
    // a surviving pre-upgrade anchor can respawn the upgraded rt without
    // crash-looping, while malformed/relative values are still rejected so
    // argv cannot misalign.
    for ok_path in ["/var/lib/kubelet", "/"] {
        let cfg = RtConfig::parse(
            [
                "--anchor",
                "a",
                "--run-dir",
                "/run/rk",
                "--volume-root",
                "/var/lib/kubelet/pods",
                "--allow-host-path",
                ok_path,
            ]
            .into_iter()
            .map(OsString::from)
            .collect(),
            1,
        )
        .unwrap();
        assert_eq!(
            cfg.volume_root.as_deref(),
            Some(Path::new("/var/lib/kubelet/pods"))
        );
    }
    for bad_path in ["relative/path", "/a/../b", "--isolation"] {
        assert!(
            RtConfig::parse(
                [
                    "--anchor",
                    "a",
                    "--run-dir",
                    "/run/rk",
                    "--allow-host-path",
                    bad_path,
                ]
                .into_iter()
                .map(OsString::from)
                .collect(),
                1,
            )
            .is_err(),
            "malformed --allow-host-path {bad_path:?} must be rejected"
        );
    }
}

/// R3 P1-1: an EXISTING `--run-dir` that is not a private `0700`
/// directory (here `0755`) is refused at startup without changing its
/// mode, and nothing is created inside it.
#[test]
fn run_refuses_an_existing_0755_run_dir_without_chmod() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("rk-rt-run-0755-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = RtConfig::parse(
        ["--anchor", "rk-test-none", "--run-dir"]
            .into_iter()
            .map(OsString::from)
            .chain([dir.clone().into_os_string()])
            .collect(),
        1,
    )
    .unwrap();
    let e = run(cfg).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    assert!(e.to_string().contains("0755"), "{e}");
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
        0o755,
        "an existing run dir is never chmod-ed"
    );
    assert!(!dir.join("journal").exists(), "nothing created inside");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// R5 P1-5 / P1-6: startup reaches `journal/` (created, opened and
/// repaired) AND binds the API socket strictly through the PINNED run-dir
/// fd. The run dir is renamed away right after it was pinned and a
/// private replacement — holding a stale socket at `rt.sock` — is put
/// at its path: the journal and the live socket land inside the ORIGINAL
/// (pinned) directory, and the replacement is never touched.
#[test]
fn startup_journal_and_socket_stay_inside_the_pinned_run_dir() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    let base = std::env::temp_dir().join(format!(
        "rk-rt-pinned-run-{}-{}",
        std::process::id(),
        now_ns()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let run = base.join("run");
    let original = base.join("run-original");
    let mut stale_ino = None;
    let (run_fd, journal, _) = open_run_dir_with(&run, JournalLimits::default(), &mut || {
        std::fs::rename(&run, &original).unwrap();
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let stale = transport::seqpacket(false).unwrap();
        let sock = run.join(SOCKET_NAME);
        rustix::net::bind(&stale, &SocketAddrUnix::new(sock.as_path()).unwrap()).unwrap();
        drop(stale);
        stale_ino = Some(std::fs::symlink_metadata(&sock).unwrap().ino());
    })
    .unwrap();
    let stale_ino = stale_ino.expect("the run dir was replaced right after pinning");
    assert!(
        original
            .join(JOURNAL_DIR)
            .join(crate::journal::JOURNAL_FILE)
            .is_file(),
        "the journal lives in the pinned run dir"
    );
    assert!(
        !run.join(JOURNAL_DIR).exists(),
        "nothing is created in the replacement"
    );
    drop(journal);

    let (mut rt, _peer, tdir) = testkit::rt("pinned-bind");
    rt.cfg.run_dir = run.clone();
    rt.bind_api(&run_fd).unwrap();
    let ours = original.join(SOCKET_NAME);
    assert!(
        std::fs::symlink_metadata(&ours)
            .unwrap()
            .file_type()
            .is_socket(),
        "the API socket is bound inside the pinned run dir"
    );
    drop(transport::connect_timeout(&ours, Duration::from_secs(1)).unwrap());
    assert_eq!(
        std::fs::symlink_metadata(run.join(SOCKET_NAME))
            .unwrap()
            .ino(),
        stale_ino,
        "the replacement's stale socket is never unlinked or rebound"
    );
    assert!(transport::connect_timeout(&run.join(SOCKET_NAME), Duration::from_secs(1)).is_err());
    for bad in ["../x", "a/b", "", "."] {
        assert_eq!(
            crate::journal::prepare_private_dir_at(&run_fd, bad)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
            "{bad:?}"
        );
    }
    drop(rt);
    drop(std::fs::remove_dir_all(&base));
    drop(std::fs::remove_dir_all(&tdir));
}

/// R6 P1-5/P1-6: startup `recover()` sweeps orphan sandboxes strictly
/// through the PINNED run-dir fd. The run dir is pinned, then renamed
/// aside and a replacement — holding a live-looking sandbox pin entry
/// under the SAME pod name as the original's orphan, plus another one —
/// is put at `cfg.run_dir`: recovery removes ONLY the original's orphan
/// and never touches (or deletes) anything in the replacement.
#[test]
fn recover_sweeps_orphan_sandboxes_only_inside_the_pinned_run_dir() {
    use std::os::unix::fs::PermissionsExt as _;
    let base = std::env::temp_dir().join(format!(
        "rk-rt-pinned-recover-{}-{}",
        std::process::id(),
        now_ns()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let run = base.join("run");
    let original = base.join("run-original");
    let pin_entry = |root: &Path, pod: &str| {
        let d = root.join(SANDBOXES_DIR).join(pod);
        std::fs::create_dir_all(&d).unwrap();
        for (ns, _) in crate::launch::SANDBOX_NAMESPACES {
            std::fs::write(d.join(ns), b"").unwrap();
        }
        d
    };
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    pin_entry(&run, "orphan-pod");
    let run_fd = crate::journal::prepare_private_dir(&run).unwrap();
    // Replaced after the pin.
    std::fs::rename(&run, &original).unwrap();
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    let decoy_same = pin_entry(&run, "orphan-pod");
    let decoy_live = pin_entry(&run, "live-pod");

    let (mut rt, peer, tdir) = testkit::rt("pinned-recover");
    rt.cfg.run_dir = run;
    // The anchor replays nothing: just `End`.
    wire::send(&peer, &Msg::bare(Op::End), &[]).unwrap();
    rt.recover(run_fd.as_fd()).unwrap();

    let orphan_in_original = original.join(SANDBOXES_DIR).join("orphan-pod");
    assert!(
        !orphan_in_original.exists(),
        "the pinned run dir's orphan was swept"
    );
    assert!(
        original.join(SANDBOXES_DIR).is_dir(),
        "only the orphan goes"
    );
    for d in [&decoy_same, &decoy_live] {
        assert!(d.is_dir(), "replacement entry {} kept", d.display());
        for (ns, _) in crate::launch::SANDBOX_NAMESPACES {
            assert!(d.join(ns).is_file(), "replacement pin {ns} untouched");
        }
    }

    // No `sandboxes/` at all in the pinned dir: nothing to sweep.
    std::fs::remove_dir(original.join(SANDBOXES_DIR)).unwrap();
    assert_eq!(rt.sweep_orphan_sandboxes(run_fd.as_fd()), 0);
    assert!(decoy_same.is_dir() && decoy_live.is_dir());
    drop(rt);
    drop(std::fs::remove_dir_all(&base));
    drop(std::fs::remove_dir_all(&tdir));
}

/// F-293: what would be adopted is killed when the record is unreadable.
#[test]
fn reconcile_unreadable_matrix() {
    use Reconcile as R;
    for d in [R::Adopt, R::RollbackUncommitted, R::Drain, R::KillUntracked] {
        assert_eq!(reconcile_unreadable(d, false), d);
    }
    assert_eq!(reconcile_unreadable(R::Adopt, true), R::KillUnreadable);
    for d in [R::RollbackUncommitted, R::Drain, R::KillUntracked] {
        assert_eq!(reconcile_unreadable(d, true), d);
    }
}

/// F-293: recovery retires every unreadable container (a `Created` one
/// is never started, a `Running` one without an anchor entry is killed
/// as lost), both journaled `Exited{137, ContainerStatusUnknown}`; a
/// readable neighbour is untouched and compaction resumes.
#[test]
fn recovery_retires_unreadable_containers() {
    use crate::api::{ContainerSpec, ContainerState as S, ExitReason};
    let (mut rt, peer, dir) = testkit::rt("f293-recover");
    let pod = PodUid::new("p").unwrap();
    let ids = ["created", "running", "ok"].map(|n| ContainerId::new(n).unwrap());
    for id in ids {
        rt.append(EventKind::ContainerCreated(Box::new(ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        })))
        .unwrap();
    }
    let [created, running, ok] = ids;
    rt.append(EventKind::ContainerStarted {
        id: running,
        pid: 999_999,
    })
    .unwrap();
    let st = rt.journal.state_mut_for_test();
    st.unreadable_containers
        .insert(created, "container ext tag");
    st.unreadable_containers
        .insert(running, "container ext tag");
    assert!(rt.journal.compact().is_err());

    // The anchor replays nothing: just `End`.
    wire::send(&peer, &Msg::bare(Op::End), &[]).unwrap();
    let run_fd = rustix::fs::open(
        &dir,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    rt.recover(run_fd.as_fd()).unwrap();
    let st = rt.journal.state();
    for id in [created, running] {
        let c = &st.containers[&id];
        assert_eq!(c.state, S::Exited, "{id}");
        let exit = c.exit.unwrap();
        assert_eq!((exit.code, exit.reason), (137, ExitReason::Unknown), "{id}");
    }
    assert_eq!(st.containers[&ok].state, S::Created);
    let (code, msg) = rt.start_container(created).unwrap_err();
    assert_eq!(code, crate::api::ErrorCode::FailedPrecondition, "{msg}");
    rt.journal.compact().unwrap();
    drop(rt);
    drop(std::fs::remove_dir_all(&dir));
}
