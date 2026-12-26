//! Directory modes, termination logs and image-volume handling of [`HostVolumeManager`].

use super::*;

/// Env var that turns [`kubelet_dirs_keep_exact_modes_under_any_umask`]
/// into its child half, carrying the octal umask to apply (the umask is
/// process-wide, so each runs alone in a re-executed test binary and
/// never races other tests' file modes).
const UMASK_CHILD_ENV: &str = "RK_KUBELET_UMASK_CHILD";
const UMASK_CHILD_OK: &str = "rk-kubelet-umask-child-ok";
/// Permissive (group-writable), group-only and owner-only service umasks.
const UMASKS: [u32; 3] = [0o002, 0o027, 0o077];

/// F-082 / F-107: every directory the kubelet creates gets its exact
/// mode whatever the service umask — shared ones `0755` (never `0775`
/// under `0002`, `0750` under `0027` or `0700` under `0077`), private
/// ones `0700`, the image-volume base `0555` — checked per created
/// component in one child process per umask; a pre-existing directory
/// is never re-moded. The child always builds a real fixture: it can
/// only pass by checking modes.
#[test]
fn kubelet_dirs_keep_exact_modes_under_any_umask() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(umask) = std::env::var(UMASK_CHILD_ENV)
        .ok()
        .and_then(|v| u32::from_str_radix(&v, 8).ok())
    else {
        for umask in UMASKS {
            let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "volumes::managed_tests::kubelet_dirs_keep_exact_modes_under_any_umask",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(UMASK_CHILD_ENV, format!("{umask:04o}"))
                .output()
                .expect("run the umask child");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.status.success(),
                "umask {umask:04o} child failed: {text}"
            );
            let token = format!("{UMASK_CHILD_OK} umask={umask:04o}");
            assert!(
                text.contains(&token),
                "umask {umask:04o} child never ran: {text}"
            );
        }
        return;
    };
    let _old = rk_mount::rustix::process::umask(rk_mount::rustix::fs::Mode::from_raw_mode(umask));
    let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o7777;
    let chmod = |p: &Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "rk-kubelet-umask-{umask:04o}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&base).expect("fixture dir");
    chmod(&base, 0o755);
    // The umask is in effect.
    let plain = base.join("plain");
    std::fs::create_dir(&plain).expect("mkdir");
    assert_eq!(
        mode(&plain),
        0o777 & !umask,
        "umask {umask:04o} not in effect"
    );

    // `create_kubelet_dirs`: every new component exactly 0755.
    create_kubelet_dirs(&base.join("k/a/b")).expect("kubelet dirs");
    for c in ["k", "k/a", "k/a/b"] {
        assert_eq!(
            mode(&base.join(c)),
            KUBELET_DIR_MODE,
            "{c} under umask {umask:04o}"
        );
    }
    // A pre-existing directory keeps its mode; only the new child is set.
    let pre = base.join("pre");
    std::fs::create_dir(&pre).expect("mkdir");
    chmod(&pre, 0o711);
    create_kubelet_dirs(&pre.join("x")).expect("kubelet dirs");
    assert_eq!(mode(&pre), 0o711, "pre-existing dir re-moded");
    assert_eq!(mode(&pre.join("x")), KUBELET_DIR_MODE);

    // `ensure_child_dir`: the requested exact mode, shared and private.
    let parent = std::fs::File::open(&base).expect("open fixture");
    let _shared = ensure_child_dir(&parent, "shared", KUBELET_DIR_MODE).expect("shared");
    let _private = ensure_child_dir(&parent, "private", 0o700).expect("private");
    assert_eq!(
        mode(&base.join("shared")),
        KUBELET_DIR_MODE,
        "umask {umask:04o}"
    );
    assert_eq!(mode(&base.join("private")), 0o700, "umask {umask:04o}");

    // Image-volume base layer: exactly 0555.
    let _layer = crate::image_volume::open_image_volume_base(&parent).expect("base layer");
    assert_eq!(
        mode(&base.join(crate::image_volume::IMAGE_VOLUME_BASE_DIR)),
        0o555,
        "umask {umask:04o}"
    );

    // The manager's own pods root / pod dir / termination-log dir, and a
    // termination file that reads back through the private walk (only
    // where the host's temp dir ancestry is kubelet-trustworthy).
    if let Some(trusted) = crate::runtime::private_test_tmp("rk-kubelet-umask-mgr") {
        let root = trusted.join("root");
        let mgr = HostVolumeManager::new(&root, false);
        let (path, _handle) = mgr
            .create_termination_log("pod-u", "app.0")
            .expect("termination log")
            .expect("supported");
        let pods = root.join("pods");
        let pod = pods.join("pod-u");
        for d in [&root, &pods, &pod] {
            assert_eq!(
                mode(d),
                KUBELET_DIR_MODE,
                "{} under umask {umask:04o}",
                d.display()
            );
        }
        assert_eq!(
            mode(&pod.join("termination-log")),
            0o700,
            "termination-log dir"
        );
        assert_eq!(mode(&path), 0o666, "termination-message file");
        assert_eq!(
            mgr.read_termination_log(
                "pod-u",
                "app.0",
                crate::termination::MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH
            )
            .expect("readable"),
            Some(Vec::new())
        );
        let _cleanup = std::fs::remove_dir_all(&trusted).is_err();
    }
    let _cleanup = std::fs::remove_dir_all(&base).is_err();
    println!("{UMASK_CHILD_OK} umask={umask:04o}");
}

/// Astra R3 P1-6: only volumes the kubelet materialised itself are
/// marked kubelet-managed; a `hostPath` volume is never — even when it
/// names a directory beneath the kubelet's own root.
#[test]
fn host_path_mounts_are_never_kubelet_managed() {
    let root = std::env::temp_dir().join(format!("rk-kubelet-managed-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&root).is_err();
    let inside = root.join("hp-inside-root");
    let mgr = HostVolumeManager::new(&root, false);
    let plans = vec![
        VolumePlan {
            name: "scratch".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
        VolumePlan {
            name: "host".to_owned(),
            kind: VolumeKind::HostPath {
                path: inside.to_string_lossy().into_owned(),
                type_: "DirectoryOrCreate".to_owned(),
                read_only: false,
            },
        },
    ];
    assert!(plans.first().is_some_and(VolumePlan::kubelet_managed));
    assert!(!plans.get(1).is_some_and(VolumePlan::kubelet_managed));
    let vols = mgr.setup("pod-m", &plans).expect("setup");
    assert_eq!(
        vols.managed.iter().map(String::as_str).collect::<Vec<_>>(),
        ["scratch"]
    );
    let mut c = v1::Container::default();
    for (name, path) in [("scratch", "/scratch"), ("host", "/host")] {
        c.volume_mounts.push(v1::VolumeMount {
            name: name.to_owned(),
            mount_path: path.to_owned(),
            ..v1::VolumeMount::default()
        });
    }
    let mounts = container_mounts(&c, &vols, &BTreeSet::new(), false, true, &|s| s.to_owned())
        .expect("mounts");
    let managed: Vec<(&str, bool)> = mounts
        .iter()
        .map(|m| (m.container_path.as_str(), m.kubelet_managed))
        .collect();
    assert_eq!(managed, [("/scratch", true), ("/host", false)]);
    assert!(
        mounts
            .iter()
            .any(|m| m.host_path.starts_with(&root) && !m.kubelet_managed),
        "a hostPath under the kubelet root stays unmanaged"
    );
    mgr.teardown("pod-m").expect("teardown");
    let _cleanup = std::fs::remove_dir_all(&root).is_err();
}

/// Termination-message files: created exclusively `0666` in a
/// kubelet-private `0700` directory, pinned by the creating fd, and read
/// back only while the name still names that very inode.
#[test]
fn termination_log_files_keep_their_created_identity() {
    use std::os::unix::fs::PermissionsExt as _;

    let Some(base) = crate::runtime::private_test_tmp("rk-kubelet-term") else {
        return;
    };
    let root = base.join("root");
    let mgr = HostVolumeManager::new(&root, false);
    let max = crate::termination::MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH;
    assert_eq!(
        mgr.read_termination_log("pod-t", "app.0", max)
            .expect("none"),
        None
    );
    let (path, handle) = mgr
        .create_termination_log("pod-t", "app.0")
        .expect("create")
        .expect("supported");
    let dir = root.join("pods").join("pod-t").join("termination-log");
    assert_eq!(path, dir.join("app.0"));
    let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o7777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o666);
    assert_eq!(
        crate::termination::ident_of(&handle).expect("ident"),
        crate::termination::ident_of(std::fs::File::open(&path).expect("open")).expect("ident")
    );
    assert_eq!(
        mgr.read_termination_log("pod-t", "app.0", max)
            .expect("empty"),
        Some(Vec::new())
    );
    std::fs::write(&path, b"OK").expect("container writes");
    assert_eq!(
        mgr.read_termination_log("pod-t", "app.0", max)
            .expect("read")
            .as_deref(),
        Some(&b"OK"[..])
    );
    // A replacement inode at the same name is refused, as is a symlink.
    std::fs::remove_file(&path).expect("unlink");
    std::fs::write(&path, b"planted").expect("plant");
    assert!(mgr.read_termination_log("pod-t", "app.0", max).is_err());
    std::fs::remove_file(&path).expect("unlink");
    std::os::unix::fs::symlink("/etc/hostname", &path).expect("symlink");
    assert!(mgr.read_termination_log("pod-t", "app.0", max).is_err());
    // A file without an identity record is unverifiable.
    std::fs::remove_file(&path).expect("unlink");
    std::fs::write(dir.join("app.1"), b"x").expect("plant");
    assert!(mgr.read_termination_log("pod-t", "app.1", max).is_err());
    // A fresh attempt replaces whatever is at its name.
    mgr.create_termination_log("pod-t", "app.1")
        .expect("recreate");
    assert_eq!(
        mgr.read_termination_log("pod-t", "app.1", max)
            .expect("fresh"),
        Some(Vec::new())
    );
    // An incarnation's source record round-trips and is dropped by the
    // next creation of its file.
    assert_eq!(
        mgr.read_termination_source("pod-t", "app.1").expect("none"),
        None
    );
    mgr.write_termination_source("pod-t", "app.1", b"rec")
        .expect("record");
    assert_eq!(
        mgr.read_termination_source("pod-t", "app.1")
            .expect("rec")
            .as_deref(),
        Some(&b"rec"[..])
    );
    mgr.create_termination_log("pod-t", "app.1")
        .expect("recreate");
    assert_eq!(
        mgr.read_termination_source("pod-t", "app.1")
            .expect("dropped"),
        None
    );
    for bad in ["../x.0", "app", "app.0.ident", "app.0.source", "app.0/x"] {
        assert!(
            mgr.write_termination_source("pod-t", bad, b"r").is_err(),
            "{bad}"
        );
        assert!(mgr.read_termination_source("pod-t", bad).is_err(), "{bad}");
        assert!(mgr.create_termination_log("pod-t", bad).is_err(), "{bad}");
        assert!(
            mgr.read_termination_log("pod-t", bad, max).is_err(),
            "{bad}"
        );
    }
    // A symlinked termination-log directory is refused.
    std::fs::create_dir_all(root.join("elsewhere")).expect("mkdir");
    std::fs::create_dir_all(root.join("pods").join("pod-s")).expect("mkdir");
    std::os::unix::fs::symlink(
        root.join("elsewhere"),
        root.join("pods").join("pod-s").join("termination-log"),
    )
    .expect("symlink");
    assert!(mgr.create_termination_log("pod-s", "app.0").is_err());
    assert!(!root.join("elsewhere").join("app.0").exists());
    drop(handle);
    mgr.teardown("pod-t").expect("teardown");
    assert!(!dir.exists());
    std::fs::remove_dir_all(&base).ok();
}
