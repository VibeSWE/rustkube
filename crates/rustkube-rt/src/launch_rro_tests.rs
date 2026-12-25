//! Unit and kernel-mount tests for recursive vs. opt-in non-recursive
//! read-only mounts (`LaunchMount::non_recursive_read_only`,
//! `VolumeMode::for_mount`, `harden_volume_tree`, `apply_bind_mounts`).

use super::*;
use rk_mount::MountPropagation as P;
use rustix::fs::StatVfsMountFlags as F;

fn scratch(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "rk-launch-rro-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    drop(std::fs::remove_dir_all(&d));
    std::fs::create_dir_all(&d).expect("mkdir scratch");
    d
}

fn lm_at(
    source_root: &Path,
    dst: &str,
    read_only: bool,
    non_recursive_read_only: bool,
) -> LaunchMount {
    use std::os::unix::fs::MetadataExt;
    LaunchMount {
        source_root: source_root.to_path_buf(),
        sub_path: String::new(),
        container_path: PathBuf::from(dst),
        read_only,
        non_recursive_read_only,
        subpath_symlinks_beneath: false,
        root_identity: Some(
            std::fs::symlink_metadata(source_root).map_or((0, 0), |m| (m.dev(), m.ino())),
        ),
        host_path: false,
        propagation: P::None,
        devices: false,
        source_fd: false,
    }
}

#[test]
fn launcher_arg_codec_supports_non_recursive_ro_and_preserves_mixed_version_defaults() {
    let dir = PathBuf::from("/var/lib/rk/kubelet/pods/p1/volumes/mnt");
    // 1. Released recursive-RO spelling is completely unchanged when `non_recursive_read_only == false`.
    let rro = lm_at(&dir, "/mnt-rro", true, false);
    assert_eq!(rro.opts_arg(), "ro");
    assert_eq!(
        LaunchMount::parse_opts("ro").map(|m| (m.read_only, m.non_recursive_read_only)),
        Some((true, false)),
        "old runtime 'ro' decodes fail-closed to recursive RO"
    );
    assert_eq!(
        LaunchMount::parse_opts("ro,host-path,source-fd").map(|m| (
            m.read_only,
            m.non_recursive_read_only,
            m.host_path,
            m.source_fd
        )),
        Some((true, false, true, true))
    );

    // 2. Non-recursive RO canonical spelling round-trips with every valid option combination.
    for (sym, host, fd, prop, dev) in [
        (false, false, false, P::None, false),
        (true, false, false, P::None, false),
        (false, true, true, P::None, false),
        (false, true, true, P::HostToContainer, false),
        (false, true, true, P::HostToContainer, true),
        (true, true, true, P::HostToContainer, true),
    ] {
        let m = LaunchMount {
            subpath_symlinks_beneath: sym,
            host_path: host,
            source_fd: fd,
            propagation: prop,
            devices: dev,
            ..lm_at(&dir, "/mnt-ro", true, true)
        };
        let opts = m.opts_arg();
        assert!(opts.starts_with("ro,non-recursive-ro"), "{opts}");
        let parsed = LaunchMount::parse_opts(&opts).expect("canonical parse");
        assert!(parsed.read_only && parsed.non_recursive_read_only);
        assert_eq!(parsed.subpath_symlinks_beneath, sym);
        assert_eq!(parsed.host_path, host);
        assert_eq!(parsed.source_fd, fd);
        assert_eq!(parsed.propagation, prop);
        assert_eq!(parsed.devices, dev);

        let spec = LaunchSpec {
            mounts: vec![m],
            ..LaunchSpec::default()
        };
        assert_eq!(LaunchSpec::parse(spec.to_args()).unwrap(), spec);
    }

    // 3. Invalid or non-canonical spellings are rejected.
    for bad in [
        "rw,non-recursive-ro",
        "rw,non-recursive-ro,host-path",
        "ro,host-path,non-recursive-ro",
        "ro,symlinks-beneath,non-recursive-ro",
        "ro,non-recursive-ro,non-recursive-ro",
        "non-recursive-ro",
        "ro,non_recursive_ro",
    ] {
        assert!(LaunchMount::parse_opts(bad).is_none(), "must reject {bad}");
    }
}

#[test]
fn check_launch_binds_and_propagation_enforce_non_recursive_ro_invariants() {
    let dir = PathBuf::from("/var/lib/rk/kubelet/pods/p1/volumes/mnt");
    // Forged writable + non_recursive_read_only is rejected before anything is opened.
    let bad = LaunchSpec {
        mounts: vec![lm_at(&dir, "/bad", false, true)],
        ..LaunchSpec::default()
    };
    let e = check_launch_binds(&bad).expect_err("rw + non_recursive_read_only must fail");
    assert!(e.to_string().contains("non-recursive read-only"), "{e}");

    // Valid non-recursive RO + HostToContainer outside userns passes.
    let mut h2c = lm_at(&dir, "/h2c-ro", true, true);
    h2c.propagation = P::HostToContainer;
    check_launch_binds(&LaunchSpec {
        mounts: vec![h2c.clone()],
        ..LaunchSpec::default()
    })
    .expect("non-recursive RO + HostToContainer outside userns");

    // In userns, HostToContainer is still refused even for non-recursive RO.
    assert!(
        check_launch_binds(&LaunchSpec {
            mounts: vec![h2c],
            userns: Some(crate::api::UserNsMapping {
                host_start: 100_000,
                length: 65_536,
            }),
            ..LaunchSpec::default()
        })
        .is_err()
    );

    // Bidirectional is still refused on any read-only mount (recursive or non-recursive).
    for non_rro in [false, true] {
        let mut bidi = lm_at(&dir, "/bidi-ro", true, non_rro);
        bidi.propagation = P::Bidirectional;
        assert!(
            check_launch_binds(&LaunchSpec {
                privileged: true,
                caps: Some(PRIVILEGED_CAPS),
                mounts: vec![bidi],
                ..LaunchSpec::default()
            })
            .is_err(),
            "Bidirectional on ro (non_rro={non_rro}) must be refused"
        );
    }
}

#[test]
fn volume_mode_for_mount_and_tree_verification_keep_full_tree_hardening() {
    let rro_mode = VolumeMode {
        read_only: true,
        non_recursive_read_only: false,
        harden_kernel_fs: true,
        devices: false,
        devcg: false,
    };
    let non_rro_mode = VolumeMode {
        non_recursive_read_only: true,
        ..rro_mode
    };

    // Per-mount effective mode:
    // - Recursive RO: both root and child require `read_only`.
    assert!(rro_mode.for_mount(true).read_only);
    assert!(rro_mode.for_mount(false).read_only);
    // - Non-recursive RO: root requires `read_only`; child does NOT, while keeping `harden_kernel_fs`.
    assert!(non_rro_mode.for_mount(true).read_only);
    assert!(!non_rro_mode.for_mount(false).read_only);
    assert!(non_rro_mode.for_mount(false).harden_kernel_fs);

    // Remount flags for each mount in a non-recursive RO tree:
    let rw_inherited = MountFlags::NOATIME;
    let ro_inherited = MountFlags::RDONLY | MountFlags::NOATIME;

    // 1. Root mount gets RDONLY + NOSUID + NODEV + inherited flags.
    let f_root = volume_remount_flags_mode(rw_inherited, non_rro_mode.for_mount(true), "ext4");
    assert!(f_root.contains(
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOATIME
    ));

    // 2. Writable tmpfs child: NO RDONLY added, but NOSUID + NODEV + inherited flags ARE applied.
    let f_child_rw =
        volume_remount_flags_mode(rw_inherited, non_rro_mode.for_mount(false), "tmpfs");
    assert!(!f_child_rw.contains(MountFlags::RDONLY));
    assert!(f_child_rw.contains(MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOATIME));

    // 3. Inherited-RO child: RDONLY preserved alongside NOSUID + NODEV.
    let f_child_ro = volume_remount_flags_mode(ro_inherited, non_rro_mode.for_mount(false), "ext4");
    assert!(f_child_ro.contains(
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOATIME
    ));

    // 4. Kernel pseudo-fs child (`proc`, `sysfs`, `devtmpfs`) in non-privileged container:
    // STILL forced RDONLY + NOEXEC + NOSUID + NODEV even under non-recursive RO!
    for kfs in ["proc", "sysfs", "devtmpfs", "cgroup2", "securityfs"] {
        let f_kfs = volume_remount_flags_mode(rw_inherited, non_rro_mode.for_mount(false), kfs);
        assert!(
            f_kfs.contains(
                MountFlags::RDONLY | MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV
            ),
            "kernel pseudo-fs {kfs} must stay forced ro,noexec,nosuid,nodev: {f_kfs:?}"
        );
    }

    // 5. Recursive RO adds RDONLY to writable tmpfs child too.
    let f_rro_child = volume_remount_flags_mode(rw_inherited, rro_mode.for_mount(false), "tmpfs");
    assert!(f_rro_child.contains(MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV));

    // Synthetic trusted `mountinfo` verification across a full tree:
    let mi = "\
10 1 0:40 / /r/mnt ro,nosuid,nodev - ext4 /dev/sda1 rw\n\
11 10 0:41 / /r/mnt/tmpfs rw,nosuid,nodev - tmpfs none rw\n\
12 10 0:42 / /r/mnt/ro-child ro,nosuid,nodev - ext4 /dev/sda2 rw\n\
13 10 0:43 / /r/mnt/proc ro,nosuid,nodev,noexec - proc proc rw\n\
14 10 0:44 / /r/mnt/tmpfs-bad-nosuid rw,nodev - tmpfs none rw\n\
15 10 0:45 / /r/mnt/tmpfs-bad-nodev rw,nosuid - tmpfs none rw\n\
16 10 0:46 / /r/mnt/proc-rw rw,nosuid,nodev,noexec - proc proc rw\n\
17 10 0:47 / /r/mnt/proc-exec ro,nosuid,nodev - proc proc rw\n";
    let targets = mounts_under(mi, Path::new("/r/mnt"));
    let by_id = |id: u64| targets.iter().find(|t| t.id == id).expect("target");

    // Non-recursive RO passes on hardened root, writable hardened tmpfs, inherited-ro child, and ro,noexec proc.
    assert!(volume_mount_hardened_mode(
        by_id(10),
        non_rro_mode.for_mount(true)
    ));
    assert!(volume_mount_hardened_mode(
        by_id(11),
        non_rro_mode.for_mount(false)
    ));
    assert!(volume_mount_hardened_mode(
        by_id(12),
        VolumeMode {
            read_only: true,
            ..non_rro_mode.for_mount(false)
        }
    ));
    assert!(volume_mount_hardened_mode(
        by_id(13),
        non_rro_mode.for_mount(false)
    ));

    // Non-recursive RO FAILS verification when a child lacks nosuid, lacks nodev, or has writable/exec kernel fs!
    assert!(!volume_mount_hardened_mode(
        by_id(14),
        non_rro_mode.for_mount(false)
    ));
    assert!(!volume_mount_hardened_mode(
        by_id(15),
        non_rro_mode.for_mount(false)
    ));
    assert!(!volume_mount_hardened_mode(
        by_id(16),
        non_rro_mode.for_mount(false)
    ));
    assert!(!volume_mount_hardened_mode(
        by_id(17),
        non_rro_mode.for_mount(false)
    ));

    // Recursive RO FAILS verification when the tmpfs child (11) lacks `ro`!
    assert!(volume_mount_hardened_mode(
        by_id(10),
        rro_mode.for_mount(true)
    ));
    assert!(
        !volume_mount_hardened_mode(by_id(11), rro_mode.for_mount(false)),
        "recursive RO must fail verification if any child lacks MS_RDONLY"
    );
}

struct Detach(PathBuf, bool);
impl Drop for Detach {
    fn drop(&mut self) {
        if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
            return;
        }
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// If not running as root, re-execs `test_name` inside `unshare -Ur -m` so real
/// Linux mount syscalls run in ordinary unprivileged `cargo test`.
fn enter_userns_or_run(test_name: &str) -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let out = std::process::Command::new("unshare")
        .args([
            "-Ur",
            "-m",
            "--",
            exe.to_str().expect("utf8 exe"),
            "--exact",
            test_name,
            "--nocapture",
        ])
        .env("RK_RRO_IN_USERNS", "1")
        .output();
    match out {
        Ok(o) if o.status.success() => false,
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            let stdout = String::from_utf8_lossy(&o.stdout);
            let userns_denied = stderr.contains("unshare failed")
                || (stderr.contains("unshare:") && stderr.contains("Operation not permitted"));
            if std::env::var("RK_REQUIRE_PRIVILEGED").as_deref() == Ok("1") || !userns_denied {
                panic!(
                    "userns mount test failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    o.status
                );
            }
            println!("skipped: unprivileged userns mount unavailable ({stderr})");
            false
        }
        Err(e) => {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "unshare unavailable: {e}"
            );
            println!("skipped: unshare unavailable ({e})");
            false
        }
    }
}

fn assert_mount_modes(rootfs: &Path, checks: &[(&str, bool)]) {
    for &(rel, expect_ro) in checks {
        let p = rootfs.join(rel);
        let flags = rustix::fs::statvfs(&p).unwrap().f_flag;
        assert!(
            flags.contains(F::NODEV | F::NOSUID),
            "/{rel} must keep nodev,nosuid hardening: {flags:?}"
        );
        assert_eq!(
            flags.contains(F::RDONLY),
            expect_ro,
            "/{rel} RDONLY mismatch: {flags:?}"
        );
        let write_res = std::fs::write(p.join("probe"), b"x");
        if expect_ro {
            let e = write_res.expect_err(&format!("/{rel} must reject writes"));
            assert_eq!(e.raw_os_error(), Some(30), "/{rel} expected EROFS, got {e}");
        } else {
            write_res.unwrap_or_else(|e| panic!("/{rel} must allow writes: {e}"));
        }
    }
}

/// Real Linux mount test exercising recursive RO vs. non-recursive RO on a
/// bind mount carrying both a writable nested `tmpfs` and an already-`ro`
/// nested `tmpfs`, plus nested independent bind mounts (F-265) and
/// `readOnlyRootFilesystem`.
#[test]
fn real_mount_rro_vs_non_recursive_ro_hardens_full_tree_and_preserves_independent_binds() {
    if !enter_userns_or_run(
        "launch::rro_tests::real_mount_rro_vs_non_recursive_ro_hardens_full_tree_and_preserves_independent_binds",
    ) {
        return;
    }

    let mut base = Detach(scratch("rro-full"), false);
    rustix::mount::mount("none", &base.0, "tmpfs", MountFlags::empty(), None)
        .expect("mount base tmpfs");
    base.1 = true;
    rustix::mount::mount_change(
        &base.0,
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .expect("make base private");

    let vroot = base.0.join("pods");
    let vol = vroot.join("u1/volumes/mnt");
    let child_vol = vroot.join("u1/volumes/child");
    for d in [
        vol.join("tmpfs"),
        vol.join("ro-tmpfs"),
        child_vol.join("sub"),
    ] {
        std::fs::create_dir_all(&d).unwrap();
        rustix::mount::mount("none", &d, "tmpfs", MountFlags::empty(), None).unwrap();
        std::fs::write(d.join("seed"), b"seed\n").unwrap();
    }
    // Already-read-only nested tmpfs inside `vol` (must STAY ro under non-recursive RO!).
    rustix::mount::mount_remount(
        vol.join("ro-tmpfs"),
        MountFlags::BIND | MountFlags::RDONLY,
        "",
    )
    .unwrap();

    let rootfs = base.0.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    rustix::mount::mount_bind(&rootfs, &rootfs).unwrap();
    rustix::mount::mount_change(
        &rootfs,
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .unwrap();

    let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
    let mounts = [
        lm_at(&vol, "/mnt-rro", true, false),
        lm_at(&vol, "/mnt-non-rro", true, true),
        lm_at(&vol, "/mnt-rw", false, false),
        lm_at(&child_vol, "/mnt-rro/nested-rw", false, false),
        lm_at(&child_vol, "/mnt-non-rro/nested-rro", true, false),
    ];
    let mi = open_trusted_mountinfo().unwrap();
    let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
    let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
    let applied = apply_bind_mounts(rootfd.as_fd(), &mounts, &mut staged, None, &mi, true, false)
        .expect("all 5 binds attach");
    assert_eq!(applied.len(), mounts.len());

    make_rootfs_readonly(rootfd.as_fd(), &mi, &applied).expect("make_rootfs_readonly");
    assert!(
        rustix::fs::fstatvfs(&rootfd)
            .unwrap()
            .f_flag
            .contains(F::RDONLY)
    );

    assert_mount_modes(
        &rootfs,
        &[
            ("mnt-rro", true),
            ("mnt-rro/tmpfs", true),
            ("mnt-rro/ro-tmpfs", true),
            ("mnt-non-rro", true),
            ("mnt-non-rro/tmpfs", false),
            ("mnt-non-rro/ro-tmpfs", true),
            ("mnt-rw", false),
            ("mnt-rw/tmpfs", false),
            ("mnt-rw/ro-tmpfs", true),
            ("mnt-rro/nested-rw", false),
            ("mnt-rro/nested-rw/sub", false),
            ("mnt-non-rro/nested-rro", true),
            ("mnt-non-rro/nested-rro/sub", true),
        ],
    );

    let bad_mode = VolumeMode {
        read_only: false,
        non_recursive_read_only: true,
        harden_kernel_fs: true,
        devices: false,
        devcg: false,
    };
    assert!(
        harden_volume_tree(
            applied[0].fd.as_fd(),
            applied[0].mount_id,
            &mi,
            bad_mode,
            None,
        )
        .is_err()
    );
}

/// Root-gated idmapped (`hostUsers: false`) test verifying non-recursive RO vs.
/// recursive RO on idmapped bind trees carrying a nested `tmpfs`.
#[test]
fn idmapped_non_recursive_ro_vs_recursive_ro() {
    if !rustix::process::geteuid().is_root() {
        assert_ne!(
            std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
            Ok("1"),
            "requires root (idmapped mounts)"
        );
        println!("skipped: requires root (idmapped mounts)");
        return;
    }

    let mut base = Detach(scratch("rro-idmap"), false);
    rustix::mount::mount("none", &base.0, "tmpfs", MountFlags::empty(), None).unwrap();
    base.1 = true;
    rustix::mount::mount_change(
        &base.0,
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .unwrap();
    let vroot = base.0.join("pods");
    let vol = vroot.join("u1/volumes/mnt");
    std::fs::create_dir_all(vol.join("tmpfs")).unwrap();
    rustix::mount::mount(
        "none",
        vol.join("tmpfs"),
        "tmpfs",
        MountFlags::empty(),
        None,
    )
    .unwrap();
    let rootfs = base.0.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let (_holder, userns_file) = super::tests::mapped_userns(100_000);
    let mapping = crate::api::UserNsMapping {
        host_start: 100_000,
        length: 65_536,
    };
    let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
    let mounts = [
        lm_at(&vol, "/mnt-rro", true, false),
        lm_at(&vol, "/mnt-non-rro", true, true),
    ];
    let mi = open_trusted_mountinfo().unwrap();
    let mut staged =
        match prepare_bind_mounts(Some(&pin), &mounts, &mut [], Some(userns_file.as_fd())) {
            Ok(s) => s,
            Err(e) if e.to_string().contains("MOUNT_ATTR_IDMAP") => {
                println!("skipped: kernel/tmpfs does not support idmapped mounts ({e})");
                return;
            }
            Err(e) => panic!("prepare_bind_mounts: {e}"),
        };
    let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
    let applied = apply_bind_mounts(
        rootfd.as_fd(),
        &mounts,
        &mut staged,
        Some(mapping),
        &mi,
        true,
        false,
    )
    .expect("idmapped binds attach");
    assert_eq!(applied.len(), 2);

    for (rel, expect_ro) in [
        ("mnt-rro", true),
        ("mnt-rro/tmpfs", true),
        ("mnt-non-rro", true),
        ("mnt-non-rro/tmpfs", false),
    ] {
        let p = rootfs.join(rel);
        let flags = rustix::fs::statvfs(&p).unwrap().f_flag;
        assert!(flags.contains(F::NODEV | F::NOSUID), "/{rel}: {flags:?}");
        assert_eq!(flags.contains(F::RDONLY), expect_ro, "/{rel}: {flags:?}");
    }
}

/// Astra R2 #3: volumes never land on sysfs / cgroup2 (checked on the
/// pinned target fd's `f_type`).
#[test]
fn bind_target_on_kernel_interface_fs_is_refused() {
    let dst = Path::new("/sys/fs/cgroup/cpu.max");
    let e = check_bind_target_fs(CGROUP2_SUPER_MAGIC, dst).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert!(e.to_string().contains("cgroup2"), "{e}");
    let e = check_bind_target_fs(SYSFS_MAGIC, Path::new("/sys/class/drm")).unwrap_err();
    let msg = e.to_string();
    assert!(
        msg.contains("mount destination /sys/class/drm lies on the container's sysfs (/sys): volumes never cover kernel interfaces"),
        "{msg}"
    );
    assert!(msg.contains("read-only"), "{msg}");
    assert!(!DEFAULT_SYS_MASKED_PATHS.contains(&"class/drm"));
    for ok in [rk_mount::TMPFS_MAGIC, PROC_SUPER_MAGIC, 0x794C_7630, 0xEF53] {
        check_bind_target_fs(ok, Path::new("/data")).unwrap();
    }
    // Astra 6.3 L4: exercise the actual production decision helper for
    // hardened (non-privileged) vs unhardened (privileged) containers so
    // reverting the privileged `/sys` submount branch deterministically fails.
    let non_priv_harden = should_harden_volume_kernel_fs(false);
    let priv_harden = should_harden_volume_kernel_fs(true);
    assert!(non_priv_harden);
    assert!(!priv_harden);

    // Non-privileged rejects both sysfs and cgroup2.
    assert!(
        check_bind_target_fs_for_mode(SYSFS_MAGIC, Path::new("/sys/kernel"), non_priv_harden)
            .is_err()
    );
    assert!(
        check_bind_target_fs_for_mode(
            CGROUP2_SUPER_MAGIC,
            Path::new("/sys/fs/cgroup"),
            non_priv_harden
        )
        .is_err()
    );

    // Privileged allows sysfs subpaths outside the cgroup view (e.g. /sys/kernel,
    // /sys/fs/bpf, iSCSI /sys/devices) and a volume in place of the whole cgroup
    // view, while STILL failing closed on any other cgroup2 target.
    check_bind_target_fs_for_mode(SYSFS_MAGIC, Path::new("/sys/kernel"), priv_harden)
        .expect("privileged container may bind-mount /sys/kernel");
    check_bind_target_fs_for_mode(SYSFS_MAGIC, Path::new("/sys/fs/bpf"), priv_harden)
        .expect("privileged container may bind-mount /sys/fs/bpf");
    check_bind_target_fs_for_mode(
        CGROUP2_SUPER_MAGIC,
        Path::new("/sys/fs/cgroup"),
        priv_harden,
    )
    .expect("privileged container may replace its cgroup view");
    for below in ["/sys/fs/cgroup/cpu.max", "/alias"] {
        assert!(
            check_bind_target_fs_for_mode(CGROUP2_SUPER_MAGIC, Path::new(below), priv_harden)
                .is_err(),
            "privileged container must still refuse other cgroup2 targets: {below}"
        );
    }
    assert!(!is_cgroup_view_path(Path::new("/sys/kernel")));
    assert!(!is_cgroup_view_path(Path::new("/sys/fs/bpf")));
    assert!(is_cgroup_view_path(Path::new("/sys/fs/cgroup")));
}
