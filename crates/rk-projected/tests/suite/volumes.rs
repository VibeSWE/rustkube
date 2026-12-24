//! `emptyDir` (disk / tmpfs), memory-backed Secret volumes and `hostPath`
//! type validation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use crate::common::{self, TempDir, privileged};
use rk_mount::rustix::fs as rfs;
use rk_projected::{
    AtomicWriter, EmptyDirMedium, Error, FileProjection, HostPathType, Payload, empty_dir_mode,
    host_path_mount_attrs, prepare_host_path, resize_memory_empty_dir, setup_empty_dir,
    setup_memory_backed_dir, setup_resizable_empty_dir,
};

const TMPFS_MAGIC: i64 = 0x0102_1994;

#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn fs_type(path: &std::path::Path) -> i64 {
    rfs::statfs(path).unwrap().f_type as i64
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// Upstream: a disk `emptyDir` is `0777`, a memory one is a tmpfs mounted
/// without `mode=`, i.e. `1777` (the `EmptyDir volumes when FSGroup is
/// specified` e2e specs expect `dgtrwxrwxrwx` on it after fsGroup).
#[test]
fn empty_dir_root_mode_follows_the_medium() {
    assert_eq!(empty_dir_mode(EmptyDirMedium::Disk), 0o777);
    assert_eq!(
        empty_dir_mode(EmptyDirMedium::Memory {
            size_limit_bytes: None
        }),
        0o1777
    );
}

#[test]
fn empty_dir_disk() {
    let t = TempDir::new("ed-disk");
    let v = setup_empty_dir(t.open(""), "cache", EmptyDirMedium::Disk).unwrap();
    assert!(!v.is_memory_backed());
    assert_eq!(mode(&t.join("cache")), 0o777);
    // Idempotent re-setup.
    let again = setup_empty_dir(t.open(""), "cache", EmptyDirMedium::Disk).unwrap();
    drop(again);
    std::fs::write(t.join("cache/f"), b"x").unwrap();
    v.teardown(t.open(""), "cache").unwrap();
    assert!(!t.join("cache").exists());
    for bad in ["", ".", "..", "a/b"] {
        assert!(matches!(
            setup_empty_dir(t.open(""), bad, EmptyDirMedium::Disk),
            Err(Error::InvalidVolumeName(_))
        ));
    }
}

#[test]
fn empty_dir_memory_is_size_capped_tmpfs() {
    if !privileged("empty_dir_memory_is_size_capped_tmpfs") {
        return;
    }
    let t = TempDir::new("ed-mem");
    let v = setup_empty_dir(
        t.open(""),
        "scratch",
        EmptyDirMedium::Memory {
            size_limit_bytes: Some(2 << 20),
        },
    )
    .unwrap();
    assert!(v.is_memory_backed());
    assert_eq!(fs_type(&t.join("scratch")), TMPFS_MAGIC);
    assert_eq!(
        mode(&t.join("scratch")),
        0o1777,
        "tmpfs emptyDir root keeps the tmpfs default 1777 (sticky)"
    );
    let vfs = rfs::statvfs(t.join("scratch")).unwrap();
    assert_eq!(vfs.f_blocks * vfs.f_frsize, 2 << 20);
    assert!(
        vfs.f_flag
            .contains(rfs::StatVfsMountFlags::NOSUID | rfs::StatVfsMountFlags::NODEV)
    );
    let line = common::mountinfo_line(&t.join("scratch")).unwrap();
    eprintln!(
        "emptyDir{{Memory}} mountinfo: {line} (noswap={})",
        v.noswap()
    );
    // dir() is the tmpfs root.
    assert_eq!(fs_type_fd(v.dir()), TMPFS_MAGIC);
    v.teardown(t.open(""), "scratch").unwrap();
    assert!(!t.join("scratch").exists());
}

#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn fs_type_fd(fd: rk_mount::rustix::fd::BorrowedFd<'_>) -> i64 {
    rfs::fstatfs(fd).unwrap().f_type as i64
}

#[test]
fn secret_volume_on_tmpfs_with_atomic_writer() {
    if !privileged("secret_volume_on_tmpfs_with_atomic_writer") {
        return;
    }
    let t = TempDir::new("secret-tmpfs");
    let v = setup_memory_backed_dir(t.open(""), "tls", Some(1 << 20)).unwrap();
    let mut w = AtomicWriter::new(v.dir()).unwrap();
    let p: Payload = [(
        "tls.key".to_owned(),
        FileProjection::new(b"PRIVATE".to_vec(), 0o600),
    )]
    .into();
    let out = w.write(&p).unwrap();
    assert_eq!(std::fs::read(t.join("tls/tls.key")).unwrap(), b"PRIVATE");
    assert_eq!(
        fs_type(&t.join("tls").join(&out.generation)),
        TMPFS_MAGIC,
        "secret bytes must live on tmpfs"
    );
    assert_eq!(mode(&t.join("tls")), 0o755);
    drop(w);
    v.teardown(t.open(""), "tls").unwrap();
}

#[test]
fn host_path_types() {
    let t = TempDir::new("hostpath");
    let p = |rel: &str| t.join(rel).to_str().unwrap().to_owned();
    std::fs::create_dir(t.join("dir")).unwrap();
    std::fs::write(t.join("file"), b"x").unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(t.join("sock")).unwrap();

    assert!(
        prepare_host_path(&p("dir"), HostPathType::Directory)
            .unwrap()
            .is_dir()
    );
    assert!(prepare_host_path(&p("file"), HostPathType::File).is_ok());
    assert!(prepare_host_path(&p("sock"), HostPathType::Socket).is_ok());
    assert!(prepare_host_path("/dev/null", HostPathType::CharDevice).is_ok());
    assert!(prepare_host_path(&p("file"), HostPathType::Unset).is_ok());
    for (path, ty) in [
        (p("file"), HostPathType::Directory),
        (p("dir"), HostPathType::File),
        (p("sock"), HostPathType::File),
        ("/dev/null".to_owned(), HostPathType::BlockDevice),
        (p("dir"), HostPathType::CharDevice),
        (p("missing"), HostPathType::Directory),
        ("relative/path".to_owned(), HostPathType::Unset),
        (format!("{}/../etc", p("dir")), HostPathType::Unset),
    ] {
        assert!(
            matches!(prepare_host_path(&path, ty), Err(Error::HostPath { .. })),
            "{path} {ty:?}"
        );
    }

    let created = prepare_host_path(&p("new/a/b"), HostPathType::DirectoryOrCreate).unwrap();
    assert!(created.file_type() == rk_mount::rustix::fs::FileType::Directory);
    // Untyped missing hostPath native runtime parity: containerd's CRI
    // `WithMounts` creates a missing bind source directory (0755), and the
    // kubelet hostPath plugin performs no existence check for `Unset`.
    let untyped = prepare_host_path(&p("untyped/new"), HostPathType::Unset).unwrap();
    assert_eq!(
        untyped.file_type(),
        rk_mount::rustix::fs::FileType::Directory
    );
    assert!(std::path::Path::new(&p("untyped/new")).is_dir());
    assert!(created.is_dir());
    assert_eq!(mode(&t.join("new/a/b")) & 0o777, 0o755);
    let f = prepare_host_path(&p("dir/new.sock.conf"), HostPathType::FileOrCreate).unwrap();
    assert!(!f.is_dir());
    assert_eq!(mode(&t.join("dir/new.sock.conf")), 0o644);
    assert!(matches!(
        prepare_host_path(&p("nodir/f"), HostPathType::FileOrCreate),
        Err(Error::HostPath { .. })
    ));
    assert!(matches!(
        prepare_host_path(&p("file"), HostPathType::DirectoryOrCreate),
        Err(Error::HostPath { .. })
    ));
    assert_eq!(
        HostPathType::parse("FileOrCreate"),
        Some(HostPathType::FileOrCreate)
    );
    assert_eq!(HostPathType::parse(""), Some(HostPathType::Unset));
    assert_eq!(HostPathType::parse("Bogus"), None);
}

fn first_host_block_device() -> Option<String> {
    use std::os::unix::fs::FileTypeExt;

    std::fs::read_dir("/dev").ok()?.find_map(|entry| {
        let path = entry.ok()?.path();
        let meta = std::fs::symlink_metadata(&path).ok()?;
        meta.file_type()
            .is_block_device()
            .then(|| path.to_str().map(str::to_owned))
            .flatten()
    })
}

fn assert_device_host_path(
    path: &str,
    match_ty: HostPathType,
    file_ty: rfs::FileType,
    found_label: &str,
    mismatch_tys: [HostPathType; 4],
) {
    let strict_nodev = rk_mount::MountAttrs::hardened();
    for ty in [match_ty, HostPathType::Unset] {
        let resolved = prepare_host_path(path, ty).unwrap();
        assert_eq!(resolved.file_type(), file_ty);
        assert!(!resolved.is_dir());
        assert!(!host_path_mount_attrs(&resolved, strict_nodev).nodev);
    }
    for ty in mismatch_tys {
        let err = prepare_host_path(path, ty).unwrap_err();
        assert!(matches!(err, Error::HostPath { expected, .. } if expected == ty));
        let msg = err.to_string();
        assert!(
            msg.contains("hostPath type check failed") && msg.contains(found_label),
            "{path} {ty:?}: {msg}"
        );
    }
}

#[test]
fn host_path_block_and_char_device_types() {
    let t = TempDir::new("hostpath-dev");
    let p = |rel: &str| t.join(rel).to_str().unwrap().to_owned();
    std::fs::create_dir(t.join("dir")).unwrap();
    std::fs::write(t.join("file"), b"x").unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(t.join("sock")).unwrap();

    assert_eq!(
        HostPathType::parse("BlockDevice"),
        Some(HostPathType::BlockDevice)
    );
    assert_eq!(
        HostPathType::parse("CharDevice"),
        Some(HostPathType::CharDevice)
    );

    assert_device_host_path(
        "/dev/null",
        HostPathType::CharDevice,
        rfs::FileType::CharacterDevice,
        "character device",
        [
            HostPathType::BlockDevice,
            HostPathType::Directory,
            HostPathType::File,
            HostPathType::Socket,
        ],
    );

    // Existing block device (opened O_PATH without requiring rw permission) when present.
    if let Some(blk) = first_host_block_device() {
        assert_device_host_path(
            &blk,
            HostPathType::BlockDevice,
            rfs::FileType::BlockDevice,
            "block device",
            [
                HostPathType::CharDevice,
                HostPathType::Directory,
                HostPathType::File,
                HostPathType::Socket,
            ],
        );
    }

    // Non-existent device paths are rejected and never created.
    for (rel, ty) in [
        ("does-not-exist-blk-dev", HostPathType::BlockDevice),
        ("does-not-exist-char-dev", HostPathType::CharDevice),
    ] {
        let missing = p(rel);
        let err = prepare_host_path(&missing, ty).unwrap_err();
        assert!(matches!(err, Error::HostPath { expected, .. } if expected == ty));
        let msg = err.to_string();
        assert!(
            msg.contains("hostPath type check failed") && msg.contains("does not exist"),
            "{rel} {ty:?}: {msg}"
        );
        assert!(!std::path::Path::new(&missing).exists());
    }

    // Non-device entries fail for both BlockDevice and CharDevice.
    for rel in ["dir", "file", "sock"] {
        for ty in [HostPathType::BlockDevice, HostPathType::CharDevice] {
            let err = prepare_host_path(&p(rel), ty).unwrap_err();
            assert!(matches!(err, Error::HostPath { expected, .. } if expected == ty));
            assert!(err.to_string().contains("hostPath type check failed"));
        }
    }

    // Unset syntactic validation errors remain plain validation messages.
    let rel_err = prepare_host_path("relative/dev", HostPathType::Unset).unwrap_err();
    assert!(!rel_err.to_string().contains("hostPath type check failed"));
}

/// Number of `/proc/self/mountinfo` entries whose mount point is `path`.
fn mount_count(path: &std::path::Path) -> usize {
    let want = path.to_str().unwrap();
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .filter(|l| l.split(' ').nth(4) == Some(want))
        .count()
}

/// HIGH: repeated memory-backed setup (pod sync retry, kubelet restart)
/// reuses the live tmpfs: data survives and no second tmpfs is stacked.
#[test]
fn repeated_memory_empty_dir_setup_keeps_data_and_single_mount() {
    if !privileged("repeated_memory_empty_dir_setup_keeps_data_and_single_mount") {
        return;
    }
    let t = TempDir::new("ed-mem-again");
    let medium = EmptyDirMedium::Memory {
        size_limit_bytes: Some(2 << 20),
    };
    let v = setup_empty_dir(t.open(""), "scratch", medium).unwrap();
    std::fs::write(t.join("scratch/marker"), b"keep me").unwrap();
    assert_eq!(mount_count(&t.join("scratch")), 1);
    for _ in 0..3 {
        let again = setup_empty_dir(t.open(""), "scratch", medium).unwrap();
        assert!(again.is_memory_backed());
        assert_eq!(fs_type_fd(again.dir()), TMPFS_MAGIC);
        assert_eq!(
            std::fs::read(t.join("scratch/marker")).unwrap(),
            b"keep me",
            "re-setup hid the live data"
        );
        assert_eq!(mount_count(&t.join("scratch")), 1, "tmpfs stacked");
        drop(again);
    }
    // Same for Secret/token volumes (noswap required).
    let s1 = setup_memory_backed_dir(t.open(""), "tok", Some(1 << 20)).unwrap();
    std::fs::write(t.join("tok/marker"), b"tok").unwrap();
    let s2 = setup_memory_backed_dir(t.open(""), "tok", Some(1 << 20)).unwrap();
    assert!(s2.noswap());
    assert_eq!(std::fs::read(t.join("tok/marker")).unwrap(), b"tok");
    assert_eq!(mount_count(&t.join("tok")), 1);
    drop(s1);
    s2.teardown(t.open(""), "tok").unwrap();
    v.teardown(t.open(""), "scratch").unwrap();
    assert!(!t.join("scratch").exists() && !t.join("tok").exists());
    assert_eq!(mount_count(&t.join("scratch")), 0);
}

/// A non-tmpfs mount already sitting on a memory-medium volume dir fails
/// closed instead of being covered.
#[test]
fn memory_setup_over_foreign_mount_fails_closed() {
    if !privileged("memory_setup_over_foreign_mount_fails_closed") {
        return;
    }
    let t = TempDir::new("ed-foreign");
    std::fs::create_dir_all(t.join("src")).unwrap();
    std::fs::create_dir(t.join("scratch")).unwrap();
    let m = rk_mount::clone_tree(t.open("src"), false)
        .unwrap()
        .attach(t.open("scratch"), &rk_mount::MountAttrs::hardened())
        .unwrap();
    let before = mount_count(&t.join("scratch"));
    let medium = EmptyDirMedium::Memory {
        size_limit_bytes: None,
    };
    let src_is_tmpfs = fs_type(&t.join("src")) == TMPFS_MAGIC;
    let res = setup_empty_dir(t.open(""), "scratch", medium);
    if src_is_tmpfs {
        // TMPDIR itself on tmpfs: the bind is a tmpfs root and is adopted.
        assert!(res.is_ok());
    } else {
        assert!(matches!(res, Err(Error::Mount(_))), "{res:?}");
    }
    assert_eq!(mount_count(&t.join("scratch")), before, "nothing stacked");
    drop(res);
    m.unmount().unwrap();
}

/// HIGH: adopting an existing tmpfs is only allowed when it is at least as
/// strict as a fresh mount: capacity within the requested size cap and
/// `nosuid,nodev` in effect. A weaker / larger tmpfs fails closed and its
/// contents are left untouched (never destroyed, never covered).
#[test]
fn adopt_refuses_larger_or_unhardened_tmpfs_and_keeps_contents() {
    if !privileged("adopt_refuses_larger_or_unhardened_tmpfs_and_keeps_contents") {
        return;
    }
    let t = TempDir::new("ed-adopt-check");
    let preexisting = |name: &str, size: Option<u64>, attrs: rk_mount::MountAttrs| {
        std::fs::create_dir(t.join(name)).unwrap();
        let m = rk_mount::mount_tmpfs(
            t.open(name),
            &rk_mount::TmpfsOptions {
                size_bytes: size,
                mode: 0o777,
                noswap: rk_mount::NoSwap::Disabled,
                attrs,
                ..rk_mount::TmpfsOptions::default()
            },
        )
        .unwrap();
        std::fs::write(t.join(name).join("marker"), b"live").unwrap();
        m
    };
    let memory = |bytes: u64| EmptyDirMedium::Memory {
        size_limit_bytes: Some(bytes),
    };
    let assert_refused = |name: &str, medium: EmptyDirMedium, why: &str| {
        let res = setup_empty_dir(t.open(""), name, medium);
        assert!(
            matches!(
                res,
                Err(Error::Mount(rk_mount::Error::AdoptMismatch { .. }))
            ),
            "{name}: {why}: {res:?}"
        );
        assert_eq!(
            std::fs::read(t.join(name).join("marker")).unwrap(),
            b"live",
            "{name}: contents destroyed"
        );
        assert_eq!(mount_count(&t.join(name)), 1, "{name}: tmpfs stacked");
    };

    // 4 MiB tmpfs where a 1 MiB cap is requested.
    let big = preexisting("big", Some(4 << 20), rk_mount::MountAttrs::hardened());
    assert_refused("big", memory(1 << 20), "larger than the size cap");
    // A cap at or above the existing capacity is fine (page rounding too).
    for ok in [4 << 20, (4 << 20) - 100, 8 << 20] {
        let v = setup_empty_dir(t.open(""), "big", memory(ok)).unwrap();
        assert!(v.is_memory_backed());
        drop(v);
    }
    setup_empty_dir(
        t.open(""),
        "big",
        EmptyDirMedium::Memory {
            size_limit_bytes: None,
        },
    )
    .unwrap();

    // Unlimited tmpfs (`size=0`, f_blocks == 0) where a cap is requested.
    let unlimited = preexisting("unlimited", Some(0), rk_mount::MountAttrs::hardened());
    assert_eq!(rfs::statvfs(t.join("unlimited")).unwrap().f_blocks, 0);
    assert_refused("unlimited", memory(1 << 20), "no size cap");

    // Right size but missing nosuid/nodev.
    let weak = preexisting("weak", Some(1 << 20), rk_mount::MountAttrs::default());
    assert_refused("weak", memory(1 << 20), "not nosuid,nodev");
    let no_nodev = preexisting(
        "nonodev",
        Some(1 << 20),
        rk_mount::MountAttrs {
            nodev: false,
            ..rk_mount::MountAttrs::hardened()
        },
    );
    assert_refused("nonodev", memory(1 << 20), "not nodev");

    // Secret/token volumes: the same checks apply before the noswap check.
    assert!(matches!(
        setup_memory_backed_dir(t.open(""), "weak", Some(1 << 20)),
        Err(Error::Mount(rk_mount::Error::AdoptMismatch { .. }))
    ));
    assert_eq!(std::fs::read(t.join("weak/marker")).unwrap(), b"live");

    for m in [big, unlimited, weak, no_nodev] {
        m.mount.unmount().unwrap();
    }
}

/// Upstream v1.38 `EmptyDirVolumeMode`: `mode` is the root mode of a disk
/// `emptyDir`, exactly (whatever the umask), sticky / setgid bits included.
#[test]
fn a_disk_empty_dir_takes_the_requested_mode() {
    let t = TempDir::new("ed-mode");
    for (name, want, expect) in [
        ("unset", None, 0o777),
        ("private", Some(0o750), 0o750),
        ("sticky", Some(0o1777), 0o1777),
        ("read-only", Some(0o555), 0o555),
    ] {
        let v = setup_resizable_empty_dir(t.open(""), name, EmptyDirMedium::Disk, want).unwrap();
        assert!(!v.is_memory_backed());
        assert_eq!(mode(&t.join(name)), expect, "{name}");
    }
}

/// Upstream v1.38 `InPlacePodVerticalScalingMemoryBackedVolumes`: a live
/// tmpfs grows and shrinks in place, keeps its data, its root mode and
/// `noswap`, and stays as it is when more than the new size is in use.
#[test]
fn a_memory_empty_dir_is_resized_in_place() {
    if !privileged("a_memory_empty_dir_is_resized_in_place") {
        return;
    }
    let t = TempDir::new("ed-resize");
    let memory = |bytes: u64| EmptyDirMedium::Memory {
        size_limit_bytes: Some(bytes),
    };
    let size = || {
        let v = rfs::statvfs(t.join("m")).unwrap();
        v.f_blocks * v.f_frsize
    };
    let v = setup_resizable_empty_dir(t.open(""), "m", memory(4 << 20), Some(0o700)).unwrap();
    assert_eq!(mode(&t.join("m")), 0o1777, "like upstream's tmpfs root");
    let noswap = v.noswap();
    std::fs::write(t.join("m/data"), vec![7_u8; 2 << 20]).unwrap();

    for (bytes, fits) in [(8_u64 << 20, true), (3 << 20, true), (1 << 20, false)] {
        let before = size();
        let res = resize_memory_empty_dir(t.open(""), "m", bytes);
        assert_eq!(res.is_ok(), fits, "{bytes}: {res:?}");
        assert_eq!(size(), if fits { bytes } else { before });
    }
    assert_eq!(std::fs::read(t.join("m/data")).unwrap().len(), 2 << 20);

    // Setting it up again follows the cap as far as the contents allow.
    for (bytes, want) in [(6_u64 << 20, 6 << 20), (1 << 20, 6 << 20)] {
        let again = setup_resizable_empty_dir(t.open(""), "m", memory(bytes), None).unwrap();
        assert!(again.adopted());
        assert_eq!(again.noswap(), noswap);
        assert_eq!(size(), want);
    }
    assert_eq!(mount_count(&t.join("m")), 1);

    std::fs::create_dir(t.join("disk")).unwrap();
    assert!(!resize_memory_empty_dir(t.open(""), "disk", 1 << 20).unwrap());
    assert!(matches!(
        resize_memory_empty_dir(t.open(""), "../m", 1 << 20),
        Err(Error::InvalidVolumeName(_))
    ));
    v.teardown(t.open(""), "m").unwrap();
}

/// `sizeLimit: 0` means "unset" (kernel default cap), never tmpfs
/// `size=0`, which would be *unlimited*.
#[test]
fn memory_size_limit_zero_is_treated_as_unset() {
    if !privileged("memory_size_limit_zero_is_treated_as_unset") {
        return;
    }
    let t = TempDir::new("ed-zero");
    let v = setup_empty_dir(
        t.open(""),
        "z",
        EmptyDirMedium::Memory {
            size_limit_bytes: Some(0),
        },
    )
    .unwrap();
    let vfs = rfs::statvfs(t.join("z")).unwrap();
    assert!(
        vfs.f_blocks > 0,
        "size=0 was passed: tmpfs is unlimited (f_blocks=0)"
    );
    let line = common::mountinfo_line(&t.join("z")).unwrap();
    assert!(!line.contains("size=0"), "{line}");
    v.teardown(t.open(""), "z").unwrap();
}

/// Secret/token tmpfs must be `noswap` (NoSwap::Required).
#[test]
fn secret_dir_is_noswap() {
    if !privileged("secret_dir_is_noswap") {
        return;
    }
    let t = TempDir::new("secret-noswap");
    let v = setup_memory_backed_dir(t.open(""), "s", None).expect("kernel >= 6.4 noswap");
    assert!(v.noswap());
    let line = common::mountinfo_line(&t.join("s")).unwrap();
    assert!(line.contains("noswap"), "{line}");
    v.teardown(t.open(""), "s").unwrap();
}

/// `hostPath` `CharDevice` binds never get `nodev` added (the device must
/// stay usable); regular hostPath binds stay hardened.
#[test]
fn host_path_char_device_bind_is_not_nodev() {
    if !privileged("host_path_char_device_bind_is_not_nodev") {
        return;
    }
    let t = TempDir::new("hp-dev");
    std::fs::write(t.join("target"), b"").unwrap();
    std::fs::write(t.join("plain"), b"p").unwrap();
    let dev = prepare_host_path("/dev/null", HostPathType::CharDevice).unwrap();
    let attrs = host_path_mount_attrs(&dev, rk_mount::MountAttrs::hardened());
    assert!(!attrs.nodev && attrs.nosuid);
    let plain = prepare_host_path(t.join("plain").to_str().unwrap(), HostPathType::File).unwrap();
    assert!(host_path_mount_attrs(&plain, rk_mount::MountAttrs::hardened()).nodev);

    let src_nodev = rfs::statvfs("/dev/null")
        .unwrap()
        .f_flag
        .contains(rfs::StatVfsMountFlags::NODEV);
    let m = rk_mount::clone_tree(dev.fd(), false)
        .unwrap()
        .attach(t.open("target"), &attrs)
        .unwrap();
    let flags = rfs::statvfs(t.join("target")).unwrap().f_flag;
    assert_eq!(
        flags.contains(rfs::StatVfsMountFlags::NODEV),
        src_nodev,
        "nodev must be neither added nor removed: {flags:?}"
    );
    if !src_nodev {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(t.join("target"))
            .expect("device usable through the bind");
        std::io::Write::write_all(&mut f, b"to /dev/null").unwrap();
    }
    m.unmount().unwrap();
}

#[test]
fn projected_cluster_trust_bundle_and_pod_certificate_payloads() {
    use rk_projected::{
        ClusterTrustBundleProjection, DEFAULT_MODE, Error, PodCertificateProjection,
        ProjectionSource, cluster_trust_bundle_payload, deduplicate_pem_certificates,
        pod_certificate_payload, projected_payload,
    };

    let cert_a = "-----BEGIN CERTIFICATE-----\nQUFBQQ==\n-----END CERTIFICATE-----\n";
    let cert_b = "-----BEGIN CERTIFICATE-----\nQkJCQg==\n-----END CERTIFICATE-----\n";
    let dup_a = "-----BEGIN CERTIFICATE-----\n  QUFBQQ== \n-----END CERTIFICATE-----\n";

    // Deduplication removes duplicates across bundles and produces canonical sorted PEM.
    let merged = deduplicate_pem_certificates(&[cert_b, cert_a, dup_a]);
    let merged_str = std::str::from_utf8(&merged).unwrap();
    assert_eq!(merged_str.matches("BEGIN CERTIFICATE").count(), 2);
    assert!(merged_str.find("QUFBQQ==").unwrap() < merged_str.find("QkJCQg==").unwrap());

    // Missing non-optional CTB errors; optional CTB writes an empty file.
    let err = cluster_trust_bundle_payload(
        &ClusterTrustBundleProjection {
            label: "missing",
            path: "ca.crt",
            bundles: &[],
            optional: false,
            fs_user: None,
        },
        DEFAULT_MODE,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        Error::MissingObject {
            kind: "ClusterTrustBundle",
            ..
        }
    ));

    let opt_payload = cluster_trust_bundle_payload(
        &ClusterTrustBundleProjection {
            label: "missing",
            path: "ca.crt",
            bundles: &[],
            optional: true,
            fs_user: None,
        },
        DEFAULT_MODE,
        None,
    )
    .unwrap();
    assert_eq!(opt_payload["ca.crt"].data, b"");

    // PodCertificate renders credentialBundlePath, keyPath, and certificateChainPath.
    let key_pem = "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n";
    let pc = PodCertificateProjection {
        signer_name: "example.com/signer",
        key_pem,
        certificate_chain_pem: cert_a,
        credential_bundle_path: "bundle.pem",
        key_path: "tls.key",
        certificate_chain_path: "tls.crt",
        fs_user: Some(1000),
    };
    let pc_payload = pod_certificate_payload(&pc, DEFAULT_MODE, None, None).unwrap();
    assert_eq!(pc_payload["tls.key"].mode, 0o600);
    assert_eq!(pc_payload["tls.key"].fs_user, Some(1000));
    assert_eq!(pc_payload["bundle.pem"].mode, 0o600);
    assert!(
        std::str::from_utf8(&pc_payload["bundle.pem"].data)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert!(
        std::str::from_utf8(&pc_payload["bundle.pem"].data)
            .unwrap()
            .contains("CERTIFICATE")
    );
    assert_eq!(pc_payload["tls.crt"].mode, DEFAULT_MODE);

    // Combined projected_payload merges CTB + PodCertificate cleanly.
    let ctb_bundles = [cert_a, cert_b];
    let combined = projected_payload(
        &[
            ProjectionSource::ClusterTrustBundle(ClusterTrustBundleProjection {
                label: "example.com/signer",
                path: "trust.pem",
                bundles: &ctb_bundles,
                optional: false,
                fs_user: None,
            }),
            ProjectionSource::PodCertificate(pc),
        ],
        DEFAULT_MODE,
        None,
        None,
    )
    .unwrap();
    assert!(combined.payload.contains_key("trust.pem"));
    assert!(combined.payload.contains_key("bundle.pem"));
    assert!(combined.payload.contains_key("tls.key"));
    assert!(combined.payload.contains_key("tls.crt"));
}
