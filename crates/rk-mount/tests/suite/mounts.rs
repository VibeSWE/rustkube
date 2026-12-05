//! Real `open_tree`/`move_mount`/`fsmount` publication on Linux (run as root
//! inside a private mount namespace: `unshare -m --propagation private`).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::symlink;

use crate::common::{TempDir, ino, mountinfo_line, privileged};
use rk_mount::rustix::fs::{self, RenameFlags, StatVfsMountFlags};
use rk_mount::rustix::mount::MountFlags;
use rk_mount::{
    Errno, Error, MountAttrs, NoSwap, Propagation, TmpfsOptions, bind_subpath, clone_tree,
    mount_tmpfs, resolve_subpath_beneath,
};

const TMPFS_MAGIC: i64 = 0x0102_1994;

#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
fn fs_type(path: &std::path::Path) -> i64 {
    fs::statfs(path).unwrap().f_type as i64
}

fn vol_fixture(tag: &str) -> TempDir {
    let t = TempDir::new(tag);
    std::fs::create_dir_all(t.join("outside")).unwrap();
    std::fs::write(t.join("outside/secret"), b"host secret").unwrap();
    std::fs::create_dir_all(t.join("vol/data")).unwrap();
    std::fs::write(t.join("vol/data/inside"), b"inside").unwrap();
    std::fs::write(t.join("vol/file.conf"), b"config").unwrap();
    symlink(t.join("outside"), t.join("vol/escape")).unwrap();
    std::fs::create_dir(t.join("target")).unwrap();
    std::fs::write(t.join("target_file"), b"").unwrap();
    t
}

#[test]
fn bind_subpath_directory_read_only_hardened() {
    if !privileged("bind_subpath_directory_read_only_hardened") {
        return;
    }
    let t = vol_fixture("bind-ro");
    let attrs = MountAttrs {
        noexec: true,
        ..MountAttrs::hardened().read_only(true)
    };
    let m = bind_subpath(t.open("vol"), "data", t.open("target"), &attrs).expect("bind");
    assert_eq!(std::fs::read(t.join("target/inside")).unwrap(), b"inside");
    let err = std::fs::write(t.join("target/new"), b"x").unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(libc_erofs()),
        "write must hit EROFS: {err}"
    );
    let vfs = fs::statvfs(t.join("target")).unwrap();
    for flag in [
        StatVfsMountFlags::RDONLY,
        StatVfsMountFlags::NOSUID,
        StatVfsMountFlags::NODEV,
        StatVfsMountFlags::NOEXEC,
    ] {
        assert!(
            vfs.f_flag.contains(flag),
            "missing {flag:?} in {:?}",
            vfs.f_flag
        );
    }
    let line = mountinfo_line(&t.join("target")).expect("mountinfo entry");
    assert!(
        line.contains(" ro,")
            && line.contains("nosuid")
            && line.contains("nodev")
            && line.contains("noexec"),
        "{line}"
    );
    // Source is still writable: flags are per-mount.
    std::fs::write(t.join("vol/data/new"), b"x").unwrap();
    m.unmount().unwrap();
    assert!(mountinfo_line(&t.join("target")).is_none());
}

fn libc_erofs() -> i32 {
    Errno::ROFS.raw_os_error()
}

#[test]
fn bind_subpath_single_file() {
    if !privileged("bind_subpath_single_file") {
        return;
    }
    let t = vol_fixture("bind-file");
    let m = bind_subpath(
        t.open("vol"),
        "file.conf",
        t.open("target_file"),
        &MountAttrs::hardened(),
    )
    .unwrap();
    assert_eq!(std::fs::read(t.join("target_file")).unwrap(), b"config");
    assert_eq!(ino(&t.join("target_file")), ino(&t.join("vol/file.conf")));
    m.unmount().unwrap();
    assert_eq!(std::fs::read(t.join("target_file")).unwrap(), b"");
}

#[test]
fn bind_subpath_escape_mounts_nothing() {
    if !privileged("bind_subpath_escape_mounts_nothing") {
        return;
    }
    let t = vol_fixture("bind-escape");
    let err = bind_subpath(
        t.open("vol"),
        "escape",
        t.open("target"),
        &MountAttrs::hardened(),
    )
    .unwrap_err();
    assert!(err.is_escape(), "{err}");
    assert_eq!(err.errno(), Some(Errno::XDEV));
    let err = bind_subpath(
        t.open("vol"),
        "../outside",
        t.open("target"),
        &MountAttrs::hardened(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidPath { .. }), "{err}");
    assert!(
        mountinfo_line(&t.join("target")).is_none(),
        "nothing may be mounted on escape"
    );
    assert!(
        std::fs::read_dir(t.join("target"))
            .unwrap()
            .next()
            .is_none()
    );
}

/// TOCTOU between resolve and mount: after `subPath` is resolved and pinned,
/// the attacker swaps the path for a symlink to the host. The bind mount is
/// cloned from the pinned fd and therefore still shows the checked inode.
#[test]
fn pinned_fd_defeats_swap_between_resolve_and_mount() {
    if !privileged("pinned_fd_defeats_swap_between_resolve_and_mount") {
        return;
    }
    let t = vol_fixture("bind-toctou");
    let vol = t.open("vol");
    let pinned = resolve_subpath_beneath(&vol, "data").unwrap();
    let checked = ino(&t.join("vol/data"));
    // Attacker: atomically replace `data` with a symlink to the host directory.
    fs::renameat_with(&vol, "data", &vol, "escape", RenameFlags::EXCHANGE).unwrap();
    assert_eq!(
        std::fs::read_link(t.join("vol/data")).unwrap(),
        t.join("outside")
    );
    let m = clone_tree(pinned.fd(), false)
        .unwrap()
        .attach(t.open("target"), &MountAttrs::hardened())
        .unwrap();
    assert_eq!(
        ino(&t.join("target")).1,
        checked.1,
        "mount must show the pinned inode"
    );
    assert_eq!(std::fs::read(t.join("target/inside")).unwrap(), b"inside");
    assert!(
        !t.join("target/secret").exists(),
        "host directory leaked into the mount"
    );
    m.unmount().unwrap();
}

#[test]
fn propagation_modes_are_applied() {
    if !privileged("propagation_modes_are_applied") {
        return;
    }
    let t = vol_fixture("bind-prop");
    let shared = bind_subpath(
        t.open("vol"),
        "data",
        t.open("target"),
        &MountAttrs::hardened().with_propagation(Propagation::RShared),
    )
    .unwrap();
    let line = mountinfo_line(&t.join("target")).unwrap();
    assert!(line.contains(" shared:"), "rshared not applied: {line}");
    shared.set_propagation(Propagation::RSlave).unwrap();
    let line = mountinfo_line(&t.join("target")).unwrap();
    assert!(
        !line.contains(" shared:"),
        "rslave from sole peer should drop shared: {line}"
    );
    shared.set_propagation(Propagation::RPrivate).unwrap();
    let line = mountinfo_line(&t.join("target")).unwrap();
    assert!(
        !line.contains("shared:") && !line.contains("master:"),
        "rprivate not applied: {line}"
    );
    shared.unmount().unwrap();
}

#[test]
fn recursive_read_only_is_refused_not_silently_weakened() {
    if !privileged("recursive_read_only_is_refused_not_silently_weakened") {
        return;
    }
    let t = vol_fixture("bind-rro");
    let tree = clone_tree(t.open("vol"), true).unwrap();
    assert!(tree.is_recursive());
    let err = tree
        .attach(t.open("target"), &MountAttrs::hardened().read_only(true))
        .unwrap_err();
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    assert!(mountinfo_line(&t.join("target")).is_none());
    // Recursive read-write is fine.
    let m = clone_tree(t.open("vol"), true)
        .unwrap()
        .attach(t.open("target"), &MountAttrs::hardened())
        .unwrap();
    assert!(t.join("target/data/inside").exists());
    m.unmount().unwrap();
}

#[test]
fn tmpfs_size_capped_noswap_hardened() {
    if !privileged("tmpfs_size_capped_noswap_hardened") {
        return;
    }
    let t = vol_fixture("tmpfs");
    let opts = TmpfsOptions {
        size_bytes: Some(1 << 20),
        mode: 0o1777,
        noswap: NoSwap::IfSupported,
        attrs: MountAttrs {
            noexec: true,
            ..MountAttrs::hardened()
        },
        ..TmpfsOptions::default()
    };
    let m = mount_tmpfs(t.open("target"), &opts).expect("tmpfs");
    assert_eq!(fs_type(&t.join("target")), TMPFS_MAGIC);
    let vfs = fs::statvfs(t.join("target")).unwrap();
    assert_eq!(vfs.f_blocks * vfs.f_frsize, 1 << 20, "size cap");
    assert!(vfs.f_flag.contains(
        StatVfsMountFlags::NOSUID | StatVfsMountFlags::NODEV | StatVfsMountFlags::NOEXEC
    ));
    let meta = std::fs::metadata(t.join("target")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777,
        0o1777
    );
    let line = mountinfo_line(&t.join("target")).unwrap();
    eprintln!("tmpfs mountinfo: {line} (noswap applied: {})", m.noswap);
    if m.noswap {
        assert!(line.contains("noswap"), "{line}");
    }
    // Writing past the cap fails with ENOSPC.
    let big = vec![0_u8; 2 << 20];
    let err = std::fs::write(t.join("target/big"), &big).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(Errno::NOSPC.raw_os_error()));
    m.mount.unmount().unwrap();
    assert_ne!(fs_type(&t.join("target")), TMPFS_MAGIC);
}

#[test]
fn tmpfs_read_only_via_fsmount_attrs() {
    if !privileged("tmpfs_read_only_via_fsmount_attrs") {
        return;
    }
    let t = vol_fixture("tmpfs-ro");
    let opts = TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        attrs: MountAttrs::hardened().read_only(true),
        ..TmpfsOptions::default()
    };
    let m = mount_tmpfs(t.open("target"), &opts).unwrap();
    assert!(!m.noswap);
    let err = std::fs::write(t.join("target/x"), b"x").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(Errno::ROFS.raw_os_error()));
    m.mount.unmount().unwrap();
}

/// P0: `MS_REMOUNT | MS_BIND` replaces the per-mount flag set. Binding a
/// read-only, `noexec` source with plain `hardened()` must still be
/// read-only and `noexec` (inherited flags are OR-ed, never cleared).
#[test]
fn bind_of_ro_noexec_source_preserves_inherited_flags() {
    if !privileged("bind_of_ro_noexec_source_preserves_inherited_flags") {
        return;
    }
    let t = vol_fixture("bind-inherit");
    std::fs::create_dir(t.join("target2")).unwrap();
    symlink("inside", t.join("vol/data/lnk")).unwrap();
    // Source: a read-only, noexec bind of vol/data.
    let src_attrs = MountAttrs {
        noexec: true,
        ..MountAttrs::hardened().read_only(true)
    };
    let src = bind_subpath(t.open("vol"), "data", t.open("target"), &src_attrs).unwrap();
    // ... additionally made `nosymfollow` (Linux >= 5.10), which no
    // `MountAttrs` field requests: it must still survive re-publication.
    assert_eq!(std::fs::read(t.join("target/lnk")).unwrap(), b"inside");
    rk_mount::rustix::mount::mount_remount(
        t.join("target"),
        MountFlags::BIND
            | rk_mount::inherited_mount_flags(src.root()).unwrap()
            | MountFlags::NOSYMFOLLOW,
        "",
    )
    .expect("MS_NOSYMFOLLOW (Linux >= 5.10)");
    let src_flags = fs::statvfs(t.join("target")).unwrap().f_flag;
    assert!(src_flags.contains(
        StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOEXEC | rk_mount::ST_NOSYMFOLLOW
    ));
    assert_eloop(&t.join("target/lnk"));
    let flags = rk_mount::inherited_mount_flags(src.root()).unwrap();
    assert!(flags.contains(MountFlags::RDONLY | MountFlags::NOEXEC | MountFlags::NOSYMFOLLOW));

    // Re-publish the read-only source with the *weaker* default attributes.
    let weak = MountAttrs::hardened();
    assert!(!weak.read_only && !weak.noexec);
    let m = bind_subpath(src.root(), "", t.open("target2"), &weak).expect("bind");
    let vfs = fs::statvfs(t.join("target2")).unwrap();
    for flag in [
        StatVfsMountFlags::RDONLY,
        StatVfsMountFlags::NOEXEC,
        StatVfsMountFlags::NOSUID,
        StatVfsMountFlags::NODEV,
        rk_mount::ST_NOSYMFOLLOW,
    ] {
        assert!(
            vfs.f_flag.contains(flag),
            "inherited {flag:?} was cleared: {:?}",
            vfs.f_flag
        );
    }
    let err = std::fs::write(t.join("target2/new"), b"x").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc_erofs()), "{err}");
    let line = mountinfo_line(&t.join("target2")).unwrap();
    assert!(
        line.contains(" ro,") && line.contains("noexec") && line.contains("nosymfollow"),
        "{line}"
    );
    // Symlinks on the re-published mount are still never followed.
    assert_eloop(&t.join("target2/lnk"));
    // Re-applying weaker attrs to the live mount cannot loosen it either.
    m.remount_bind(&weak).unwrap();
    let vfs = fs::statvfs(t.join("target2")).unwrap();
    assert!(vfs.f_flag.contains(
        StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOEXEC | rk_mount::ST_NOSYMFOLLOW
    ));
    assert_eloop(&t.join("target2/lnk"));
    m.unmount().unwrap();
    src.unmount().unwrap();
}

fn assert_eloop(path: &std::path::Path) {
    let err = std::fs::read(path).expect_err("nosymfollow mount followed a symlink");
    assert_eq!(
        err.raw_os_error(),
        Some(Errno::LOOP.raw_os_error()),
        "{}: {err}",
        path.display()
    );
}

/// The atime policy of the source survives the bind remount.
#[test]
fn bind_preserves_source_atime_policy() {
    if !privileged("bind_preserves_source_atime_policy") {
        return;
    }
    let t = vol_fixture("bind-atime");
    let opts = TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        ..TmpfsOptions::default()
    };
    let src = mount_tmpfs(t.open("target"), &opts).unwrap();
    // Make the source noatime, then bind it with default attrs.
    rk_mount::rustix::mount::mount_remount(
        t.join("target"),
        rk_mount::rustix::mount::MountFlags::BIND
            | rk_mount::rustix::mount::MountFlags::NOATIME
            | rk_mount::rustix::mount::MountFlags::NOSUID
            | rk_mount::rustix::mount::MountFlags::NODEV,
        "",
    )
    .unwrap();
    std::fs::create_dir(t.join("target2")).unwrap();
    let m = bind_subpath(
        src.mount.root(),
        "",
        t.open("target2"),
        &MountAttrs::hardened(),
    )
    .unwrap();
    let vfs = fs::statvfs(t.join("target2")).unwrap();
    assert!(
        vfs.f_flag.contains(StatVfsMountFlags::NOATIME),
        "{:?}",
        vfs.f_flag
    );
    m.unmount().unwrap();
    src.mount.unmount().unwrap();
}

/// R10 P1: cloning a shared host mount retains its peer group until
/// `MS_PRIVATE | MS_REC` is applied. Applying propagation on the detached tree
/// *before* `move_mount` severs the peer group so a submount created beneath
/// the shared source cannot propagate into the detached clone or attached mount.
#[test]
fn detached_clone_of_shared_source_severs_propagation_before_move_mount() {
    if !privileged("detached_clone_of_shared_source_severs_propagation_before_move_mount") {
        return;
    }
    let t = vol_fixture("bind-shared-private");
    std::fs::create_dir(t.join("shared_src")).unwrap();
    std::fs::create_dir(t.join("target2")).unwrap();
    std::fs::create_dir(t.join("target3")).unwrap();

    let opts = TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        attrs: MountAttrs::hardened().with_propagation(Propagation::RShared),
        ..TmpfsOptions::default()
    };
    let shared_src = mount_tmpfs(t.open("shared_src"), &opts).unwrap();
    let src_line = mountinfo_line(&t.join("shared_src")).unwrap();
    assert!(
        src_line.contains(" shared:"),
        "source mount must be shared: {src_line}"
    );
    std::fs::create_dir(t.join("shared_src/sub")).unwrap();
    std::fs::create_dir(t.join("shared_src/sub2")).unwrap();

    // 1. Detached `set_propagation(RPrivate)` BEFORE a host submount is mounted
    //    beneath the shared source blocks propagation into the detached tree.
    let tree = clone_tree(shared_src.mount.root(), false).unwrap();
    tree.set_propagation(Propagation::RPrivate).unwrap();
    let sub_opts = TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        ..TmpfsOptions::default()
    };
    let host_sub = mount_tmpfs(t.open("shared_src/sub"), &sub_opts).unwrap();
    std::fs::write(t.join("shared_src/sub/host_only"), b"secret").unwrap();

    let attached = tree
        .attach(t.open("target"), &MountAttrs::hardened())
        .unwrap();
    assert!(
        !t.join("target/sub/host_only").exists(),
        "host submount propagated into detached private clone"
    );
    let line = mountinfo_line(&t.join("target")).unwrap();
    assert!(
        !line.contains("shared:") && !line.contains("master:"),
        "attached RPrivate mount kept peer group: {line}"
    );

    // 2. `DetachedTree::attach` directly on a clone of a shared mount also
    //    applies RPrivate before `move_mount`.
    let attached2 = clone_tree(shared_src.mount.root(), false)
        .unwrap()
        .attach(t.open("target2"), &MountAttrs::hardened())
        .unwrap();
    let host_sub2 = mount_tmpfs(t.open("shared_src/sub2"), &sub_opts).unwrap();
    std::fs::write(t.join("shared_src/sub2/host_only"), b"secret").unwrap();
    assert!(!t.join("target2/sub2/host_only").exists());
    let line2 = mountinfo_line(&t.join("target2")).unwrap();
    assert!(
        !line2.contains("shared:") && !line2.contains("master:"),
        "attached2 kept peer group: {line2}"
    );

    // 3. `Propagation::RSlave` downgrades the shared clone to slave (keeps
    //    `master:` while dropping `shared:`).
    let attached3 = clone_tree(shared_src.mount.root(), false)
        .unwrap()
        .attach(
            t.open("target3"),
            &MountAttrs::hardened().with_propagation(Propagation::RSlave),
        )
        .unwrap();
    let line3 = mountinfo_line(&t.join("target3")).unwrap();
    assert!(
        line3.contains(" master:") && !line3.contains(" shared:"),
        "RSlave clone should be master-only: {line3}"
    );

    attached3.unmount().unwrap();
    attached2.unmount().unwrap();
    attached.unmount().unwrap();
    host_sub2.mount.unmount().unwrap();
    host_sub.mount.unmount().unwrap();
    shared_src.mount.unmount().unwrap();
}
