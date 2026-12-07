//! Real `open_tree`/`move_mount`/`fsmount` publication on Linux (run as root
//! inside a private mount namespace: `unshare -m --propagation private`).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::symlink;

use crate::common::{TempDir, ino, mountinfo_line, privileged};
use rk_mount::rustix::fs::{self, RenameFlags, StatVfsMountFlags};
use rk_mount::rustix::mount::{MountFlags, UnmountFlags};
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

/// The `shared:N` peer-group tag of a `/proc/self/mountinfo` line, if any.
fn peer_group(line: &str) -> Option<&str> {
    line.split(' ')
        .skip(6)
        .take_while(|f| *f != "-")
        .find(|f| f.starts_with("shared:"))
}

fn shared_tmpfs_opts() -> TmpfsOptions {
    TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        attrs: MountAttrs::hardened().with_propagation(Propagation::RShared),
        ..TmpfsOptions::default()
    }
}

/// Mounts a small private tmpfs holding `host_only` on `dir`: the "host
/// submount" that must never show up inside a private clone.
fn host_submount(dir: &std::path::Path) -> rk_mount::AttachedMount {
    let opts = TmpfsOptions {
        size_bytes: Some(64 << 10),
        noswap: NoSwap::Disabled,
        ..TmpfsOptions::default()
    };
    let m = mount_tmpfs(crate::common::open_path(dir), &opts).unwrap();
    std::fs::write(dir.join("host_only"), b"secret").unwrap();
    m.mount
}

/// A shared "host" mount (`shared_src`, with `sub*` directories) to clone
/// from, and a second, unrelated peer group of two mounts (`base`, `peer`):
/// whatever is attached on `base/target` is propagated by the kernel to
/// `peer/target`, and that copy joins the peer group the attached tree is in
/// **at `move_mount` time** — which makes "was the clone already private when
/// it was moved?" observable in `/proc/self/mountinfo` without any race.
struct SharedFixture {
    t: TempDir,
    shared_src: rk_mount::AttachedMount,
    base: rk_mount::AttachedMount,
    peer: rk_mount::AttachedMount,
    src_group: String,
}

impl SharedFixture {
    fn new(tag: &str) -> Self {
        let t = vol_fixture(tag);
        for d in ["shared_src", "base", "peer", "slave"] {
            std::fs::create_dir(t.join(d)).unwrap();
        }
        let shared_src = mount_tmpfs(t.open("shared_src"), &shared_tmpfs_opts())
            .unwrap()
            .mount;
        for d in ["sub", "sub2", "sub3"] {
            std::fs::create_dir(t.join("shared_src").join(d)).unwrap();
        }
        let src_group = peer_group(&mountinfo_line(&t.join("shared_src")).unwrap())
            .expect("source mount must be shared")
            .to_owned();
        let base = mount_tmpfs(t.open("base"), &shared_tmpfs_opts())
            .unwrap()
            .mount;
        std::fs::create_dir(t.join("base/target")).unwrap();
        let peer = clone_tree(base.root(), false)
            .unwrap()
            .attach(
                t.open("peer"),
                &MountAttrs::hardened().with_propagation(Propagation::RShared),
            )
            .unwrap();
        let base_group = peer_group(&mountinfo_line(&t.join("base")).unwrap())
            .expect("base mount must be shared")
            .to_owned();
        assert_eq!(
            peer_group(&mountinfo_line(&t.join("peer")).unwrap()),
            Some(base_group.as_str()),
            "an RShared attach keeps the clone in its source's peer group"
        );
        assert_ne!(base_group, src_group);
        Self {
            t,
            shared_src,
            base,
            peer,
            src_group,
        }
    }

    /// The clone attached on `base/target` is private, any peer copy at
    /// `peer/target` is NOT in `shared_src`'s peer group (or does not exist at
    /// all), and no host submount created beneath `shared_src` leaks to either.
    fn assert_private_at_move_time(&self) {
        let line = mountinfo_line(&self.t.join("base/target")).unwrap();
        assert!(
            !line.contains(" shared:") && !line.contains(" master:"),
            "attached RPrivate clone kept a peer group: {line}"
        );
        if let Some(copy) = mountinfo_line(&self.t.join("peer/target")) {
            assert_ne!(
                peer_group(&copy),
                Some(self.src_group.as_str()),
                "clone propagated into peer/target with shared_src's peer group: {copy}"
            );
        }
        for leaked in [
            "base/target/sub/host_only",
            "peer/target/sub/host_only",
            "base/target/sub2/host_only",
            "peer/target/sub2/host_only",
        ] {
            assert!(
                !self.t.join(leaked).exists(),
                "host submount propagated to {leaked}"
            );
        }
    }

    fn teardown(self, attached: rk_mount::AttachedMount) {
        attached.unmount().unwrap();
        // Unmounting below the shared `base` may leave an empty-dir peer copy
        // on `peer/target` (or `EINVAL` if nothing propagated); detach it so
        // the temp dir is never kept busy.
        if let Err(e) =
            rk_mount::rustix::mount::unmount(self.t.join("peer/target"), UnmountFlags::DETACH)
        {
            assert_eq!(e, Errno::INVAL, "unmount peer/target");
        }
        assert!(mountinfo_line(&self.t.join("peer/target")).is_none());
        self.peer.unmount().unwrap();
        self.base.unmount().unwrap();
        self.shared_src.unmount().unwrap();
    }
}

fn run_in_mount_ns(test_name: &str, inner_env: &str, body: impl FnOnce()) {
    use std::process::{Command, Stdio};
    if std::env::var_os(inner_env).is_some() {
        body();
        return;
    }
    let flag = if rk_mount::rustix::process::geteuid().is_root()
        && Command::new("unshare")
            .args(["-m", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        Some("-m")
    } else if Command::new("unshare")
        .args(["-Urm", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        Some("-Urm")
    } else {
        None
    };
    let Some(flag) = flag else {
        let require = std::env::var_os("RK_REQUIRE_USERNS").is_some()
            || std::env::var_os("RK_REQUIRE_PRIVILEGED").is_some();
        assert!(
            !require,
            "{test_name}: RK_REQUIRE_USERNS/RK_REQUIRE_PRIVILEGED is set but neither `unshare -m` (root) nor `unshare -Urm` is permitted"
        );
        #[allow(clippy::print_stderr)]
        {
            eprintln!("SKIP {test_name}: neither root nor `unshare -Urm` is permitted here");
        }
        return;
    };
    let out = Command::new("unshare")
        .args([flag, "--"])
        .arg(std::env::current_exe().expect("current_exe"))
        .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
        .env(inner_env, "1")
        .stdin(Stdio::null())
        .output()
        .expect("spawn unshare");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && text.contains("1 passed"),
        "inner run of {test_name} failed ({}):\n{text}",
        out.status
    );
}

/// Astra R4 Blocker: attaching a clone of a shared mount (`shared_src`) with
/// `RPrivate` onto a target beneath a **shared** parent (`base`, peered with
/// `peer`) must never leak `shared_src`'s peer group or host submounts into
/// `peer/target` — and must work on Linux >= 6.16 without changing propagation
/// on a detached fd. Fails (never skips) under `RK_REQUIRE_USERNS=1`.
#[test]
fn attach_makes_shared_clone_private_without_peer_leak() {
    run_in_mount_ns(
        "mounts::attach_makes_shared_clone_private_without_peer_leak",
        "RK_MOUNT_TEST_SHARED_PEER_INNER",
        || {
            let f = SharedFixture::new("bind-shared-no-peer-leak");
            let attached = clone_tree(f.shared_src.root(), false)
                .unwrap()
                .attach(f.t.open("base/target"), &MountAttrs::hardened())
                .unwrap();
            let host_sub = host_submount(&f.t.join("shared_src/sub"));
            let host_sub2 = host_submount(&f.t.join("shared_src/sub2"));
            f.assert_private_at_move_time();
            host_sub2.unmount().unwrap();
            host_sub.unmount().unwrap();
            f.teardown(attached);
        },
    );
}

/// Astra R3/R4: [`rk_mount::DetachedTree::attach`] never changes propagation
/// on a detached `OPEN_TREE_CLONE` fd (Linux >= 6.16 rejects detached
/// propagation changes with `EINVAL`), isolates shared parents before
/// `move_mount`, and applies `RPrivate`, `RSlave`, or `RShared` after attach.
#[test]
fn attach_sets_propagation_after_move_mount() {
    run_in_mount_ns(
        "mounts::attach_sets_propagation_after_move_mount",
        "RK_MOUNT_TEST_PROP_AFTER_INNER",
        || {
            let f = SharedFixture::new("bind-shared-attached");
            for d in ["priv_target", "slave_target", "shared_target"] {
                std::fs::create_dir(f.t.join(d)).unwrap();
            }
            let rshared = MountAttrs::hardened().with_propagation(Propagation::RShared);
            let master_of_src = format!("master:{}", f.src_group.trim_start_matches("shared:"));

            // RPrivate attach on a private parent severs the source's peer group.
            let priv_attached = clone_tree(f.shared_src.root(), false)
                .unwrap()
                .attach(f.t.open("priv_target"), &MountAttrs::hardened())
                .unwrap();
            let line = mountinfo_line(&f.t.join("priv_target")).unwrap();
            assert!(
                !line.contains(" shared:") && !line.contains(" master:"),
                "RPrivate attach kept a peer group: {line}"
            );

            // RPrivate attach beneath a shared parent (`base`) isolates `base/target`
            // so neither `base/target` nor `peer/target` joins `shared_src`'s group.
            let attached = clone_tree(f.shared_src.root(), false)
                .unwrap()
                .attach(f.t.open("base/target"), &MountAttrs::hardened())
                .unwrap();
            let host_sub = host_submount(&f.t.join("shared_src/sub"));
            let host_sub2 = host_submount(&f.t.join("shared_src/sub2"));
            f.assert_private_at_move_time();
            assert!(
                !f.t.join("priv_target/sub2/host_only").exists(),
                "host submount leaked into RPrivate mount"
            );

            // `RSlave` (Kubernetes `HostToContainer`) keeps receiving from the source
            // (`master:`) without remaining a peer (`shared:`).
            let slave = clone_tree(f.shared_src.root(), false)
                .unwrap()
                .attach(
                    f.t.open("slave_target"),
                    &MountAttrs::hardened().with_propagation(Propagation::RSlave),
                )
                .unwrap();
            let line = mountinfo_line(&f.t.join("slave_target")).unwrap();
            assert!(
                line.split(' ').any(|field| field == master_of_src) && !line.contains(" shared:"),
                "RSlave clone must be a slave, not a peer: {line}"
            );

            // `RShared` keeps the attached mount shared.
            let shared = clone_tree(f.shared_src.root(), false)
                .unwrap()
                .attach(f.t.open("shared_target"), &rshared)
                .unwrap();
            let line = mountinfo_line(&f.t.join("shared_target")).unwrap();
            assert!(
                peer_group(&line).is_some(),
                "RShared attach must be shared: {line}"
            );

            let host_sub3 = host_submount(&f.t.join("shared_src/sub3"));
            assert!(
                f.t.join("slave_target/sub3/host_only").exists(),
                "a slave clone still receives host submounts"
            );
            assert!(
                !f.t.join("priv_target/sub3/host_only").exists(),
                "a private clone must not receive later host submounts"
            );

            shared.unmount().unwrap();
            slave.unmount().unwrap();
            priv_attached.unmount().unwrap();
            for m in [host_sub3, host_sub2, host_sub] {
                m.unmount().unwrap();
            }
            f.teardown(attached);
        },
    );
}
