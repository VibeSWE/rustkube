//! Real `open_tree`/`move_mount`/`fsmount` publication on Linux (run as root
//! inside a private mount namespace: `unshare -m --propagation private`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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

    /// The clone attached on `base/target` is private, the copy propagated to
    /// `peer/target` never was a peer of `shared_src`, and no host submount is
    /// visible through either.
    fn assert_private_at_move_time(&self) {
        let line = mountinfo_line(&self.t.join("base/target")).unwrap();
        assert!(
            !line.contains(" shared:") && !line.contains(" master:"),
            "attached RPrivate clone kept a peer group: {line}"
        );
        let copy = mountinfo_line(&self.t.join("peer/target"))
            .expect("move_mount below a shared mount propagates to its peer");
        assert_ne!(
            peer_group(&copy),
            Some(self.src_group.as_str()),
            "clone was still a peer of the shared source at move_mount time: {copy}"
        );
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
        // Unmounting below the shared `base` propagates to `peer` (then
        // `EINVAL`: not a mount point); a leftover copy would keep the temp
        // dir busy.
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

/// R10 P1: an `open_tree(OPEN_TREE_CLONE)` clone of a shared mount is born a
/// member of the source's peer group. A propagation change applied to the
/// **detached** tree fd ([`rk_mount::DetachedTree::set_propagation`], through
/// `/proc/self/fd/N`) succeeds and is in effect before `move_mount`:
/// `MS_PRIVATE | MS_REC` severs the peer group, `MS_SLAVE | MS_REC` downgrades
/// the clone to a receiver.
#[test]
fn detached_clone_propagation_is_changed_before_move_mount() {
    if !privileged("detached_clone_propagation_is_changed_before_move_mount") {
        return;
    }
    let f = SharedFixture::new("bind-shared-detached");
    for d in ["early_private", "early_slave", "slave_attach"] {
        std::fs::create_dir(f.t.join(d)).unwrap();
    }
    let rshared = MountAttrs::hardened().with_propagation(Propagation::RShared);
    let master_of_src = format!("master:{}", f.src_group.trim_start_matches("shared:"));

    // Every clone is taken, and stays detached, before a host submount shows
    // up beneath the source; `control` keeps its inherited propagation.
    let control = clone_tree(f.shared_src.root(), false).unwrap();
    let private = clone_tree(f.shared_src.root(), false).unwrap();
    private.set_propagation(Propagation::RPrivate).unwrap();
    let early_private = clone_tree(f.shared_src.root(), false).unwrap();
    early_private
        .set_propagation(Propagation::RPrivate)
        .unwrap();
    let early_slave = clone_tree(f.shared_src.root(), false).unwrap();
    early_slave.set_propagation(Propagation::RSlave).unwrap();
    let host_sub = host_submount(&f.t.join("shared_src/sub"));

    let attached = private
        .attach(f.t.open("base/target"), &MountAttrs::hardened())
        .unwrap();
    assert!(
        f.t.join("base/target/sub").is_dir(),
        "the clone shows the source's own directory"
    );
    let host_sub2 = host_submount(&f.t.join("shared_src/sub2"));
    f.assert_private_at_move_time();

    // The DETACHED change observed on its own (R11): `attach` re-applies the
    // requested mode before and after `move_mount`, so attaching with the
    // same mode cannot tell whether the earlier call did anything. Attached
    // `RShared` instead, a clone still in the source's peer group would just
    // stay in it; one privatized while detached can only get a NEW group and
    // has no master.
    let early_private = early_private
        .attach(f.t.open("early_private"), &rshared)
        .unwrap();
    let line = mountinfo_line(&f.t.join("early_private")).unwrap();
    assert_ne!(
        peer_group(&line).expect("an RShared attach is shared"),
        f.src_group,
        "the detached MS_PRIVATE did not sever the source's peer group: {line}"
    );
    assert!(
        !line.contains(" master:"),
        "a privatized clone has no master: {line}"
    );
    for leaked in [
        "early_private/sub/host_only",
        "early_private/sub2/host_only",
    ] {
        assert!(
            !f.t.join(leaked).exists(),
            "host submount propagated to {leaked}"
        );
    }
    early_private.unmount().unwrap();

    // R11 (Astra R10 P2): the launcher privatizes a clone two syscalls after
    // `open_tree`. That gap is unobservable only while the kernel does NOT
    // deliver mount events into a still-detached clone that is a peer of the
    // source: asserted here, so a kernel that does deliver them fails loudly.
    let control = control
        .attach(f.t.open("target"), &MountAttrs::hardened())
        .unwrap();
    assert!(
        !f.t.join("target/sub/host_only").exists(),
        "this kernel propagates host mounts into a detached clone that is still a peer of the \
         shared source: the open_tree -> MS_PRIVATE gap is observable"
    );
    control.unmount().unwrap();

    // `MS_SLAVE | MS_REC` applied while detached, again attached `RShared`:
    // the clone gets a new group of its own but KEEPS the source's group as
    // its master. Without the detached change it would be a plain peer of the
    // source (`shared:<source group>`, no master).
    let early_slave = early_slave
        .attach(f.t.open("early_slave"), &rshared)
        .unwrap();
    let line = mountinfo_line(&f.t.join("early_slave")).unwrap();
    assert!(
        line.split(' ').any(|field| field == master_of_src),
        "the detached MS_SLAVE did not make the source's group the master: {line}"
    );
    assert_ne!(
        peer_group(&line).expect("an RShared attach is shared"),
        f.src_group,
        "the detached MS_SLAVE left the clone a peer of the source: {line}"
    );

    // `RSlave` (Kubernetes `HostToContainer`) requested from `attach` alone
    // keeps the clone receiving from the source (`master:`) without being a
    // peer of it.
    let slave = clone_tree(f.shared_src.root(), false)
        .unwrap()
        .attach(
            f.t.open("slave_attach"),
            &MountAttrs::hardened().with_propagation(Propagation::RSlave),
        )
        .unwrap();
    let line = mountinfo_line(&f.t.join("slave_attach")).unwrap();
    assert!(
        line.split(' ').any(|field| field == master_of_src) && !line.contains(" shared:"),
        "RSlave clone must be a slave, not a peer: {line}"
    );
    let host_sub3 = host_submount(&f.t.join("shared_src/sub3"));
    for received in ["early_slave/sub3/host_only", "slave_attach/sub3/host_only"] {
        assert!(
            f.t.join(received).exists(),
            "a slave clone still receives host submounts: {received}"
        );
    }

    slave.unmount().unwrap();
    early_slave.unmount().unwrap();
    for m in [host_sub3, host_sub2, host_sub] {
        m.unmount().unwrap();
    }
    f.teardown(attached);
}

/// R10 P1: [`rk_mount::DetachedTree::attach`] itself makes a clone of a shared
/// mount private **before** `move_mount` (no explicit
/// [`rk_mount::DetachedTree::set_propagation`] call). Privatizing only after
/// `move_mount` leaves a window in which the attached clone is a peer of the
/// host source; here that shows as the propagated copy on `peer/target`
/// joining the source's peer group and receiving later host submounts.
#[test]
fn attach_makes_shared_clone_private_before_move_mount() {
    if !privileged("attach_makes_shared_clone_private_before_move_mount") {
        return;
    }
    let f = SharedFixture::new("bind-shared-attach");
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
}
