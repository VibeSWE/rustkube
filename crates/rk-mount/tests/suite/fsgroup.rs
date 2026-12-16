//! Exit criterion 3: `fsGroup` applied via an fd-only
//! `fchownat(AT_SYMLINK_NOFOLLOW)` walker honoring `fsGroupChangePolicy`,
//! never following symlinks and never forking `chown -R`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use crate::common::{self, TempDir, privileged};
use rk_mount::rustix::fs::{self, FileType, Mode};
use rk_mount::{
    Error, FsGroupChangePolicy, FsGroupOptions, apply_fs_group, remove_dir_contents, remove_tree_at,
};

const GID: u32 = 4242;

fn lmeta(p: &Path) -> std::fs::Metadata {
    std::fs::symlink_metadata(p).unwrap()
}

fn mode(p: &Path) -> u32 {
    lmeta(p).permissions().mode() & 0o7777
}

/// ```text
/// outside/secret (0600, gid 0)     outside/dir/deep (0600)
/// vol/ (0755)
///   a.txt (0600)  sub/ (0700)  sub/b.txt (0644)  sub/deeper/c (0400)
///   fifo (0600)   link_out -> outside/secret   dirlink_out -> outside/dir
///   dangling -> /nonexistent   inlink -> a.txt
/// ```
fn fixture() -> TempDir {
    let t = TempDir::new("fsgroup");
    std::fs::create_dir_all(t.join("outside/dir")).unwrap();
    std::fs::write(t.join("outside/secret"), b"s").unwrap();
    std::fs::write(t.join("outside/dir/deep"), b"d").unwrap();
    std::fs::set_permissions(
        t.join("outside/secret"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(
        t.join("outside/dir/deep"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::create_dir_all(t.join("vol/sub/deeper")).unwrap();
    std::fs::set_permissions(t.join("vol"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(t.join("vol/a.txt"), b"a").unwrap();
    std::fs::set_permissions(t.join("vol/a.txt"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(t.join("vol/sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(t.join("vol/sub/b.txt"), b"b").unwrap();
    std::fs::set_permissions(
        t.join("vol/sub/b.txt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::write(t.join("vol/sub/deeper/c"), b"c").unwrap();
    std::fs::set_permissions(
        t.join("vol/sub/deeper/c"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    // A FIFO: an open()-based walker would block forever here.
    let vol = t.open("vol");
    fs::mknodat(&vol, "fifo", FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    symlink(t.join("outside/secret"), t.join("vol/link_out")).unwrap();
    symlink(t.join("outside/dir"), t.join("vol/dirlink_out")).unwrap();
    symlink("/nonexistent", t.join("vol/dangling")).unwrap();
    symlink("a.txt", t.join("vol/inlink")).unwrap();
    t
}

fn assert_outside_untouched(t: &TempDir) {
    for (p, m) in [("outside/secret", 0o600), ("outside/dir/deep", 0o600)] {
        let meta = lmeta(&t.join(p));
        assert_eq!(meta.gid(), 0, "{p}: symlink was followed (gid changed)");
        assert_eq!(
            meta.mode() & 0o7777,
            m,
            "{p}: symlink was followed (mode changed)"
        );
    }
}

#[test]
fn always_policy_changes_every_inode_without_following_symlinks() {
    if !privileged("always_policy_changes_every_inode_without_following_symlinks") {
        return;
    }
    let t = fixture();
    let report = apply_fs_group(t.open("vol"), &FsGroupOptions::new(GID)).unwrap();
    assert!(!report.skipped);
    // vol, a.txt, sub, sub/b.txt, sub/deeper, sub/deeper/c, fifo, 4 symlinks = 11
    assert_eq!(report.visited, 11, "{report:?}");
    assert_eq!(report.chowned, 11, "{report:?}");
    for p in ["vol", "vol/sub", "vol/sub/deeper"] {
        let m = mode(&t.join(p));
        assert_eq!(lmeta(&t.join(p)).gid(), GID, "{p}");
        assert_eq!(m & 0o2000, 0o2000, "{p}: setgid on dirs");
        assert_eq!(m & 0o770, 0o770, "{p}: ug+rwx on dirs ({m:o})");
    }
    assert_eq!(mode(&t.join("vol/a.txt")), 0o660);
    assert_eq!(mode(&t.join("vol/sub/b.txt")), 0o664);
    assert_eq!(mode(&t.join("vol/sub/deeper/c")), 0o660);
    assert_eq!(mode(&t.join("vol/fifo")), 0o660);
    for p in ["vol/a.txt", "vol/sub/b.txt", "vol/sub/deeper/c", "vol/fifo"] {
        assert_eq!(lmeta(&t.join(p)).gid(), GID, "{p}");
    }
    // Symlinks themselves are lchown'ed (AT_SYMLINK_NOFOLLOW) ...
    for p in [
        "vol/link_out",
        "vol/dirlink_out",
        "vol/dangling",
        "vol/inlink",
    ] {
        let meta = lmeta(&t.join(p));
        assert!(meta.file_type().is_symlink(), "{p}");
        assert_eq!(meta.gid(), GID, "{p}: symlink itself must be lchown'ed");
    }
    // ... but never followed.
    assert_outside_untouched(&t);
}

#[test]
fn on_root_mismatch_skips_when_root_matches_and_walks_otherwise() {
    if !privileged("on_root_mismatch_skips_when_root_matches_and_walks_otherwise") {
        return;
    }
    let t = fixture();
    let opts = FsGroupOptions::new(GID).with_policy(FsGroupChangePolicy::OnRootMismatch);
    // Root mismatches -> full walk.
    let first = apply_fs_group(t.open("vol"), &opts).unwrap();
    assert!(!first.skipped);
    assert_eq!(lmeta(&t.join("vol/sub/deeper/c")).gid(), GID);
    // New file with the wrong group; root still matches -> skipped.
    std::fs::write(t.join("vol/late"), b"late").unwrap();
    std::fs::set_permissions(t.join("vol/late"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::lchown(t.join("vol/late"), None, Some(0)).unwrap();
    let second = apply_fs_group(t.open("vol"), &opts).unwrap();
    assert!(second.skipped, "{second:?}");
    assert_eq!(second.visited, 0);
    assert_eq!(
        lmeta(&t.join("vol/late")).gid(),
        0,
        "OnRootMismatch must not walk"
    );
    // Always walks regardless, and only touches what needs touching.
    let third = apply_fs_group(t.open("vol"), &FsGroupOptions::new(GID)).unwrap();
    assert!(!third.skipped);
    assert_eq!((third.chowned, third.chmodded), (1, 1), "{third:?}");
    assert_eq!(lmeta(&t.join("vol/late")).gid(), GID);
    // Root losing its setgid bit is a mismatch again.
    std::fs::set_permissions(t.join("vol"), std::fs::Permissions::from_mode(0o775)).unwrap();
    let fourth = apply_fs_group(t.open("vol"), &opts).unwrap();
    assert!(!fourth.skipped);
    assert_eq!(mode(&t.join("vol")) & 0o2000, 0o2000);
    assert_outside_untouched(&t);
}

#[test]
fn read_only_volume_gets_group_read_only_mask() {
    if !privileged("read_only_volume_gets_group_read_only_mask") {
        return;
    }
    let t = fixture();
    let opts = FsGroupOptions {
        read_only: true,
        ..FsGroupOptions::new(GID)
    };
    apply_fs_group(t.open("vol"), &opts).unwrap();
    assert_eq!(mode(&t.join("vol/a.txt")), 0o640);
    assert_eq!(mode(&t.join("vol/sub/deeper/c")), 0o440);
    assert_eq!(mode(&t.join("vol/sub")) & 0o2550, 0o2550);
    assert_outside_untouched(&t);
}

#[test]
fn depth_limit_fails_closed() {
    if !privileged("depth_limit_fails_closed") {
        return;
    }
    let t = TempDir::new("fsgroup-deep");
    std::fs::create_dir_all(t.join("vol/1/2/3/4/5")).unwrap();
    let opts = FsGroupOptions {
        max_depth: 3,
        ..FsGroupOptions::new(GID)
    };
    assert!(matches!(
        apply_fs_group(t.open("vol"), &opts),
        Err(Error::TooDeep { limit: 3 })
    ));
    apply_fs_group(t.open("vol"), &FsGroupOptions::new(GID)).unwrap();
    assert_eq!(lmeta(&t.join("vol/1/2/3/4/5")).gid(), GID);
}

#[test]
fn non_directory_root_is_rejected() {
    let t = TempDir::new("fsgroup-file");
    std::fs::write(t.join("f"), b"").unwrap();
    let fd = common::open_path(&t.join("f"));
    assert!(matches!(
        apply_fs_group(&fd, &FsGroupOptions::new(GID)),
        Err(Error::WrongType { .. })
    ));
}

/// The walker is pure syscalls: no `std::process::Command`, no `chown -R`.
#[test]
fn walker_never_forks() {
    let src = include_str!("../../src/fsgroup.rs");
    for banned in ["Command", "process::", "\"chown\"", "fork", "exec"] {
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        assert!(
            !code.contains(banned),
            "fsgroup walker must not use {banned}"
        );
    }
}

#[test]
fn remove_tree_never_follows_symlinks() {
    let t = fixture();
    let parent = t.open("");
    remove_tree_at(&parent, "vol").unwrap();
    assert!(!t.join("vol").exists());
    assert!(t.join("outside/secret").exists());
    assert!(t.join("outside/dir/deep").exists());
    // Missing is success; multi-component names are refused.
    remove_tree_at(&parent, "vol").unwrap();
    assert!(remove_tree_at(&parent, "outside/dir").is_err());
}

/// `remove_dir_contents` empties exactly the pinned inode: after the
/// directory's name is swapped for another directory, the pinned (moved)
/// inode is emptied, the swapped-in directory and everything symlinks point
/// at stay untouched, and the pinned directory itself is kept.
#[test]
fn remove_dir_contents_is_anchored_to_the_pinned_inode() {
    let t = fixture();
    let pinned = t.open("vol");
    let vol_ino = lmeta(&t.join("vol")).ino();
    // Swap: the pinned directory moves away, a victim takes its name.
    std::fs::rename(t.join("vol"), t.join("moved")).unwrap();
    std::fs::create_dir(t.join("vol")).unwrap();
    std::fs::write(t.join("vol/victim"), b"keep").unwrap();
    remove_dir_contents(&pinned).unwrap();
    assert_eq!(lmeta(&t.join("moved")).ino(), vol_ino);
    assert_eq!(std::fs::read_dir(t.join("moved")).unwrap().count(), 0);
    assert_eq!(std::fs::read(t.join("vol/victim")).unwrap(), b"keep");
    assert!(t.join("outside/secret").exists());
    assert!(t.join("outside/dir/deep").exists());
    // Idempotent on an empty directory.
    remove_dir_contents(&pinned).unwrap();
}

/// HIGH: the root is changed only after every descendant succeeded, so a
/// depth-limited (or interrupted) walk leaves the root mismatching and an
/// `OnRootMismatch` retry walks again instead of skipping.
#[test]
fn on_root_mismatch_retry_after_depth_failure_still_fixes_leaf() {
    if !privileged("on_root_mismatch_retry_after_depth_failure_still_fixes_leaf") {
        return;
    }
    let t = TempDir::new("fsgroup-retry");
    std::fs::create_dir_all(t.join("vol/1/2/3/4/5")).unwrap();
    std::fs::write(t.join("vol/1/2/3/4/5/leaf"), b"x").unwrap();
    let opts = FsGroupOptions {
        max_depth: 3,
        ..FsGroupOptions::new(GID).with_policy(FsGroupChangePolicy::OnRootMismatch)
    };
    assert!(matches!(
        apply_fs_group(t.open("vol"), &opts),
        Err(Error::TooDeep { limit: 3 })
    ));
    assert_eq!(
        lmeta(&t.join("vol")).gid(),
        0,
        "root must not be marked done after a failed walk"
    );
    assert_eq!(mode(&t.join("vol")) & 0o2000, 0, "no setgid on failed root");
    assert_eq!(lmeta(&t.join("vol/1/2/3/4/5/leaf")).gid(), 0);
    // Retry (same policy, sane depth): must not skip.
    let retry = apply_fs_group(
        t.open("vol"),
        &FsGroupOptions::new(GID).with_policy(FsGroupChangePolicy::OnRootMismatch),
    )
    .unwrap();
    assert!(!retry.skipped, "{retry:?}");
    assert_eq!(lmeta(&t.join("vol/1/2/3/4/5/leaf")).gid(), GID);
    assert_eq!(lmeta(&t.join("vol")).gid(), GID);
    assert_eq!(mode(&t.join("vol")) & 0o2000, 0o2000);
}

/// The kernel clears `S_ISUID`/`S_ISGID` on a group change; the walker must
/// re-stat and never restore them with its `chmod`.
#[test]
fn chown_never_restores_kernel_cleared_setid_bits() {
    if !privileged("chown_never_restores_kernel_cleared_setid_bits") {
        return;
    }
    let t = TempDir::new("fsgroup-setid");
    std::fs::create_dir(t.join("vol")).unwrap();
    std::fs::write(t.join("vol/suid"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(t.join("vol/suid"), std::fs::Permissions::from_mode(0o6755)).unwrap();
    assert_eq!(mode(&t.join("vol/suid")), 0o6755);
    apply_fs_group(t.open("vol"), &FsGroupOptions::new(GID)).unwrap();
    let m = mode(&t.join("vol/suid"));
    assert_eq!(lmeta(&t.join("vol/suid")).gid(), GID);
    assert_eq!(m & 0o6000, 0, "set-ID bits restored by chmod: {m:o}");
    assert_eq!(m, 0o775, "{m:o}");
}

/// HIGH: a nested mount (same-filesystem bind mount *and* a foreign tmpfs)
/// inside the volume is never chowned/chmodded or descended into.
#[test]
fn nested_mounts_are_never_modified_by_the_walker() {
    if !privileged("nested_mounts_are_never_modified_by_the_walker") {
        return;
    }
    let t = fixture();
    std::fs::create_dir(t.join("vol/bindmnt")).unwrap();
    std::fs::create_dir(t.join("vol/tmpmnt")).unwrap();
    let bind = rk_mount::clone_tree(t.open("outside/dir"), false)
        .unwrap()
        .attach(t.open("vol/bindmnt"), &rk_mount::MountAttrs::hardened())
        .unwrap();
    let tmp = rk_mount::mount_tmpfs(
        t.open("vol/tmpmnt"),
        &rk_mount::TmpfsOptions {
            size_bytes: Some(64 << 10),
            mode: 0o700,
            noswap: rk_mount::NoSwap::Disabled,
            ..rk_mount::TmpfsOptions::default()
        },
    )
    .unwrap();
    std::fs::write(t.join("vol/tmpmnt/f"), b"x").unwrap();
    std::fs::set_permissions(
        t.join("vol/tmpmnt/f"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(t.join("vol/bindmnt/deep").exists());

    let report = apply_fs_group(t.open("vol"), &FsGroupOptions::new(GID)).unwrap();
    assert_eq!(report.skipped_mounts, 2, "{report:?}");
    assert_outside_untouched(&t);
    assert_eq!(lmeta(&t.join("vol/tmpmnt/f")).gid(), 0);
    assert_eq!(mode(&t.join("vol/tmpmnt/f")), 0o600);
    assert_eq!(mode(&t.join("vol/tmpmnt")), 0o700);
    assert_eq!(lmeta(&t.join("vol/sub/deeper/c")).gid(), GID);

    // Teardown must refuse to descend into the nested mounts too.
    let err = remove_tree_at(t.open(""), "vol").unwrap_err();
    assert_eq!(err.errno(), Some(rk_mount::Errno::BUSY), "{err}");
    assert!(t.join("outside/dir/deep").exists(), "bind source emptied");
    assert!(t.join("vol/tmpmnt/f").exists(), "nested tmpfs emptied");
    bind.unmount().unwrap();
    tmp.mount.unmount().unwrap();
    remove_tree_at(t.open(""), "vol").unwrap();
    assert!(!t.join("vol").exists());
    assert!(t.join("outside/dir/deep").exists());
}

/// HIGH: `remove_tree_at` never empties a same-filesystem bind mount nested
/// in the tree (st_dev alone cannot see it; `RESOLVE_NO_XDEV` does).
#[test]
fn remove_tree_never_empties_nested_bind_mount() {
    if !privileged("remove_tree_never_empties_nested_bind_mount") {
        return;
    }
    let t = TempDir::new("rmtree-bind");
    std::fs::create_dir_all(t.join("precious/sub")).unwrap();
    std::fs::write(t.join("precious/sub/data"), b"keep").unwrap();
    std::fs::create_dir_all(t.join("vol/a/mnt")).unwrap();
    std::fs::write(t.join("vol/a/file"), b"x").unwrap();
    let m = rk_mount::clone_tree(t.open("precious"), false)
        .unwrap()
        .attach(t.open("vol/a/mnt"), &rk_mount::MountAttrs::hardened())
        .unwrap();
    assert_eq!(
        common::ino(&t.join("vol/a/mnt")),
        common::ino(&t.join("precious"))
    );
    let err = remove_tree_at(t.open(""), "vol").unwrap_err();
    assert_eq!(err.errno(), Some(rk_mount::Errno::BUSY), "{err}");
    assert_eq!(std::fs::read(t.join("precious/sub/data")).unwrap(), b"keep");
    assert_eq!(
        std::fs::read(t.join("vol/a/mnt/sub/data")).unwrap(),
        b"keep"
    );
    // A volume root that is itself a mountpoint is refused as well.
    let err = remove_tree_at(t.open("vol/a"), "mnt").unwrap_err();
    assert_eq!(err.errno(), Some(rk_mount::Errno::BUSY), "{err}");
    assert!(t.join("precious/sub/data").exists());
    m.unmount().unwrap();
    remove_tree_at(t.open(""), "vol").unwrap();
    assert!(!t.join("vol").exists());
    assert_eq!(std::fs::read(t.join("precious/sub/data")).unwrap(), b"keep");
}

/// Detaches an ad-hoc test mount (overlayfs has no `rk_mount` wrapper).
struct DetachOnDrop(std::path::PathBuf);

impl Drop for DetachOnDrop {
    #[allow(clippy::print_stderr)]
    fn drop(&mut self) {
        // Best-effort teardown; a failed detach only leaks a test mount.
        let flags = rk_mount::rustix::mount::UnmountFlags::DETACH;
        if let Err(errno) = rk_mount::rustix::mount::unmount(&self.0, flags) {
            eprintln!("detach {}: {errno}", self.0.display());
        }
    }
}

/// Regression (Colab `ci-tier1` red: `visited: 3, skipped_mounts: 8`): on a
/// non-`samefs` overlayfs (`xino=off`) every non-directory reports its
/// layer's `st_dev`, not the overlay's, although it lives on the overlay
/// mount. The walker keys mounts by mount ID, so overlay files are walked
/// and chowned — while a same-filesystem bind mount *of the same overlay*
/// (equal `st_dev` on directories, distinct mount ID) is still skipped and
/// never chowned or descended into.
fn overlayfs_prereqs_required(req_privileged: bool, req_overlayfs: bool) -> bool {
    req_privileged || req_overlayfs
}

#[test]
fn overlayfs_prereq_flags_require_both_root_and_mount() {
    assert!(!overlayfs_prereqs_required(false, false));
    assert!(overlayfs_prereqs_required(true, false));
    assert!(overlayfs_prereqs_required(false, true));
    assert!(overlayfs_prereqs_required(true, true));
}

#[test]
#[allow(clippy::print_stderr, clippy::cognitive_complexity)]
fn overlayfs_walk_keys_mounts_by_mount_id_not_st_dev() {
    let require_both = overlayfs_prereqs_required(
        std::env::var_os("RK_REQUIRE_PRIVILEGED").is_some(),
        std::env::var_os("RK_REQUIRE_OVERLAYFS").is_some(),
    );
    if !privileged("overlayfs_walk_keys_mounts_by_mount_id_not_st_dev") {
        assert!(
            !require_both,
            "overlayfs_walk_keys_mounts_by_mount_id_not_st_dev: RK_REQUIRE_PRIVILEGED or RK_REQUIRE_OVERLAYFS is set but not running as root"
        );
        return;
    }
    let t = TempDir::new("fsgroup-ovl");
    for d in ["lower", "upper", "ovl"] {
        std::fs::create_dir(t.join(d)).unwrap();
    }
    // Lower and upper on two distinct tmpfs: overlay is not `samefs`.
    let layer = rk_mount::TmpfsOptions {
        size_bytes: Some(1 << 20),
        mode: 0o755,
        noswap: rk_mount::NoSwap::Disabled,
        ..rk_mount::TmpfsOptions::default()
    };
    let lower = rk_mount::mount_tmpfs(t.open("lower"), &layer).unwrap();
    let _lower_guard = DetachOnDrop(t.join("lower"));
    let upper = rk_mount::mount_tmpfs(t.open("upper"), &layer).unwrap();
    let _upper_guard = DetachOnDrop(t.join("upper"));
    std::fs::create_dir_all(t.join("lower/vol")).unwrap();
    std::fs::write(t.join("lower/vol/seed.txt"), b"lower").unwrap();
    std::fs::set_permissions(
        t.join("lower/vol/seed.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::create_dir(t.join("upper/data")).unwrap();
    std::fs::create_dir(t.join("upper/work")).unwrap();
    let data = format!(
        "lowerdir={},upperdir={},workdir={},xino=off",
        t.join("lower").display(),
        t.join("upper/data").display(),
        t.join("upper/work").display()
    );
    let data = std::ffi::CString::new(data).expect("overlayfs mount options");
    if let Err(errno) = rk_mount::rustix::mount::mount(
        "overlay",
        t.join("ovl"),
        "overlay",
        rk_mount::rustix::mount::MountFlags::empty(),
        Some(data.as_c_str()),
    ) {
        assert!(
            !require_both,
            "RK_REQUIRE_PRIVILEGED or RK_REQUIRE_OVERLAYFS is set but overlayfs mount failed: {errno}"
        );
        eprintln!("SKIP overlayfs regression: overlay mount failed: {errno}");
        return;
    }
    let ovl_guard = DetachOnDrop(t.join("ovl"));

    // Populate through the overlay (upper-layer files) next to the lower one.
    std::fs::create_dir_all(t.join("ovl/vol/sub")).unwrap();
    std::fs::create_dir_all(t.join("ovl/outside")).unwrap();
    std::fs::create_dir(t.join("ovl/vol/bindmnt")).unwrap();
    for (p, m) in [
        ("ovl/vol/a.txt", 0o600),
        ("ovl/vol/sub/b.txt", 0o644),
        ("ovl/outside/secret", 0o600),
    ] {
        std::fs::write(t.join(p), p.as_bytes()).unwrap();
        std::fs::set_permissions(t.join(p), std::fs::Permissions::from_mode(m)).unwrap();
    }
    // Preconditions: this really is the overlayfs `st_dev` split, and the
    // bind source shares the volume's `st_dev` (`st_dev` cannot see it).
    let vol_dev = lmeta(&t.join("ovl/vol")).dev();
    for p in ["ovl/vol/a.txt", "ovl/vol/sub/b.txt", "ovl/vol/seed.txt"] {
        assert_ne!(
            lmeta(&t.join(p)).dev(),
            vol_dev,
            "{p}: no overlay st_dev split"
        );
    }
    assert_eq!(lmeta(&t.join("ovl/outside")).dev(), vol_dev);
    let bind = rk_mount::clone_tree(t.open("ovl/outside"), false)
        .unwrap()
        .attach(t.open("ovl/vol/bindmnt"), &rk_mount::MountAttrs::hardened())
        .unwrap();
    assert_eq!(lmeta(&t.join("ovl/vol/bindmnt")).dev(), vol_dev);

    let report = apply_fs_group(t.open("ovl/vol"), &FsGroupOptions::new(GID)).unwrap();
    // vol, a.txt, sub, sub/b.txt, seed.txt (lower) = 5; bindmnt skipped.
    assert_eq!(report.skipped_mounts, 1, "{report:?}");
    assert_eq!(report.visited, 5, "{report:?}");
    assert_eq!(report.chowned, 5, "{report:?}");
    for (p, m) in [
        ("ovl/vol/a.txt", 0o660),
        ("ovl/vol/sub/b.txt", 0o664),
        ("ovl/vol/seed.txt", 0o660),
    ] {
        assert_eq!(lmeta(&t.join(p)).gid(), GID, "{p}");
        assert_eq!(mode(&t.join(p)), m, "{p}");
    }
    for p in ["ovl/vol", "ovl/vol/sub"] {
        assert_eq!(lmeta(&t.join(p)).gid(), GID, "{p}");
        assert_eq!(mode(&t.join(p)) & 0o2000, 0o2000, "{p}: setgid on dirs");
    }
    // The same-overlay bind mount was neither chowned nor descended into.
    for p in [
        "ovl/outside",
        "ovl/outside/secret",
        "ovl/vol/bindmnt/secret",
    ] {
        assert_eq!(lmeta(&t.join(p)).gid(), 0, "{p}: bind mount was walked");
    }
    assert_eq!(mode(&t.join("ovl/outside/secret")), 0o600);
    // The lower layer itself is never modified (copy-up only).
    assert_eq!(lmeta(&t.join("lower/vol/seed.txt")).gid(), 0);
    assert_eq!(mode(&t.join("lower/vol/seed.txt")), 0o600);

    // Teardown on overlayfs also keys by mount ID: it walks overlay files
    // but refuses the nested same-overlay bind mount.
    let err = remove_tree_at(t.open("ovl"), "vol").unwrap_err();
    assert_eq!(err.errno(), Some(rk_mount::Errno::BUSY), "{err}");
    assert!(t.join("ovl/outside/secret").exists(), "bind source emptied");
    bind.unmount().unwrap();
    remove_tree_at(t.open("ovl"), "vol").unwrap();
    assert!(!t.join("ovl/vol").exists());
    assert!(t.join("ovl/outside/secret").exists());
    remove_dir_contents(t.open("ovl/outside")).unwrap();
    assert!(!t.join("ovl/outside/secret").exists());
    drop(ovl_guard);
    drop((lower, upper));
}
