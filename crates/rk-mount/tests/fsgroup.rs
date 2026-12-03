//! Exit criterion 3: `fsGroup` applied via an fd-only
//! `fchownat(AT_SYMLINK_NOFOLLOW)` walker honoring `fsGroupChangePolicy`,
//! never following symlinks and never forking `chown -R`.

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use common::{TempDir, privileged};
use rk_mount::rustix::fs::{self, FileType, Mode};
use rk_mount::{Error, FsGroupChangePolicy, FsGroupOptions, apply_fs_group, remove_tree_at};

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
    let src = include_str!("../src/fsgroup.rs");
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
