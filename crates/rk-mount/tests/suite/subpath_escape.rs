//! Exit criterion 1: `RESOLVE_BENEATH` `subPath` escapes fail closed with
//! `EXDEV` — absolute symlinks, `..` traversal, chained symlinks and TOCTOU
//! rename races — and real procfs magic links fail closed (`ELOOP`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::common::{self, TempDir, fd_ino, ino};
use rk_mount::rustix::fs::{self, Mode, OFlags, RenameFlags};
use rk_mount::{
    Errno, Error, ensure_dir_beneath, open_beneath, open_beneath_no_xdev, resolve_internal_in_root,
    resolve_subpath_beneath, validate_relative_path,
};

/// Layout:
/// ```text
/// <tmp>/outside/secret            (must never be reachable)
/// <tmp>/vol/data/inside
/// <tmp>/vol/abs     -> <tmp>/outside        (absolute escape)
/// <tmp>/vol/rel     -> ../outside           (relative escape)
/// <tmp>/vol/chain1  -> chain2 -> data/../../outside   (chained escape)
/// <tmp>/vol/okchain -> okchain2 -> data      (chained, stays inside)
/// <tmp>/vol/root    -> /                      (absolute to host root)
/// <tmp>/vol/magic   -> /proc/self/root        (magic link)
/// ```
fn fixture() -> TempDir {
    let t = TempDir::new("escape");
    std::fs::create_dir_all(t.join("outside")).unwrap();
    std::fs::write(t.join("outside/secret"), b"host secret").unwrap();
    std::fs::create_dir_all(t.join("vol/data")).unwrap();
    std::fs::write(t.join("vol/data/inside"), b"inside").unwrap();
    symlink(t.join("outside"), t.join("vol/abs")).unwrap();
    symlink("../outside", t.join("vol/rel")).unwrap();
    symlink("chain2", t.join("vol/chain1")).unwrap();
    symlink("data/../../outside", t.join("vol/chain2")).unwrap();
    symlink("okchain2", t.join("vol/okchain")).unwrap();
    symlink("data", t.join("vol/okchain2")).unwrap();
    symlink("/", t.join("vol/root")).unwrap();
    symlink("/proc/self/root", t.join("vol/magic")).unwrap();
    t
}

fn assert_escape(result: rk_mount::Result<rk_mount::Resolved>, what: &str) {
    match result {
        Err(e @ Error::Escape { .. }) => {
            assert_eq!(e.errno(), Some(Errno::XDEV), "{what}");
        }
        Err(other) => panic!("{what}: expected EXDEV escape, got {other}"),
        Ok(r) => panic!("{what}: escape resolved to {:?}", r.stat()),
    }
}

#[test]
fn absolute_symlink_escape_fails_closed() {
    let t = fixture();
    let vol = t.open("vol");
    assert_escape(resolve_subpath_beneath(&vol, "abs"), "abs");
    assert_escape(resolve_subpath_beneath(&vol, "abs/secret"), "abs/secret");
    assert_escape(resolve_subpath_beneath(&vol, "root"), "root -> /");
    assert_escape(
        resolve_subpath_beneath(&vol, "root/etc/passwd"),
        "root/etc/passwd",
    );
}

#[test]
fn relative_dotdot_symlink_escape_fails_closed() {
    let t = fixture();
    let vol = t.open("vol");
    assert_escape(resolve_subpath_beneath(&vol, "rel"), "rel");
    assert_escape(resolve_subpath_beneath(&vol, "rel/secret"), "rel/secret");
}

#[test]
fn chained_symlink_escape_fails_closed_but_inside_chain_resolves() {
    let t = fixture();
    let vol = t.open("vol");
    assert_escape(resolve_subpath_beneath(&vol, "chain1"), "chain1");
    assert_escape(
        resolve_subpath_beneath(&vol, "chain1/secret"),
        "chain1/secret",
    );
    let ok = resolve_subpath_beneath(&vol, "okchain/inside").expect("in-volume chain");
    assert_eq!(fd_ino(&ok.into_fd()), ino(&t.join("vol/data/inside")));
}

/// `vol/magic -> /proc/self/root` is an *absolute* symlink: it is refused
/// with `EXDEV` before the magic link is ever reached.
#[test]
fn absolute_symlink_to_magic_link_fails_closed() {
    let t = fixture();
    let vol = t.open("vol");
    assert_escape(resolve_subpath_beneath(&vol, "magic"), "magic");
    assert_escape(resolve_subpath_beneath(&vol, "magic/etc"), "magic/etc");
}

/// Every magic-link refusal must be `RESOLVE_NO_MAGICLINKS`' `ELOOP`
/// specifically (checked by the kernel before any scoped-lookup `EXDEV`),
/// so a regression that drops `NO_MAGICLINKS` cannot hide behind `EXDEV`.
fn assert_magic_refused(result: rk_mount::Result<rk_mount::Resolved>, what: &str) {
    match result {
        Err(e) => assert_eq!(
            e.errno(),
            Some(Errno::LOOP),
            "{what}: expected ELOOP (RESOLVE_NO_MAGICLINKS), got {e}"
        ),
        Ok(r) => panic!("{what}: magic link resolved to {:?}", r.stat()),
    }
}

/// A *real* procfs magic link (`/proc/<pid>/root`, `/proc/<pid>/cwd`,
/// `/proc/<pid>/fd/N`) reached by a walk that stays beneath the root must
/// fail closed (`RESOLVE_NO_MAGICLINKS` -> `ELOOP`).
#[test]
fn real_procfs_magic_link_fails_closed() {
    let t = fixture();
    let vol = t.open("vol");
    let proc_root = common::open_path(std::path::Path::new("/proc"));
    let raw = std::os::fd::AsRawFd::as_raw_fd(&vol);
    let pid = std::process::id();
    for link in [
        "self/root".to_owned(),
        "self/cwd".to_owned(),
        "thread-self/root".to_owned(),
        format!("self/fd/{raw}"),
        format!("{pid}/root/etc"),
        format!("self/fd/{raw}/data/inside"),
    ] {
        assert_magic_refused(resolve_subpath_beneath(&proc_root, &link), &link);
        assert_magic_refused(resolve_internal_in_root(&proc_root, &link), &link);
        match open_beneath(&proc_root, &link, OFlags::PATH) {
            Err(e) => assert_eq!(e.errno(), Some(Errno::LOOP), "{link}: {e}"),
            Ok(_) => panic!("{link}: kernel followed a magic link"),
        }
    }
    // Sanity: the same walk to a regular procfs file works, so the refusal
    // above is the magic link, not the root.
    assert!(resolve_subpath_beneath(&proc_root, "self/status").is_ok());
}

/// A procfs instance mounted *inside* the volume: the in-volume path to its
/// magic links still fails closed.
#[test]
fn procfs_mounted_inside_volume_magic_link_fails_closed() {
    if !common::privileged("procfs_mounted_inside_volume_magic_link_fails_closed") {
        return;
    }
    let t = fixture();
    std::fs::create_dir(t.join("vol/proc")).unwrap();
    let m = rk_mount::clone_tree(common::open_path(std::path::Path::new("/proc")), false)
        .unwrap()
        .attach(t.open("vol/proc"), &rk_mount::MountAttrs::hardened())
        .unwrap();
    let vol = t.open("vol");
    for link in [
        "proc/self/root",
        "proc/self/cwd",
        "proc/self/root/etc/passwd",
    ] {
        assert_magic_refused(resolve_subpath_beneath(&vol, link), link);
    }
    assert!(resolve_subpath_beneath(&vol, "proc/self/status").is_ok());
    m.unmount().unwrap();
}

#[test]
fn dotdot_traversal_fails_closed_lexically_and_in_kernel() {
    let t = fixture();
    let vol = t.open("vol");
    // Lexical gate (API-validation parity).
    for bad in [
        "..",
        "../outside",
        "data/../../outside/secret",
        "/etc/passwd",
    ] {
        assert!(
            matches!(
                resolve_subpath_beneath(&vol, bad),
                Err(Error::InvalidPath { .. })
            ),
            "{bad} must be rejected lexically"
        );
    }
    // Kernel gate alone (no lexical help): RESOLVE_BENEATH -> EXDEV.
    for bad in [
        "..",
        "../outside/secret",
        "data/../../outside/secret",
        "/etc/passwd",
    ] {
        match open_beneath(&vol, bad, OFlags::PATH) {
            Err(e) => assert_eq!(e.errno(), Some(Errno::XDEV), "{bad}: {e}"),
            Ok(_) => panic!("{bad}: kernel allowed escape"),
        }
    }
    // `..` that stays inside is fine at the kernel level.
    let fd = open_beneath(&vol, "data/../data/inside", OFlags::PATH).unwrap();
    assert_eq!(fd_ino(&fd), ino(&t.join("vol/data/inside")));
}

#[test]
fn empty_and_plain_subpaths_resolve() {
    let t = fixture();
    let vol = t.open("vol");
    let root = resolve_subpath_beneath(&vol, "").unwrap();
    assert!(root.is_dir());
    assert_eq!(fd_ino(&root.into_fd()), ino(&t.join("vol")));
    let f = resolve_subpath_beneath(&vol, "data/inside").unwrap();
    assert!(!f.is_dir());
    assert!(matches!(
        resolve_subpath_beneath(&vol, "missing"),
        Err(Error::Sys {
            errno: Errno::NOENT,
            ..
        })
    ));
}

#[test]
fn internal_walk_clamps_instead_of_escaping() {
    let t = fixture();
    // Give the volume its own `outside` so clamping is observable.
    std::fs::create_dir(t.join("vol/outside")).unwrap();
    std::fs::write(t.join("vol/outside/secret"), b"clamped").unwrap();
    let vol = t.open("vol");
    // `rel -> ../outside` is clamped to <vol>/outside, never <tmp>/outside.
    let r = resolve_internal_in_root(&vol, "rel/secret").unwrap();
    assert_eq!(fd_ino(&r.into_fd()), ino(&t.join("vol/outside/secret")));
    // `..` above the root clamps to the root.
    let r = resolve_internal_in_root(&vol, "../../../..").unwrap();
    assert_eq!(fd_ino(&r.into_fd()), ino(&t.join("vol")));
    // `root -> /` clamps to the volume root.
    let r = resolve_internal_in_root(&vol, "root/data/inside").unwrap();
    assert_eq!(fd_ino(&r.into_fd()), ino(&t.join("vol/data/inside")));
    // Magic links are refused outright.
    assert!(resolve_internal_in_root(&vol, "magic").is_err());
}

#[test]
fn ensure_dir_beneath_creates_and_refuses_escapes() {
    let t = fixture();
    let vol = t.open("vol");
    let d = ensure_dir_beneath(&vol, "a/b/c", Mode::from_raw_mode(0o750)).unwrap();
    assert!(d.is_dir());
    assert_eq!(fd_ino(&d.into_fd()), ino(&t.join("vol/a/b/c")));
    // Idempotent.
    ensure_dir_beneath(&vol, "a/b/c", Mode::from_raw_mode(0o750)).unwrap();
    // Creating through an escaping symlink fails closed and creates nothing outside.
    let err = ensure_dir_beneath(&vol, "rel/newdir", Mode::from_raw_mode(0o750)).unwrap_err();
    assert!(err.is_escape(), "{err}");
    assert!(!t.join("outside/newdir").exists());
    // Through a file: wrong type.
    assert!(matches!(
        ensure_dir_beneath(&vol, "data/inside/x", Mode::from_raw_mode(0o750)),
        Err(Error::WrongType { .. })
    ));
}

#[test]
fn ensure_dir_beneath_strict_creates_nested_and_refuses_all_symlinks() {
    let t = fixture();
    let vol = t.open("vol");
    let d = rk_mount::ensure_dir_beneath_strict(&vol, "nested/sub/dir", Mode::from_raw_mode(0o750))
        .unwrap();
    assert!(d.is_dir());
    assert_eq!(fd_ino(&d.into_fd()), ino(&t.join("vol/nested/sub/dir")));
    // Idempotent re-open.
    rk_mount::ensure_dir_beneath_strict(&vol, "nested/sub/dir", Mode::from_raw_mode(0o750))
        .unwrap();
    // In-tree symlink MUST be refused on strict mode (unlike non-strict).
    std::os::unix::fs::symlink("data", t.join("vol/in-tree-link")).unwrap();
    assert!(
        rk_mount::ensure_dir_beneath_strict(
            &vol,
            "in-tree-link/created",
            Mode::from_raw_mode(0o750)
        )
        .is_err()
    );
    assert!(!t.join("vol/data/created").exists());
    // Escaping symlink and `..` / absolute paths MUST be refused and create nothing.
    for bad in ["rel/newdir", "../escape", "/etc/newdir"] {
        assert!(
            rk_mount::ensure_dir_beneath_strict(&vol, bad, Mode::from_raw_mode(0o750)).is_err(),
            "expected error for {bad}"
        );
    }
    assert!(!t.join("outside/newdir").exists());
}

/// `ensure_dir_beneath` creates every directory with a single umask-free
/// `mkdirat` (thread-private umask), so the process umask cannot strip
/// bits; setgid is inherited from the `setgid` volume root by every created
/// component, and is restored (add-only) below an existing non-`setgid`
/// prefix (Astra R3 P1), which itself is never re-moded.
#[test]
fn ensure_dir_beneath_is_umask_proof() {
    let t = fixture();
    std::fs::set_permissions(
        t.join("vol"),
        std::os::unix::fs::PermissionsExt::from_mode(0o2775),
    )
    .unwrap();
    let vol = t.open("vol");
    let want = 0o2777;
    ensure_dir_beneath(&vol, "u/v/w", Mode::from_raw_mode(want)).unwrap();
    for p in ["vol/u", "vol/u/v", "vol/u/v/w"] {
        let m = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(t.join(p)).unwrap().permissions(),
        ) & 0o7777;
        assert_eq!(m, want, "{p}: {m:o}");
    }
    // Pre-existing directories are not re-moded.
    std::fs::create_dir(t.join("vol/pre")).unwrap();
    std::fs::set_permissions(
        t.join("vol/pre"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    ensure_dir_beneath(&vol, "pre/new", Mode::from_raw_mode(0o755)).unwrap();
    let mode_of = |p: &str| {
        std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(t.join(p)).unwrap().permissions(),
        ) & 0o7777
    };
    assert_eq!(mode_of("vol/pre"), 0o700);
    // An existing non-setgid prefix below the setgid root: `mkdirat` alone
    // would create `00777` children; the missing setgid is added.
    std::fs::create_dir(t.join("vol/plain")).unwrap();
    std::fs::set_permissions(
        t.join("vol/plain"),
        std::os::unix::fs::PermissionsExt::from_mode(0o775),
    )
    .unwrap();
    rk_mount::ensure_dir_beneath_strict(&vol, "plain/n/m", Mode::from_raw_mode(want)).unwrap();
    assert_eq!(mode_of("vol/plain"), 0o775, "existing prefix untouched");
    for p in ["vol/plain/n", "vol/plain/n/m"] {
        assert_eq!(mode_of(p), want, "{p}");
    }
}

#[test]
fn validate_relative_path_rules() {
    assert!(validate_relative_path("").is_ok());
    assert!(validate_relative_path("a/b.c/..d").is_ok());
    assert!(validate_relative_path("..").is_err());
    assert!(validate_relative_path("a/../b").is_err());
    assert!(validate_relative_path("/abs").is_err());
    assert!(validate_relative_path("nul\0byte").is_err());
    assert!(validate_relative_path(&"x".repeat(256)).is_err());
    assert!(validate_relative_path(&"a/".repeat(2049)).is_err());
}

/// TOCTOU: a racing thread atomically exchanges `vol/swap` between a real
/// in-volume directory and a symlink to the host root (`renameat2
/// RENAME_EXCHANGE`). Every successful resolution must pin the in-volume
/// directory; every failure must be a clean `EXDEV`. The outside tree is
/// never returned.
#[test]
fn toctou_symlink_swap_race_never_escapes() {
    let t = fixture();
    std::fs::create_dir(t.join("vol/swap")).unwrap();
    std::fs::write(t.join("vol/swap/marker"), b"inside").unwrap();
    symlink(t.join("outside"), t.join("vol/swap_evil")).unwrap();
    let inside_dir = ino(&t.join("vol/swap"));
    let inside_marker = ino(&t.join("vol/swap/marker"));
    let outside_dir = ino(&t.join("outside"));
    let vol = t.open("vol");

    let stop = Arc::new(AtomicBool::new(false));
    let racer = {
        let stop = Arc::clone(&stop);
        let vol_path = t.join("vol");
        std::thread::spawn(move || {
            let dir = common::open_path(&vol_path);
            let mut swaps = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                fs::renameat_with(&dir, "swap", &dir, "swap_evil", RenameFlags::EXCHANGE).unwrap();
                swaps += 1;
            }
            swaps
        })
    };

    let (mut ok, mut escaped_refused) = (0_u64, 0_u64);
    for _ in 0..20_000 {
        match resolve_subpath_beneath(&vol, "swap") {
            Ok(r) => {
                let got = fd_ino(&r.into_fd());
                assert_ne!(got, outside_dir, "TOCTOU escape: pinned the host directory");
                assert_eq!(got, inside_dir);
                ok += 1;
            }
            Err(e) => {
                assert_eq!(e.errno(), Some(Errno::XDEV), "unexpected error {e}");
                escaped_refused += 1;
            }
        }
        match resolve_subpath_beneath(&vol, "swap/secret") {
            Ok(r) => panic!("TOCTOU escape: resolved outside secret {:?}", r.stat()),
            Err(e) => assert!(
                matches!(e.errno(), Some(Errno::XDEV | Errno::NOENT)),
                "unexpected error {e}"
            ),
        }
        if let Ok(r) = resolve_subpath_beneath(&vol, "swap/marker") {
            assert_eq!(fd_ino(&r.into_fd()), inside_marker);
        }
    }
    stop.store(true, Ordering::Relaxed);
    let swaps = racer.join().unwrap();
    eprintln!("toctou: swaps={swaps} pinned_inside={ok} refused_exdev={escaped_refused}");
    assert!(
        swaps > 0 && ok > 0 && escaped_refused > 0,
        "race did not interleave"
    );
}

/// `..` resolution racing with renames: the kernel returns `EAGAIN` for
/// `RESOLVE_BENEATH` when it cannot prove containment; we retry and never
/// escape.
#[test]
fn dotdot_rename_race_never_escapes() {
    let t = fixture();
    std::fs::create_dir_all(t.join("vol/a/b")).unwrap();
    std::fs::create_dir_all(t.join("vol/x")).unwrap();
    let vol = t.open("vol");
    let stop = Arc::new(AtomicBool::new(false));
    let racer = {
        let stop = Arc::clone(&stop);
        let vol_path = t.join("vol");
        std::thread::spawn(move || {
            let dir = common::open_path(&vol_path);
            while !stop.load(Ordering::Relaxed) {
                // Move `a/b` out to `x/b` and back: `..` of b changes under the walker.
                // Concurrent renames may fail transiently with ENOENT during the race.
                #[allow(clippy::let_underscore_must_use)]
                let _ = fs::renameat(&dir, "a/b", &dir, "x/b");
                #[allow(clippy::let_underscore_must_use)]
                let _ = fs::renameat(&dir, "x/b", &dir, "a/b");
            }
        })
    };
    for _ in 0..20_000 {
        for p in ["a/b/../../../outside", "x/b/../../../outside/secret"] {
            if let Ok(fd) = open_beneath(&vol, p, OFlags::PATH) {
                panic!("rename race escaped via {p}: {:?}", fd_ino(&fd));
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
}

/// `RESOLVE_NO_XDEV`: a walk that crosses into another mount (here the
/// procfs / sysfs mounts below `/`, present on every Linux host) fails
/// closed with `EXDEV`, while plain `open_beneath` crosses it; staying on
/// the root's own mount still resolves.
#[test]
fn no_xdev_refuses_mount_crossings() {
    let root = fs::open("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap();
    for crossing in ["proc/sys", "proc/self", "sys/kernel"] {
        assert!(
            open_beneath(&root, crossing, OFlags::PATH).is_ok(),
            "{crossing} resolves without NO_XDEV"
        );
        match open_beneath_no_xdev(&root, crossing, OFlags::PATH) {
            Err(Error::Escape { .. }) => {}
            other => panic!("{crossing}: expected a mount-crossing refusal, got {other:?}"),
        }
    }
    let t = fixture();
    let vol = t.open("vol");
    assert_eq!(
        fd_ino(&open_beneath_no_xdev(&vol, "data/inside", OFlags::PATH).unwrap()),
        ino(&t.join("vol/data/inside"))
    );
    assert!(matches!(
        open_beneath_no_xdev(&vol, "abs/secret", OFlags::PATH),
        Err(Error::Escape { .. })
    ));
}
