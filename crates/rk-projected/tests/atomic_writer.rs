//! Exit criterion 2: token / payload rotation updates atomically via
//! `..YYYY_MM_DD_HH_MM_SS.<rand>` + `renameat("..data_tmp", "..data")`,
//! orphaned generations are swept, and existing `subPath`-pinned fds /
//! inodes stay intact.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../rk-mount/tests/common/mod.rs"]
mod common;

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{TempDir, ino, privileged};
use rk_mount::rustix::fs::{self as rfs, Mode, OFlags};
use rk_mount::{MountAttrs, clone_tree, resolve_subpath_beneath};
use rk_projected::{
    AtomicWriter, DATA_DIR_NAME, DEFAULT_MODE, Error, FileProjection, MAX_PATH_DEPTH,
    NEW_DATA_DIR_NAME, Payload, ProjectionSource, ServiceAccountTokenProjection, SweepReport,
    TokenLifetime, TokenRotator, is_generation_name, projected_payload, token_payload,
    utc_timestamp,
};

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn payload(items: &[(&str, &str, u32)]) -> Payload {
    items
        .iter()
        .map(|(p, d, m)| ((*p).to_owned(), FileProjection::new(d.as_bytes(), *m)))
        .collect()
}

fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

fn generations(t: &TempDir) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(t.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| is_generation_name(n))
        .collect();
    v.sort();
    v
}

#[test]
fn timestamp_and_generation_name_format() {
    assert_eq!(utc_timestamp(at(1_796_293_230)), "2026_12_03_10_20_30");
    assert_eq!(utc_timestamp(at(951_868_799)), "2000_02_29_23_59_59");
    assert_eq!(utc_timestamp(UNIX_EPOCH), "1970_01_01_00_00_00");
    assert!(is_generation_name("..2026_12_03_10_20_30.1"));
    assert!(is_generation_name("..2026_12_03_10_20_30.4294967295"));
    for bad in [
        "..data",
        "..data_tmp",
        "..2026_12_03_10_20_30.",
        "..2026_12_03_10_20_30.x",
        "2026_12_03_10_20_30.1",
        "..2026-12-03_10_20_30.1",
    ] {
        assert!(!is_generation_name(bad), "{bad}");
    }
}

#[test]
fn initial_write_produces_upstream_layout() {
    let t = TempDir::new("aw-layout");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let p = payload(&[
        ("token", "tok-v1", 0o600),
        ("dir/sub/ca.crt", "ca", 0o644),
        ("namespace", "default", 0o644),
    ]);
    let out = w.write_at(&p, at(1_796_293_230)).unwrap();
    assert!(out.written && out.previous.is_none());
    assert!(
        out.generation.starts_with("..2026_12_03_10_20_30."),
        "{}",
        out.generation
    );
    assert!(is_generation_name(&out.generation));
    assert_eq!(
        std::fs::read_link(t.join(DATA_DIR_NAME))
            .unwrap()
            .to_str()
            .unwrap(),
        out.generation
    );
    for top in ["token", "dir", "namespace"] {
        assert_eq!(
            std::fs::read_link(t.join(top)).unwrap().to_str().unwrap(),
            format!("..data/{top}")
        );
    }
    assert_eq!(read(&t.join("token")), "tok-v1");
    assert_eq!(read(&t.join("dir/sub/ca.crt")), "ca");
    let gen_dir = t.join(&out.generation);
    assert_eq!(
        std::fs::metadata(&gen_dir).unwrap().permissions().mode() & 0o7777,
        0o755
    );
    assert_eq!(
        std::fs::metadata(gen_dir.join("token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(gen_dir.join("namespace"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o644
    );
    assert!(!t.join(NEW_DATA_DIR_NAME).exists());
    assert_eq!(generations(&t), vec![out.generation]);
}

/// The core exit-criterion test: rotation swaps `..data` atomically, sweeps
/// the previous generation, and fds / bind mounts pinned into the previous
/// generation (what `subPath` mounts hold) keep the old inode and content.
#[test]
fn token_rotation_swaps_atomically_sweeps_and_keeps_pinned_inodes() {
    let t = TempDir::new("aw-rotate");
    let vol = t.open("");
    let mut w = AtomicWriter::new(&vol).unwrap();
    let v1 = w
        .write_at(&payload(&[("token", "tok-v1", 0o600)]), at(1_000))
        .unwrap();
    let gen1 = v1.generation.clone();

    // A subPath-style pin: kernel-resolved through `token -> ..data/token -> gen1/token`.
    let pinned = resolve_subpath_beneath(&vol, "token").unwrap();
    let pinned_ino = (pinned.stat().st_ino, ino(&t.join(&gen1).join("token")).1);
    assert_eq!(pinned_ino.0, pinned_ino.1);
    // An ordinary open fd (an app holding the old token open).
    let mut held = std::fs::File::open(t.join("token")).unwrap();
    // A real subPath bind mount of the old file (root only).
    let bind = if privileged("token_rotation (bind-mounted subPath pin)") {
        let outside = TempDir::new("aw-rotate-target");
        std::fs::write(outside.join("token"), b"").unwrap();
        let target = common::open_path(&outside.join("token"));
        let m = clone_tree(pinned.fd(), false)
            .unwrap()
            .attach(&target, &MountAttrs::hardened().read_only(true))
            .unwrap();
        Some((m, outside))
    } else {
        None
    };

    let v2 = w
        .write_at(&payload(&[("token", "tok-v2", 0o600)]), at(2_000))
        .unwrap();
    assert!(v2.written);
    assert_eq!(v2.previous.as_deref(), Some(gen1.as_str()));
    assert_ne!(v2.generation, gen1);
    assert!(
        v2.generation.starts_with("..1970_01_01_00_33_20."),
        "{}",
        v2.generation
    );
    // ..data swapped, visible path follows it.
    assert_eq!(
        std::fs::read_link(t.join(DATA_DIR_NAME))
            .unwrap()
            .to_str()
            .unwrap(),
        v2.generation
    );
    assert_eq!(read(&t.join("token")), "tok-v2");
    // Previous generation swept.
    assert_eq!(v2.sweep.removed, vec![gen1.clone()], "{:?}", v2.sweep);
    assert!(v2.sweep.failed.is_empty(), "{:?}", v2.sweep);
    assert!(!t.join(&gen1).exists());
    assert_eq!(generations(&t), vec![v2.generation.clone()]);
    assert!(!t.join(NEW_DATA_DIR_NAME).exists());
    // Pinned inodes intact.
    let st = rfs::fstat(pinned.fd()).unwrap();
    assert_eq!(st.st_ino, pinned_ino.0);
    assert_eq!(
        st.st_nlink, 0,
        "old token unlinked from the swept generation but still pinned"
    );
    let mut s = String::new();
    held.read_to_string(&mut s).unwrap();
    assert_eq!(s, "tok-v1", "open fd must keep reading the old generation");
    if let Some((m, outside)) = bind {
        assert_eq!(
            read(&outside.join("token")),
            "tok-v1",
            "subPath bind mount must keep the old inode"
        );
        assert_eq!(
            std::fs::metadata(outside.join("token")).unwrap().ino(),
            pinned_ino.0
        );
        m.unmount().unwrap();
    }
}

#[test]
fn unchanged_payload_is_a_noop() {
    let t = TempDir::new("aw-noop");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let p = payload(&[("a", "1", 0o644), ("d/b", "2", 0o600)]);
    let first = w.write_at(&p, at(10)).unwrap();
    let second = w.write_at(&p, at(20)).unwrap();
    assert!(!second.written);
    assert_eq!(second.generation, first.generation);
    assert_eq!(generations(&t), vec![first.generation.clone()]);
    // Mode change alone is a change.
    let third = w
        .write_at(&payload(&[("a", "1", 0o600), ("d/b", "2", 0o600)]), at(30))
        .unwrap();
    assert!(third.written);
    assert_ne!(third.generation, first.generation);
}

#[test]
fn removed_keys_drop_user_visible_links() {
    let t = TempDir::new("aw-remove");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    w.write_at(
        &payload(&[
            ("keep", "k", 0o644),
            ("gone", "g", 0o644),
            ("sub/x", "x", 0o644),
        ]),
        at(10),
    )
    .unwrap();
    assert!(t.join("gone").exists());
    let out = w
        .write_at(&payload(&[("keep", "k", 0o644)]), at(20))
        .unwrap();
    assert!(
        out.written,
        "removal-only update must write a new generation"
    );
    let mut removed = out.removed_visible.clone();
    removed.sort();
    assert_eq!(removed, vec!["gone".to_owned(), "sub".to_owned()]);
    assert!(std::fs::symlink_metadata(t.join("gone")).is_err());
    assert!(std::fs::symlink_metadata(t.join("sub")).is_err());
    assert_eq!(read(&t.join("keep")), "k");
}

#[test]
fn crash_orphans_are_swept_on_next_write_and_on_demand() {
    let t = TempDir::new("aw-orphans");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let live = w
        .write_at(&payload(&[("token", "v1", 0o600)]), at(10))
        .unwrap()
        .generation;
    // Simulated crashes: a fully written but never swapped generation, a
    // half-written one with nested dirs, and a dangling ..data_tmp.
    for (name, nested) in [
        ("..2020_01_01_00_00_00.123", false),
        ("..2021_06_30_12_00_00.98765", true),
    ] {
        std::fs::create_dir(t.join(name)).unwrap();
        std::fs::write(t.join(name).join("token"), "stale").unwrap();
        if nested {
            std::fs::create_dir_all(t.join(name).join("a/b/c")).unwrap();
            symlink("/etc/passwd", t.join(name).join("a/b/c/evil")).unwrap();
        }
    }
    symlink("..2021_06_30_12_00_00.98765", t.join(NEW_DATA_DIR_NAME)).unwrap();
    // Not ours: must be left alone.
    std::fs::create_dir(t.join("..keepme")).unwrap();

    let report = w.sweep_orphans().unwrap();
    let mut removed = report.removed.clone();
    removed.sort();
    assert_eq!(
        removed,
        vec![
            "..2020_01_01_00_00_00.123".to_owned(),
            "..2021_06_30_12_00_00.98765".to_owned(),
            NEW_DATA_DIR_NAME.to_owned()
        ]
    );
    assert!(report.failed.is_empty());
    assert_eq!(generations(&t), vec![live.clone()]);
    assert!(t.join("..keepme").exists());
    assert!(
        std::path::Path::new("/etc/passwd").exists(),
        "sweeper must never follow symlinks"
    );
    assert_eq!(read(&t.join("token")), "v1");

    // Orphans created again are swept by the next write too.
    std::fs::create_dir(t.join("..2020_01_01_00_00_00.5")).unwrap();
    let out = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(20))
        .unwrap();
    let mut removed = out.sweep.removed.clone();
    removed.sort();
    let mut want = vec!["..2020_01_01_00_00_00.5".to_owned(), live];
    want.sort();
    assert_eq!(removed, want);
    assert_eq!(generations(&t), vec![out.generation]);
}

/// `..data` that is not a symlink at all cannot be swapped by a rename:
/// the write fails closed and nothing is staged.
#[test]
fn non_symlink_data_entry_fails_closed() {
    let t = TempDir::new("aw-corrupt");
    std::fs::create_dir(t.join(DATA_DIR_NAME)).unwrap();
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let err = w
        .write_at(&payload(&[("x", "1", 0o644)]), at(1))
        .unwrap_err();
    assert!(matches!(err, Error::InvalidState(_)), "{err}");
    assert!(
        generations(&t).is_empty(),
        "nothing may be written on a corrupt layout"
    );
}

/// `..data` symlinked outside the volume (`/etc`) is healed by swapping the
/// symlink itself: the foreign target is never written into or followed.
#[test]
fn data_link_to_a_foreign_absolute_path_is_healed_without_touching_it() {
    let t = TempDir::new("aw-foreign-abs");
    symlink("/etc", t.join(DATA_DIR_NAME)).unwrap();
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let out = w
        .write_at(&payload(&[("rk-projected-heal-x", "1", 0o644)]), at(1))
        .unwrap();
    assert!(out.written);
    assert_eq!(out.previous, None, "a foreign target is never a generation");
    assert_eq!(
        w.current_generation().unwrap(),
        Some(out.generation.clone())
    );
    assert_eq!(read(&t.join("rk-projected-heal-x")), "1");
    assert!(
        !std::path::Path::new("/etc/rk-projected-heal-x").exists(),
        "never written through the foreign link"
    );
    assert!(std::path::Path::new("/etc").is_dir());
}

/// R7 P2-7: `..data` retargeted to an ordinary directory name (`oops`)
/// inside the volume is healed by the next refresh: a fresh generation is
/// staged and swapped in, every projected file is restored, and the
/// unrecognised directory is left alone (only generations are pruned).
#[test]
fn retargeted_data_link_to_an_ordinary_dir_is_healed() {
    let t = TempDir::new("aw-retarget");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let first = w
        .write_at(
            &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
            at(1),
        )
        .unwrap();
    std::fs::create_dir(t.join("oops")).unwrap();
    std::fs::write(t.join("oops").join("keep"), "foreign").unwrap();
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink("oops", t.join(DATA_DIR_NAME)).unwrap();
    assert!(w.current_generation().is_err(), "corrupt before the heal");

    // Same payload: still rewritten (the foreign target is never trusted).
    let out = w
        .write_at(
            &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
            at(2),
        )
        .unwrap();
    assert!(out.written);
    assert_eq!(out.previous, None);
    assert_ne!(out.generation, first.generation);
    assert_eq!(
        w.current_generation().unwrap(),
        Some(out.generation.clone()),
        "..data healed"
    );
    assert_eq!(read(&t.join("token")), "v1");
    assert_eq!(read(&t.join("ca.crt")), "ca");
    assert_eq!(
        generations(&t),
        vec![out.generation.clone()],
        "the old generation is pruned"
    );
    assert_eq!(
        read(&t.join("oops").join("keep")),
        "foreign",
        "an unrecognised directory is never deleted"
    );
    assert!(out.sweep.removed.contains(&first.generation));
    assert!(!out.sweep.removed.iter().any(|n| n == "oops"));

    // Dangling `..data` (generation removed) heals the same way.
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink("gone", t.join(DATA_DIR_NAME)).unwrap();
    let again = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(3))
        .unwrap();
    assert!(again.written);
    assert_eq!(w.current_generation().unwrap(), Some(again.generation));
    assert_eq!(read(&t.join("token")), "v2");
}

#[test]
fn invalid_item_paths_and_modes_rejected() {
    let t = TempDir::new("aw-invalid");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    for bad in [
        "",
        "..data",
        "..data_tmp",
        "..foo",
        "../x",
        "a/../b",
        "/abs",
        "a\0b",
    ] {
        let err = w
            .write_at(&payload(&[(bad, "x", 0o644)]), at(1))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidItemPath { .. }),
            "{bad:?}: {err}"
        );
    }
    let long = "x".repeat(256);
    assert!(matches!(
        w.write_at(&payload(&[(&long, "x", 0o644)]), at(1)),
        Err(Error::InvalidItemPath { .. })
    ));
    assert!(matches!(
        w.write_at(&payload(&[("ok", "x", 0o1777)]), at(1)),
        Err(Error::InvalidMode { .. })
    ));
    assert!(matches!(
        w.write_at(&payload(&[("a", "x", 0o644), ("a/b", "y", 0o644)]), at(1)),
        Err(Error::InvalidItemPath { .. })
    ));
    assert!(generations(&t).is_empty());
    // `./a//b` is cleaned to `a/b`.
    w.write_at(&payload(&[("./a//b", "ok", 0o644)]), at(1))
        .unwrap();
    assert_eq!(read(&t.join("a/b")), "ok");
}

/// HIGH: the deepest accepted item path stages, rotates and is swept (all
/// fd walkers stay within their depth limit); anything deeper — including
/// the ~2000-component paths `MAX_PATH_LENGTH` alone would admit — is
/// rejected before a generation is staged.
#[test]
fn deepest_accepted_path_rotates_and_deeper_is_rejected_before_staging() {
    let t = TempDir::new("aw-depth");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let deepest = format!("{}/f", vec!["d"; MAX_PATH_DEPTH - 1].join("/"));
    let first = w
        .write_at(&payload(&[(&deepest, "v1", 0o644)]), at(1))
        .unwrap();
    assert_eq!(read(&t.join(&deepest)), "v1");
    // Rotation lists the old generation and sweeps it with remove_tree_at.
    let second = w
        .write_at(&payload(&[(&deepest, "v2", 0o644)]), at(2))
        .unwrap();
    assert!(second.written);
    assert_eq!(read(&t.join(&deepest)), "v2");
    assert_eq!(generations(&t), vec![second.generation.clone()]);
    assert_ne!(first.generation, second.generation);
    for n in [MAX_PATH_DEPTH + 1, 600, 2000] {
        let too_deep = format!("{}/f", vec!["d"; n - 1].join("/"));
        let err = w
            .write_at(&payload(&[(&too_deep, "x", 0o644)]), at(3))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidItemPath { .. }), "{n}: {err}");
        assert_eq!(
            generations(&t),
            vec![second.generation.clone()],
            "{n}: staged"
        );
        assert!(!t.join(NEW_DATA_DIR_NAME).exists());
    }
    // Removing everything sweeps the deep generation too.
    w.write_at(&payload(&[("x", "y", 0o644)]), at(4)).unwrap();
    assert!(!t.join("d").exists());
    assert_eq!(generations(&t).len(), 1);
}

#[test]
fn fs_user_owns_token_files() {
    if !privileged("fs_user_owns_token_files") {
        return;
    }
    let t = TempDir::new("aw-fsuser");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let proj = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 3600,
    };
    let p = token_payload(&proj, b"jwt", DEFAULT_MODE, None, Some(1234), None).unwrap();
    w.write_at(&p, at(1)).unwrap();
    let meta = std::fs::metadata(t.join("token")).unwrap();
    assert_eq!(meta.uid(), 1234);
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
}

/// Readers racing 300 rotations never observe a mixed generation (files read
/// through one `..data` dirfd always agree) nor a partial file.
#[test]
fn concurrent_readers_never_see_mixed_or_partial_payloads() {
    let t = TempDir::new("aw-race");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let make = |n: u64| {
        let body = format!("v{n:06}-").repeat(512);
        payload(&[
            ("token", &body, 0o600),
            ("meta/version", &format!("v{n:06}"), 0o644),
        ])
    };
    w.write_at(&make(0), at(0)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let consistent = Arc::new(AtomicU64::new(0));
    let reader = {
        let (stop, consistent) = (Arc::clone(&stop), Arc::clone(&consistent));
        let root = t.path().to_owned();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                // Full-file reads through the user-visible symlink: never partial.
                if let Ok(tok) = std::fs::read_to_string(root.join("token")) {
                    assert_eq!(tok.len(), 8 * 512, "partial token read");
                    let v = &tok[..7];
                    assert!(
                        tok.split('-').filter(|s| !s.is_empty()).all(|s| s == v),
                        "mixed token content"
                    );
                }
                // Consistency across files via one pinned ..data dirfd.
                let Ok(data) = std::fs::File::open(root.join(DATA_DIR_NAME)) else {
                    continue;
                };
                let read_at = |rel: &str| -> Option<String> {
                    let fd =
                        rfs::openat(&data, rel, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                            .ok()?;
                    let mut s = String::new();
                    std::fs::File::from(fd).read_to_string(&mut s).ok()?;
                    Some(s)
                };
                if let (Some(tok), Some(ver)) = (read_at("token"), read_at("meta/version")) {
                    assert_eq!(&tok[..7], ver, "mixed generations observed");
                    consistent.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    };
    for n in 1..=300 {
        let out = w.write_at(&make(n), at(n)).unwrap();
        assert!(out.written);
        assert!(out.sweep.failed.is_empty(), "{:?}", out.sweep);
    }
    stop.store(true, Ordering::Relaxed);
    reader.join().unwrap();
    assert!(consistent.load(Ordering::Relaxed) > 0);
    assert_eq!(
        generations(&t).len(),
        1,
        "every superseded generation swept"
    );
    assert_eq!(read(&t.join("meta/version")), "v000300");
}

#[test]
fn token_rotator_rotates_at_eighty_percent_ttl() {
    let t = TempDir::new("aw-rotator");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let proj = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: Some("api".into()),
        expiration_seconds: 3600,
    };
    let mut rot = TokenRotator::new();
    let issue = |iat: u64, n: u32| -> rk_projected::Result<(Payload, TokenLifetime)> {
        let p = token_payload(
            &proj,
            format!("jwt-{n}").as_bytes(),
            0o600,
            None,
            None,
            None,
        )?;
        Ok((p, TokenLifetime::new(iat, 3600)))
    };
    let first = rot
        .rotate_if_due(&mut w, at(1_000), || issue(1_000, 1))
        .unwrap()
        .expect("initial fetch");
    assert_eq!(read(&t.join("token")), "jwt-1");
    // 80% of 3600s = 2880s after issue.
    assert!(
        rot.rotate_if_due(&mut w, at(1_000 + 2_879), || panic!("not due yet"))
            .unwrap()
            .is_none()
    );
    let pinned = resolve_subpath_beneath(t.open(""), "token").unwrap();
    let second = rot
        .rotate_if_due(&mut w, at(1_000 + 2_880), || issue(3_880, 2))
        .unwrap()
        .expect("due at 80%");
    assert_eq!(second.previous.as_deref(), Some(first.generation.as_str()));
    assert_eq!(second.sweep.removed, vec![first.generation.clone()]);
    assert_eq!(read(&t.join("token")), "jwt-2");
    assert_eq!(rot.lifetime(), Some(TokenLifetime::new(3_880, 3600)));
    // The pinned (subPath) inode is the old token and still alive.
    assert_eq!(
        rfs::fstat(pinned.fd()).unwrap().st_nlink,
        0,
        "old token unlinked but pinned"
    );
    // A failing fetch keeps the old token live.
    let err = rot.rotate_if_due(&mut w, at(3_880 + 2_880), || {
        Err(Error::InvalidState("TokenRequest failed".into()))
    });
    assert!(err.is_err());
    assert_eq!(read(&t.join("token")), "jwt-2");
}

/// P0: `./..data` cleans to the reserved `..data` and must be rejected
/// before anything is written; the live `..data` is never clobbered.
#[test]
fn dot_slash_reserved_names_are_rejected_and_never_clobber_data() {
    let t = TempDir::new("aw-dotslash");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let live = w
        .write_at(&payload(&[("token", "v1", 0o600)]), at(1))
        .unwrap()
        .generation;
    for bad in [
        "./..data",
        "./..data_tmp",
        ".//..data",
        "./..2026_12_03_10_20_30.1",
        "././..data/x",
    ] {
        let err = w
            .write_at(&payload(&[(bad, "evil", 0o644)]), at(2))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidItemPath { .. }),
            "{bad:?}: {err}"
        );
    }
    assert_eq!(
        w.current_generation().unwrap().as_deref(),
        Some(live.as_str())
    );
    assert_eq!(generations(&t), vec![live]);
    assert!(!t.join(NEW_DATA_DIR_NAME).exists());
    assert_eq!(read(&t.join("token")), "v1");
}

/// HIGH: non-UTF-8 dirents inside the live generation must not break the
/// "already current?" check (no lossy name, no spurious `ENOENT`).
#[test]
fn non_utf8_dirent_in_generation_does_not_break_write() {
    use std::os::unix::ffi::OsStrExt;
    let t = TempDir::new("aw-nonutf8");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let p = payload(&[("token", "v1", 0o600)]);
    let first = w.write_at(&p, at(1)).unwrap();
    let odd = std::ffi::OsStr::from_bytes(b"bad\xff\xfename");
    std::fs::write(t.join(&first.generation).join(odd), b"x").unwrap();
    let out = w
        .write_at(&p, at(2))
        .expect("non-UTF-8 dirent must not fail");
    assert!(
        out.written,
        "foreign file means the generation is not current"
    );
    assert_eq!(generations(&t), vec![out.generation.clone()]);
    assert_eq!(read(&t.join("token")), "v1");
    // Now current again: a no-op.
    assert!(!w.write_at(&p, at(3)).unwrap().written);
}

fn mount_capped_tmpfs(t: &TempDir, bytes: u64) -> rk_mount::TmpfsMount {
    std::fs::create_dir(t.join("vol")).unwrap();
    rk_mount::mount_tmpfs(
        t.open("vol"),
        &rk_mount::TmpfsOptions {
            size_bytes: Some(bytes),
            noswap: rk_mount::NoSwap::Disabled,
            ..rk_mount::TmpfsOptions::default()
        },
    )
    .expect("tmpfs")
}

fn gens_in(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| is_generation_name(n))
        .collect();
    v.sort();
    v
}

/// HIGH: an oversized write that hits `ENOSPC` on a size-capped tmpfs
/// removes its partial generation immediately, so a smaller retry fits.
#[test]
fn failed_oversized_write_is_cleaned_up_and_smaller_retry_succeeds() {
    if !privileged("failed_oversized_write_is_cleaned_up_and_smaller_retry_succeeds") {
        return;
    }
    let t = TempDir::new("aw-enospc");
    let m = mount_capped_tmpfs(&t, 256 << 10);
    let vol = t.join("vol");
    let mut w = AtomicWriter::new(t.open("vol")).unwrap();
    let v1 = w
        .write_at(&payload(&[("token", "small-v1", 0o600)]), at(1))
        .unwrap()
        .generation;
    let huge = "x".repeat(300 << 10);
    let err = w
        .write_at(&payload(&[("token", &huge, 0o600)]), at(2))
        .unwrap_err();
    assert_eq!(err.errno(), Some(rk_mount::Errno::NOSPC), "{err}");
    assert_eq!(gens_in(&vol), vec![v1.clone()], "partial generation leaked");
    assert!(!vol.join(NEW_DATA_DIR_NAME).exists());
    assert_eq!(
        read(&vol.join("token")),
        "small-v1",
        "old payload stays live"
    );
    let vfs = rfs::statvfs(&vol).unwrap();
    assert!(vfs.f_bfree * vfs.f_frsize > 200 << 10, "quota not released");
    // A smaller rotation now fits.
    let mid = "y".repeat(150 << 10);
    let out = w
        .write_at(&payload(&[("token", &mid, 0o600)]), at(3))
        .expect("smaller retry");
    assert!(out.written);
    assert_eq!(read(&vol.join("token")), mid);
    assert_eq!(gens_in(&vol), vec![out.generation]);
    drop(w);
    m.mount.unmount().unwrap();
}

/// HIGH: crash-leftover generations are swept *before* the next one is
/// allocated, so they cannot hold the tmpfs quota hostage.
#[test]
fn crash_leftover_is_swept_before_allocating_next_generation() {
    if !privileged("crash_leftover_is_swept_before_allocating_next_generation") {
        return;
    }
    let t = TempDir::new("aw-presweep");
    let m = mount_capped_tmpfs(&t, 256 << 10);
    let vol = t.join("vol");
    let mut w = AtomicWriter::new(t.open("vol")).unwrap();
    w.write_at(&payload(&[("token", "v1", 0o600)]), at(1))
        .unwrap();
    // Simulated crash mid-write of a big generation (never swapped in).
    let orphan = "..2020_01_01_00_00_00.42";
    std::fs::create_dir(vol.join(orphan)).unwrap();
    std::fs::write(vol.join(orphan).join("token"), vec![b'z'; 180 << 10]).unwrap();
    let next = "n".repeat(120 << 10);
    let out = w
        .write_at(&payload(&[("token", &next, 0o600)]), at(2))
        .expect("orphan must be swept before allocation");
    assert!(
        out.sweep.removed.contains(&orphan.to_owned()),
        "{:?}",
        out.sweep
    );
    assert_eq!(read(&vol.join("token")), next);
    assert_eq!(gens_in(&vol), vec![out.generation]);
    drop(w);
    m.mount.unmount().unwrap();
}

/// HIGH: SA token written `0600` when `fsGroup` is set, and `fsGroup`
/// ownership/permissions are applied to every rotated generation *before*
/// `..data` is swapped to it.
#[test]
fn sa_token_0600_and_fs_group_applied_before_swap_on_rotation() {
    if !privileged("sa_token_0600_and_fs_group_applied_before_swap_on_rotation") {
        return;
    }
    const GID: u32 = 4343;
    let t = TempDir::new("aw-fsgroup");
    let proj = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 3600,
    };
    let build = |jwt: &str| -> rk_projected::Result<Payload> {
        let srcs = [ProjectionSource::ServiceAccountToken {
            projection: &proj,
            token: jwt.as_bytes(),
            fs_user: None,
            fs_group: Some(GID),
        }];
        Ok(projected_payload(&srcs, DEFAULT_MODE, None, None)?.payload)
    };
    assert_eq!(build("x").unwrap()["token"].mode, 0o600);
    let fs_group = rk_mount::FsGroupOptions {
        read_only: true,
        ..rk_mount::FsGroupOptions::new(GID)
    };
    let mut w = AtomicWriter::new(t.open(""))
        .unwrap()
        .with_fs_group(fs_group);
    let mut rot = TokenRotator::new();
    let data_link = t.join(DATA_DIR_NAME);
    let mut seen: Vec<(Option<std::path::PathBuf>, u32, u32, u32)> = Vec::new();
    let mut hook = |gen_fd: rk_mount::rustix::fd::BorrowedFd<'_>| -> rk_projected::Result<()> {
        let st = rfs::statat(gen_fd, "token", rfs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let dir = rfs::fstat(gen_fd).unwrap();
        seen.push((
            std::fs::read_link(&data_link).ok(),
            st.st_gid,
            st.st_mode & 0o7777,
            dir.st_gid,
        ));
        Ok(())
    };
    let first = rot
        .rotate_if_due_with(
            &mut w,
            at(1_000),
            || Ok((build("jwt-1")?, TokenLifetime::new(1_000, 3600))),
            &mut hook,
        )
        .unwrap()
        .unwrap();
    let second = rot
        .rotate_if_due_with(
            &mut w,
            at(1_000 + 2_880),
            || Ok((build("jwt-2")?, TokenLifetime::new(3_880, 3600))),
            &mut hook,
        )
        .unwrap()
        .unwrap();
    assert_eq!(seen.len(), 2);
    // At hook time (pre-swap) ownership was already final and `..data` still
    // pointed at the previous generation.
    assert_eq!(seen[0], (None, GID, 0o640, GID));
    assert_eq!(
        seen[1],
        (
            Some(std::path::PathBuf::from(&first.generation)),
            GID,
            0o640,
            GID
        )
    );
    let meta = std::fs::metadata(t.join("token")).unwrap();
    assert_eq!(
        (meta.gid(), meta.permissions().mode() & 0o7777),
        (GID, 0o640)
    );
    let gen_meta = std::fs::metadata(t.join(&second.generation)).unwrap();
    assert_eq!(gen_meta.gid(), GID);
    assert_eq!(gen_meta.permissions().mode() & 0o2000, 0o2000);
    assert_eq!(read(&t.join("token")), "jwt-2");
    // fsGroup-adjusted modes still count as "current": no spurious rewrite.
    assert!(
        !w.write_at(&build("jwt-2").unwrap(), at(4_000))
            .unwrap()
            .written
    );
    // A failing hook aborts the swap and leaves no staged generation.
    let err = w.write_at_with(&build("jwt-3").unwrap(), at(4_001), |_| {
        Err(Error::InvalidState("hook refused".into()))
    });
    assert!(err.is_err());
    assert_eq!(read(&t.join("token")), "jwt-2");
    assert_eq!(generations(&t), vec![second.generation]);
}

/// R8 P2-12: `..data -> ./<current-generation>` (an alias of the live
/// generation, not a bare generation name) is healed by swapping first and
/// pruning after: when staging the new generation fails, nothing was
/// pruned — the live generation and every user-visible file stay intact.
/// A successful heal then prunes the old generation (never the new one).
#[test]
fn r8_dot_slash_data_link_survives_a_failed_heal_intact() {
    let t = TempDir::new("aw-r8-dotslash");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let first = w
        .write_at(
            &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
            at(1),
        )
        .unwrap();
    // A crash leftover that is provably not live.
    let orphan = "..2020_01_01_00_00_00.42";
    std::fs::create_dir(t.join(orphan)).unwrap();
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    let alias = format!("./{}", first.generation);
    symlink(&alias, t.join(DATA_DIR_NAME)).unwrap();
    assert_eq!(read(&t.join("token")), "v1", "readable through the alias");

    let err = w
        .write_at_with(&payload(&[("token", "v2", 0o600)]), at(2), |_| {
            Err(Error::InvalidState("injected staging failure".into()))
        })
        .unwrap_err();
    assert!(matches!(err, Error::InvalidState(_)), "{err}");
    assert_eq!(
        std::fs::read_link(t.join(DATA_DIR_NAME)).unwrap(),
        std::path::PathBuf::from(&alias),
        "..data untouched"
    );
    assert!(
        t.join(&first.generation).is_dir(),
        "the aliased live generation is never pruned before the swap"
    );
    assert_eq!(read(&t.join("token")), "v1");
    assert_eq!(read(&t.join("ca.crt")), "ca");
    assert!(
        !generations(&t)
            .iter()
            .any(|g| g != &first.generation && g != orphan),
        "the failed staging generation is discarded: {:?}",
        generations(&t)
    );

    // Successful heal: swapped first, then the old generation (and the
    // orphan) are pruned — the new one survives.
    let out = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(3))
        .unwrap();
    assert!(out.written);
    assert_eq!(
        w.current_generation().unwrap(),
        Some(out.generation.clone())
    );
    assert_eq!(generations(&t), vec![out.generation.clone()]);
    assert!(out.sweep.removed.contains(&first.generation));
    assert_eq!(read(&t.join("token")), "v2");

    // A `..data` pointing somewhere unrecognised (not an alias): nothing
    // at all is pruned before the swap, so a failed heal keeps every
    // generation.
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink(
        format!("{}/../{}", out.generation, out.generation),
        t.join(DATA_DIR_NAME),
    )
    .unwrap();
    std::fs::create_dir(t.join(orphan)).unwrap();
    w.write_at_with(&payload(&[("token", "v3", 0o600)]), at(4), |_| {
        Err(Error::InvalidState("injected staging failure".into()))
    })
    .unwrap_err();
    assert!(t.join(&out.generation).is_dir());
    assert!(t.join(orphan).is_dir(), "never pruned before a swap");
    assert_eq!(read(&t.join("token")), "v2");
}

/// R8 P2-13: healing from a retargeted `..data` (old key set unknown)
/// retires every top-level link into `..data/` whose key left the payload:
/// a dropped `ca.crt` never lingers as a dangling symlink, while foreign
/// files and links elsewhere are left alone.
#[test]
fn r8_heal_from_retargeted_data_link_retires_dropped_keys() {
    let t = TempDir::new("aw-r8-retire");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    w.write_at(
        &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
        at(1),
    )
    .unwrap();
    std::fs::write(t.join("user-file"), "keep").unwrap();
    symlink("/etc/hostname", t.join("foreign-link")).unwrap();
    std::fs::create_dir(t.join("oops")).unwrap();
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink("oops", t.join(DATA_DIR_NAME)).unwrap();

    let out = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(2))
        .unwrap();
    assert!(out.written);
    assert_eq!(out.previous, None);
    assert_eq!(out.removed_visible, vec!["ca.crt".to_owned()]);
    assert!(
        std::fs::symlink_metadata(t.join("ca.crt")).is_err(),
        "dropped key's link retired, not left dangling"
    );
    assert_eq!(read(&t.join("token")), "v2");
    assert_eq!(read(&t.join("user-file")), "keep");
    assert!(
        std::fs::symlink_metadata(t.join("foreign-link"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "links outside ..data/ are never touched"
    );

    // Same when `..data` dangles (its generation vanished).
    w.write_at(
        &payload(&[("token", "v3", 0o600), ("ca.crt", "ca", 0o644)]),
        at(3),
    )
    .unwrap();
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink("gone", t.join(DATA_DIR_NAME)).unwrap();
    let again = w
        .write_at(&payload(&[("ca.crt", "ca2", 0o644)]), at(4))
        .unwrap();
    assert_eq!(again.removed_visible, vec!["token".to_owned()]);
    assert!(std::fs::symlink_metadata(t.join("token")).is_err());
    assert_eq!(read(&t.join("ca.crt")), "ca2");
}

/// R9 P2-10: `..data` names generation `G1` (directly or as `./G1`), but
/// `G1` is itself a symlink to the real generation `G2`. `G1` does not
/// designate a live directory, so `..data` is unrecognised: a failed heal
/// prunes NOTHING (`G2` — the live payload — survives), and a successful
/// heal prunes the alias and `G2` only after the swap.
#[test]
fn r9_generation_alias_symlink_never_lets_the_live_payload_be_pruned() {
    for direct in [false, true] {
        let t = TempDir::new("aw-r9-alias");
        let mut w = AtomicWriter::new(t.open("")).unwrap();
        let real = w
            .write_at(
                &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
                at(1),
            )
            .unwrap()
            .generation;
        // `G1` sorts before `G2` and is a symlink to it.
        let alias = "..2000_01_01_00_00_00.7";
        symlink(&real, t.join(alias)).unwrap();
        std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
        let target = if direct {
            alias.to_owned()
        } else {
            format!("./{alias}")
        };
        symlink(&target, t.join(DATA_DIR_NAME)).unwrap();
        assert_eq!(read(&t.join("token")), "v1", "readable via the alias");

        let err = w
            .write_at_with(&payload(&[("token", "v2", 0o600)]), at(2), |_| {
                Err(Error::InvalidState("injected staging failure".into()))
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidState(_)), "{direct}: {err}");
        assert!(
            std::fs::symlink_metadata(t.join(&real))
                .unwrap()
                .file_type()
                .is_dir(),
            "{direct}: the live generation behind the alias is never pruned"
        );
        assert!(
            std::fs::symlink_metadata(t.join(alias))
                .unwrap()
                .file_type()
                .is_symlink(),
            "{direct}: nothing pruned before the swap"
        );
        assert_eq!(read(&t.join("token")), "v1", "{direct}");
        assert_eq!(read(&t.join("ca.crt")), "ca", "{direct}");

        // Successful heal: swap first, then prune both alias and target.
        let out = w
            .write_at(&payload(&[("token", "v2", 0o600)]), at(3))
            .unwrap();
        assert!(out.written, "{direct}");
        assert_eq!(out.previous, None, "{direct}: the alias is not trusted");
        assert_eq!(generations(&t), vec![out.generation.clone()], "{direct}");
        assert_eq!(read(&t.join("token")), "v2", "{direct}");
        assert!(
            std::fs::symlink_metadata(t.join("ca.crt")).is_err(),
            "{direct}: dropped key retired"
        );
    }
}

/// R9 P2-11: a crash right after `..data` was swapped to the new generation
/// but before the dropped key's top-level `..data/<k>` link was retired.
/// The retry sees a recognised generation matching the payload (no-op) and
/// must STILL retire the dangling link instead of leaving it forever.
#[test]
fn r9_noop_retry_after_post_swap_crash_retires_dropped_key_links() {
    let t = TempDir::new("aw-r9-noop-retire");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    w.write_at(
        &payload(&[("token", "v1", 0o600), ("ca.crt", "ca", 0o644)]),
        at(1),
    )
    .unwrap();
    let swapped = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(2))
        .unwrap();
    assert_eq!(swapped.removed_visible, vec!["ca.crt".to_owned()]);
    // Reconstruct the crash window: the new generation is live, the dropped
    // key's visible link was never retired (dangles into `..data/`).
    symlink(format!("{DATA_DIR_NAME}/ca.crt"), t.join("ca.crt")).unwrap();
    std::fs::write(t.join("user-file"), "keep").unwrap();
    symlink("/etc/hostname", t.join("foreign-link")).unwrap();

    let retry = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(3))
        .unwrap();
    assert!(!retry.written, "payload already current: no new generation");
    assert_eq!(retry.generation, swapped.generation);
    assert_eq!(retry.removed_visible, vec!["ca.crt".to_owned()]);
    assert!(
        std::fs::symlink_metadata(t.join("ca.crt")).is_err(),
        "dangling link for the dropped key retired on the no-op path"
    );
    assert_eq!(read(&t.join("token")), "v2");
    assert_eq!(read(&t.join("user-file")), "keep");
    assert!(
        std::fs::symlink_metadata(t.join("foreign-link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Steady state: another no-op write removes nothing.
    let steady = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(4))
        .unwrap();
    assert!(!steady.written);
    assert!(steady.removed_visible.is_empty());
}

/// R10 P2-7: on-demand `sweep_orphans()` with `..data -> G1 -> G2` (`G1`
/// a generation-named symlink, `G2` the real live directory) prunes
/// NOTHING — directly or as `./G1` — instead of keeping the alias and
/// deleting the live payload. With a sane `..data` it still sweeps orphans.
#[test]
fn r10_sweep_orphans_never_prunes_the_live_payload_through_an_alias() {
    for direct in [false, true] {
        let t = TempDir::new("aw-r10-sweep-alias");
        let mut w = AtomicWriter::new(t.open("")).unwrap();
        let real = w
            .write_at(&payload(&[("token", "v1", 0o600)]), at(1))
            .unwrap()
            .generation;
        let alias = "..2000_01_01_00_00_00.7";
        symlink(&real, t.join(alias)).unwrap();
        let orphan = "..2001_01_01_00_00_00.9";
        std::fs::create_dir(t.join(orphan)).unwrap();
        std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
        let target = if direct {
            alias.to_owned()
        } else {
            format!("./{alias}")
        };
        symlink(&target, t.join(DATA_DIR_NAME)).unwrap();

        let report = w.sweep_orphans().unwrap();
        assert_eq!(report, SweepReport::default(), "{direct}: prune nothing");
        assert!(
            std::fs::symlink_metadata(t.join(&real))
                .unwrap()
                .file_type()
                .is_dir(),
            "{direct}: the live generation behind the alias survives"
        );
        assert!(t.join(alias).exists(), "{direct}");
        assert!(t.join(orphan).is_dir(), "{direct}");
        assert_eq!(read(&t.join("token")), "v1", "{direct}");

        // A sane `..data` (real generation directory): orphans are swept.
        std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
        symlink(&real, t.join(DATA_DIR_NAME)).unwrap();
        let mut removed = w.sweep_orphans().unwrap().removed;
        removed.sort();
        assert_eq!(
            removed,
            vec![alias.to_owned(), orphan.to_owned()],
            "{direct}"
        );
        assert_eq!(generations(&t), vec![real.clone()], "{direct}");
        assert_eq!(read(&t.join("token")), "v1", "{direct}");
    }
}

/// R10 P2-8: stale top-level link cleanup only retires `<k> -> ..data/<k>`
/// (the exact form the writer creates) for a key `<k>` that left the
/// payload: a user alias `current-token -> ..data/token` survives both
/// no-op and updating writes, while a dropped key's `old-key ->
/// ..data/old-key` is still retired.
#[test]
fn r10_user_alias_into_data_is_never_retired() {
    let t = TempDir::new("aw-r10-user-alias");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    w.write_at(
        &payload(&[("token", "v1", 0o600), ("old-key", "old", 0o644)]),
        at(1),
    )
    .unwrap();
    symlink(format!("{DATA_DIR_NAME}/token"), t.join("current-token")).unwrap();
    let is_alias = |t: &TempDir| {
        std::fs::read_link(t.join("current-token")).ok()
            == Some(std::path::PathBuf::from(format!("{DATA_DIR_NAME}/token")))
    };

    // No-op write: nothing retired.
    let noop = w
        .write_at(
            &payload(&[("token", "v1", 0o600), ("old-key", "old", 0o644)]),
            at(2),
        )
        .unwrap();
    assert!(!noop.written);
    assert!(
        noop.removed_visible.is_empty(),
        "{:?}",
        noop.removed_visible
    );
    assert!(is_alias(&t), "user alias kept on a no-op write");
    assert_eq!(read(&t.join("current-token")), "v1");

    // Updating write dropping `old-key`: only `old-key` is retired.
    let upd = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(3))
        .unwrap();
    assert!(upd.written);
    assert_eq!(upd.removed_visible, vec!["old-key".to_owned()]);
    assert!(std::fs::symlink_metadata(t.join("old-key")).is_err());
    assert!(is_alias(&t), "user alias kept on an updating write");
    assert_eq!(read(&t.join("current-token")), "v2");

    // Crash-window leftover for a dropped key (exact form) is still retired
    // on the no-op path; the alias is not.
    symlink(format!("{DATA_DIR_NAME}/old-key"), t.join("old-key")).unwrap();
    let retry = w
        .write_at(&payload(&[("token", "v2", 0o600)]), at(4))
        .unwrap();
    assert!(!retry.written);
    assert_eq!(retry.removed_visible, vec!["old-key".to_owned()]);
    assert!(std::fs::symlink_metadata(t.join("old-key")).is_err());
    assert!(is_alias(&t));

    // Healing from a retargeted `..data` (old key set unknown) never
    // touches the alias either.
    std::fs::create_dir(t.join("oops")).unwrap();
    std::fs::remove_file(t.join(DATA_DIR_NAME)).unwrap();
    symlink("oops", t.join(DATA_DIR_NAME)).unwrap();
    let healed = w
        .write_at(&payload(&[("token", "v3", 0o600)]), at(5))
        .unwrap();
    assert!(healed.written);
    assert!(
        healed.removed_visible.is_empty(),
        "{:?}",
        healed.removed_visible
    );
    assert!(is_alias(&t));
    assert_eq!(read(&t.join("current-token")), "v3");
}
