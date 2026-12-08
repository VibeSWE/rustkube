//! Committed golden on-disk fixtures: the N <-> N+1 format contract of the single-voter store.
//!
//! `v2/` is a real store directory (`wal/` = `rk-wal` format v2 segments, `ckpt/` = checkpoint
//! format v2) written by [`generate`]: a ring that has recycled segments, a checkpoint, a
//! replicated `Compact`, a batch, a delete and a `resourceVersion`-stamped value, then a WAL
//! tail written after the checkpoint.
//!
//! * **Upgrade (N -> N+1):** this build opens the committed bytes and serves every key, value,
//!   revision and version, then keeps writing to the same directory.
//! * **Rollback (N+1 -> N):** this build reproduces the committed bytes exactly
//!   ([`golden_v2_bytes_are_reproduced_by_this_build`]), so the binary that wrote the fixture
//!   reads whatever this one writes. A deliberate format change fails that test: bump the
//!   format version (`rk_wal::FORMAT_VERSION` / `CHECKPOINT_VERSION`), keep reading `v2/`, and
//!   add a fixture for the new version.
//! * **Unknown future versions** fail closed with [`ErrorKind::UnsupportedFormat`] and leave
//!   every file byte-identical (nothing pruned, scrubbed or written).
//!
//! Regenerate (only together with a format version bump):
//! `RK_REGEN_FORMAT_GOLDEN=1 cargo test -p rk-raft-store --test linux_e2e format_golden`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rk_raft_store::{ErrorKind, RaftConfig, RaftStore};
use rk_store_api::{BatchOp, BatchTxnRequest, KvEntry, KvStore, Revision, TxnRequest};

use super::{block_on, committed, wal_cfg};

const SEGMENT_LEN: u64 = 16 * 1024;
const SLOTS: u32 = 4;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/format_golden/v2")
}

/// Every regular, non-hidden file under `root/{wal,ckpt}`, by relative path (lock files are
/// not part of the format).
fn snapshot_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for sub in ["wal", "ckpt"] {
        let dir = root.join(sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd {
            let ent = ent.unwrap();
            let file = ent.file_name().to_string_lossy().into_owned();
            if ent.file_type().unwrap().is_file() && !file.starts_with('.') {
                let name = format!("{sub}/{file}");
                out.insert(name, fs::read(ent.path()).unwrap());
            }
        }
    }
    out
}

/// A fresh copy of the committed fixture under `CARGO_TARGET_TMPDIR`.
fn fixture_copy(name: &str) -> PathBuf {
    let root = super::test_dir(name);
    let files = snapshot_files(&fixture_dir());
    assert!(
        files.keys().any(|k| k.starts_with("wal/")) && files.keys().any(|k| k.starts_with("ckpt/")),
        "missing committed fixture under {}: {:?}",
        fixture_dir().display(),
        files.keys().collect::<Vec<_>>()
    );
    for sub in ["wal", "ckpt"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    for (rel, bytes) in &files {
        fs::write(root.join(rel), bytes).unwrap();
    }
    root
}

fn open(root: &Path) -> rk_raft_store::Result<RaftStore> {
    RaftStore::open_linux(
        wal_cfg(root, SEGMENT_LEN, SLOTS),
        root.join("ckpt"),
        RaftConfig::default(),
    )
    .map(|(s, _)| s)
}

fn put(store: &RaftStore, key: &str, val: &str) -> Revision {
    committed(block_on(store.txn(TxnRequest::put(key.to_owned(), val.to_owned()))).unwrap())
}

/// Writes the fixture's deterministic history into a fresh store at `root`.
fn generate(root: &Path) {
    let store = open(root).unwrap();
    let a1 = committed(
        block_on(store.txn(TxnRequest::create("/registry/configmaps/default/a", "a1"))).unwrap(),
    );
    let a2 = committed(
        block_on(store.txn(TxnRequest::update(
            "/registry/configmaps/default/a",
            a1,
            "a2",
        )))
        .unwrap(),
    );
    put(&store, "/registry/secrets/default/s", "s1");
    block_on(store.batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
            "crd",
        ),
        BatchOp::put("/registry/example.com/widgets/default/w1", "w1"),
    ])))
    .unwrap();
    put(&store, "/registry/serviceaccounts/default/sa", "sa");
    put(&store, "/registry/tmp", "t");
    committed(block_on(store.txn(TxnRequest::delete("/registry/tmp", None))).unwrap());
    assert_eq!(block_on(store.compact(a2)).unwrap(), a2);
    block_on(store.checkpoint()).unwrap();
    put(&store, "/registry/secrets/default/s", "s2");
    put(&store, "/registry/rolebindings/default/rb", "rb");
    committed(
        store
            .txn_blocking(
                TxnRequest::put(
                    "/registry/deployments/default/d",
                    "{\"rv\":\"0000000000000\"}",
                )
                .with_rv_offset(7),
            )
            .unwrap(),
    );
    block_on(store.batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put("/registry/example.com/widgets/default/w2", "w2"),
        BatchOp::delete("/registry/example.com/widgets/default/w1"),
    ])))
    .unwrap();
    put(&store, "/registry/configmaps/default/a", "a3");
    for i in 0..3 {
        put(&store, &format!("/registry/events/default/e{i}"), "e");
    }
    store.shutdown();
}

fn entries(store: &RaftStore) -> Vec<KvEntry> {
    block_on(store.list_page(b"/registry/", None, 1000, None))
        .unwrap()
        .entries
}

fn value_of<'a>(es: &'a [KvEntry], key: &str) -> &'a KvEntry {
    es.iter()
        .find(|e| e.key.as_ref() == key.as_bytes())
        .unwrap_or_else(|| panic!("{key} missing"))
}

#[test]
fn regenerate_when_requested() {
    if std::env::var_os("RK_REGEN_FORMAT_GOLDEN").is_none() {
        return;
    }
    let root = super::test_dir("format-golden-regen");
    generate(&root);
    let dst = fixture_dir();
    drop(fs::remove_dir_all(&dst));
    for (rel, bytes) in snapshot_files(&root) {
        let path = dst.join(&rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn golden_v2_bytes_are_reproduced_by_this_build() {
    let root = super::test_dir("format-golden-repro");
    generate(&root);
    let fresh = snapshot_files(&root);
    let golden = snapshot_files(&fixture_dir());
    assert_eq!(
        fresh.keys().collect::<Vec<_>>(),
        golden.keys().collect::<Vec<_>>(),
        "file set differs from the committed v2 fixture"
    );
    for (name, bytes) in &golden {
        assert!(
            fresh[name] == *bytes,
            "{name}: this build no longer writes on-disk format v2 byte-for-byte; bump the \
             format version and keep reading the committed v2 fixture (module docs)"
        );
    }
    // Recycled ring + checkpoint + post-checkpoint tail: the fixture exercises all of them.
    let max_epoch = golden
        .iter()
        .filter(|(k, _)| k.starts_with("wal/"))
        .map(|(_, b)| u64::from_le_bytes(b[8..16].try_into().unwrap()))
        .max()
        .unwrap();
    assert!(
        max_epoch > u64::from(SLOTS),
        "ring never recycled (max epoch {max_epoch})"
    );
    assert_eq!(golden.keys().filter(|k| k.starts_with("ckpt/")).count(), 1);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn golden_v2_upgrade_serves_every_object_then_keeps_writing() {
    let root = fixture_copy("format-golden-upgrade");
    let (store, report) = RaftStore::open_linux(
        wal_cfg(&root, SEGMENT_LEN, SLOTS),
        root.join("ckpt"),
        RaftConfig::default(),
    )
    .unwrap();
    assert!(report.checkpoint_index.is_some(), "{report:?}");
    assert!(report.replayed_entries > 0, "{report:?}");
    assert!(report.skipped_checkpoints.is_empty(), "{report:?}");
    let es = entries(&store);
    let keys: Vec<_> = es
        .iter()
        .map(|e| String::from_utf8(e.key.to_vec()).unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
            "/registry/configmaps/default/a",
            "/registry/deployments/default/d",
            "/registry/events/default/e0",
            "/registry/events/default/e1",
            "/registry/events/default/e2",
            "/registry/example.com/widgets/default/w2",
            "/registry/rolebindings/default/rb",
            "/registry/secrets/default/s",
            "/registry/serviceaccounts/default/sa",
        ]
    );
    let a = value_of(&es, "/registry/configmaps/default/a");
    assert_eq!((a.value.as_ref(), a.version), (&b"a3"[..], 3));
    assert!(a.create_rev < a.mod_rev);
    let s = value_of(&es, "/registry/secrets/default/s");
    assert_eq!((s.value.as_ref(), s.version), (&b"s2"[..], 2));
    let d = value_of(&es, "/registry/deployments/default/d");
    assert_eq!(
        d.value.as_ref(),
        format!("{{\"rv\":\"{}\"}}", d.mod_rev.get()).as_bytes(),
        "stamped resourceVersion survives"
    );
    let head = es.iter().map(|e| e.mod_rev).max().unwrap();
    assert_eq!(store.current_revision(), head);
    assert!(
        store.compacted_revision().get() > 0,
        "replicated compaction survives"
    );
    // Same answers as this build's own history: nothing reinterpreted.
    let fresh_root = super::test_dir("format-golden-upgrade-fresh");
    generate(&fresh_root);
    let fresh = open(&fresh_root).unwrap();
    assert_eq!(entries(&fresh), es);
    assert_eq!(fresh.current_revision(), store.current_revision());
    assert_eq!(fresh.compacted_revision(), store.compacted_revision());
    fresh.shutdown();
    drop(fresh);
    fs::remove_dir_all(&fresh_root).unwrap();

    // New writes on the upgraded directory continue the dense revision sequence, and the
    // directory reopens (the rollback direction is covered by the byte-equality test).
    let next = put(&store, "/registry/configmaps/default/after-upgrade", "x");
    assert_eq!(next.get(), head.get() + 1);
    block_on(store.checkpoint()).unwrap();
    store.shutdown();
    drop(store);
    let store = open(&root).unwrap();
    assert_eq!(entries(&store).len(), es.len() + 1);
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

/// Re-seals a checkpoint's trailing CRC32C after a header edit.
fn reseal_checkpoint(bytes: &mut [u8]) {
    let body = bytes.len() - 4;
    let crc = rk_wal::crc32c(&bytes[..body]);
    bytes[body..].copy_from_slice(&crc.to_le_bytes());
}

/// Re-seals a WAL segment header (CRC32C of bytes `0..48` at `48..52`).
fn reseal_segment(bytes: &mut [u8]) {
    let crc = rk_wal::crc32c(&bytes[..48]);
    bytes[48..52].copy_from_slice(&crc.to_le_bytes());
}

/// Applies `edit` to the first file under `sub/`, opens, and returns the open error after
/// checking that every file is still byte-identical.
fn refused_after(name: &str, sub: &str, edit: impl Fn(&mut Vec<u8>)) -> rk_raft_store::Error {
    let root = fixture_copy(name);
    let rel = snapshot_files(&root)
        .into_keys()
        .find(|k| k.starts_with(&format!("{sub}/")))
        .unwrap();
    let path = root.join(rel);
    let mut bytes = fs::read(&path).unwrap();
    edit(&mut bytes);
    fs::write(&path, &bytes).unwrap();
    let before = snapshot_files(&root);
    let e = open(&root).expect_err("an unsupported format must refuse to open");
    assert_eq!(
        snapshot_files(&root),
        before,
        "{name}: a refused open must not prune, scrub or write anything"
    );
    fs::remove_dir_all(&root).unwrap();
    e
}

#[test]
fn future_checkpoint_version_or_flag_refuses_and_keeps_every_file() {
    let e = refused_after("format-golden-ckpt-v3", "ckpt", |b| {
        b[4..6].copy_from_slice(&3u16.to_le_bytes());
        reseal_checkpoint(b);
    });
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    let msg = e.to_string();
    assert!(
        msg.contains("unsupported version 3") && msg.contains("nothing modified"),
        "{msg}"
    );
    let e = refused_after("format-golden-ckpt-flag", "ckpt", |b| {
        b[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
        reseal_checkpoint(b);
    });
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    // Blocker 5 regression: a crash-left canonical `.tmp` beside a future-format `.chk`
    // must NOT be unlinked before format validation refuses Linux open.
    let root = fixture_copy("format-golden-ckpt-v3-with-tmp");
    let ck_rel = snapshot_files(&root)
        .into_keys()
        .find(|k| k.starts_with("ckpt/"))
        .unwrap();
    let ck_path = root.join(ck_rel);
    let mut v3 = fs::read(&ck_path).unwrap();
    v3[4..6].copy_from_slice(&3u16.to_le_bytes());
    reseal_checkpoint(&mut v3);
    fs::write(&ck_path, &v3).unwrap();
    let tmp_name = rk_raft_store::checkpoint::checkpoint_file_name(999_999, true);
    let crash_tmp = root.join("ckpt").join(tmp_name);
    fs::write(&crash_tmp, b"crash-left-partial-checkpoint").unwrap();
    let before = snapshot_files(&root);
    assert!(before.keys().any(|k| k.ends_with(".tmp")));
    let e = open(&root).expect_err("future checkpoint with crash-left .tmp must refuse");
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    assert_eq!(
        snapshot_files(&root),
        before,
        "Linux open must not unlink crash-left .tmp before checkpoint format refusal"
    );
    fs::remove_dir_all(&root).unwrap();
    // Bit rot (CRC mismatch) is still "corrupt", never "unsupported": skipped as before.
    let root = fixture_copy("format-golden-ckpt-rot");
    let ck = root.join(
        snapshot_files(&root)
            .into_keys()
            .find(|k| k.starts_with("ckpt/"))
            .unwrap(),
    );
    let mut b = fs::read(&ck).unwrap();
    b[4] ^= 0x40;
    fs::write(&ck, &b).unwrap();
    // The WAL alone no longer holds the compacted prefix, so the open refuses — but as a
    // WAL floor problem, not as an unsupported format.
    let e = open(&root).expect_err("WAL prefix was recycled");
    assert_ne!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn future_wal_segment_version_refuses_and_keeps_every_file() {
    let e = refused_after("format-golden-wal-v3", "wal", |b| {
        // The newest format this build reads is v3 (frames over 1 MiB); v4 is the future.
        b[4] = rk_wal::FORMAT_VERSION_LARGE + 1;
        reseal_segment(b);
    });
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    let w = e.wal().expect("keeps the WAL source");
    assert_eq!(w.kind(), rk_wal::WalErrorKind::UnsupportedFormat);
    let future = rk_wal::FORMAT_VERSION_LARGE + 1;
    assert_eq!(w.found_format_version(), Some(future));
    let msg = e.to_string();
    assert!(
        msg.contains("newer RustKube") && msg.contains(&format!("format v{future}")),
        "{msg}"
    );
}

#[test]
fn compatible_minor_wal_revision_opens_with_every_object() {
    let root = fixture_copy("format-golden-wal-minor");
    for ent in fs::read_dir(root.join("wal")).unwrap() {
        let p = ent.unwrap().path();
        let mut b = fs::read(&p).unwrap();
        if b[..4] == *b"RKWS" {
            b[5] = 1;
            reseal_segment(&mut b);
            fs::write(&p, &b).unwrap();
        }
    }
    let store = open(&root).unwrap();
    assert_eq!(entries(&store).len(), 10);
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

/// P1-1 regression: a valid-CRC future-version or unknown-flag checkpoint sitting OUTSIDE
/// the single-voter retention window must still refuse startup with
/// `ErrorKind::UnsupportedFormat` before any pruning or WAL write, leaving every file
/// byte-identical.
#[test]
fn future_checkpoint_outside_retention_window_refuses_and_keeps_every_file() {
    for (name, edit) in [
        (
            "format-golden-stale-ckpt-v3",
            (|b: &mut [u8]| {
                b[4..6].copy_from_slice(&3u16.to_le_bytes());
                reseal_checkpoint(b);
            }) as fn(&mut [u8]),
        ),
        (
            "format-golden-stale-ckpt-flag",
            (|b: &mut [u8]| {
                b[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
                reseal_checkpoint(b);
            }) as fn(&mut [u8]),
        ),
    ] {
        let root = fixture_copy(name);
        // Take a newer checkpoint (with retain=2 so the older golden checkpoint stays).
        let store = open(&root).unwrap();
        put(&store, "/registry/configmaps/default/extra", "v");
        block_on(store.checkpoint()).unwrap();
        store.shutdown();
        drop(store);

        let mut ckpts: Vec<_> = snapshot_files(&root)
            .into_keys()
            .filter(|k| k.starts_with("ckpt/"))
            .collect();
        ckpts.sort();
        assert!(
            ckpts.len() >= 2,
            "{name}: need at least 2 checkpoints, got {ckpts:?}"
        );
        // Mutate the OLDEST checkpoint so it sits strictly outside `retain_checkpoints = 1`.
        let oldest = root.join(&ckpts[0]);
        let mut bytes = fs::read(&oldest).unwrap();
        edit(&mut bytes);
        fs::write(&oldest, &bytes).unwrap();

        let before = snapshot_files(&root);
        let cfg = RaftConfig {
            retain_checkpoints: 1,
            ..RaftConfig::default()
        };
        let e = RaftStore::open_linux(wal_cfg(&root, SEGMENT_LEN, SLOTS), root.join("ckpt"), cfg)
            .expect_err("future checkpoint outside retention window must refuse");
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{name}: {e}");
        assert_eq!(
            snapshot_files(&root),
            before,
            "{name}: refused open must not delete or modify any file"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
