//! Astra 6.2 R1 regressions: size-bounded restore, running-store and atomic-swap safety,
//! no-replace publication, source-dir protection, consistent capture and provenance,
//! identity merging, WAL ring and inventory verification, canonical targets, durable
//! root creation, bounded checkpoint reads, integrity-before-unsupported.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use bytes::Bytes;
use rk_mvcc_cacher::MvccCacher;
use rk_raft_store::checkpoint::checkpoint_file_name;
use rk_raft_store::{CheckpointMeta, encode_checkpoint};
use rk_raft_store_snapshot::format::{SnapshotHeader, SnapshotWriter};
use rk_raft_store_snapshot::{
    CHECKPOINT_SUBDIR, CaptureMeta, ErrorKind, FORMAT_VERSION, Inventory, MANIFEST_FILE,
    RESTORE_INDEX, RESTORE_TERM, RestoreOptions, RestoreTarget, SaveOptions, SourceIdentity,
    SourceKind, TOOL, WAL_SUBDIR, infer_wal_geometry, load_verified, parse_initial_cluster,
    restore, restore_all_voters, save_checkpoint_only, save_data_dir, save_live,
    save_mvcc_snapshot, verify_file, write_archive,
};
use rk_store_api::{KvEntry, Revision, TxnRequest};

use crate::common::{block_on, dopts, dump, files, open, populate, put, synthetic, test_dir};

fn one(node: &str, dir: &Path) -> [RestoreTarget; 1] {
    [RestoreTarget {
        node: node.into(),
        data_dir: dir.to_path_buf(),
    }]
}

fn write_snap(path: &Path, head: Revision, entries: &[KvEntry]) {
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: Revision(0),
        term: 0,
        applied_index: 0,
        source: SourceKind::Other,
    };
    let mut buf = Vec::new();
    write_archive(&mut buf, entries, &meta, &SourceIdentity::default(), 1).unwrap();
    fs::write(path, buf).unwrap();
}

/// Names under `dir` (sorted).
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn assert_no_restore_debris(dir: &Path) {
    for n in names(dir) {
        assert!(
            !n.contains(".rk-restore-") && !n.contains(".pre-restore-"),
            "leftover {n}"
        );
    }
}

fn only_chk(src: &Path) -> PathBuf {
    let ck = src.join(CHECKPOINT_SUBDIR);
    let mut chks: Vec<PathBuf> = fs::read_dir(&ck)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "chk"))
        .collect();
    chks.sort();
    chks.pop().unwrap()
}

// ------------------------------------------------------------------- P1-1

#[test]
fn restore_refuses_checkpoints_over_the_destination_limit_before_any_target() {
    let root = test_dir("max-ckpt");
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let small = RestoreOptions {
        max_checkpoint_bytes: 4 * 1024,
        ..RestoreOptions::default()
    };
    let (head, mut es) = synthetic(3);
    // (a) The header alone proves it: 3 × 4 KiB values.
    for e in &mut es {
        e.value = Bytes::from(vec![b'v'; 4096]);
    }
    let big_values = root.join("values.rksnap");
    write_snap(&big_values, head, &es);
    let target = root.join("t");
    let e = restore(&big_values, &voters, &one("n1", &target), &small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains("checkpoint limit"), "{e}");
    assert!(!target.exists());
    assert_no_restore_debris(&root);

    // (b) Only streaming shows it (long keys, tiny values): refused mid-stream, the
    //     staged checkpoint is removed, the target never appears.
    let es: Vec<KvEntry> = (0..8u64)
        .map(|i| KvEntry {
            key: Bytes::from(format!("/registry/k/{i:0>1000}")),
            value: Bytes::from_static(b"v"),
            create_rev: Revision(head.get() - 20 + i),
            mod_rev: Revision(head.get() - 20 + i),
            version: 1,
        })
        .collect();
    let long_keys = root.join("keys.rksnap");
    write_snap(&long_keys, head, &es);
    let e = restore(&long_keys, &voters, &one("n1", &target), &small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(!target.exists());
    assert_no_restore_debris(&root);

    // A forced restore over an existing store is refused the same way, untouched.
    fs::create_dir(&target).unwrap();
    fs::write(target.join("keep"), b"old").unwrap();
    let e = restore(
        &long_keys,
        &voters,
        &one("n1", &target),
        &RestoreOptions {
            force: true,
            ..small.clone()
        },
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert_eq!(names(&target), ["keep"]);
    assert_no_restore_debris(&root);

    // --data-dir-root: nothing is created for an oversized archive.
    let nested = root.join("a").join("b");
    let e = restore_all_voters(&long_keys, &voters, &nested, &small).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert!(!root.join("a").exists());

    // Within the limit it restores, and the checkpoint honours the bound.
    let roomy = RestoreOptions {
        max_checkpoint_bytes: 64 * 1024,
        ..RestoreOptions::default()
    };
    let ok = root.join("ok");
    let rep = restore(&long_keys, &voters, &one("n1", &ok), &roomy).unwrap();
    assert!(rep.checkpoint_bytes <= 64 * 1024);
    let ck = ok
        .join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(RESTORE_INDEX, false));
    assert_eq!(fs::metadata(ck).unwrap().len(), rep.checkpoint_bytes);
}

// ------------------------------------------------------------- P1-3 / P1-4

#[test]
fn forced_restore_is_refused_while_the_target_store_runs() {
    let root = test_dir("running");
    let (head, es) = synthetic(5);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let live = root.join("live");
    let (store, _) = open(&live);
    put(&store, "/registry/pods/default/running", "yes");
    let before = files(&live);
    let force = RestoreOptions {
        force: true,
        ..RestoreOptions::default()
    };
    let e = restore(&snap, &voters, &one("n1", &live), &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains("locked by a running store"), "{e}");
    // Untouched: same files, same bytes, no staging / backup, and the store still
    // serves reads and writes.
    assert_eq!(files(&live), before);
    assert_no_restore_debris(&root);
    put(&store, "/registry/pods/default/after", "still-writable");
    assert_eq!(dump(&store).2.len(), 2);
    let expected_old = dump(&store);
    store.shutdown();
    drop(store);

    // Stopped: the forced restore exchanges atomically and keeps the old data dir.
    let rep = restore(&snap, &voters, &one("n1", &live), &force).unwrap();
    let backup = rep.restored[0].replaced.clone().unwrap();
    assert!(
        backup
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("live.pre-restore-")
    );
    assert!(backup.join(WAL_SUBDIR).is_dir());
    assert!(live.join(MANIFEST_FILE).is_file());
    // The restored dir ships an empty, private `store/wal/` (Astra 6.2 R2 P1-3).
    assert_eq!(fs::read_dir(live.join(WAL_SUBDIR)).unwrap().count(), 0);
    let (old, _) = open(&backup);
    assert_eq!(dump(&old), expected_old, "previous contents intact");
    old.shutdown();
    let (new, _) = open(&live);
    assert_eq!(dump(&new).2, es);
    new.shutdown();
    assert!(names(&root).iter().all(|n| !n.contains(".rk-restore-")));
}

// ------------------------------------------------------------------- P1-5

#[test]
fn concurrent_saves_without_force_never_clobber_each_other() {
    let root = test_dir("race");
    let mvcc = MvccCacher::new();
    let snap = mvcc.snapshot();
    for round in 0..16 {
        let dest = root.join(format!("r{round}.rksnap"));
        let barrier = Arc::new(Barrier::new(2));
        // Both threads must be spawned before either is joined (the barrier needs them).
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = (0..2u64)
            .map(|i| {
                let (dest, barrier, snap) = (dest.clone(), Arc::clone(&barrier), snap.clone());
                thread::spawn(move || {
                    barrier.wait();
                    let cap = rk_raft_store::StoreCapture {
                        snapshot: snap,
                        compacted_rev: Revision(0),
                        ttls: None,
                    };
                    save_mvcc_snapshot(
                        &cap,
                        &dest,
                        &SaveOptions {
                            created_unix_secs: Some(1000 + i),
                            ..SaveOptions::default()
                        },
                    )
                })
            })
            .collect();
        let res: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let oks: Vec<_> = res.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(oks.len(), 1, "exactly one save wins: {res:?}");
        let loser = res.iter().find_map(|r| r.as_ref().err()).unwrap();
        assert_eq!(loser.kind(), ErrorKind::Refused);
        assert_eq!(verify_file(&dest).unwrap().sha256, oks[0].sha256);
        assert!(names(&root).iter().all(|n| !n.contains(".tmp-")));
    }
}

// ------------------------------------------------------------------- P1-6

#[test]
fn archive_outputs_inside_the_source_data_dir_are_refused_even_with_force() {
    let root = test_dir("self-clobber");
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    let chk = only_chk(&src);
    let seg = src.join(WAL_SUBDIR).join("seg-0000.wal");
    let force = SaveOptions {
        overwrite: true,
        ..SaveOptions::default()
    };
    let chk_before = fs::read(&chk).unwrap();
    // --from-checkpoint --force onto the live checkpoint itself (store running).
    let e = save_checkpoint_only(&src, &chk, 1 << 30, &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // … onto a WAL segment.
    let e = save_checkpoint_only(&src, &seg, 1 << 30, &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // … through a symlinked parent that resolves into the data dir.
    let alias = root.join("alias");
    std::os::unix::fs::symlink(src.join(CHECKPOINT_SUBDIR), &alias).unwrap();
    let e = save_checkpoint_only(&src, &alias.join("x.rksnap"), 1 << 30, &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // … onto a hard link (outside the data dir) to the checkpoint.
    let hl = root.join("hardlink.rksnap");
    fs::hard_link(&chk, &hl).unwrap();
    let e = save_checkpoint_only(&src, &hl, 1 << 30, &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(fs::read(&chk).unwrap(), chk_before);
    let wal_before = fs::read(&seg).unwrap();
    store.shutdown();
    drop(store);
    // Cold save --force onto a WAL segment / the manifest dir: refused before opening.
    let e = save_data_dir(&src, &seg, &dopts(), &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(fs::read(&seg).unwrap(), wal_before);
    let e = save_data_dir(&src, &src.join("new.rksnap"), &dopts(), &force).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(!src.join("new.rksnap").exists());
    // A sibling path is fine.
    save_data_dir(&src, &root.join("ok.rksnap"), &dopts(), &force).unwrap();
}

// ------------------------------------------------------------------- P2-7

#[test]
fn live_save_pairs_head_with_its_own_compaction_floor() {
    let root = test_dir("live-floor");
    let (store, _) = open(&root.join("src"));
    let r0 = put(&store, "/registry/x/k", "0");
    store.compact_blocking(r0).unwrap();
    // How far a compaction moves the head (0 if it does not consume a revision).
    let bump = dump(&store).0.get() - r0.get();
    assert_eq!(store.compacted_rev(), r0);
    let store = Arc::new(store);
    let w = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            for i in 1..150u32 {
                let r = put(&store, "/registry/x/k", format!("{i}"));
                store.compact_blocking(r).unwrap();
            }
        })
    };
    for i in 0..20 {
        let dest = root.join(format!("l{i}.rksnap"));
        let rep = save_live(&store, &dest, &SaveOptions::default()).unwrap();
        let (h, c) = (rep.header.head_rev.get(), rep.header.compacted_rev.get());
        // Every write is immediately compacted to its own revision, so an exact pair
        // is at most one write (+ the compaction's own bump) ahead of its floor.
        assert!(
            c <= h && h - c <= 1 + bump,
            "head {h} paired with floor {c}"
        );
    }
    w.join().unwrap();
    store.shutdown();
}

// ------------------------------------------------------------------- P2-8

#[test]
fn partial_identity_overrides_keep_the_manifest_cluster_id() {
    let root = test_dir("identity");
    let (head, es) = synthetic(4);
    let seed = root.join("seed.rksnap");
    write_snap(&seed, head, &es);
    let voters = parse_initial_cluster("n0=http://h:1").unwrap();
    let src = root.join("prod-node");
    restore(
        &seed,
        &voters,
        &one("n0", &src),
        &RestoreOptions {
            cluster_id: Some("prod".into()),
            ..RestoreOptions::default()
        },
    )
    .unwrap();
    let (s, _) = open(&src);
    put(&s, "/registry/pods/default/new", "x");
    s.shutdown();
    drop(s);
    let snap = root.join("prod.rksnap");
    let rep = save_data_dir(
        &src,
        &snap,
        &dopts(),
        &SaveOptions {
            identity: Some(SourceIdentity {
                node_id: "n1".into(),
                ..SourceIdentity::default()
            }),
            ..SaveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(rep.header.identity.cluster_id, "prod");
    assert_eq!(rep.header.identity.node_id, "n1");
    assert_eq!(rep.header.identity.voters, ["n0=http://h:1"]);
    let e = restore(
        &snap,
        &voters,
        &one("n0", &root.join("again")),
        &RestoreOptions {
            cluster_id: Some("prod".into()),
            ..RestoreOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(!root.join("again").exists());
}

// ------------------------------------------------------------------- P2-9

#[test]
fn streamed_checkpoint_is_byte_identical_to_the_store_encoder() {
    let root = test_dir("stream");
    let (store, _) = open(&root.join("src"));
    populate(&store);
    let snap = root.join("s.rksnap");
    save_live(&store, &snap, &SaveOptions::default()).unwrap();
    store.shutdown();
    let loaded = load_verified(&snap).unwrap();
    let meta = CheckpointMeta {
        term: RESTORE_TERM,
        applied_index: RESTORE_INDEX,
        current_rev: loaded.header.head_rev,
        compacted_rev: loaded.header.compacted_rev,
    };
    let mut want = Vec::new();
    encode_checkpoint(&meta, &mut loaded.entries.iter(), &mut want).unwrap();
    let voters = parse_initial_cluster("a=http://a:1,b=http://b:1,c=http://c:1").unwrap();
    let rep =
        restore_all_voters(&snap, &voters, &root.join("c"), &RestoreOptions::default()).unwrap();
    assert_eq!(rep.checkpoint_bytes, want.len() as u64);
    for n in ["a", "b", "c"] {
        let got = fs::read(
            root.join("c")
                .join(n)
                .join(CHECKPOINT_SUBDIR)
                .join(checkpoint_file_name(RESTORE_INDEX, false)),
        )
        .unwrap();
        assert_eq!(got, want, "voter {n}");
    }
}

// ------------------------------------------------------------------ P2-10

#[test]
fn cold_save_requires_a_contiguous_wal_ring() {
    let root = test_dir("ring");
    let wal = root.join("wal");
    fs::create_dir(&wal).unwrap();
    const LEN: usize = 256 * 1024;
    let seg = |slot: u32| wal.join(format!("seg-{slot:04}.wal"));
    for s in [0, 1, 3] {
        fs::write(seg(s), vec![0u8; LEN]).unwrap();
    }
    let e = infer_wal_geometry(&wal).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    fs::write(seg(2), vec![0u8; LEN]).unwrap();
    assert_eq!(infer_wal_geometry(&wal).unwrap().slots, 4);
    // A stray huge slot number is a gap, never a huge geometry.
    fs::write(seg(9999), vec![0u8; LEN]).unwrap();
    assert_eq!(
        infer_wal_geometry(&wal).unwrap_err().kind(),
        ErrorKind::Corrupt
    );

    // Through the cold save of a real data dir whose ring has a hole.
    let src = root.join("src");
    let (s, _) = open(&src);
    put(&s, "/registry/a", "b");
    s.shutdown();
    drop(s);
    let len = fs::metadata(src.join(WAL_SUBDIR).join("seg-0000.wal"))
        .unwrap()
        .len();
    let stray = fs::File::create(src.join(WAL_SUBDIR).join("seg-0042.wal")).unwrap();
    stray.set_len(len).unwrap();
    drop(stray);
    let e = save_data_dir(
        &src,
        &root.join("x.rksnap"),
        &dopts(),
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(!root.join("x.rksnap").exists());
}

// ------------------------------------------------------------------ P2-11

fn header_for(entries: &[KvEntry], head: Revision, inventory: Inventory) -> SnapshotHeader {
    SnapshotHeader {
        format_version: FORMAT_VERSION,
        created_unix_secs: 1,
        head_rev: head,
        compacted_rev: Revision(0),
        source_term: 0,
        source_applied_index: 0,
        key_count: entries.len() as u64,
        value_bytes: entries.iter().map(|e| e.value.len() as u64).sum(),
        source: SourceKind::Other,
        identity: SourceIdentity::default(),
        tool: TOOL.to_owned(),
        inventory,
    }
}

#[test]
fn header_inventory_must_match_the_records() {
    let root = test_dir("inventory");
    let (head, mut es) = synthetic(3);
    es[1].value = Bytes::from_static(b"k8s:enc:kms:v2:vault:\x00secret");
    // A header that hides the encrypted value: every record CRC and the SHA-256 are
    // valid, but the inventory lies.
    let mut buf = Vec::new();
    let mut w =
        SnapshotWriter::begin(&mut buf, &header_for(&es, head, Inventory::default())).unwrap();
    for e in &es {
        w.push(e, None).unwrap();
    }
    w.finish().unwrap();
    let p = root.join("lying.rksnap");
    fs::write(&p, &buf).unwrap();
    let e = verify_file(&p).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert!(e.detail().contains("inventory"), "{e}");

    // 1,100 distinct providers: 1,023 explicit rows + `<other>` = 1,024, and it verifies.
    let n = 1100u64;
    let base = rk_store_api::INITIAL_REVISION;
    let es: Vec<KvEntry> = (0..n)
        .map(|i| KvEntry {
            key: Bytes::from(format!("/registry/secrets/ns/s{i:05}")),
            value: Bytes::from(format!("k8s:enc:kms:v2:p{i:05}:blob")),
            create_rev: Revision(base + 1 + i),
            mod_rev: Revision(base + 1 + i),
            version: 1,
        })
        .collect();
    let p = root.join("many.rksnap");
    write_snap(&p, Revision(base + n + 1), &es);
    let v = verify_file(&p).unwrap();
    assert_eq!(v.header.inventory.providers.len(), 1024);
    assert_eq!(v.header.inventory.encrypted_values, n);
    assert_eq!(
        v.header.inventory.providers[0],
        ("<other>".to_owned(), n - 1023)
    );
}

// ------------------------------------------------------------------ P2-12

#[test]
fn duplicate_and_overlapping_targets_are_caught_after_canonicalization() {
    let root = test_dir("canon");
    let (head, es) = synthetic(2);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("a=http://a:1,b=http://b:1").unwrap();
    fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
    let t = |node: &str, d: PathBuf| RestoreTarget {
        node: node.into(),
        data_dir: d,
    };
    // The same directory through a symlinked parent.
    let e = restore(
        &snap,
        &voters,
        &[
            t("a", root.join("real").join("n")),
            t("b", root.join("alias").join("n")),
        ],
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{e}");
    // The same directory through `.` components.
    let e = restore(
        &snap,
        &voters,
        &[
            t("a", root.join("real").join("n")),
            t("b", root.join(".").join("real").join(".").join("n")),
        ],
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{e}");
    // One target inside another.
    fs::create_dir(root.join("real").join("outer")).unwrap();
    let e = restore(
        &snap,
        &voters,
        &[
            t("a", root.join("real").join("outer")),
            t("b", root.join("alias").join("outer").join("inner")),
        ],
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{e}");
    assert_eq!(names(&root.join("real")), ["outer"]);
    assert_eq!(
        fs::read_dir(root.join("real").join("outer"))
            .unwrap()
            .count(),
        0
    );
}

// ------------------------------------------------------------------ P2-13

#[test]
fn data_dir_root_is_created_only_after_the_archive_verified() {
    let root = test_dir("root-after");
    let (head, es) = synthetic(4);
    let good = root.join("good.rksnap");
    write_snap(&good, head, &es);
    let mut bytes = fs::read(&good).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    let bad = root.join("bad.rksnap");
    fs::write(&bad, bytes).unwrap();
    let voters = parse_initial_cluster("a=http://a:1,b=http://b:1,c=http://c:1").unwrap();
    let nested = root.join("x").join("y").join("z");
    let e = restore_all_voters(&bad, &voters, &nested, &RestoreOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt);
    assert!(!root.join("x").exists(), "no directory left behind");
    let rep = restore_all_voters(&good, &voters, &nested, &RestoreOptions::default()).unwrap();
    assert_eq!(rep.restored.len(), 3);
    use std::os::unix::fs::PermissionsExt;
    for d in [root.join("x"), root.join("x").join("y"), nested.clone()] {
        assert!(d.is_dir());
        assert_eq!(
            fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

// ------------------------------------------------------------------ P2-14

#[test]
fn checkpoint_only_save_reads_once_without_following_symlinks() {
    let root = test_dir("ckpt-read");
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    store.shutdown();
    drop(store);
    let chk = only_chk(&src);
    // Keep only the newest checkpoint so no older (smaller) one can satisfy a bound.
    for p in fs::read_dir(src.join(CHECKPOINT_SUBDIR)).unwrap() {
        let p = p.unwrap().path();
        if p != chk {
            fs::remove_file(p).unwrap();
        }
    }
    let len = fs::metadata(&chk).unwrap().len();
    // Bounded: one byte under the file length → no valid checkpoint.
    let e = save_checkpoint_only(
        &src,
        &root.join("a.rksnap"),
        len - 1,
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert!(!root.join("a.rksnap").exists());
    // Exactly the bound is fine.
    save_checkpoint_only(&src, &root.join("b.rksnap"), len, &SaveOptions::default()).unwrap();
    // A symlink where the checkpoint was is never followed.
    let moved = root.join("moved.chk");
    fs::rename(&chk, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &chk).unwrap();
    let e = save_checkpoint_only(
        &src,
        &root.join("c.rksnap"),
        1 << 30,
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
}

// ------------------------------------------------------------------ P2-15

#[test]
fn ttl_is_unsupported_only_once_integrity_verified() {
    let root = test_dir("ttl-order");
    let (head, es) = synthetic(3);
    let mut buf = Vec::new();
    let mut w =
        SnapshotWriter::begin(&mut buf, &header_for(&es, head, Inventory::default())).unwrap();
    // Zero TTL (flag=1, ttl=0) is unsupported; must still report Corrupt first if damaged.
    w.push(&es[0], Some(0)).unwrap();
    w.push(&es[1], None).unwrap();
    w.push(&es[2], None).unwrap();
    w.finish().unwrap();
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    // Intact: unsupported (exit 5).
    let ok = root.join("ttl.rksnap");
    fs::write(&ok, &buf).unwrap();
    let e = restore(
        &ok,
        &voters,
        &one("n1", &root.join("t1")),
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported);
    // TTL record first, damage after it (SHA-256 trailer / end magic / trailing bytes):
    // always corrupt (exit 3), never "unsupported".
    let n = buf.len();
    type Mutate = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: [(&str, Mutate); 4] = [
        ("sha", Box::new(move |b: &mut Vec<u8>| b[n - 20] ^= 1)),
        ("end magic", Box::new(move |b: &mut Vec<u8>| b[n - 1] ^= 1)),
        ("trailing", Box::new(|b: &mut Vec<u8>| b.push(0))),
        (
            "truncated",
            Box::new(move |b: &mut Vec<u8>| b.truncate(n - 3)),
        ),
    ];
    for (what, mutate) in cases {
        let mut bad = buf.clone();
        mutate(&mut bad);
        let p = root.join(format!("ttl-{}.rksnap", what.replace(' ', "-")));
        fs::write(&p, &bad).unwrap();
        let target = root.join(format!("t-{}", what.replace(' ', "-")));
        let e = restore(&p, &voters, &one("n1", &target), &RestoreOptions::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{what}: {e}");
        assert!(!target.exists());
        assert_eq!(
            load_verified(&p).unwrap_err().kind(),
            ErrorKind::Corrupt,
            "{what}"
        );
    }
    assert_no_restore_debris(&root);
}

// ------------------------------------------------------------------ P2-17

#[test]
fn cold_save_records_one_log_entrys_term_and_index() {
    let root = test_dir("provenance");
    let src = root.join("src");
    let (s, _) = open(&src);
    for i in 0..5 {
        put(&s, &format!("/registry/k/{i}"), "v");
    }
    s.txn_blocking(TxnRequest::delete("/registry/k/0", None))
        .unwrap();
    s.shutdown();
    drop(s);
    let rep = save_data_dir(
        &src,
        &root.join("c.rksnap"),
        &dopts(),
        &SaveOptions::default(),
    )
    .unwrap();
    // Reopening replays exactly through the cold save's own term-start entry: that
    // entry is the recorded `(term, index)`, and the reopen starts the next term.
    let (s, report) = open(&src);
    assert_eq!(report.last_replayed_index, rep.header.source_applied_index);
    assert_eq!(report.term, rep.header.source_term + 1);
    s.shutdown();
}

// ------------------------------------------------------------------ F-031

/// A populated, checkpointed single-node `store/` data dir under `root/src` and its
/// expected entries.
fn f031_source(root: &Path) -> (PathBuf, Vec<KvEntry>) {
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    let expected = dump(&store).2;
    store.shutdown();
    (src, expected)
}

fn assert_same_entries(out: &Path, expected: &[KvEntry], label: &str) {
    let loaded = load_verified(out).unwrap();
    let got: Vec<_> = loaded.entries.iter().map(|e| (&e.key, &e.value)).collect();
    let want: Vec<_> = expected.iter().map(|e| (&e.key, &e.value)).collect();
    assert_eq!(got, want, "{label}");
}

/// Both save modes on `dir` are refused (`needle` in the error) and write nothing.
fn assert_both_refused(dir: &Path, out: &Path, needle: &str) {
    let e = save_data_dir(dir, out, &dopts(), &SaveOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains(needle), "{e}");
    assert!(!out.exists());
    let e = save_checkpoint_only(dir, out, 1 << 30, &SaveOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains(needle), "{e}");
    assert!(!out.exists());
}

/// The shipped `rk-etcd-shim` binary's `{rk-wal,rk-checkpoints}` layout is still saved,
/// cold and `--from-checkpoint`, with the same contents, and never gains a `store/`.
#[test]
fn f031_shim_layout_is_saved_cold_and_from_checkpoint() {
    use rk_raft_store_snapshot::{LEGACY_CHECKPOINT_SUBDIR, LEGACY_WAL_SUBDIR, STORE_SUBDIR};
    let root = test_dir("f031-shim");
    let shim = root.join("shim");
    fs::create_dir_all(&shim).unwrap();
    let (store, _) = rk_raft_store::RaftStore::open_linux(
        rk_wal::LinuxStoreConfig {
            dir: shim.join(LEGACY_WAL_SUBDIR),
            ..crate::common::wal_cfg()
        },
        shim.join(LEGACY_CHECKPOINT_SUBDIR),
        rk_raft_store::RaftConfig::default(),
    )
    .unwrap();
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    let expected = dump(&store).2;
    store.shutdown();
    drop(store);
    let cold = root.join("shim-cold.rksnap");
    save_data_dir(&shim, &cold, &dopts(), &SaveOptions::default()).unwrap();
    assert_same_entries(&cold, &expected, "shim cold save");
    let ck = root.join("shim-ck.rksnap");
    save_checkpoint_only(&shim, &ck, 1 << 30, &SaveOptions::default()).unwrap();
    assert_same_entries(&ck, &expected, "shim checkpoint save");
    assert!(
        !shim.join(STORE_SUBDIR).exists(),
        "save never creates `store/`"
    );
}

/// No layout, ambiguous layouts (`store/` + shim `rk-wal`, `store/` + `ha/`) and
/// symlinked components (`O_NOFOLLOW`, component-wise) are refused by both save modes,
/// writing nothing.
#[test]
fn f031_missing_ambiguous_and_symlinked_layouts_are_refused() {
    use rk_raft_store_snapshot::{HA_SUBDIR, LEGACY_WAL_SUBDIR, STORE_SUBDIR};
    use std::os::unix::fs::symlink;
    let root = test_dir("f031-refused");
    let (src, _) = f031_source(&root);
    let out = root.join("refused.rksnap");

    let empty = root.join("no-layout");
    fs::create_dir_all(empty.join("unrelated")).unwrap();
    assert_both_refused(&empty, &out, "not an rk-raft-store data dir");

    let ambig_legacy = root.join("ambig-legacy");
    fs::create_dir_all(ambig_legacy.join(WAL_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_legacy.join(CHECKPOINT_SUBDIR)).unwrap();
    fs::create_dir_all(ambig_legacy.join(LEGACY_WAL_SUBDIR)).unwrap();
    assert_both_refused(&ambig_legacy, &out, "ambiguous");

    let ambig_ha = root.join("ambig-ha");
    for d in [WAL_SUBDIR, CHECKPOINT_SUBDIR, "ha/wal", "ha/checkpoints"] {
        fs::create_dir_all(ambig_ha.join(d)).unwrap();
    }
    assert!(ambig_ha.join(HA_SUBDIR).is_dir());
    assert_both_refused(&ambig_ha, &out, "ambiguous");

    let sym_store = root.join("sym-store");
    fs::create_dir_all(&sym_store).unwrap();
    symlink(src.join(STORE_SUBDIR), sym_store.join(STORE_SUBDIR)).unwrap();
    assert_both_refused(&sym_store, &out, "not a directory");

    let sym_leaf = root.join("sym-leaf");
    fs::create_dir_all(sym_leaf.join(STORE_SUBDIR)).unwrap();
    symlink(src.join(WAL_SUBDIR), sym_leaf.join(WAL_SUBDIR)).unwrap();
    symlink(
        src.join(CHECKPOINT_SUBDIR),
        sym_leaf.join(CHECKPOINT_SUBDIR),
    )
    .unwrap();
    assert_both_refused(&sym_leaf, &out, "not a directory");
}

/// HA voters — `<data-dir>/ha/{wal,checkpoints}` and an `rk-etcd-shim --backend=raft-ha`
/// voter in the shim layout (recognised by its hard-state sidecar) — refuse a cold save
/// (it would append a standalone WAL entry to an HA voter) and touch nothing, while
/// `--from-checkpoint` reads the `RKHS` checkpoint read-only and skips the sidecar.
#[test]
fn f031_ha_voters_refuse_cold_save_and_save_from_checkpoint() {
    use rk_raft_store::ha::conf::Membership;
    use rk_raft_store::ha::persist::HARD_STATE_INDEX;
    use rk_raft_store::ha::snapshot::{HaSnapMeta, encode_snapshot};
    use rk_raft_store_snapshot::{LEGACY_CHECKPOINT_SUBDIR, LEGACY_WAL_SUBDIR};
    let root = test_dir("f031-ha");
    let (_, expected) = f031_source(&root);
    let mvcc = MvccCacher::new();
    for entry in &expected {
        mvcc.txn_sync(TxnRequest::put(entry.key.clone(), entry.value.clone()))
            .unwrap();
    }
    let view = mvcc.snapshot();
    let meta = HaSnapMeta {
        cluster_id: 7,
        index: 12,
        term: 3,
        wal_floor: 12,
        membership: Membership::bootstrap(&[1, 2, 3]).unwrap(),
        requires_reset: false,
        min_replay_lsn: 1,
        authoritative_membership: true,
        lineage_id: 42,
    };
    let blob = encode_snapshot(&meta, view.revision(), Revision(0), &view, 1).unwrap();
    for (label, wal_rel, ck_rel) in [
        ("ha", "ha/wal", "ha/checkpoints"),
        ("shim-ha", LEGACY_WAL_SUBDIR, LEGACY_CHECKPOINT_SUBDIR),
    ] {
        let dir = root.join(label);
        fs::create_dir_all(dir.join(wal_rel)).unwrap();
        let ck = dir.join(ck_rel);
        fs::create_dir_all(&ck).unwrap();
        // A dummy hard-state sidecar (must be skipped) + a real RKHS snapshot.
        fs::write(
            ck.join(checkpoint_file_name(HARD_STATE_INDEX, false)),
            b"HL",
        )
        .unwrap();
        fs::write(ck.join(checkpoint_file_name(12, false)), &blob.bytes).unwrap();

        let cold = root.join(format!("{label}-cold.rksnap"));
        let e = save_data_dir(&dir, &cold, &dopts(), &SaveOptions::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{label}: {e}");
        assert!(e.detail().contains("--from-checkpoint"), "{label}: {e}");
        assert!(!cold.exists(), "{label}");
        let wal_files = fs::read_dir(dir.join(wal_rel)).unwrap().count();
        assert_eq!(
            wal_files, 0,
            "{label}: the refused cold save touched the WAL"
        );

        let out = root.join(format!("{label}-ck.rksnap"));
        let rep = save_checkpoint_only(&dir, &out, 1 << 30, &SaveOptions::default()).unwrap();
        assert_eq!(rep.header.source_term, 3, "{label}");
        assert_eq!(rep.header.source_applied_index, 12, "{label}");
        assert_same_entries(&out, &expected, label);
    }
}
