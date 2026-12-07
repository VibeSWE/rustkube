//! Exit criterion 1: a restore reproduces every object and revision bit-for-bit.

use std::fs;

use rk_raft_store::NEVER_COMPACTED;
use rk_raft_store_snapshot::{
    ClusterManifest, ErrorKind, RestoreOptions, RestoreTarget, SaveOptions, SourceKind,
    parse_initial_cluster, restore, save_checkpoint_only, save_data_dir, save_live, verify_file,
};
use rk_store_api::{INITIAL_REVISION, Revision};

use crate::common::{block_on, dopts, dump, open, populate, put, test_dir};

const T0: Option<u64> = Some(1_700_000_000);

fn one_voter(root: &std::path::Path, snap: &std::path::Path) -> std::path::PathBuf {
    let voters = parse_initial_cluster("n1=http://127.0.0.1:2380").unwrap();
    let data = root.join("restored");
    let rep = restore(
        snap,
        &voters,
        &[RestoreTarget {
            node: "n1".into(),
            data_dir: data.clone(),
        }],
        &RestoreOptions::default(),
    )
    .unwrap();
    assert_eq!(rep.restored.len(), 1);
    assert_eq!(rep.restored[0].replaced, None);
    data
}

#[test]
fn cold_save_then_one_voter_restore_is_bit_exact() {
    let root = test_dir("cold");
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    let (head, compacted, entries) = dump(&store);
    assert!(compacted.get() > INITIAL_REVISION, "workload compacts");
    assert!(entries.iter().any(|e| e.version == 3));
    store.shutdown();
    drop(store);

    let snap = root.join("cold.rksnap");
    let opts = SaveOptions {
        created_unix_secs: T0,
        ..SaveOptions::default()
    };
    let rep = save_data_dir(&src, &snap, &dopts(), &opts).unwrap();
    assert_eq!(rep.header.source, SourceKind::DataDir);
    assert_eq!(rep.header.head_rev, head);
    assert_eq!(rep.header.compacted_rev, compacted);
    assert_eq!(rep.header.key_count, entries.len() as u64);
    assert_eq!(rep.file_len, fs::metadata(&snap).unwrap().len());
    let v = verify_file(&snap).unwrap();
    assert_eq!(v.sha256, rep.sha256);
    assert_eq!(v.header, rep.header);
    assert!(
        v.resources
            .iter()
            .any(|(r, n)| r == "/registry/pods/" && *n > 0)
    );

    // The source is intact after the cold save (it is just a restart).
    let (again, _) = open(&src);
    assert_eq!(dump(&again), (head, compacted, entries.clone()));
    again.shutdown();
    drop(again);

    let data = one_voter(&root, &snap);
    let (restored, report) = open(&data);
    assert_eq!(report.checkpoint_index, Some(1));
    assert_eq!(report.replayed_entries, 0);
    assert_eq!(dump(&restored), (head, compacted, entries.clone()));
    // The log continues densely right after the restored head.
    let next = put(&restored, "/registry/pods/ns/after", "after-restore");
    assert_eq!(next, Revision(head.get() + 1));
    restored.shutdown();
    drop(restored);
    // … and the restored store survives its own restart with the new write.
    let (reopened, _) = open(&data);
    let (h2, c2, e2) = dump(&reopened);
    assert_eq!((h2, c2), (next, compacted));
    assert_eq!(e2.len(), entries.len() + 1);
    reopened.shutdown();

    let m = ClusterManifest::load(&data).unwrap();
    assert!(m.is_single_voter());
    assert_eq!(m.node_id, "n1");
    assert_eq!(m.restored_head_rev, head);
    assert_eq!(
        m.restored_from_sha256,
        rk_raft_store_snapshot::hex(&rep.sha256)
    );
}

#[test]
fn checkpoint_only_save_is_live_safe() {
    let root = test_dir("ckpt-only");
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    let at_checkpoint = dump(&store);
    put(&store, "/registry/pods/ns/tail", "not-in-checkpoint");

    // The store is running: a cold save is refused before touching anything …
    let e = save_data_dir(
        &src,
        &root.join("x.rksnap"),
        &dopts(),
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(!root.join("x.rksnap").exists());
    // … while the read-only checkpoint save works next to it.
    let snap = root.join("ckpt.rksnap");
    let rep = save_checkpoint_only(&src, &snap, 1 << 30, &SaveOptions::default()).unwrap();
    assert_eq!(rep.header.source, SourceKind::CheckpointOnly);
    assert_eq!(rep.header.head_rev, at_checkpoint.0);
    store.shutdown();
    drop(store);

    let data = one_voter(&root, &snap);
    let (restored, _) = open(&data);
    assert_eq!(dump(&restored), at_checkpoint);
    restored.shutdown();
}

#[test]
fn live_save_is_point_in_time_and_deterministic() {
    let root = test_dir("live");
    let (store, _) = open(&root.join("src"));
    populate(&store);
    let expected = dump(&store);
    let opts = SaveOptions {
        created_unix_secs: T0,
        ..SaveOptions::default()
    };
    let a = save_live(&store, &root.join("a.rksnap"), &opts).unwrap();
    let b = save_live(&store, &root.join("b.rksnap"), &opts).unwrap();
    assert_eq!(a.sha256, b.sha256);
    assert_eq!(
        fs::read(root.join("a.rksnap")).unwrap(),
        fs::read(root.join("b.rksnap")).unwrap()
    );
    // An existing output is refused unless overwrite is set.
    let e = save_live(&store, &root.join("a.rksnap"), &opts).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    let over = SaveOptions {
        overwrite: true,
        ..opts.clone()
    };
    save_live(&store, &root.join("a.rksnap"), &over).unwrap();
    store.shutdown();
    // A shut-down store refuses a live save.
    let e = save_live(&store, &root.join("c.rksnap"), &opts).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Store);
    drop(store);

    let data = one_voter(&root, &root.join("a.rksnap"));
    let (restored, _) = open(&data);
    assert_eq!(dump(&restored), expected);
    restored.shutdown();
}

#[test]
fn empty_store_round_trips_never_compacted() {
    let root = test_dir("empty");
    let src = root.join("src");
    let (store, _) = open(&src);
    store.shutdown();
    drop(store);
    let snap = root.join("empty.rksnap");
    let rep = save_data_dir(&src, &snap, &dopts(), &SaveOptions::default()).unwrap();
    assert_eq!(rep.header.key_count, 0);
    assert_eq!(rep.header.head_rev, Revision(INITIAL_REVISION));
    assert_eq!(rep.header.compacted_rev, NEVER_COMPACTED);
    let data = one_voter(&root, &snap);
    let (restored, _) = open(&data);
    assert_eq!(
        dump(&restored),
        (Revision(INITIAL_REVISION), NEVER_COMPACTED, Vec::new())
    );
    assert_eq!(
        put(&restored, "/registry/a", "1"),
        Revision(INITIAL_REVISION + 1)
    );
    restored.shutdown();
}

#[test]
fn save_refuses_a_directory_that_is_not_a_store() {
    let root = test_dir("not-store");
    let e = save_data_dir(
        &root,
        &root.join("o.rksnap"),
        &dopts(),
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    // Nothing was created in the would-be data dir.
    assert!(!root.join("rk-wal").exists());
    assert!(!root.join("rk-checkpoints").exists());
}

#[test]
fn ttl_event_survives_save_from_checkpoint_live_cold_and_expires_after_restore() {
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use rk_raft_store::RaftConfig;
    use rk_raft_store_snapshot::{load_verified, open_restored_single_voter};
    use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};

    use crate::common::wal_cfg;

    let root = test_dir("ttl-backup-roundtrip");
    let src = root.join("src");
    let (store, _) = open(&src);

    let cm_key = Bytes::from_static(b"/registry/configmaps/default/ttl-backup-cm");
    let ev_long = Bytes::from_static(b"/registry/events/default/ttl-backup-ev-long");
    let ev_short = Bytes::from_static(b"/registry/events/default/ttl-backup-ev-short");
    store
        .txn_blocking(TxnRequest::put(cm_key.clone(), b"permanent".as_slice()))
        .unwrap();
    store
        .txn_blocking(TxnRequest {
            key: ev_long.clone(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"long-event"),
                ttl_secs: Some(300),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })
        .unwrap();
    store
        .txn_blocking(TxnRequest {
            key: ev_short.clone(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"ephemeral-event"),
                ttl_secs: Some(2),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })
        .unwrap();

    // 1. Checkpoint-only save (--from-checkpoint) preserves both TTLs.
    block_on(store.checkpoint()).unwrap();
    let ckpt_snap = root.join("ckpt.rksnap");
    save_checkpoint_only(&src, &ckpt_snap, 1 << 30, &SaveOptions::default()).unwrap();
    let ckpt_loaded = load_verified(&ckpt_snap).unwrap();
    assert_eq!(ckpt_loaded.entries.len(), 3);
    assert_eq!(ckpt_loaded.ttls, vec![(1, 300), (2, 2)]);

    // 2. Live save preserves TTLs.
    let live_snap = root.join("live.rksnap");
    save_live(&store, &live_snap, &SaveOptions::default()).unwrap();
    let live_loaded = load_verified(&live_snap).unwrap();
    assert!(
        live_loaded.ttls.contains(&(1, 300)),
        "live save must preserve TTL: {:?}",
        live_loaded.ttls
    );

    store.shutdown();
    drop(store);

    // 3. Cold save (save_data_dir) preserves TTLs.
    let cold_snap = root.join("cold.rksnap");
    save_data_dir(&src, &cold_snap, &dopts(), &SaveOptions::default()).unwrap();
    let cold_loaded = load_verified(&cold_snap).unwrap();
    assert!(
        cold_loaded.ttls.contains(&(1, 300)),
        "cold save must preserve TTL: {:?}",
        cold_loaded.ttls
    );

    // 4. Restore the --from-checkpoint archive and open with legacy_event_ttl_secs == 0
    //    (legacy seeding disabled). The 2s Event must re-anchor at open and expire
    //    while the 300s Event and permanent ConfigMap survive.
    let restored_dir = one_voter(&root, &ckpt_snap);
    let cfg = RaftConfig {
        legacy_event_ttl_secs: 0,
        ..RaftConfig::default()
    };
    let (_, restored, _) = open_restored_single_voter(&restored_dir, wal_cfg(), cfg).unwrap();
    assert!(
        block_on(restored.get(&ev_short, None)).unwrap().0.is_some(),
        "restored 2s Event must be present immediately after open"
    );

    let deadline = Instant::now() + Duration::from_secs(6);
    while block_on(restored.get(&ev_short, None)).unwrap().0.is_some() && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        block_on(restored.get(&ev_short, None)).unwrap().0.is_none(),
        "restored Event with explicit 2s TTL must expire even with legacy seeding disabled"
    );
    assert!(
        block_on(restored.get(&ev_long, None)).unwrap().0.is_some(),
        "restored 300s Event must remain before its TTL"
    );
    assert!(
        block_on(restored.get(&cm_key, None)).unwrap().0.is_some(),
        "permanent ConfigMap must survive"
    );
    restored.shutdown();
}

#[test]
fn mvcc_snapshot_save_preserves_post_epoch_event_ttl_and_expires_after_restore() {
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use rk_raft_store::{EVENT_TTL_EPOCH_KEY, RaftConfig};
    use rk_raft_store_snapshot::{load_verified, open_restored_single_voter, save_mvcc_snapshot};
    use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};

    use crate::common::wal_cfg;

    let root = test_dir("mvcc-snap-ttl-roundtrip");
    let src = root.join("src");
    let (store, _) = open(&src);

    // 1. Admit EVENT_TTL_EPOCH_KEY first (matching server startup), then write
    //    a 2s-leased Event and a permanent ConfigMap. Because the Event's
    //    mod_rev > epoch_rev, fallback legacy seeding cannot repair a dropped TTL.
    store
        .txn_blocking(TxnRequest::put(EVENT_TTL_EPOCH_KEY, b"v1".as_slice()))
        .unwrap();
    let cm_key = Bytes::from_static(b"/registry/configmaps/default/mvcc-keep-cm");
    let ev_key = Bytes::from_static(b"/registry/events/default/mvcc-2s-ev");
    store
        .txn_blocking(TxnRequest::put(cm_key.clone(), b"permanent".as_slice()))
        .unwrap();
    store
        .txn_blocking(TxnRequest {
            key: ev_key.clone(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"ephemeral-mvcc-event"),
                ttl_secs: Some(2),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })
        .unwrap();

    // 2. Save via `save_mvcc_snapshot` using the atomic `StoreCapture`.
    let cap = store.capture_blocking().unwrap();
    let snap_path = root.join("mvcc.rksnap");
    save_mvcc_snapshot(&cap, &snap_path, &SaveOptions::default()).unwrap();
    let loaded = load_verified(&snap_path).unwrap();
    assert_eq!(loaded.entries.len(), 3);
    assert_eq!(loaded.ttls, vec![(1, 2)]);
    store.shutdown();
    drop(store);

    // 3. Restore and open (even with legacy_event_ttl_secs = 2, the epoch marker
    //    forbids legacy seeding of post-epoch keys, so only the archive's
    //    preserved TTL can expire `ev_key`).
    let restored_dir = one_voter(&root, &snap_path);
    let cfg = RaftConfig {
        legacy_event_ttl_secs: 2,
        ..RaftConfig::default()
    };
    let (_, restored, _) = open_restored_single_voter(&restored_dir, wal_cfg(), cfg).unwrap();
    assert!(
        block_on(restored.get(&ev_key, None)).unwrap().0.is_some(),
        "restored 2s Event must exist immediately after open"
    );

    let deadline = Instant::now() + Duration::from_secs(6);
    while block_on(restored.get(&ev_key, None)).unwrap().0.is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        block_on(restored.get(&ev_key, None)).unwrap().0.is_none(),
        "post-epoch 2s Event saved via save_mvcc_snapshot must expire after restore"
    );
    assert!(
        block_on(restored.get(&cm_key, None)).unwrap().0.is_some(),
        "permanent ConfigMap must survive"
    );
    restored.shutdown();
}
