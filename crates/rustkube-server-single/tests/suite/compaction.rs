//! End-to-end integration tests for periodic time-based MVCC compaction in
//! `SingleNodeServer` (`RaftStore`).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rk_apiserver::{CompactionEvent, PeriodicCompactor};
use rk_raft_store::{OpenReport, RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, Revision, StoreError, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
use rustkube_server_single::{CompactionConfig, ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn single_node_periodic_compaction_reclaims_aged_revisions_and_preserves_recent() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.compaction = CompactionConfig::new(Duration::from_millis(30), Duration::from_millis(120));

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Commit an early wave of writes that should age past the 120ms retention window.
    let old_rev_1 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-a",
            "v1",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();
    let old_rev_2 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-a",
            "v2",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    // Wait briefly (< retention), then write a newer revision that should survive
    // the compaction of `old_rev_1` / `old_rev_2`.
    tokio::time::sleep(Duration::from_millis(70)).await;
    let recent_rev = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/compact-b",
            "fresh",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    // Wait for the periodic compactor to advance the replicated floor and
    // record the completed compaction stats through `old_rev_2`.
    let deadline = Instant::now() + Duration::from_secs(3);
    while (handle.store().compacted_revision() < old_rev_2
        || handle.compaction_stats().last_compacted_rev < old_rev_2.get())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let floor = handle.store().compacted_revision();
    assert!(
        floor >= old_rev_2,
        "expected periodic compaction to reach old_rev_2={old_rev_2}, got floor={floor}"
    );
    assert!(
        handle.store().compacted_rev() >= old_rev_2,
        "replicated compaction floor must advance durably"
    );
    assert!(
        matches!(
            handle
                .store()
                .get(b"/registry/configmaps/default/compact-a", Some(old_rev_1))
                .await,
            Err(StoreError::Compacted { .. })
        ),
        "history older than retention must return 410 Compacted"
    );

    // Recent write (or latest head) remains readable without error.
    let (latest, got_rev) = handle
        .store()
        .get(b"/registry/configmaps/default/compact-b", None)
        .await
        .unwrap();
    assert_eq!(latest.unwrap().value.as_ref(), b"fresh");
    assert!(got_rev >= recent_rev);

    let stats = handle.compaction_stats();
    assert!(stats.compactions >= 1, "expected >=1 compaction: {stats:?}");
    assert_eq!(stats.errors, 0, "unexpected compaction errors: {stats:?}");
    assert!(stats.last_compacted_rev >= old_rev_2.get());

    // Graceful shutdown must drain the compactor before closing RaftStore.
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn single_node_periodic_compaction_disabled_never_compacts() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.compaction = CompactionConfig::disabled();

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let r1 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/disabled",
            "v1",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();
    let _r2 = handle
        .store()
        .txn(TxnRequest::put(
            "/registry/configmaps/default/disabled",
            "v2",
        ))
        .await
        .unwrap()
        .committed_rev()
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;

    let stats = handle.compaction_stats();
    assert_eq!(stats.ticks, 0);
    assert_eq!(stats.compactions, 0);
    assert_eq!(
        handle.store().compacted_rev(),
        rk_raft_store::NEVER_COMPACTED
    );
    let (entry, _) = handle
        .store()
        .get(b"/registry/configmaps/default/disabled", Some(r1))
        .await
        .unwrap();
    assert_eq!(entry.unwrap().value.as_ref(), b"v1");

    handle.shutdown().await.unwrap();
}

/// Opens a durable single-voter `RaftStore` in `root` (both checkpoints retained,
/// no periodic checkpoints, so only the explicit ones below exist).
fn open_raft(root: &Path) -> (RaftStore, OpenReport) {
    let mut wal = LinuxStoreConfig::new(root.join("wal"));
    wal.geometry = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    wal.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    wal.allow_volatile = true;
    let cfg = RaftConfig {
        checkpoint_every_entries: 0,
        retain_checkpoints: 2,
        ..RaftConfig::default()
    };
    RaftStore::open_linux(wal, root.join("checkpoints"), cfg).unwrap()
}

async fn close_raft(store: RaftStore) {
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

async fn put(store: &RaftStore, key: &str, value: &str) -> Revision {
    store
        .txn(TxnRequest::put(key.to_owned(), value.to_owned()))
        .await
        .unwrap()
        .committed_rev()
        .unwrap()
}

/// Astra R1 P1-1: restore checkpoint B (live floor = B's head) over a lower
/// replicated floor and leave the store idle for the retention window. The
/// periodic compactor (the `PeriodicCompactor<RaftStore>` that
/// `SingleNodeServer` runs) must still propose `Compact(head)` and raise the
/// *replicated* floor to the head, so a later fallback to the older checkpoint A
/// + WAL replay keeps every revision that returned `410 Expired` under B expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_compaction_after_checkpoint_restore_survives_fallback_to_older_checkpoint() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Phase 1: history with a replicated floor below checkpoint A, then B.
    let mut revs = Vec::new();
    let (a, b) = {
        let (store, _) = open_raft(root);
        for i in 0..5 {
            revs.push(put(&store, "/registry/configmaps/default/k", &format!("v{i}")).await);
        }
        let replicated = revs[1];
        assert!(store.compact(replicated).await.unwrap() >= replicated);
        assert_eq!(store.compacted_rev(), replicated);
        let a = store.checkpoint().await.unwrap();
        for i in 5..8 {
            revs.push(put(&store, "/registry/configmaps/default/k", &format!("v{i}")).await);
        }
        let b = store.checkpoint().await.unwrap();
        assert!(b > a);
        close_raft(store).await;
        (a, b)
    };
    let (replicated, head) = (revs[1], revs[7]);

    // Phase 2: restored from B. The live floor already hides everything below the
    // head; the replicated floor is still `replicated`. Idle store + compactor.
    {
        let (store, report) = open_raft(root);
        assert_eq!(report.checkpoint_index, Some(b));
        assert_eq!(store.current_revision(), head);
        assert!(
            store.compacted_revision() >= head,
            "restore floor = B's head"
        );
        assert_eq!(store.compacted_rev(), replicated);

        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&targets);
        let (stop_tx, stop_rx) = watch::channel(false);
        let compactor = PeriodicCompactor::new(
            store.clone(),
            CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(80)),
        )
        .with_observer(move |ev| {
            if let CompactionEvent::Compacted { target, .. } = ev {
                seen.lock().unwrap().push(*target);
            }
        });
        let task = tokio::spawn(compactor.run(stop_rx));
        let deadline = Instant::now() + Duration::from_secs(5);
        while store.compacted_rev() < head && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            store.compacted_rev(),
            head,
            "the idle restored head must be compacted durably once it ages past retention"
        );
        assert!(
            targets.lock().unwrap().contains(&head),
            "Compact(head) proposed"
        );
        let _sent = stop_tx.send(true);
        let stats = task.await.unwrap();
        assert_eq!(stats.errors, 0);
        assert_eq!(
            store.current_revision(),
            head,
            "compaction wrote no revision"
        );
        close_raft(store).await;
    }

    // Phase 3: B rots; recovery falls back to A + WAL replay, which reproduces the
    // replicated `Compact(head)`: revisions expired under B stay expired.
    let b_file = root
        .join("checkpoints")
        .join(format!("checkpoint-{b:020}.chk"));
    let mut raw = std::fs::read(&b_file).unwrap();
    raw[20] ^= 0x10;
    std::fs::write(&b_file, &raw).unwrap();
    let (store, report) = open_raft(root);
    assert_eq!(report.checkpoint_index, Some(a));
    assert!(report.skipped_checkpoints.contains(&b), "{report:?}");
    assert_eq!(store.current_revision(), head);
    assert_eq!(store.compacted_rev(), head);
    assert!(store.compacted_revision() >= head);
    for &old in &revs[1..7] {
        let err = store
            .get(b"/registry/configmaps/default/k", Some(old))
            .await
            .expect_err("revision expired under B must stay expired after the fallback");
        assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
        assert_eq!(err.http_status(), 410);
    }
    let (latest, _) = store
        .get(b"/registry/configmaps/default/k", None)
        .await
        .unwrap();
    assert_eq!(latest.unwrap().value.as_ref(), b"v7");
    close_raft(store).await;
}
