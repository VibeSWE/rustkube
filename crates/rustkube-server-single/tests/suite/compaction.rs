//! End-to-end integration tests for periodic time-based MVCC compaction in
//! `SingleNodeServer` (`RaftStore`).

use std::time::{Duration, Instant};

use rk_store_api::{KvStore as _, StoreError, TxnRequest};
use rustkube_server_single::{CompactionConfig, ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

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

    // Wait for the periodic compactor to advance the replicated floor through `old_rev_2`.
    let deadline = Instant::now() + Duration::from_secs(3);
    while handle.store().compacted_revision() < old_rev_2 && Instant::now() < deadline {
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
