//! Integration tests covering ListWatch, KEP-3157 WatchList, 410 Gone relists,
//! zero-copy `Arc::ptr_eq`, secondary indexes, `rk-meta-soa` label selectors,
//! bounded channel backpressure, local periodic resync, memory cap enforcement,
//! graceful shutdown, and `SharedInformerFactory`.

use core::future::{Future, ready};
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rk_api_meta::{ListMeta, Status};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, Identity, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef,
    PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, watch_typed_mapped,
};
use rk_informer::{
    BackoffConfig, INDEX_BY_OWNER_UID, IndexDef, InformerClock, InformerConfig, InformerErrorKind,
    InformerEvent, MAX_SUBSCRIPTION_CAPACITY, ManualClock, OverflowPolicy, SharedIndexInformer,
    SharedInformerFactory, ShutdownController, SubscriptionConfig, SyncMode,
};
use rk_meta_soa::LabelSelector;

use crate::support::{TestNode, TestPod};

fn fast_config() -> (InformerConfig, Arc<ManualClock>) {
    let clock = ManualClock::instant();
    let cfg = InformerConfig::new()
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(50),
            max: Duration::from_millis(400),
            multiplier_x100: 200,
            jitter_percent: 20,
            seed: 42,
        });
    (cfg, clock)
}

#[tokio::test]
async fn list_watch_zero_copy_bookmarks_indexes_and_selectors() {
    let mock = MockClient::new();
    let p1 = TestPod::new("default", "web-0", "1")
        .with_node(Some("node-a"))
        .with_label("app", "web")
        .with_owner("rs-1");
    let p2 = TestPod::new("kube-system", "dns-0", "2")
        .with_node(Some("node-b"))
        .with_label("app", "dns")
        .with_owner("rs-2");
    p1.seed_into(&mock);
    p2.seed_into(&mock);

    let (watch_tx, watch_rx) = MockWatchStream::pair();
    mock.enqueue_watch(watch_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    informer
        .add_index(
            IndexDef::single("node_name", |p: &TestPod| p.node_name.clone()).expect("index def"),
        )
        .expect("add node_name index");
    informer
        .add_index(IndexDef::by_owner_uid())
        .expect("add owner_uid index");

    assert!(!informer.has_synced());
    let lister = informer.lister();

    let mut sub = informer
        .subscribe(SubscriptionConfig::new(32).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");
    let sync_log: Arc<Mutex<Vec<Arc<TestPod>>>> = Arc::new(Mutex::new(Vec::new()));
    let sync_log_c = Arc::clone(&sync_log);
    let _sync_guard = informer.add_sync_handler(move |ev| {
        sync_log_c.lock().unwrap().push(Arc::clone(ev.object()));
    });

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    assert!(informer.has_synced());
    assert_eq!(lister.len(), 2);

    // Receive the 2 initial Added events and assert zero-copy Arc::ptr_eq across
    // Lister, bounded EventSubscription, and inline SyncHandlerGuard!
    let ev1 = sub.recv().await.expect("ev1");
    let ev2 = sub.recv().await.expect("ev2");
    let added_a = match ev1 {
        InformerEvent::Added(a) => a,
        other => panic!("expected Added, got {other:?}"),
    };
    let added_b = match ev2 {
        InformerEvent::Added(b) => b,
        other => panic!("expected Added, got {other:?}"),
    };
    let lister_p1 = lister.get("default", "web-0").expect("web-0");
    let lister_p2 = lister.get("kube-system", "dns-0").expect("dns-0");
    assert!(Arc::ptr_eq(&lister_p1, &added_a));
    assert!(Arc::ptr_eq(&lister_p2, &added_b));
    {
        let logged = sync_log.lock().unwrap();
        assert_eq!(logged.len(), 2);
        assert!(Arc::ptr_eq(&lister_p1, &logged[0]));
        assert!(Arc::ptr_eq(&lister_p2, &logged[1]));
    }

    // Frozen snapshot captured BEFORE mutation stays immutable.
    let frozen = lister.snapshot();
    assert_eq!(frozen.len(), 2);

    // Bookmark advances RV cleanly without invoking handlers.
    watch_tx.push_event(ClientWatchEvent::bookmark("50"));
    // Push Modified moving web-0 from node-a -> node-b and changing phase.
    let p1_moved = TestPod::new("default", "web-0", "51")
        .with_node(Some("node-b"))
        .with_phase("Running")
        .with_label("app", "web")
        .with_owner("rs-1");
    watch_tx.push_event(ClientWatchEvent::Modified(p1_moved.to_raw()));

    let ev3 = sub.recv().await.expect("ev3 modified");
    match ev3 {
        InformerEvent::Modified { old, new } => {
            assert!(Arc::ptr_eq(&old, &lister_p1));
            assert_eq!(new.phase, "Running");
            let current = lister.get("default", "web-0").expect("updated web-0");
            assert!(Arc::ptr_eq(&current, &new));
        }
        other => panic!("expected Modified (no bookmark event), got {other:?}"),
    }
    assert_eq!(lister.last_resource_version(), "51");
    assert_eq!(informer.stats().bookmarks_received, 1);

    // Secondary index moved cleanly: node-a is empty, node-b now holds both pods!
    assert!(lister.by_index("node_name", "node-a").unwrap().is_empty());
    assert_eq!(lister.by_index("node_name", "node-b").unwrap().len(), 2);
    assert_eq!(
        lister.by_index(INDEX_BY_OWNER_UID, "rs-1").unwrap().len(),
        1
    );

    // Frozen snapshot still sees old node-a index and Pending phase!
    assert_eq!(frozen.by_index("node_name", "node-a").unwrap().len(), 1);
    assert_eq!(frozen.get("default", "web-0").unwrap().phase, "Pending");

    // Bloom-accelerated rk-meta-soa label selector queries.
    let sel = LabelSelector::parse("app=web").expect("parse selector");
    let matched = lister.list_by_selector(&sel);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].meta.name, "web-0");
    assert!(
        lister
            .list_namespace_by_selector("kube-system", &sel)
            .is_empty()
    );

    // Late secondary index registration backfills existing objects atomically.
    informer
        .add_index(IndexDef::single("phase", |p: &TestPod| Some(p.phase.clone())).unwrap())
        .expect("late add_index");
    assert_eq!(lister.by_index("phase", "Running").unwrap().len(), 1);
    assert_eq!(lister.by_index("phase", "Pending").unwrap().len(), 1);

    // Duplicate index & unknown index errors.
    let dup = informer
        .add_index(IndexDef::single("phase", |p: &TestPod| Some(p.phase.clone())).unwrap())
        .unwrap_err();
    assert_eq!(dup.kind(), InformerErrorKind::DuplicateIndex);
    let missing = lister.by_index("nonexistent", "x").unwrap_err();
    assert_eq!(missing.kind(), InformerErrorKind::IndexNotFound);

    // Delete event cleans cache + secondary indexes + rk-meta-soa.
    watch_tx.push_event(ClientWatchEvent::Deleted(p2.to_raw()));
    let ev4 = sub.recv().await.expect("ev4 deleted");
    assert!(matches!(ev4, InformerEvent::Deleted(d) if d.meta.name == "dns-0"));
    assert_eq!(lister.len(), 1);
    assert!(lister.get("kube-system", "dns-0").is_none());
    assert_eq!(lister.by_index("node_name", "node-b").unwrap().len(), 1);
    assert!(
        lister
            .by_index(INDEX_BY_OWNER_UID, "rs-2")
            .unwrap()
            .is_empty()
    );

    shutdown.shutdown();
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn watch_list_replacement_respects_staging_capacity() {
    let mock = MockClient::new();
    let (first, stream) = MockWatchStream::pair();
    let pod = |ns, rv, node| TestPod::new(ns, "pod", rv).with_node(Some(node)).to_raw();
    first.push_event(ClientWatchEvent::Added(pod("a", "9", "old")));
    first.push_event(ClientWatchEvent::initial_events_end_bookmark("10"));
    first.push_event(ClientWatchEvent::error(Status::expired("compacted")));
    mock.enqueue_watch(stream);

    // Same name, different namespaces. Even a queued end bookmark cannot
    // authorize publication of a snapshot that exceeded the global cap.
    let (large, stream) = MockWatchStream::pair();
    large.push_event(ClientWatchEvent::Added(pod("a", "11", "rejected")));
    large.push_event(ClientWatchEvent::Added(pod("b", "12", "overflow")));
    large.push_event(ClientWatchEvent::initial_events_end_bookmark("13"));
    mock.enqueue_watch(stream);

    // Updating a staged key at capacity costs no slot. Deleting it releases
    // the slot even when the next object belongs to a different namespace.
    let (retry, stream) = MockWatchStream::pair();
    retry.push_event(ClientWatchEvent::Added(pod("b", "14", "temporary")));
    retry.push_event(ClientWatchEvent::Modified(pod("b", "15", "moved")));
    retry.push_event(ClientWatchEvent::Deleted(pod("b", "16", "moved")));
    retry.push_event(ClientWatchEvent::Added(pod("a", "17", "new")));
    mock.enqueue_watch(stream);

    let reached_retry = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&reached_retry);
    let (cfg, _) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::with_transform(
        cfg.with_sync_mode(SyncMode::WatchList).with_max_objects(1),
        Arc::new(move |p| {
            if p.meta.resource_version == "17" {
                signal.notify_one();
            }
        }),
    )
    .unwrap();
    informer
        .add_index(IndexDef::single("node", |p: &TestPod| p.node_name.clone()).unwrap())
        .unwrap();
    let lister = informer.lister();
    let mut sub = informer.add_event_handler(8).unwrap();
    let shutdown = ShutdownController::new();
    let inf = informer.clone();
    let sig = shutdown.signal();
    let task = tokio::spawn(async move { inf.run(&mock, sig).await });

    tokio::time::timeout(Duration::from_secs(2), reached_retry.notified())
        .await
        .expect("retry reached the replacement");
    assert_eq!(informer.stats().capacity_rejections, 1);
    assert_eq!(informer.stats().bookmarks_received, 1);
    assert_eq!(informer.initial_dispatch_rv(), Some("10"));
    assert_eq!(lister.last_resource_version(), "10");
    assert_eq!(lister.index_keys("node").unwrap(), ["old"]);
    let cached = lister.get("a", "pod").unwrap();
    assert!(matches!(sub.try_recv(), Ok(InformerEvent::Added(p)) if Arc::ptr_eq(&p, &cached)));
    assert!(sub.try_recv().is_err());

    retry.push_event(ClientWatchEvent::initial_events_end_bookmark("18"));
    let delta = tokio::time::timeout(Duration::from_secs(2), sub.recv()).await;
    shutdown.shutdown();
    task.await.unwrap().unwrap();
    let Some(InformerEvent::Modified { old, new }) = delta.expect("replacement committed") else {
        panic!("expected one modification of the original pod");
    };
    assert!(Arc::ptr_eq(&old, &cached));
    assert!(Arc::ptr_eq(&new, &lister.get("a", "pod").unwrap()));
    assert_eq!(new.meta.resource_version, "17");
    assert_eq!(lister.last_resource_version(), "18");
    assert_eq!(informer.initial_dispatch_rv(), Some("10"));
    assert_eq!(lister.index_keys("node").unwrap(), ["new"]);
    assert_eq!(lister.len(), 1);
    assert!(sub.try_recv().is_err());
    assert_eq!(informer.stats().watches, 3);
    assert_eq!(informer.stats().lists, 0);
}

#[tokio::test]
async fn watch_list_initial_sync_and_early_eof_recovery() {
    let mock = MockClient::new();

    // First WatchList stream closes prematurely BEFORE initial-events-end bookmark!
    let (bad_tx, bad_rx) = MockWatchStream::pair();
    bad_tx.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "partial-0", "5").to_raw(),
    ));
    bad_tx.close();
    mock.enqueue_watch(bad_rx);

    // Second WatchList stream delivers ADDED* -> initial-events-end bookmark -> live events.
    let (wl_tx, wl_rx) = MockWatchStream::pair();
    mock.enqueue_watch(wl_rx);

    let (cfg, clock) = fast_config();
    let cfg = cfg.with_sync_mode(SyncMode::WatchList);
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let lister = informer.lister();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(32).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    // Stream initial WatchList events: add p1, add p2, delete p2 before bookmark!
    let p1 = TestPod::new("default", "wl-1", "10").with_node(Some("n1"));
    let p2 = TestPod::new("default", "wl-2", "11").with_node(Some("n2"));
    wl_tx.push_event(ClientWatchEvent::Added(p1.to_raw()));
    wl_tx.push_event(ClientWatchEvent::Added(p2.to_raw()));
    wl_tx.push_event(ClientWatchEvent::Deleted(p2.to_raw()));

    // Before initial-events-end bookmark, has_synced must remain false and cache empty!
    tokio::task::yield_now().await;
    assert!(!informer.has_synced());
    assert!(lister.is_empty());

    // Emit initial-events-end bookmark -> atomic commit + has_synced = true!
    wl_tx.push_event(ClientWatchEvent::initial_events_end_bookmark("20"));
    informer.wait_for_sync().await.expect("watchlist sync");
    assert!(informer.has_synced());
    assert_eq!(lister.len(), 1);
    assert!(lister.get("default", "wl-1").is_some());
    assert!(lister.get("default", "partial-0").is_none());
    assert_eq!(lister.last_resource_version(), "20");
    assert_eq!(informer.stats().lists, 0); // WatchList never called List!
    assert_eq!(informer.stats().watches, 2); // 1 failed + 1 succeeded
    assert!(!clock.recorded_sleeps().is_empty());

    let ev1 = sub.recv().await.expect("initial Added");
    assert!(matches!(ev1, InformerEvent::Added(p) if p.meta.name == "wl-1"));

    // Live events continue seamlessly on the SAME WatchList stream (watches stays 2!).
    let p3 = TestPod::new("default", "wl-3", "21").with_phase("Running");
    wl_tx.push_event(ClientWatchEvent::Added(p3.to_raw()));
    let ev2 = sub.recv().await.expect("live Added");
    assert!(matches!(ev2, InformerEvent::Added(p) if p.meta.name == "wl-3"));
    assert_eq!(lister.len(), 2);
    assert_eq!(informer.stats().watches, 2);

    shutdown.shutdown();
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn gone_410_both_open_and_midstream_triggers_relist_with_exact_synthetic_deltas() {
    let mock = MockClient::new();
    let keep_same = TestPod::new("default", "keep", "10").with_uid("uid-keep");
    let to_modify = TestPod::new("default", "mod", "11")
        .with_uid("uid-mod")
        .with_node(Some("node-1"));
    let to_delete = TestPod::new("default", "gone", "12").with_uid("uid-gone");
    let to_recreate = TestPod::new("default", "reborn", "13").with_uid("uid-old");
    keep_same.seed_into(&mock);
    to_modify.seed_into(&mock);
    to_delete.seed_into(&mock);
    to_recreate.seed_into(&mock);

    // Watch #1 opens cleanly, then sends mid-stream 410 Expired error!
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);

    let (cfg, clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    informer
        .add_index(IndexDef::single("node", |p: &TestPod| p.node_name.clone()).unwrap())
        .unwrap();
    let lister = informer.lister();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(64).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    let keep_arc_before = lister.get("default", "keep").expect("keep before");
    for _ in 0..4 {
        let _ = sub.recv().await.expect("initial added");
    }

    // Mutate mock server state while watch is about to expire (410):
    // - `keep`: unchanged (same RV "10" and UID "uid-keep") -> NO Modified event, Arc::ptr_eq preserved!
    // - `mod`: updated to RV "30", moved to node-2 -> synthetic Modified
    // - `gone`: deleted -> synthetic Deleted
    // - `reborn`: deleted & recreated with new UID "uid-new" -> synthetic Deleted(old) + Added(new)
    // - `fresh`: newly created -> synthetic Added
    let ctx = RequestContext::new(Identity::apiserver());
    mock.delete(&ctx, &to_delete.obj_ref(), &DeleteOptions::default())
        .await
        .expect("delete gone");
    TestPod::new("default", "mod", "30")
        .with_uid("uid-mod")
        .with_node(Some("node-2"))
        .with_phase("Running")
        .seed_into(&mock);
    TestPod::new("default", "reborn", "31")
        .with_uid("uid-new")
        .seed_into(&mock);
    TestPod::new("default", "fresh", "32")
        .with_node(Some("node-2"))
        .seed_into(&mock);

    // Enqueue Watch #2 (for after relist #1), AND inject a 410 Gone on watch open
    // right after watch #2 to verify watch-open 410 triggers relist #2 too!
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w2_rx);

    // Trigger mid-stream 410 Expired on Watch #1!
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("compacted RV")));

    // Collect the exact 5 synthetic delta events from relist #1, in the
    // install-before-withdraw order `replace_map` guarantees:
    // 1. Added(fresh) / Modified(mod)            (installs, key order)
    // 2. Deleted(reborn uid-old), Added(reborn uid-new) (adjacent pair)
    // 3. Deleted(gone)                            (absent keys LAST)
    let mut order: Vec<&'static str> = Vec::new();
    for _ in 0..5 {
        match sub.recv().await.expect("relist delta") {
            InformerEvent::Deleted(p) if p.meta.name == "gone" => order.push("del-gone"),
            InformerEvent::Deleted(p) if p.meta.name == "reborn" && p.meta.uid == "uid-old" => {
                order.push("del-reborn-old");
            }
            InformerEvent::Added(p) if p.meta.name == "fresh" => order.push("add-fresh"),
            InformerEvent::Added(p) if p.meta.name == "reborn" && p.meta.uid == "uid-new" => {
                order.push("add-reborn-new");
            }
            InformerEvent::Modified { old, new } if new.meta.name == "mod" => {
                assert_eq!(old.meta.resource_version, "11");
                assert_eq!(new.meta.resource_version, "30");
                order.push("mod-mod");
            }
            other => panic!("unexpected relist delta: {other:?}"),
        }
    }
    assert_eq!(
        order,
        [
            "add-fresh",
            "mod-mod",
            "del-reborn-old",
            "add-reborn-new",
            "del-gone"
        ],
        "relist deltas must install before they withdraw"
    );

    // Unchanged object preserved exact Arc pointer identity (zero churn!).
    let keep_arc_after = lister.get("default", "keep").expect("keep after");
    assert!(Arc::ptr_eq(&keep_arc_before, &keep_arc_after));
    assert!(informer.has_synced());
    assert_eq!(lister.len(), 4);
    assert!(lister.by_index("node", "node-1").unwrap().is_empty());
    assert_eq!(lister.by_index("node", "node-2").unwrap().len(), 2);
    assert_eq!(informer.stats().relists, 1);

    // Now test 410 Gone on watch OPEN (after w2 closes with transient StreamClosed):
    // First enqueue w3 for after relist #2, inject 410 on `/api/v1/pods` for the watch open,
    // and close w2 cleanly.
    let (_w3_tx, w3_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w3_rx);
    mock.inject_error(
        "/api/v1/pods",
        ClientError::from_status(Status::gone("rv gone")),
    );
    w2_tx.close();

    // Wait until relist #2 completes.
    for _ in 0..200 {
        if informer.stats().relists >= 2 && informer.stats().lists >= 3 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.stats().relists, 2);
    assert!(informer.stats().lists >= 3);
    assert!(informer.has_synced());
    assert!(clock.recorded_sleeps().len() >= 2);

    shutdown.shutdown();
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn transient_errors_reconnect_without_relist_and_respect_retry_after() {
    let mock = MockClient::new();
    TestPod::new("default", "p1", "1").seed_into(&mock);

    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    let (_w3_tx, w3_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);
    mock.enqueue_watch(w3_rx);

    let (cfg, clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let lister = informer.lister();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(16).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    let _ = sub.recv().await.expect("initial p1");

    // Push a transient StreamClosed error on w1, then a 429 TooManyRequests (Retry-After: 3s) on w2!
    w1_tx.push_error(ClientError::stream_closed("eof"));
    w2_tx.push_error(ClientError::from_status(Status::too_many_requests(
        "slow down",
        3,
    )));

    for _ in 0..200 {
        if informer.stats().watches >= 3 {
            break;
        }
        tokio::task::yield_now().await;
    }

    assert!(informer.has_synced());
    assert_eq!(informer.stats().lists, 1); // ZERO relists!
    assert_eq!(informer.stats().relists, 0);
    assert_eq!(informer.stats().watches, 3);
    assert_eq!(lister.len(), 1);
    // Second sleep must honor Retry-After >= 3s.
    let sleeps = clock.recorded_sleeps();
    assert!(sleeps.iter().any(|d| *d >= Duration::from_secs(3)));

    shutdown.shutdown();
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn bounded_backpressure_resync_and_memory_cap_enforcement() {
    let mock = MockClient::new();
    TestPod::new("default", "p1", "1").seed_into(&mock);
    TestPod::new("default", "p2", "2").seed_into(&mock);

    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let clock = ManualClock::paused();
    let cfg = InformerConfig::new()
        .with_max_objects(2) // Tight cap: allows p1 & p2, rejects p3!
        .with_resync_period(Some(Duration::from_secs(10)))
        .with_clock(InformerClock::Manual(Arc::clone(&clock)));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let lister = informer.lister();

    // Subscriber A: tiny bounded queue (cap 2), DropAndFlagResync (never stalls hub!).
    let mut lagging_sub = informer.add_event_handler(2).expect("lagging sub");
    // Subscriber B: healthy larger bounded queue.
    let mut healthy_sub = informer
        .subscribe(SubscriptionConfig::new(64).with_overflow_policy(OverflowPolicy::Wait))
        .expect("healthy sub");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    assert_eq!(lister.len(), 2);
    let _ = healthy_sub.recv().await.expect("h1");
    let _ = healthy_sub.recv().await.expect("h2");

    // Modifying existing p1 works cleanly even at max_objects=2 capacity!
    for rev in 4..10 {
        w_tx.push_event(ClientWatchEvent::Modified(
            TestPod::new("default", "p1", &rev.to_string())
                .with_phase(&format!("Phase{rev}"))
                .to_raw(),
        ));
    }

    for _ in 0..6 {
        let ev = healthy_sub.recv().await.expect("healthy mod");
        assert!(matches!(ev, InformerEvent::Modified { .. }));
    }
    assert_eq!(lister.len(), 2);
    assert_eq!(informer.stats().capacity_rejections, 0);

    // Lagging subscriber dropped overflow events without blocking healthy_sub!
    assert!(lagging_sub.dropped_events() >= 6);
    assert!(lagging_sub.needs_resync());
    assert!(lagging_sub.clear_resync_flag());
    assert!(!lagging_sub.needs_resync());

    // Drain lagging_sub's 2 buffered items so it can observe periodic Resync.
    while lagging_sub.try_recv().is_ok() {}

    // Wait for resync timer to park on ManualClock::paused(), then advance 10s!
    for _ in 0..50 {
        if clock.pending_waiters() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(clock.pending_waiters() >= 1);
    clock.advance(Duration::from_secs(10));

    let r1 = healthy_sub.recv().await.expect("resync 1");
    let r2 = healthy_sub.recv().await.expect("resync 2");
    assert!(r1.is_resync() && r2.is_resync());
    // Zero-copy: resync Arc pointers equal Lister Arc pointers!
    let p1_arc = lister.get("default", "p1").unwrap();
    let p2_arc = lister.get("default", "p2").unwrap();
    assert!(Arc::ptr_eq(r1.object(), &p1_arc));
    assert!(Arc::ptr_eq(r2.object(), &p2_arc));
    // Zero extra API server calls during periodic resync!
    assert_eq!(informer.stats().lists, 1);
    assert_eq!(informer.stats().resyncs, 1);

    // Late subscriber with `seed_initial_snapshot = true` immediately gets snapshot!
    let mut late_sub = informer
        .subscribe(SubscriptionConfig::new(8).with_initial_snapshot(true))
        .expect("late sub");
    let s1 = late_sub.try_recv().expect("seed 1");
    let s2 = late_sub.try_recv().expect("seed 2");
    assert!(matches!(s1, InformerEvent::Added(a) if Arc::ptr_eq(&a, &p1_arc)));
    assert!(matches!(s2, InformerEvent::Added(a) if Arc::ptr_eq(&a, &p2_arc)));

    shutdown.shutdown();
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn factory_shares_informers_and_manages_lifecycle() {
    let mock = MockClient::new();
    TestPod::new("default", "app-0", "1").seed_into(&mock);
    TestNode::new("node-0", "2", true).seed_into(&mock);

    let (pod_tx, pod_rx) = MockWatchStream::pair();
    let (node_tx, node_rx) = MockWatchStream::pair();
    // Order watches are opened depends on task poll order, so route typed streams cleanly:
    // Both TestPod and TestNode share MockClient's watch queue; push events only after sync.
    mock.enqueue_watch(pod_rx);
    mock.enqueue_watch(node_rx);

    let (cfg, _clock) = fast_config();
    let factory = SharedInformerFactory::with_default_config(mock.clone(), cfg);

    let pods_a = factory.informer::<TestPod>().expect("pods a");
    let pods_b = factory.informer::<TestPod>().expect("pods b");
    let nodes = factory.informer::<TestNode>().expect("nodes");

    // Cluster-scoped resource rejects Namespaced scope!
    let bad = factory.informer_with::<TestNode>(
        InformerConfig::new().with_scope(NamespaceScope::namespaced("default")),
    );
    assert_eq!(bad.unwrap_err().kind(), InformerErrorKind::InvalidConfig);

    assert_eq!(factory.registered_count(), 2);

    let handle = factory.start().expect("factory start");
    assert_eq!(handle.running_count(), 2);

    handle.wait_for_cache_sync().await.expect("factory sync");
    assert!(factory.all_synced());

    // Both handles to TestPod share the exact same cache & Arc<TestPod> pointer!
    let a_pod = pods_a.lister().get("default", "app-0").expect("a pod");
    let b_pod = pods_b.lister().get("default", "app-0").expect("b pod");
    assert!(Arc::ptr_eq(&a_pod, &b_pod));

    let n0 = nodes.lister().get_cluster("node-0").expect("node-0");
    assert!(n0.ready);

    drop(pod_tx);
    drop(node_tx);
    let results = handle.shutdown_and_join().await;
    assert_eq!(results.len(), 2);
    for r in results {
        assert!(r.is_ok());
    }
}

#[tokio::test]
async fn shutdown_before_sync_cancels_wait_for_sync() {
    let mock = MockClient::new();
    mock.inject_error("/api/v1/pods", ClientError::transport("offline"));

    let clock = ManualClock::paused();
    let cfg = InformerConfig::new().with_clock(InformerClock::Manual(Arc::clone(&clock)));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    let waiter = {
        let inf = informer.clone();
        tokio::spawn(async move { inf.wait_for_sync().await })
    };

    for _ in 0..50 {
        if clock.pending_waiters() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    shutdown.shutdown();
    runner.await.unwrap().expect("runner exits cleanly");
    let err = waiter.await.unwrap().expect_err("wait_for_sync cancelled");
    assert_eq!(err.kind(), InformerErrorKind::Cancelled);
    assert!(!informer.has_synced());
}

#[test]
fn backoff_config_validation_growth_jitter_and_reset() {
    let bad_zero = BackoffConfig {
        initial: Duration::ZERO,
        ..BackoffConfig::default()
    };
    assert_eq!(
        bad_zero.validate().unwrap_err().kind(),
        InformerErrorKind::InvalidConfig
    );

    let bad_order = BackoffConfig {
        initial: Duration::from_secs(5),
        max: Duration::from_secs(1),
        ..BackoffConfig::default()
    };
    assert_eq!(
        bad_order.validate().unwrap_err().kind(),
        InformerErrorKind::InvalidConfig
    );

    let bad_mult = BackoffConfig {
        multiplier_x100: 50,
        ..BackoffConfig::default()
    };
    assert_eq!(
        bad_mult.validate().unwrap_err().kind(),
        InformerErrorKind::InvalidConfig
    );

    let bad_jitter = BackoffConfig {
        jitter_percent: 101,
        ..BackoffConfig::default()
    };
    assert_eq!(
        bad_jitter.validate().unwrap_err().kind(),
        InformerErrorKind::InvalidConfig
    );

    // Zero jitter -> exact exponential growth capped at max.
    let cfg = BackoffConfig {
        initial: Duration::from_millis(100),
        max: Duration::from_millis(350),
        multiplier_x100: 200,
        jitter_percent: 0,
        seed: 1,
    };
    let mut state = cfg.state();
    assert_eq!(state.next_delay(None), Duration::from_millis(100));
    assert_eq!(state.next_delay(None), Duration::from_millis(200));
    assert_eq!(state.next_delay(None), Duration::from_millis(350));
    assert_eq!(state.next_delay(Some(2)), Duration::from_secs(2));
    assert_eq!(state.attempts(), 4);
    state.reset();
    assert_eq!(state.attempts(), 0);
    assert_eq!(state.next_delay(None), Duration::from_millis(100));

    // Deterministic jitter stays within ±25% of initial.
    let jcfg = BackoffConfig {
        initial: Duration::from_millis(1000),
        max: Duration::from_secs(10),
        multiplier_x100: 200,
        jitter_percent: 25,
        seed: 12345,
    };
    let mut j1 = jcfg.state();
    let mut j2 = jcfg.state();
    let d1 = j1.next_delay(None);
    let d2 = j2.next_delay(None);
    assert_eq!(d1, d2);
    assert!(d1 >= Duration::from_millis(750) && d1 <= Duration::from_millis(1250));
}

#[test]
fn config_and_key_validation_reject_invalid_inputs() {
    assert_eq!(
        InformerConfig::new()
            .with_max_objects(0)
            .validate(true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        InformerConfig::new()
            .with_resync_period(Some(Duration::ZERO))
            .validate(true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        InformerConfig::new()
            .with_watch_timeout_seconds(-1)
            .validate(true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        SubscriptionConfig::new(0).validate().unwrap_err().kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        IndexDef::<TestPod>::single("", |_| None)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );

    let empty_name = rk_api_meta::ObjectMeta::default();
    assert_eq!(
        rk_informer::ObjectKey::from_meta(&empty_name, true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidObject
    );
    let cluster_with_ns = rk_api_meta::ObjectMeta {
        namespace: "default".to_owned(),
        name: "node-1".to_owned(),
        ..rk_api_meta::ObjectMeta::default()
    };
    assert_eq!(
        rk_informer::ObjectKey::from_meta(&cluster_with_ns, false)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidObject
    );
}

#[tokio::test]
async fn wait_overflow_policy_cancels_cleanly_on_shutdown() {
    let mock = MockClient::new();
    for i in 0..8 {
        TestPod::new("default", &format!("pod-{i}"), "1").seed_into(&mock);
    }
    let (_tx, rx) = MockWatchStream::pair();
    mock.enqueue_watch(rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    // Tiny capacity=1 with OverflowPolicy::Wait and nobody reading -> blocks dispatch_batch!
    let _blocked_sub = informer
        .subscribe(SubscriptionConfig::new(1).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    // Even though _blocked_sub isn't draining, wait_for_sync() completes immediately once store is populated!
    informer
        .wait_for_sync()
        .await
        .expect("sync completes without deadlock");
    assert_eq!(informer.lister().len(), 8);

    // Shutdown unblocks the waiting subscriber send cleanly!
    shutdown.shutdown();
    runner
        .await
        .unwrap()
        .expect("clean shutdown under wait backpressure");
}

#[tokio::test]
async fn soa_symbol_table_reclaims_memory_under_ephemeral_churn() {
    let mock = MockClient::new();
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    // Prime the lazily-initialized SoA index so ephemeral churn exercises epoch sweep reclamation.
    assert!(
        informer
            .lister()
            .list_by_selector(&LabelSelector::default())
            .is_empty()
    );

    // Churn 2,500 short-lived pods with 5,000 unique names & labels (> 4x SWEEP_EVERY = 1024).
    for i in 0..2500u64 {
        let name = format!("ephemeral-job-{i}");
        let pod = TestPod::new("default", &name, &(i * 2 + 1).to_string())
            .with_label("job-id", &format!("j-{i}"));
        w_tx.push_event(ClientWatchEvent::Added(pod.to_raw()));
        w_tx.push_event(ClientWatchEvent::Deleted(pod.to_raw()));
    }
    w_tx.push_event(ClientWatchEvent::bookmark("99999"));

    for _ in 0..500 {
        if informer.lister().last_resource_version() == "99999" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.lister().len(), 0);
    // Epoch sweep must have reclaimed dead ephemeral symbols so live symbol count stays bounded
    // near SWEEP_EVERY (1024) rather than growing linearly to 5,000+.
    let stats = informer.stats();
    assert!(
        stats.soa_live_symbols <= 1100,
        "expected bounded live symbols (<= 1100 vs 5000+ churned), got {}",
        stats.soa_live_symbols
    );

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

// =========================================================================
// Regression tests for all 7 P1 + 6 P2 review findings
// =========================================================================

/// Scripted `RkClient` test double allowing exact control over `ListMeta`
/// (including empty/`"0"` RVs and pagination `continue_` tokens), recording
/// `ListOptions.limit`, and serving scripted `MockWatchStream`s.
#[derive(Clone, Default)]
struct ScriptedListWatchClient {
    inner: Arc<Mutex<ScriptedState>>,
}

#[derive(Default)]
struct ScriptedState {
    list_pages: VecDeque<Result<ListResult<RawObject>, ClientError>>,
    watches: VecDeque<MockWatchStream>,
    recorded_limits: Vec<i64>,
    recorded_watch_rvs: Vec<String>,
}

impl ScriptedListWatchClient {
    fn enqueue_list_page(&self, page: Result<ListResult<RawObject>, ClientError>) {
        self.inner.lock().unwrap().list_pages.push_back(page);
    }

    fn enqueue_watch(&self, stream: MockWatchStream) {
        self.inner.lock().unwrap().watches.push_back(stream);
    }

    fn recorded_limits(&self) -> Vec<i64> {
        self.inner.lock().unwrap().recorded_limits.clone()
    }

    fn recorded_watch_rvs(&self) -> Vec<String> {
        self.inner.lock().unwrap().recorded_watch_rvs.clone()
    }
}

impl RkClient for ScriptedListWatchClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Protobuf
    }

    fn get(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("get unused")))
    }

    fn list(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let mut guard = self.inner.lock().unwrap();
        guard.recorded_limits.push(opts.limit);
        let res = guard
            .list_pages
            .pop_front()
            .unwrap_or_else(|| Err(ClientError::transport("no scripted list page")));
        ready(res)
    }

    fn create(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("create unused")))
    }

    fn update(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("update unused")))
    }

    fn patch(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("patch unused")))
    }

    fn delete(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        ready(Err(ClientError::transport("delete unused")))
    }

    fn delete_collection(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        ready(Err(ClientError::transport("delete_collection unused")))
    }

    fn watch(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let mut guard = self.inner.lock().unwrap();
        guard.recorded_watch_rvs.push(opts.resource_version.clone());
        let res = guard
            .watches
            .pop_front()
            .ok_or_else(|| ClientError::transport("no scripted watch"));
        ready(res)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn update_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn create_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }
}

/// P1-1: Concurrent `add_index` + live cache mutations must serialize snapshot
/// publication so generation N can NEVER overwrite generation N+1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_concurrent_add_index_and_mutations_preserve_monotonic_generations() {
    let mock = MockClient::new();
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let lister = informer.lister();

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");

    let done = Arc::new(AtomicBool::new(false));
    let done_reader = Arc::clone(&done);
    let reader_lister = lister.clone();
    let reader_task = tokio::spawn(async move {
        let mut max_seen_gen = 0u64;
        let sel = LabelSelector::parse("tier=hot").expect("selector");
        while !done_reader.load(Ordering::Acquire) {
            let snap = reader_lister.snapshot();
            assert!(
                snap.generation() >= max_seen_gen,
                "snapshot generation regressed: {} < {}",
                snap.generation(),
                max_seen_gen
            );
            max_seen_gen = snap.generation();
            let matched = reader_lister.list_by_selector(&sel);
            assert!(matched.len() <= 200);
            tokio::task::yield_now().await;
        }
    });

    // Concurrently push 200 live pod upserts while another task registers 40 secondary indexes.
    let index_inf = informer.clone();
    let indexer_task = tokio::spawn(async move {
        for idx in 0..40usize {
            let name = format!("dyn_idx_{idx}");
            let def = IndexDef::single(&name, |p: &TestPod| p.node_name.clone()).expect("def");
            index_inf.add_index(def).expect("add_index");
            tokio::task::yield_now().await;
        }
    });

    for rev in 1..=200u64 {
        let pod = TestPod::new("default", &format!("p-{rev}"), &rev.to_string())
            .with_node(Some("node-z"))
            .with_label("tier", "hot");
        w_tx.push_event(ClientWatchEvent::Added(pod.to_raw()));
    }
    w_tx.push_event(ClientWatchEvent::bookmark("9999"));

    indexer_task.await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while lister.last_resource_version() != "9999" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("runner processes all 200 pods and bookmark 9999");
    done.store(true, Ordering::Release);
    reader_task.await.unwrap();

    // Latest snapshot must contain ALL 200 pods AND ALL 40 dynamically registered indexes!
    let final_snap = lister.snapshot();
    assert_eq!(final_snap.len(), 200);
    assert_eq!(final_snap.last_resource_version(), "9999");
    for idx in 0..40usize {
        let name = format!("dyn_idx_{idx}");
        let entries = final_snap.by_index(&name, "node-z").expect("index exists");
        assert_eq!(entries.len(), 200, "index {name} missing entries");
    }

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// P1-2: Live watch capacity rejection must NEVER swallow the object or advance
/// resume RV past it; instead it backs off and triggers a full relist until
/// capacity is available.
#[tokio::test]
async fn p1_2_live_watch_capacity_rejection_never_advances_rv_and_triggers_relist() {
    let mock = MockClient::new();
    let p1 = TestPod::new("default", "p1", "1");
    let p2 = TestPod::new("default", "p2", "2");
    p1.seed_into(&mock);
    p2.seed_into(&mock);

    let (w1_tx, w1_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);

    let (cfg, _clock) = fast_config();
    let cfg = cfg.with_max_objects(2);
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let lister = informer.lister();

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    w1_tx.push_event(ClientWatchEvent::bookmark("10"));
    for _ in 0..200 {
        if lister.last_resource_version() == "10" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lister.last_resource_version(), "10");

    // Server now has 3 objects (> max_objects=2).
    let p3 = TestPod::new("default", "p3-over-cap", "11");
    p3.seed_into(&mock);

    // Push Added(p3, rv=11) followed by Modified(p1, rv=12) on the same stream.
    w1_tx.push_event(ClientWatchEvent::Added(p3.to_raw()));
    w1_tx.push_event(ClientWatchEvent::Modified(
        TestPod::new("default", "p1", "12")
            .with_phase("Running")
            .to_raw(),
    ));

    // Wait until capacity rejection + relist attempt occur.
    for _ in 0..200 {
        let st = informer.stats();
        if st.capacity_rejections >= 2 && st.relists >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // RV must NOT have advanced to "11" or "12", p1 must NOT have been silently
    // mutated past the dropped p3, and p1/p2 must not have been evicted!
    assert_eq!(lister.last_resource_version(), "10");
    assert_eq!(lister.len(), 2);
    assert_eq!(lister.get("default", "p1").unwrap().phase, "Pending");
    assert!(lister.get("default", "p3-over-cap").is_none());
    assert!(informer.stats().capacity_rejections >= 1);
    assert!(informer.stats().relists >= 1);

    // Free space on the server by deleting p2; enqueue watch #2 and verify full recovery!
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w2_rx);
    let ctx = RequestContext::new(Identity::apiserver());
    mock.delete(&ctx, &p2.obj_ref(), &DeleteOptions::default())
        .await
        .expect("delete p2");

    for _ in 0..500 {
        if lister.get("default", "p3-over-cap").is_some() && lister.get("default", "p2").is_none() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lister.len(), 2);
    assert!(lister.get("default", "p1").is_some());
    assert!(lister.get("default", "p3-over-cap").is_some());
    assert!(lister.get("default", "p2").is_none());

    drop(w2_tx);
    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// P1-3: Seeded subscriptions (`seed_initial_snapshot = true`) must capture the
/// initial snapshot and register atomically so no subscriber ever observes a
/// duplicate `Added`, stale `Added`, or missed event under concurrent mutations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_3_atomic_seeded_subscription_has_zero_gaps_or_duplicates() {
    let mock = MockClient::new();
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");

    // Continuously mutate objects while spawning 16 staggered seeded subscribers.
    let sub_inf = informer.clone();
    let sub_task = tokio::spawn(async move {
        let mut subs = Vec::new();
        for _ in 0..16 {
            let sub = sub_inf
                .subscribe(
                    SubscriptionConfig::new(2048)
                        .with_initial_snapshot(true)
                        .with_overflow_policy(OverflowPolicy::Wait),
                )
                .expect("seeded subscribe");
            subs.push(sub);
            tokio::task::yield_now().await;
        }
        subs
    });

    let mut rv = 10u64;
    for i in 0..120u64 {
        rv += 1;
        let name = format!("pod-{i}");
        let p_add = TestPod::new("default", &name, &rv.to_string()).with_phase("Pending");
        w_tx.push_event(ClientWatchEvent::Added(p_add.to_raw()));
        rv += 1;
        let p_mod = TestPod::new("default", &name, &rv.to_string()).with_phase("Running");
        w_tx.push_event(ClientWatchEvent::Modified(p_mod.to_raw()));
        if i % 2 == 0 {
            rv += 1;
            let p_del = TestPod::new("default", &name, &rv.to_string());
            w_tx.push_event(ClientWatchEvent::Deleted(p_del.to_raw()));
        }
    }
    rv += 1;
    let sentinel = TestPod::new("default", "zzz-sentinel", &rv.to_string()).with_phase("Done");
    w_tx.push_event(ClientWatchEvent::Added(sentinel.to_raw()));

    let mut subs = sub_task.await.unwrap();

    // Build expected final map (odd pods in Running + zzz-sentinel in Done).
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..120u64 {
        if i % 2 == 1 {
            expected.insert(format!("pod-{i}"), "Running".to_owned());
        }
    }
    expected.insert("zzz-sentinel".to_owned(), "Done".to_owned());

    for (idx, sub) in subs.iter_mut().enumerate() {
        let mut state: BTreeMap<String, String> = BTreeMap::new();
        loop {
            let ev = sub.recv().await.expect("event before sentinel");
            match ev {
                InformerEvent::Added(p) => {
                    let prev = state.insert(p.meta.name.clone(), p.phase.clone());
                    assert!(
                        prev.is_none(),
                        "subscriber {idx} received duplicate Added for {}",
                        p.meta.name
                    );
                    if p.meta.name == "zzz-sentinel" {
                        break;
                    }
                }
                InformerEvent::Modified { old, new } => {
                    let prev = state.insert(new.meta.name.clone(), new.phase.clone());
                    assert_eq!(
                        prev.as_deref(),
                        Some(old.phase.as_str()),
                        "subscriber {idx} saw out-of-order Modified for {}",
                        new.meta.name
                    );
                }
                InformerEvent::Deleted(p) => {
                    let prev = state.remove(&p.meta.name);
                    assert!(
                        prev.is_some(),
                        "subscriber {idx} received Deleted for absent {}",
                        p.meta.name
                    );
                }
                InformerEvent::Resync(_) => {}
            }
        }
        assert_eq!(
            state, expected,
            "subscriber {idx} final state diverged from oracle"
        );
    }

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// P1-4: `SharedInformerFactory` must isolate informers by canonical caller
/// identity (username/uid/groups/extra) and requested impersonation.
#[tokio::test]
async fn p1_4_factory_isolates_informers_by_caller_identity_and_impersonation() {
    let mock = MockClient::new();
    let factory = SharedInformerFactory::new(mock);

    let mut alice_g1 = Identity::new("alice");
    alice_g1.uid = "u-1".to_owned();
    alice_g1.groups = vec!["devs".to_owned(), "ops".to_owned()];
    alice_g1
        .extra
        .insert("tenant".to_owned(), vec!["t-a".to_owned()]);

    // Same identity with permuted group order -> canonicalizes to SAME informer.
    let mut alice_g1_reordered = alice_g1.clone();
    alice_g1_reordered.groups.reverse();

    let bob = Identity::new("bob");

    let mut alice_diff_uid = alice_g1.clone();
    alice_diff_uid.uid = "u-2".to_owned();

    let mut alice_diff_extra = alice_g1.clone();
    alice_diff_extra
        .extra
        .insert("tenant".to_owned(), vec!["t-b".to_owned()]);

    let inf_alice_1 = factory
        .informer_with::<TestPod>(
            InformerConfig::new().with_request_context(RequestContext::new(alice_g1.clone())),
        )
        .expect("alice 1");
    let inf_alice_reordered = factory
        .informer_with::<TestPod>(
            InformerConfig::new().with_request_context(RequestContext::new(alice_g1_reordered)),
        )
        .expect("alice reordered");
    assert_eq!(factory.registered_count(), 1);

    // Same underlying informer: index added on one is visible on the other.
    inf_alice_1
        .add_index(IndexDef::single("marker", |_: &TestPod| None).unwrap())
        .expect("add marker index");
    assert!(inf_alice_reordered.lister().by_index("marker", "x").is_ok());

    // Distinct callers / UIDs / extras / impersonation MUST NOT share cache!
    let inf_bob = factory
        .informer_with::<TestPod>(
            InformerConfig::new().with_request_context(RequestContext::new(bob)),
        )
        .expect("bob");
    let inf_alice_uid2 = factory
        .informer_with::<TestPod>(
            InformerConfig::new().with_request_context(RequestContext::new(alice_diff_uid)),
        )
        .expect("alice uid2");
    let inf_alice_extra = factory
        .informer_with::<TestPod>(
            InformerConfig::new().with_request_context(RequestContext::new(alice_diff_extra)),
        )
        .expect("alice extra");
    let inf_alice_impersonate = factory
        .informer_with::<TestPod>(InformerConfig::new().with_request_context(
            RequestContext::new(alice_g1).with_impersonate(Identity::new("charlie")),
        ))
        .expect("alice impersonate charlie");

    assert_eq!(factory.registered_count(), 5);
    for other in [
        &inf_bob,
        &inf_alice_uid2,
        &inf_alice_extra,
        &inf_alice_impersonate,
    ] {
        assert_eq!(
            other.lister().by_index("marker", "x").unwrap_err().kind(),
            InformerErrorKind::IndexNotFound
        );
    }
}

/// P1-5: Dropping `run()` future or `FactoryHandle` BEFORE initial sync (even
/// before first poll) must transition sync state to `Stopped`, unblock
/// `wait_for_sync()`, and clear started/running state so a later `start()` succeeds.
#[tokio::test]
async fn p1_5_drop_before_first_poll_wakes_wait_for_sync_and_allows_restart() {
    // 1. Direct `run()` future dropped before its first poll.
    {
        let mock = MockClient::new();
        TestPod::new("default", "p1", "1").seed_into(&mock);
        let (w_tx, w_rx) = MockWatchStream::pair();
        mock.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
        let waiter = {
            let inf = informer.clone();
            tokio::spawn(async move { inf.wait_for_sync().await })
        };
        tokio::task::yield_now().await;

        let shutdown = ShutdownController::new();
        let unpolled_fut = informer.run(&mock, shutdown.signal());
        drop(unpolled_fut);

        let err = waiter
            .await
            .unwrap()
            .expect_err("wait_for_sync must unblock");
        assert_eq!(err.kind(), InformerErrorKind::Cancelled);
        assert!(!informer.has_synced());

        // Subsequent run acquires ownership and syncs cleanly!
        let shutdown2 = ShutdownController::new();
        let run_inf = informer.clone();
        let run_sig = shutdown2.signal();
        let runner = tokio::spawn(async move { run_inf.run(&mock, run_sig).await });
        tokio::task::yield_now().await;
        informer
            .wait_for_sync()
            .await
            .expect("restart syncs cleanly");
        assert_eq!(informer.lister().len(), 1);
        drop(w_tx);
        shutdown2.shutdown();
        runner.await.unwrap().expect("clean shutdown");
    }

    // 2. `FactoryHandle` dropped immediately (before tasks are polled).
    {
        let mock = MockClient::new();
        TestPod::new("default", "fp1", "1").seed_into(&mock);
        let (w_tx, w_rx) = MockWatchStream::pair();
        mock.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(mock.clone(), cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let waiter = {
            let inf = informer.clone();
            tokio::spawn(async move { inf.wait_for_sync().await })
        };
        tokio::task::yield_now().await;

        let handle1 = factory.start().expect("start 1");
        drop(handle1); // Drop BEFORE spawned tasks even poll!

        let err = waiter
            .await
            .unwrap()
            .expect_err("wait_for_sync must unblock on FactoryHandle::drop");
        assert_eq!(err.kind(), InformerErrorKind::Cancelled);

        // Calling start() again restarts cleanly without hanging!
        let handle2 = factory.start().expect("start 2");
        assert_eq!(handle2.running_count(), 1);
        handle2
            .wait_for_cache_sync()
            .await
            .expect("restarted factory syncs");
        assert!(factory.all_synced());
        assert_eq!(informer.lister().len(), 1);

        drop(w_tx);
        let results = handle2.shutdown_and_join().await;
        assert_eq!(results.len(), 1);
        assert!(results[0].is_ok());
    }
}

/// P1-6: Concurrent `run()` on a cloned `SharedIndexInformer` returns
/// `Err(InformerErrorKind::AlreadyRunning)`.
#[tokio::test]
async fn p1_6_concurrent_run_returns_already_running() {
    let mock = MockClient::new();
    let (_w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner1 = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("runner1 synced");

    let shutdown2 = ShutdownController::new();
    let err = informer
        .clone()
        .run(&mock, shutdown2.signal())
        .await
        .expect_err("second concurrent run must fail");
    assert_eq!(err.kind(), InformerErrorKind::AlreadyRunning);

    shutdown.shutdown();
    runner1.await.unwrap().expect("runner1 clean shutdown");

    // After runner1 exits, a subsequent run succeeds cleanly.
    let (_w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w2_rx);
    let shutdown3 = ShutdownController::new();
    let run_inf3 = informer.clone();
    let run_sig3 = shutdown3.signal();
    let runner3 = tokio::spawn(async move { run_inf3.run(&mock, run_sig3).await });
    for _ in 0..50 {
        if informer.stats().lists >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(informer.stats().lists >= 2);
    shutdown3.shutdown();
    runner3.await.unwrap().expect("runner3 clean shutdown");
}

/// P1-7 & P2-8: Reject empty/`"0"` RVs on both `List` and KEP-3157 `WatchList`
/// `initial-events-end` bookmarks, and enforce bounded `ListOptions.limit`.
#[tokio::test]
async fn p1_7_and_p2_8_reject_empty_zero_rv_and_bound_list_page_limit() {
    // 1. ListWatch: empty RV -> rejected, "0" RV -> rejected, paginated valid RV -> accepted
    //    with `ListOptions.limit` clamped to `max_objects`.
    {
        let client = ScriptedListWatchClient::default();
        let p1 = TestPod::new("default", "p1", "11");
        let p2 = TestPod::new("default", "p2", "12");

        // Attempt 1: empty RV
        client.enqueue_list_page(Ok(ListResult::new(
            ListMeta {
                resource_version: String::new(),
                ..ListMeta::default()
            },
            vec![p1.to_raw()],
        )));
        // Attempt 2: "0" RV
        client.enqueue_list_page(Ok(ListResult::new(
            ListMeta {
                resource_version: "0".to_owned(),
                ..ListMeta::default()
            },
            vec![p1.to_raw()],
        )));
        // Attempt 3: valid RV "42" across 2 paginated pages
        client.enqueue_list_page(Ok(ListResult::new(
            ListMeta {
                resource_version: "42".to_owned(),
                continue_: "page-2".to_owned(),
                ..ListMeta::default()
            },
            vec![p1.to_raw()],
        )));
        client.enqueue_list_page(Ok(ListResult::new(
            ListMeta {
                resource_version: "42".to_owned(),
                ..ListMeta::default()
            },
            vec![p2.to_raw()],
        )));

        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, clock) = fast_config();
        let cfg = cfg.with_max_objects(7).with_list_page_limit(500);
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
        let shutdown = ShutdownController::new();
        let run_inf = informer.clone();
        let run_client = client.clone();
        let run_sig = shutdown.signal();
        let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

        informer
            .wait_for_sync()
            .await
            .expect("syncs after valid RV");
        assert_eq!(informer.lister().len(), 2);
        assert_eq!(informer.lister().last_resource_version(), "42");
        assert!(informer.stats().errors >= 2);
        assert!(clock.recorded_sleeps().len() >= 2);

        // Every list call must have sent limit clamped to max_objects = 7!
        let limits = client.recorded_limits();
        assert_eq!(limits, vec![7, 7, 7, 7]);

        // Wait until watch opens and verify it NEVER watched from "" or "0"!
        for _ in 0..100 {
            if !client.recorded_watch_rvs().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(client.recorded_watch_rvs(), vec!["42".to_owned()]);

        shutdown.shutdown();
        runner.await.unwrap().expect("clean shutdown");
    }

    // 2. WatchList: empty or "0" initial-events-end bookmark must NEVER fall
    //    back to an object's RV.
    {
        let client = ScriptedListWatchClient::default();
        let pod = TestPod::new("default", "wl-pod", "99");

        // Stream 1: end bookmark with "" RV (even though pod has RV "99") -> rejected!
        let (tx1, rx1) = MockWatchStream::pair();
        tx1.push_event(ClientWatchEvent::Added(pod.to_raw()));
        tx1.push_event(ClientWatchEvent::initial_events_end_bookmark(""));
        client.enqueue_watch(rx1);

        // Stream 2: end bookmark with "0" RV -> rejected!
        let (tx2, rx2) = MockWatchStream::pair();
        tx2.push_event(ClientWatchEvent::Added(pod.to_raw()));
        tx2.push_event(ClientWatchEvent::initial_events_end_bookmark("0"));
        client.enqueue_watch(rx2);

        // Stream 3: valid end bookmark with RV "150" -> accepted!
        let (_tx3, rx3) = MockWatchStream::pair();
        _tx3.push_event(ClientWatchEvent::Added(pod.to_raw()));
        _tx3.push_event(ClientWatchEvent::initial_events_end_bookmark("150"));
        client.enqueue_watch(rx3);

        let (cfg, clock) = fast_config();
        let cfg = cfg.with_sync_mode(SyncMode::WatchList);
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
        let shutdown = ShutdownController::new();
        let run_inf = informer.clone();
        let run_sig = shutdown.signal();
        let runner = tokio::spawn(async move { run_inf.run(&client, run_sig).await });

        informer
            .wait_for_sync()
            .await
            .expect("syncs on valid bookmark RV");
        assert_eq!(informer.lister().last_resource_version(), "150");
        assert_eq!(informer.stats().watches, 3);
        assert!(informer.stats().errors >= 2);
        assert!(clock.recorded_sleeps().len() >= 2);

        shutdown.shutdown();
        runner.await.unwrap().expect("clean shutdown");
    }
}

/// P2-9: Backoff must grow on `Ok(ClientWatchEvent::Error(_))` and on repeated
/// immediate-EOF watch loops, resetting only after real watch progress.
#[tokio::test]
async fn p2_9_backoff_on_error_events_and_immediate_eof_watches() {
    let mock = MockClient::new();
    TestPod::new("default", "p1", "1").seed_into(&mock);

    // Watches 1 & 2 emit server-sent Ok(ClientWatchEvent::Error(_)) immediately.
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    w1_tx.push_event(ClientWatchEvent::error(Status::internal_error("err1")));
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    w2_tx.push_event(ClientWatchEvent::error(Status::internal_error("err2")));

    // Watches 3 & 4 immediately close with EOF (0 events, 0 elapsed time).
    let (w3_tx, w3_rx) = MockWatchStream::pair();
    w3_tx.close();
    let (w4_tx, w4_rx) = MockWatchStream::pair();
    w4_tx.close();

    // Watch 5 delivers a real Bookmark (progress -> resets backoff!) then stays open.
    let (w5_tx, w5_rx) = MockWatchStream::pair();
    w5_tx.push_event(ClientWatchEvent::bookmark("50"));

    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);
    mock.enqueue_watch(w3_rx);
    mock.enqueue_watch(w4_rx);
    mock.enqueue_watch(w5_rx);

    let clock = ManualClock::instant();
    let cfg = InformerConfig::new()
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(1000),
            multiplier_x100: 200,
            jitter_percent: 0,
            seed: 1,
        });
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    for _ in 0..300 {
        if informer.lister().last_resource_version() == "50" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.lister().last_resource_version(), "50");
    assert_eq!(informer.stats().watches, 5);

    // Must have 4 exponentially growing sleeps: 100ms, 200ms, 400ms, 800ms!
    let sleeps = clock.recorded_sleeps();
    assert_eq!(
        sleeps,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
            Duration::from_millis(800),
        ]
    );

    // Watch 5 already made progress (Bookmark "50"): closing it now must NOT sleep!
    let (_w6_tx, w6_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w6_rx);
    w5_tx.close();
    for _ in 0..200 {
        if informer.stats().watches >= 6 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.stats().watches, 6);
    assert_eq!(clock.recorded_sleeps().len(), 4);

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// P2-10: Resync deadline persists across watch reconnects and is never starved
/// under a steady stream of ready watch events.
#[tokio::test]
async fn p2_10_resync_deadline_persists_across_reconnects_without_starvation() {
    let mock = MockClient::new();
    TestPod::new("default", "p1", "1").seed_into(&mock);

    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    let clock = ManualClock::paused();
    let cfg = InformerConfig::new()
        .with_resync_period(Some(Duration::from_secs(10)))
        .with_clock(InformerClock::Manual(Arc::clone(&clock)));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(64).with_overflow_policy(OverflowPolicy::Wait))
        .expect("sub");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    let _ = sub.recv().await.expect("initial Added");

    // Wait for resync sleeper to arm at deadline t=10s.
    for _ in 0..50 {
        if clock.pending_waiters() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(clock.pending_waiters() >= 1);

    // Advance 6s (t=6s, not yet due), deliver a bookmark (progress), then close w1 -> reconnect w2.
    clock.advance(Duration::from_secs(6));
    w1_tx.push_event(ClientWatchEvent::bookmark("10"));
    w1_tx.close();

    for _ in 0..100 {
        if informer.stats().watches >= 2 && clock.pending_waiters() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.stats().watches, 2);
    assert_eq!(informer.stats().resyncs, 0);

    // Advance ONLY 4s more (total t=10s): resync MUST fire without waiting a full 10s!
    clock.advance(Duration::from_secs(4));
    let ev = sub.recv().await.expect("resync 1");
    assert!(ev.is_resync());
    assert_eq!(informer.stats().resyncs, 1);

    // Starvation check: flood w2 with ready bookmarks AND advance 10s before yielding.
    for rev in 20..40u64 {
        w2_tx.push_event(ClientWatchEvent::bookmark(rev.to_string()));
    }
    clock.advance(Duration::from_secs(10));
    let ev2 = sub.recv().await.expect("resync 2 not starved");
    assert!(ev2.is_resync());
    assert_eq!(informer.stats().resyncs, 2);

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// P2-11: Dropping a removed sync handler callback that itself drops another
/// `SyncHandlerGuard` or `EventSubscription` must NOT deadlock on the hub mutex.
#[test]
fn p2_11_reentrant_handler_drop_does_not_deadlock() {
    let informer = SharedIndexInformer::<TestPod>::new(InformerConfig::new()).expect("informer");
    let inner_guard = informer.add_sync_handler(|_| {});
    let inner_sub = informer.add_event_handler(8).expect("sub");
    let outer_guard = informer.add_sync_handler(move |_| {
        let _ = (&inner_guard, &inner_sub);
    });
    assert_eq!(informer.subscriber_count(), 3);

    // Dropping `outer_guard` removes it from hub, drops the closure OUTSIDE the
    // hub mutex, which recursively drops `inner_guard` and `inner_sub`.
    drop(outer_guard);
    assert_eq!(informer.subscriber_count(), 0);
}

/// P2-12: `SubscriptionConfig::capacity` rejects values `> MAX_SUBSCRIPTION_CAPACITY`
/// without panicking, and `SharedInformerFactory::start()` rejects calls outside
/// a Tokio runtime without corrupting started state.
#[test]
fn p2_12_capacity_upper_bound_and_factory_start_outside_runtime() {
    assert_eq!(
        SubscriptionConfig::new(MAX_SUBSCRIPTION_CAPACITY + 1)
            .validate()
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        SubscriptionConfig::new(usize::MAX)
            .validate()
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        InformerConfig::new()
            .with_list_page_limit(0)
            .validate(true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        InformerConfig::new()
            .with_list_page_limit(-10)
            .validate(true)
            .unwrap_err()
            .kind(),
        InformerErrorKind::InvalidConfig
    );

    // Calling `factory.start()` outside a Tokio runtime returns Err(InvalidConfig)
    // and leaves registered informers unstarted so a subsequent call inside a
    // runtime succeeds cleanly!
    let mock = MockClient::new();
    TestPod::new("default", "rt-pod", "1").seed_into(&mock);
    let (_w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let factory = SharedInformerFactory::with_default_config(mock, cfg);
    let informer = factory.informer::<TestPod>().expect("informer");

    let err = factory
        .start()
        .expect_err("start outside Tokio runtime must fail");
    assert_eq!(err.kind(), InformerErrorKind::InvalidConfig);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");
    rt.block_on(async move {
        let handle = factory.start().expect("start inside runtime succeeds");
        assert_eq!(handle.running_count(), 1);
        handle.wait_for_cache_sync().await.expect("syncs");
        assert_eq!(informer.lister().len(), 1);
        let results = handle.shutdown_and_join().await;
        assert_eq!(results.len(), 1);
        assert!(results[0].is_ok());
    });
}

// =========================================================================
// R3 Regression Tests: 5 P1 + 3 P2 concurrency & correctness findings
// =========================================================================

/// Gated `RkClient` test double whose `list` calls can pause on a `Notify` gate
/// (or stay pending forever) so tests can deterministically reproduce runner
/// handoff, abort, and sync-waiter races without timing hacks.
#[derive(Clone, Default)]
struct GatedListClient {
    inner: Arc<Mutex<GatedListState>>,
}

enum GatedListStep {
    Immediate(Result<ListResult<RawObject>, ClientError>),
    Gated {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        result: Result<ListResult<RawObject>, ClientError>,
    },
    PendingForever {
        entered: Arc<tokio::sync::Notify>,
    },
}

#[derive(Default)]
struct GatedListState {
    steps: VecDeque<GatedListStep>,
    watches: VecDeque<MockWatchStream>,
}

impl GatedListClient {
    fn enqueue_immediate(&self, result: Result<ListResult<RawObject>, ClientError>) {
        self.inner
            .lock()
            .unwrap()
            .steps
            .push_back(GatedListStep::Immediate(result));
    }

    fn enqueue_gated(
        &self,
        result: Result<ListResult<RawObject>, ClientError>,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        self.inner
            .lock()
            .unwrap()
            .steps
            .push_back(GatedListStep::Gated {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                result,
            });
        (entered, release)
    }

    fn enqueue_pending_forever(&self) -> Arc<tokio::sync::Notify> {
        let entered = Arc::new(tokio::sync::Notify::new());
        self.inner
            .lock()
            .unwrap()
            .steps
            .push_back(GatedListStep::PendingForever {
                entered: Arc::clone(&entered),
            });
        entered
    }

    fn enqueue_watch(&self, stream: MockWatchStream) {
        self.inner.lock().unwrap().watches.push_back(stream);
    }
}

impl RkClient for GatedListClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Protobuf
    }

    fn get(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("get unused")))
    }

    fn list(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let step = self.inner.lock().unwrap().steps.pop_front();
        async move {
            match step {
                Some(GatedListStep::Immediate(res)) => res,
                Some(GatedListStep::Gated {
                    entered,
                    release,
                    result,
                }) => {
                    let wait = release.notified();
                    tokio::pin!(wait);
                    wait.as_mut().enable();
                    entered.notify_waiters();
                    wait.await;
                    result
                }
                Some(GatedListStep::PendingForever { entered }) => {
                    entered.notify_waiters();
                    core::future::pending().await
                }
                None => Err(ClientError::transport("no gated list step")),
            }
        }
    }

    fn create(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("create unused")))
    }

    fn update(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("update unused")))
    }

    fn patch(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("patch unused")))
    }

    fn delete(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        ready(Err(ClientError::transport("delete unused")))
    }

    fn delete_collection(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        ready(Err(ClientError::transport("delete_collection unused")))
    }

    fn watch(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let res = self
            .inner
            .lock()
            .unwrap()
            .watches
            .pop_front()
            .ok_or_else(|| ClientError::transport("no gated watch"));
        ready(res)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn update_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }

    fn create_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(ClientError::transport("subresource unused")))
    }
}

/// R3 P1-1 & P1-2: Atomic runner ownership & sync phase transitions, race-free
/// immediate `FactoryHandle::drop` -> `factory.start()` restart across worker
/// threads, and complete isolation of direct `informer.run()` callers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_1_2_atomic_factory_restart_and_direct_runner_isolation() {
    // Part A: Immediate drop(handle1) -> factory.start() while task 1 is actively
    // running on another worker thread must NEVER fail with AlreadyRunning and
    // must NEVER clobber handle2's SyncPhase to Stopped.
    for round in 0..20u64 {
        let client = GatedListClient::default();
        let entered1 = client.enqueue_pending_forever();
        let pod = TestPod::new("default", &format!("restart-pod-{round}"), "10");
        client.enqueue_immediate(Ok(ListResult::new(
            ListMeta {
                resource_version: "10".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(client, cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let wait_entered = entered1.notified();
        tokio::pin!(wait_entered);
        wait_entered.as_mut().enable();

        let handle1 = factory.start().expect("start 1");
        wait_entered.await;

        // Immediately drop handle1 and restart handle2 WITHOUT yielding!
        drop(handle1);
        let handle2 = factory.start().expect("start 2");
        assert_eq!(handle2.running_count(), 1);

        tokio::time::timeout(Duration::from_secs(5), handle2.wait_for_cache_sync())
            .await
            .expect("restart must not hang")
            .expect("restart must sync cleanly without AlreadyRunning or Stopped clobber");

        assert!(informer.has_synced());
        assert_eq!(informer.lister().len(), 1);

        let results = handle2.shutdown_and_join().await;
        assert_eq!(results.len(), 1);
        assert!(
            results[0].is_ok(),
            "round {round} replacement task returned error: {:?}",
            results[0]
        );
    }

    // Part B: A factory task losing the ownership race against an active direct
    // `informer.run()` caller (still Pending!) must return `AlreadyRunning` and
    // MUST NEVER mark the direct runner `Stopped` (even when FactoryHandle drops).
    {
        let client = GatedListClient::default();
        let pod = TestPod::new("default", "direct-pod", "21");
        let (entered, release) = client.enqueue_gated(Ok(ListResult::new(
            ListMeta {
                resource_version: "21".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(client.clone(), cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let direct_shutdown = ShutdownController::new();
        let wait_entered = entered.notified();
        tokio::pin!(wait_entered);
        wait_entered.as_mut().enable();

        let direct_inf = informer.clone();
        let direct_client = client.clone();
        let direct_sig = direct_shutdown.signal();
        let direct_runner =
            tokio::spawn(async move { direct_inf.run(&direct_client, direct_sig).await });
        wait_entered.await;

        // Park a sync waiter on the active Pending direct runner.
        let waiter_inf = informer.clone();
        let mut waiter = tokio::spawn(async move { waiter_inf.wait_for_sync().await });
        tokio::task::yield_now().await;

        // Start factory while direct runner is Pending -> factory task loses with
        // AlreadyRunning, and dropping the handle must NOT disturb the direct runner!
        let fh1 = factory.start().expect("factory start 1");
        let results = fh1.join_all().await;
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].as_ref().unwrap_err().kind(),
            InformerErrorKind::AlreadyRunning
        );

        // Also test immediate FactoryHandle::drop while direct runner is still Pending.
        let fh2 = factory.start().expect("factory start 2");
        drop(fh2);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Waiter MUST still be parked waiting on the direct runner (never Stopped!).
        assert!(
            !waiter.is_finished(),
            "losing factory task or FactoryHandle::drop must NEVER mark direct runner Stopped"
        );

        // Release direct runner's list -> waiter resolves Ok(())!
        release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), &mut waiter)
            .await
            .expect("waiter resolves")
            .unwrap()
            .expect("direct runner syncs cleanly");
        assert_eq!(informer.lister().len(), 1);

        direct_shutdown.shutdown();
        direct_runner.await.unwrap().expect("direct clean shutdown");
    }
}

/// R3 P1-3: A waiter parked in `wait_for_sync()` must return `Err(Cancelled)`
/// immediately if run 1 stops AND run 2 immediately starts (staying `Pending`
/// forever) BEFORE the waiter is polled again.
#[tokio::test]
async fn r3_p1_3_sync_waiter_detects_stop_across_immediate_restart() {
    // Subcase 1: waiter parks BEFORE run 1 starts.
    {
        let client = GatedListClient::default();
        let _e1 = client.enqueue_pending_forever();
        let _e2 = client.enqueue_pending_forever();

        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");

        let w_inf = informer.clone();
        let waiter = tokio::spawn(async move { w_inf.wait_for_sync().await });
        tokio::task::yield_now().await;

        // Synchronously start run 1, drop run 1 (Pending -> Stopped, last_stopped_gen = 1),
        // AND start run 2 (Stopped -> Pending, run_gen = 2) BEFORE `waiter` is polled!
        let s1 = ShutdownController::new();
        let run1 = informer.run(&client, s1.signal());
        drop(run1);

        let s2 = ShutdownController::new();
        let run2 = informer.run(&client, s2.signal());

        let res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must NOT hang on run 2")
            .unwrap();
        assert_eq!(res.unwrap_err().kind(), InformerErrorKind::Cancelled);
        drop(run2);
    }

    // Subcase 2: waiter parks DURING run 1, then run 1 stops and run 2 starts
    // immediately (staying Pending) before the waiter is polled again.
    {
        let client = GatedListClient::default();
        let pod = TestPod::new("default", "run2-pod", "33");
        let (entered2, release2) = client.enqueue_gated(Ok(ListResult::new(
            ListMeta {
                resource_version: "33".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");

        let s1 = ShutdownController::new();
        let run1 = informer.run(&client, s1.signal());

        let w1_inf = informer.clone();
        let waiter1 = tokio::spawn(async move { w1_inf.wait_for_sync().await });
        tokio::task::yield_now().await;

        // Stop run 1 and immediately start run 2 before waiter1 gets polled.
        drop(run1);
        let s2 = ShutdownController::new();
        let run2_fut = informer.run(&client, s2.signal());

        // Original waiter1 MUST immediately observe run 1 stopped and return Err(Cancelled)!
        let res1 = tokio::time::timeout(Duration::from_secs(2), waiter1)
            .await
            .expect("waiter1 must NOT hang on run 2")
            .unwrap();
        assert_eq!(res1.unwrap_err().kind(), InformerErrorKind::Cancelled);

        // Meanwhile, a NEW waiter started during run 2 waits for run 2 and succeeds!
        let w2_inf = informer.clone();
        let waiter2 = tokio::spawn(async move { w2_inf.wait_for_sync().await });
        let wait_entered2 = entered2.notified();
        tokio::pin!(wait_entered2);
        wait_entered2.as_mut().enable();

        let drive_and_shutdown = async {
            wait_entered2.await;
            release2.notify_waiters();
            tokio::time::timeout(Duration::from_secs(2), waiter2)
                .await
                .expect("waiter2 completes")
                .unwrap()
                .expect("waiter2 observes run 2 sync");
            assert_eq!(informer.lister().len(), 1);
            s2.shutdown();
        };
        let (run2_res, ()) = tokio::join!(run2_fut, drive_and_shutdown);
        run2_res.expect("run2 clean shutdown");
    }
}

/// R3 P1-4: Aborting the runner task while blocked awaiting a full `Wait`
/// subscriber channel after committing a relist (or live event) must mark the
/// surviving `Wait` subscriber `needs_resync` with missed event count > 0 so it
/// never silently misses committed state.
#[tokio::test]
async fn r3_p1_4_aborted_relist_and_live_delivery_flags_surviving_wait_subscriber() {
    // 1. Relist batch (`dispatch_batch_to`) aborted mid-delivery.
    {
        let mock = MockClient::new();
        TestPod::new("default", "p1", "10").seed_into(&mock);
        let (w1_tx, w1_rx) = MockWatchStream::pair();
        let (_w2_tx, w2_rx) = MockWatchStream::pair();
        mock.enqueue_watch(w1_rx);
        mock.enqueue_watch(w2_rx);

        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let lister = informer.lister();

        // Capacity=1 `Wait` subscriber; initial list fills its single slot!
        let mut sub = informer
            .subscribe(SubscriptionConfig::new(1).with_overflow_policy(OverflowPolicy::Wait))
            .expect("subscribe");

        let shutdown = ShutdownController::new();
        let run_inf = informer.clone();
        let run_client = mock.clone();
        let run_sig = shutdown.signal();
        let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

        informer.wait_for_sync().await.expect("initial sync");
        assert_eq!(lister.len(), 1);
        assert!(!sub.needs_resync());

        // Seed a new pod `p2` and send 410 Gone -> relist commits `p2` into the
        // store and then blocks in `dispatch_batch_to` because `sub` is full!
        TestPod::new("default", "p2", "20").seed_into(&mock);
        w1_tx.push_event(ClientWatchEvent::error(Status::expired("too old")));

        for _ in 0..200 {
            if lister.get("default", "p2").is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(lister.get("default", "p2").is_some(), "relist committed p2");
        // Yield once more so runner parks awaiting `sub` channel capacity.
        tokio::task::yield_now().await;

        // Abort the runner task mid-delivery!
        runner.abort();
        assert!(runner.await.unwrap_err().is_cancelled());

        // Surviving `Wait` subscriber MUST observe `needs_resync` + missed count!
        assert!(
            sub.needs_resync(),
            "aborted relist delivery must flag surviving Wait subscriber needs_resync"
        );
        assert!(
            sub.dropped_events() >= 1,
            "aborted relist delivery must record missed committed event count"
        );
        // Drain the buffered initial event and confirm `p2` wasn't silently lost without resync flag.
        let first = sub.try_recv().expect("buffered p1");
        assert_eq!(first.object().meta.name, "p1");
        assert!(sub.try_recv().is_err());
    }

    // 2. Single live watch event (`dispatch_to`) aborted mid-delivery.
    {
        let mock = MockClient::new();
        TestPod::new("default", "live-1", "1").seed_into(&mock);
        let (w_tx, w_rx) = MockWatchStream::pair();
        mock.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let lister = informer.lister();

        let sub = informer
            .subscribe(SubscriptionConfig::new(1).with_overflow_policy(OverflowPolicy::Wait))
            .expect("subscribe");

        let shutdown = ShutdownController::new();
        let run_inf = informer.clone();
        let run_client = mock.clone();
        let run_sig = shutdown.signal();
        let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

        informer.wait_for_sync().await.expect("initial sync");
        assert!(!sub.needs_resync());

        // Channel is already full with `live-1`; push `live-2` which commits to
        // store and blocks in `dispatch_to` on `sub`!
        let p2 = TestPod::new("default", "live-2", "2");
        w_tx.push_event(ClientWatchEvent::Added(p2.to_raw()));

        for _ in 0..200 {
            if lister.get("default", "live-2").is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(lister.get("default", "live-2").is_some());
        tokio::task::yield_now().await;

        runner.abort();
        assert!(runner.await.unwrap_err().is_cancelled());

        assert!(
            sub.needs_resync(),
            "aborted live watch delivery must flag surviving Wait subscriber needs_resync"
        );
        assert_eq!(sub.dropped_events(), 1);
    }
}

/// R3 P1-5: `fetch_full_list` must validate `resourceVersion` on EVERY
/// continuation page, rejecting `""`, `"0"`, or any RV != page 1's RV before
/// ingesting or publishing a corrupt merged snapshot.
#[tokio::test]
async fn r3_p1_5_list_continuation_pages_validate_collection_rv() {
    let client = ScriptedListWatchClient::default();
    let bad_p1 = TestPod::new("default", "corrupt-1", "42");
    let bad_p2 = TestPod::new("default", "corrupt-2", "42");
    let good_p1 = TestPod::new("default", "good-1", "50");
    let good_p2 = TestPod::new("default", "good-2", "50");

    // Attempt 1: page 1 RV "42" -> page 2 RV "" (empty) => REJECT!
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "42".to_owned(),
            continue_: "c-empty".to_owned(),
            ..ListMeta::default()
        },
        vec![bad_p1.to_raw()],
    )));
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: String::new(),
            ..ListMeta::default()
        },
        vec![bad_p2.to_raw()],
    )));

    // Attempt 2: page 1 RV "42" -> page 2 RV "0" => REJECT!
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "42".to_owned(),
            continue_: "c-zero".to_owned(),
            ..ListMeta::default()
        },
        vec![bad_p1.to_raw()],
    )));
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "0".to_owned(),
            ..ListMeta::default()
        },
        vec![bad_p2.to_raw()],
    )));

    // Attempt 3: page 1 RV "42" -> page 2 RV "43" (mismatched RV!) => REJECT!
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "42".to_owned(),
            continue_: "c-mismatch".to_owned(),
            ..ListMeta::default()
        },
        vec![bad_p1.to_raw()],
    )));
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "43".to_owned(),
            ..ListMeta::default()
        },
        vec![bad_p2.to_raw()],
    )));

    // Attempt 4: page 1 RV "50" -> page 2 RV "50" (matching!) => ACCEPT!
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "50".to_owned(),
            continue_: "c-good".to_owned(),
            ..ListMeta::default()
        },
        vec![good_p1.to_raw()],
    )));
    client.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "50".to_owned(),
            ..ListMeta::default()
        },
        vec![good_p2.to_raw()],
    )));

    let (_w_tx, w_rx) = MockWatchStream::pair();
    client.enqueue_watch(w_rx);

    let (cfg, clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = client.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer
        .wait_for_sync()
        .await
        .expect("syncs cleanly on consistent continuation RV");

    let lister = informer.lister();
    assert_eq!(lister.last_resource_version(), "50");
    assert_eq!(lister.len(), 2);
    assert!(lister.get("default", "good-1").is_some());
    assert!(lister.get("default", "good-2").is_some());
    assert!(lister.get("default", "corrupt-1").is_none());
    assert!(lister.get("default", "corrupt-2").is_none());
    assert_eq!(informer.stats().lists, 8);
    assert!(informer.stats().errors >= 3);
    assert!(clock.recorded_sleeps().len() >= 3);

    for _ in 0..100 {
        if !client.recorded_watch_rvs().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(client.recorded_watch_rvs(), vec!["50".to_owned()]);

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// R3 P2-1: Custom index extractors must run completely outside `store.writer`
/// so an extractor calling seeded `subscribe()` on the same informer during
/// upsert, relist, or `add_index` backfill NEVER deadlocks.
#[tokio::test]
async fn r3_p2_1_reentrant_index_extractor_calling_seeded_subscribe_never_deadlocks() {
    let mock = MockClient::new();
    TestPod::new("default", "seed-pod", "1")
        .with_node(Some("node-1"))
        .seed_into(&mock);
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");

    let reentrant_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let inf_for_idx = informer.clone();
    let calls_for_idx = Arc::clone(&reentrant_calls);
    informer
        .add_index(
            IndexDef::single("by_node_reentrant", move |p: &TestPod| {
                // Re-entrantly acquires `store.writer` via seeded `subscribe()`!
                let sub = inf_for_idx
                    .subscribe(SubscriptionConfig::new(16).with_initial_snapshot(true))
                    .expect("reentrant seeded subscribe must not deadlock");
                drop(sub);
                calls_for_idx.fetch_add(1, Ordering::Relaxed);
                p.node_name.clone()
            })
            .expect("index def"),
        )
        .expect("add_index");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    // Initial list (relist path) invokes extractor outside `store.writer`.
    tokio::time::timeout(Duration::from_secs(5), informer.wait_for_sync())
        .await
        .expect("no deadlock on initial list")
        .expect("initial sync");

    // Live watch upsert invokes extractor outside `store.writer`.
    let live_pod = TestPod::new("default", "live-pod", "2").with_node(Some("node-2"));
    w_tx.push_event(ClientWatchEvent::Added(live_pod.to_raw()));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if informer.lister().get("default", "live-pod").is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("no deadlock on live upsert");

    // Dynamic `add_index` backfill on already-populated store also invokes extractor outside `store.writer`.
    let inf_for_backfill = informer.clone();
    informer
        .add_index(
            IndexDef::single("by_phase_backfill", move |p: &TestPod| {
                let sub = inf_for_backfill
                    .subscribe(SubscriptionConfig::new(16).with_initial_snapshot(true))
                    .expect("reentrant seeded subscribe during add_index must not deadlock");
                drop(sub);
                Some(p.phase.clone())
            })
            .expect("backfill def"),
        )
        .expect("dynamic add_index");

    let lister = informer.lister();
    assert_eq!(
        lister
            .by_index("by_node_reentrant", "node-1")
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        lister
            .by_index("by_node_reentrant", "node-2")
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        lister
            .by_index("by_phase_backfill", "Pending")
            .unwrap()
            .len(),
        2
    );
    assert!(reentrant_calls.load(Ordering::Relaxed) >= 2);

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// R3 P2-2: A live watch bookmark carrying an empty `""` or `"0"` RV must return
/// `progress: false` so immediate EOF retains exponential reconnect backoff.
#[tokio::test]
async fn r3_p2_2_invalid_bookmark_rv_retains_exponential_reconnect_backoff() {
    let mock = MockClient::new();
    TestPod::new("default", "p1", "1").seed_into(&mock);

    // Watch 1: bookmark with "" RV followed by immediate EOF -> must backoff (100ms).
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    w1_tx.push_event(ClientWatchEvent::bookmark(""));
    w1_tx.close();

    // Watch 2: bookmark with "0" RV followed by immediate EOF -> must backoff (200ms).
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    w2_tx.push_event(ClientWatchEvent::bookmark("0"));
    w2_tx.close();

    // Watch 3: bookmark with "" RV followed by immediate EOF -> must backoff (400ms).
    let (w3_tx, w3_rx) = MockWatchStream::pair();
    w3_tx.push_event(ClientWatchEvent::bookmark(""));
    w3_tx.close();

    // Watch 4: valid bookmark "77" -> resets backoff and stays open.
    let (_w4_tx, w4_rx) = MockWatchStream::pair();
    _w4_tx.push_event(ClientWatchEvent::bookmark("77"));

    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);
    mock.enqueue_watch(w3_rx);
    mock.enqueue_watch(w4_rx);

    let clock = ManualClock::instant();
    let cfg = InformerConfig::new()
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(1000),
            multiplier_x100: 200,
            jitter_percent: 0,
            seed: 7,
        });
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("sync");
    for _ in 0..300 {
        if informer.lister().last_resource_version() == "77" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(informer.lister().last_resource_version(), "77");
    assert_eq!(informer.stats().watches, 4);
    assert_eq!(informer.stats().bookmarks_received, 4);
    assert_eq!(
        clock.recorded_sleeps(),
        vec![
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
        ]
    );

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

/// R4 P1-1: `OwnedEntry::drop` must publish the abort marker BEFORE clearing
/// `start_epoch` so a concurrent `factory.start()` racing with `drop(handle1)`
/// across threads can NEVER claim the freed entry while the retiring run is
/// still unmarked in `run_state` and falsely fail with `AlreadyRunning`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_1_concurrent_drop_and_start_never_observes_unaborted_retiring_owner() {
    for round in 0..50u64 {
        let client = GatedListClient::default();
        let entered1 = client.enqueue_pending_forever();
        let pod = TestPod::new("default", &format!("r4-race-pod-{round}"), "10");
        client.enqueue_immediate(Ok(ListResult::new(
            ListMeta {
                resource_version: "10".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = Arc::new(SharedInformerFactory::with_default_config(client, cfg));
        let informer = factory.informer::<TestPod>().expect("informer");

        let wait_entered = entered1.notified();
        tokio::pin!(wait_entered);
        wait_entered.as_mut().enable();

        let handle1 = factory.start().expect("start 1");
        wait_entered.await;

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let b_drop = Arc::clone(&barrier);
        let rt = tokio::runtime::Handle::current();

        let dropper = tokio::task::spawn_blocking(move || {
            b_drop.wait();
            drop(handle1);
        });

        let b_start = Arc::clone(&barrier);
        let f_start = Arc::clone(&factory);
        let starter = tokio::task::spawn_blocking(move || {
            let _entered = rt.enter();
            b_start.wait();
            loop {
                let candidate = f_start.start().expect("concurrent start");
                if candidate.running_count() == 1 {
                    return candidate;
                }
                drop(candidate);
                std::thread::yield_now();
            }
        });

        dropper.await.unwrap();
        let handle2 = starter.await.unwrap();
        assert_eq!(handle2.running_count(), 1);

        tokio::time::timeout(Duration::from_secs(5), handle2.wait_for_cache_sync())
            .await
            .expect("replacement start must not hang")
            .expect("replacement start must sync without AlreadyRunning");
        assert!(informer.has_synced());
        assert_eq!(informer.lister().len(), 1);

        let results = handle2.shutdown_and_join().await;
        assert_eq!(results.len(), 1);
        assert!(
            results[0].is_ok(),
            "round {round} replacement task failed: {:?}",
            results[0]
        );
    }
}

/// R4 P1-2: A second `factory.start()` joining an already-started entry (even
/// while that entry is in `WaitForAborted` awaiting a dropped predecessor's
/// `RunGuard`) must share the epoch's stored `min_run_gen` so its
/// `wait_for_cache_sync()` never falsely returns `Cancelled` on the
/// predecessor's `Stopped` transition.
#[tokio::test]
async fn r4_p1_2_joining_handle_shares_min_run_gen_across_wait_for_aborted() {
    let client = GatedListClient::default();
    let entered1 = client.enqueue_pending_forever();
    let pod = TestPod::new("default", "r4-shared-gen-pod", "20");
    client.enqueue_immediate(Ok(ListResult::new(
        ListMeta {
            resource_version: "20".to_owned(),
            ..ListMeta::default()
        },
        vec![pod.to_raw()],
    )));
    let (_w_tx, w_rx) = MockWatchStream::pair();
    client.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let factory = SharedInformerFactory::with_default_config(client, cfg);
    let informer = factory.informer::<TestPod>().expect("informer");

    let wait_entered = entered1.notified();
    tokio::pin!(wait_entered);
    wait_entered.as_mut().enable();

    let handle1 = factory.start().expect("start 1");
    wait_entered.await;

    // On a current-thread runtime, dropping `handle1` marks epoch 1 aborted and
    // queues task 1's abort, while task 1's `RunGuard` has NOT dropped yet.
    // `handle2` therefore enters `WaitForAborted { min_run_gen: 2 }`.
    drop(handle1);
    let handle2 = factory.start().expect("start 2");
    assert_eq!(handle2.running_count(), 1);

    // Immediately join the same epoch BEFORE task 1's `RunGuard` runs!
    // `handle3` must inherit `handle2`'s `min_run_gen == 2` rather than `0`.
    let handle3 = factory.start().expect("start 3");
    assert_eq!(handle3.running_count(), 0);

    let (res2, res3) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(handle2.wait_for_cache_sync(), handle3.wait_for_cache_sync())
    })
    .await
    .expect("both handles must resolve without hanging");

    res2.expect("owning replacement handle syncs cleanly");
    res3.expect("joining handle must NOT falsely cancel on predecessor Stopped");
    assert!(informer.has_synced());
    assert_eq!(informer.lister().len(), 1);

    let results = handle2.shutdown_and_join().await;
    assert_eq!(results.len(), 1);
    assert!(results[0].is_ok());
}

/// R4 P1-3: `FactoryHandle::wait_for_cache_sync()` must ALWAYS race against
/// the handle's cancellation signal — even when `min_run_gen == 0` (e.g. a
/// direct `informer.run()` owns the pending informer) or when joining another
/// factory handle's pending epoch — so `handle.shutdown()` unblocks it
/// immediately.
#[tokio::test]
async fn r4_p1_3_wait_for_cache_sync_unblocks_on_handle_shutdown_even_when_min_run_gen_is_zero() {
    let client = GatedListClient::default();
    let pod = TestPod::new("default", "r4-direct-pending", "30");
    let (entered, release) = client.enqueue_gated(Ok(ListResult::new(
        ListMeta {
            resource_version: "30".to_owned(),
            ..ListMeta::default()
        },
        vec![pod.to_raw()],
    )));
    let (_w_tx, w_rx) = MockWatchStream::pair();
    client.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let factory = SharedInformerFactory::with_default_config(client.clone(), cfg);
    let informer = factory.informer::<TestPod>().expect("informer");

    let direct_shutdown = ShutdownController::new();
    let wait_entered = entered.notified();
    tokio::pin!(wait_entered);
    wait_entered.as_mut().enable();

    let direct_inf = informer.clone();
    let direct_client = client.clone();
    let direct_sig = direct_shutdown.signal();
    let direct_runner =
        tokio::spawn(async move { direct_inf.run(&direct_client, direct_sig).await });
    wait_entered.await;

    // `factory.start()` sees the active direct runner (`AlreadyRunning`, `min_run_gen == 0`).
    let handle = Arc::new(factory.start().expect("factory start"));
    let waiter_handle = Arc::clone(&handle);
    let waiter = tokio::spawn(async move { waiter_handle.wait_for_cache_sync().await });
    tokio::task::yield_now().await;
    assert!(
        !waiter.is_finished(),
        "waiter is blocked on pending direct runner"
    );

    // Shutting down the factory handle MUST unblock `wait_for_cache_sync()` immediately!
    handle.shutdown();
    let err = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("handle.shutdown() must unblock wait_for_cache_sync immediately")
        .unwrap()
        .expect_err("shutdown returns Cancelled");
    assert_eq!(err.kind(), InformerErrorKind::Cancelled);

    // Direct runner remains undisturbed and can still sync cleanly.
    release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
        .await
        .expect("direct runner syncs")
        .expect("direct runner syncs ok");
    assert_eq!(informer.lister().len(), 1);

    direct_shutdown.shutdown();
    direct_runner.await.unwrap().expect("direct clean shutdown");
}

/// R4 P2-1: `EventHub::dispatch_to` must construct `PendingDeliveryGuard`
/// BEFORE invoking inline sync callbacks so a panicking/unwinding sync
/// callback still flags all surviving open channel subscribers `needs_resync`.
#[tokio::test]
async fn r4_p2_1_panicking_sync_callback_in_dispatch_to_flags_surviving_channels_needs_resync() {
    let mock = MockClient::new();
    TestPod::new("default", "seed-pod", "1").seed_into(&mock);
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");

    let mut sub = informer
        .subscribe(SubscriptionConfig::new(16).with_overflow_policy(OverflowPolicy::Wait))
        .expect("subscribe");

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    let seeded = sub.try_recv().expect("initial seed-pod event");
    assert_eq!(seeded.object().meta.name, "seed-pod");
    assert!(!sub.needs_resync());
    assert_eq!(sub.dropped_events(), 0);

    // Install an inline sync handler that panics on the live event.
    let _guard = informer.add_sync_handler(|ev| {
        if ev.object().meta.name == "panic-pod" {
            panic!("simulated inline sync callback panic");
        }
    });

    // Push a live event routed through `dispatch_to`.
    let panic_pod = TestPod::new("default", "panic-pod", "2");
    w_tx.push_event(ClientWatchEvent::Added(panic_pod.to_raw()));

    let join_err = tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("runner terminates on panic")
        .expect_err("runner must unwind with panic");
    assert!(join_err.is_panic());

    // Store committed `panic-pod`, and surviving channel MUST be marked `needs_resync`.
    assert!(informer.lister().get("default", "panic-pod").is_some());
    assert!(
        sub.needs_resync(),
        "unwinding sync callback in dispatch_to must flag surviving open channels needs_resync"
    );
    assert_eq!(sub.dropped_events(), 1);
    assert!(sub.try_recv().is_err());
}

struct ReentrantCloneClient {
    inner: MockClient,
    factory_slot: Arc<Mutex<Option<std::sync::Weak<SharedInformerFactory<Self>>>>>,
    observed_counts: Arc<Mutex<Vec<usize>>>,
}

impl Clone for ReentrantCloneClient {
    fn clone(&self) -> Self {
        let weak = self.factory_slot.lock().unwrap().clone();
        if let Some(factory) = weak.and_then(|w| w.upgrade()) {
            let count = factory.registered_count();
            self.observed_counts.lock().unwrap().push(count);
        }
        Self {
            inner: self.inner.clone(),
            factory_slot: Arc::clone(&self.factory_slot),
            observed_counts: Arc::clone(&self.observed_counts),
        }
    }
}

impl RkClient for ReentrantCloneClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }
}

/// R4 P2-2: `SharedInformerFactory::start()` must NEVER call user-defined
/// `C::clone()` while holding the registry mutex, so a custom `C::clone()`
/// calling `factory.registered_count()` cannot deadlock.
#[tokio::test]
async fn r4_p2_2_reentrant_client_clone_calling_registered_count_never_deadlocks() {
    let mock = MockClient::new();
    TestPod::new("default", "reentrant-pod", "1").seed_into(&mock);
    let (_w1_tx, w1_rx) = MockWatchStream::pair();
    let (_w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    let factory_slot = Arc::new(Mutex::new(None));
    let observed_counts = Arc::new(Mutex::new(Vec::new()));
    let client = ReentrantCloneClient {
        inner: mock,
        factory_slot: Arc::clone(&factory_slot),
        observed_counts: Arc::clone(&observed_counts),
    };

    let (cfg, _clock) = fast_config();
    let factory = Arc::new(SharedInformerFactory::with_default_config(
        client,
        cfg.clone(),
    ));
    *factory_slot.lock().unwrap() = Some(Arc::downgrade(&factory));

    let _inf1 = factory
        .informer_with::<TestPod>(cfg.clone().with_scope(NamespaceScope::Cluster))
        .expect("inf1");
    let _inf2 = factory
        .informer_with::<TestPod>(cfg.with_scope(NamespaceScope::Namespaced("default".to_owned())))
        .expect("inf2");
    assert_eq!(factory.registered_count(), 2);

    let f_start = Arc::clone(&factory);
    let handle = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::spawn(async move { f_start.start() }),
    )
    .await
    .expect("C::clone() calling factory.registered_count() must NOT deadlock")
    .unwrap()
    .expect("factory start");
    assert_eq!(handle.running_count(), 2);

    let counts = observed_counts.lock().unwrap().clone();
    assert_eq!(
        counts,
        vec![2, 2],
        "C::clone() should have run for both informers and observed registered_count == 2"
    );

    tokio::time::timeout(Duration::from_secs(5), handle.wait_for_cache_sync())
        .await
        .expect("cache sync completes")
        .expect("cache sync ok");

    let results = handle.shutdown_and_join().await;
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(Result::is_ok));
}

/// R5 P1: Retirement of a joined factory epoch must be observable to its waiters.
///
/// On a `current_thread` runtime: drop pending gen-1 owner, start its
/// replacement (`WaitForAborted`, `min_run_gen = 2`), start a joiner handle
/// (joining epoch 2 with `min_run_gen = 2`), then drop the replacement BEFORE
/// yielding. Gen 1 publishes `Stopped`, gen 2 never acquires a `RunGuard`, and
/// the joiner must return `Err(Cancelled)` promptly instead of hanging.
///
/// Also verifies the happy path: if a joined epoch already synced before the
/// owning handle drops, the joiner's `wait_for_cache_sync()` still returns `Ok(())`.
#[tokio::test(flavor = "current_thread")]
async fn r5_p1_joined_epoch_retirement_unblocks_waiter_promptly() {
    // Subcase 1: Drop replacement owner before yielding while a joiner joined
    // its `WaitForAborted` epoch (`min_run_gen = 2`).
    {
        let client = GatedListClient::default();
        let entered1 = client.enqueue_pending_forever();
        let _entered2 = client.enqueue_pending_forever();

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(client, cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let wait_entered1 = entered1.notified();
        tokio::pin!(wait_entered1);
        wait_entered1.as_mut().enable();

        let handle1 = factory.start().expect("start 1");
        assert_eq!(handle1.running_count(), 1);
        wait_entered1.await;
        assert!(!informer.has_synced());

        // Drop pending gen-1 owner, start replacement (`WaitForAborted`,
        // `min_run_gen = 2`), start joiner (joins epoch 2), and drop the
        // replacement BEFORE yielding!
        drop(handle1);
        let handle2 = factory.start().expect("start 2");
        assert_eq!(handle2.running_count(), 1);

        let handle3 = factory.start().expect("start 3 (joiner)");
        assert_eq!(handle3.running_count(), 0);

        drop(handle2);

        // Gen 1 will publish `Stopped` and gen 2 will never start; `handle3`
        // must NOT hang waiting for `min_run_gen = 2`.
        let err = tokio::time::timeout(Duration::from_secs(2), handle3.wait_for_cache_sync())
            .await
            .expect("joiner must NOT hang when joined epoch retires before acquiring min_run_gen")
            .expect_err("retired pending epoch must return Cancelled");
        assert_eq!(err.kind(), InformerErrorKind::Cancelled);
        assert!(!informer.has_synced());
    }

    // Subcase 2: Happy path — if the joined epoch ALREADY synced before the
    // owning handle drops (retiring the epoch), the joiner still sees `Ok(())`.
    {
        let client = GatedListClient::default();
        let pod = TestPod::new("default", "r5-synced-before-retire", "42");
        client.enqueue_immediate(Ok(ListResult::new(
            ListMeta {
                resource_version: "42".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(client, cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let owner = factory.start().expect("start owner");
        let joiner = factory.start().expect("start joiner");
        assert_eq!(owner.running_count(), 1);
        assert_eq!(joiner.running_count(), 0);

        tokio::time::timeout(Duration::from_secs(2), owner.wait_for_cache_sync())
            .await
            .expect("owner syncs")
            .expect("owner syncs ok");
        assert!(informer.has_synced());

        // Retire epoch AFTER initial sync has already completed.
        drop(owner);

        tokio::time::timeout(Duration::from_secs(2), joiner.wait_for_cache_sync())
            .await
            .expect("joiner resolves immediately")
            .expect("already-synced informer must return Ok(()) even after epoch retirement");
        assert_eq!(informer.lister().len(), 1);
    }

    // Subcase 3: Parked joiner woken concurrently by `Synced` AND `epoch_retired`
    // (owner completes sync and drops before the parked joiner is polled again)
    // must still observe `Ok(())` rather than a spurious `Cancelled`.
    {
        let client = GatedListClient::default();
        let pod = TestPod::new("default", "r5-parked-synced-before-retire", "43");
        let (entered, release) = client.enqueue_gated(Ok(ListResult::new(
            ListMeta {
                resource_version: "43".to_owned(),
                ..ListMeta::default()
            },
            vec![pod.to_raw()],
        )));
        let (_w_tx, w_rx) = MockWatchStream::pair();
        client.enqueue_watch(w_rx);

        let (cfg, _clock) = fast_config();
        let factory = SharedInformerFactory::with_default_config(client, cfg);
        let informer = factory.informer::<TestPod>().expect("informer");

        let wait_entered = entered.notified();
        tokio::pin!(wait_entered);
        wait_entered.as_mut().enable();

        let owner = factory.start().expect("start owner");
        let joiner = factory.start().expect("start joiner");
        wait_entered.await;

        let joiner_wait = joiner.wait_for_cache_sync();
        tokio::pin!(joiner_wait);
        let parked = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(joiner_wait.as_mut(), cx).is_pending())
        })
        .await;
        assert!(parked, "joiner wait must be pending before gate opens");

        // Release initial list, wait for owner to observe Synced, then retire
        // owner immediately; both sync and retirement are now observable on the
        // very next poll of the pinned joiner future, which must resolve `Ok(())`.
        release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), owner.wait_for_cache_sync())
            .await
            .expect("owner syncs")
            .expect("owner syncs ok");
        drop(owner);

        tokio::time::timeout(Duration::from_secs(2), joiner_wait)
            .await
            .expect("parked joiner resolves")
            .expect("parked joiner must return Ok(()) when sync completed before retirement");
        assert_eq!(informer.lister().len(), 1);
    }
}

/// R8 P1-3: A relist that restores a previously empty `metadata.uid` at the
/// exact same `resourceVersion` MUST replace the cached object and emit
/// `InformerEvent::Modified` (never treat equal RV with differing UID as unchanged).
#[tokio::test]
async fn r8_p1_3_relist_restoring_uid_at_equal_rv_updates_store_and_emits_modified() {
    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (_w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    let mut uidless = TestPod::new("default", "repair-me", "10");
    uidless.meta.uid.clear();
    uidless.seed_into(&mock);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(16))
        .expect("subscribe");

    let shut = ShutdownController::new();
    let run_task = {
        let inf = informer.clone();
        let client = mock.clone();
        let sig = shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
        .await
        .expect("initial sync")
        .expect("sync ok");
    let first = tokio::time::timeout(Duration::from_secs(2), sub.recv())
        .await
        .expect("initial Added")
        .expect("open");
    assert!(matches!(first, InformerEvent::Added(p) if p.meta.uid.is_empty()));

    // Relist the same object with UID restored at the exact same RV "10".
    let mut repaired = TestPod::new("default", "repair-me", "10");
    repaired.meta.uid = "uid-restored-10".to_owned();
    repaired.seed_into(&mock);

    w1_tx.push_event(ClientWatchEvent::Error(Box::new(Status {
        status: "Failure".to_owned(),
        message: "too old resource version".to_owned(),
        reason: "Expired".to_owned(),
        code: 410,
        ..Status::default()
    })));

    let ev = tokio::time::timeout(Duration::from_secs(2), sub.recv())
        .await
        .expect("Modified emitted on UID repair at equal RV")
        .expect("open");
    match ev {
        InformerEvent::Modified { old, new } => {
            assert!(old.meta.uid.is_empty());
            assert_eq!(new.meta.uid, "uid-restored-10");
            assert_eq!(old.meta.resource_version, "10");
            assert_eq!(new.meta.resource_version, "10");
        }
        other => panic!("expected Modified on UID repair at equal RV, got {other:?}"),
    }

    let cached = informer
        .lister()
        .get("default", "repair-me")
        .expect("cached pod");
    assert_eq!(cached.meta.uid, "uid-restored-10");

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
}

/// Wrapper around [`MockClient`] that advertises `supports_watch_list() == true`
/// and records every `WatchOptions` passed to `watch()`.
#[derive(Clone)]
struct WatchListCapableMock {
    inner: MockClient,
    watch_opts: Arc<Mutex<Vec<WatchOptions>>>,
    watch_list_err: Arc<Mutex<VecDeque<ClientError>>>,
}

impl WatchListCapableMock {
    fn new(inner: MockClient) -> Self {
        Self {
            inner,
            watch_opts: Arc::new(Mutex::new(Vec::new())),
            watch_list_err: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn enqueue_watch_list_error(&self, err: ClientError) {
        self.watch_list_err.lock().unwrap().push_back(err);
    }

    fn recorded_watch_opts(&self) -> Vec<WatchOptions> {
        self.watch_opts.lock().unwrap().clone()
    }
}

impl RkClient for WatchListCapableMock {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<MockWatchStream, T>;

    fn supports_watch_list(&self) -> bool {
        true
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.watch_opts.lock().unwrap().push(opts.clone());
        if opts.send_initial_events == Some(true) {
            if let Some(err) = self.watch_list_err.lock().unwrap().pop_front() {
                return Err(err);
            }
        }
        self.inner.watch(ctx, collection, opts).await
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }
}

#[tokio::test]
async fn watch_list_default_uses_watchlist_on_capable_client_and_falls_back_on_rejection() {
    assert_eq!(
        InformerConfig::default().sync_mode,
        SyncMode::WatchListWithFallback
    );

    // 1. Happy path: default config uses WatchList on a capable client with zero List calls.
    {
        let mock = MockClient::new();
        let (wl_tx, wl_rx) = MockWatchStream::pair();
        wl_tx.push_event(ClientWatchEvent::Added(
            TestPod::new("default", "wl-default", "10").to_raw(),
        ));
        wl_tx.push_event(ClientWatchEvent::initial_events_end_bookmark("12"));
        mock.enqueue_watch(wl_rx);

        let client = WatchListCapableMock::new(mock);
        let (cfg, _clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let shut = ShutdownController::new();
        let task = {
            let inf = informer.clone();
            let c = client.clone();
            let sig = shut.signal();
            tokio::spawn(async move { inf.run(&c, sig).await })
        };

        tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
            .await
            .expect("sync")
            .expect("sync ok");
        assert_eq!(informer.lister().len(), 1);
        assert_eq!(informer.stats().lists, 0);
        assert_eq!(informer.stats().watches, 1);
        assert_eq!(informer.stats().watch_list_fallbacks, 0);
        let opts = client.recorded_watch_opts();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].send_initial_events, Some(true));

        shut.shutdown();
        task.await.unwrap().expect("clean shutdown");
    }

    // 2. Server rejection on open for every unsupported status code (400, 403, 405, 422, 501)
    //    immediately falls back to ListWatch with zero backoff and latches across 410 relists.
    for (code, reason) in [
        (400, "BadRequest"),
        (403, "Forbidden"),
        (405, "MethodNotAllowed"),
        (422, "Invalid"),
        (501, "NotImplemented"),
    ] {
        let mock = MockClient::new();
        TestPod::new("default", "fb-pod", "20").seed_into(&mock);
        let (w1_tx, w1_rx) = MockWatchStream::pair();
        let (_w2_tx, w2_rx) = MockWatchStream::pair();
        mock.enqueue_watch(w1_rx);
        mock.enqueue_watch(w2_rx);

        let client = WatchListCapableMock::new(mock);
        client.enqueue_watch_list_error(ClientError::from_status(Status {
            status: "Failure".to_owned(),
            message: format!("sendInitialEvents unsupported ({code})"),
            reason: reason.to_owned(),
            code,
            ..Status::default()
        }));

        let (cfg, clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let shut = ShutdownController::new();
        let task = {
            let inf = informer.clone();
            let c = client.clone();
            let sig = shut.signal();
            tokio::spawn(async move { inf.run(&c, sig).await })
        };

        tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
            .await
            .expect("fallback sync")
            .expect("fallback sync ok");
        assert!(informer.lister().get("default", "fb-pod").is_some());
        assert_eq!(informer.stats().watch_list_fallbacks, 1, "code {code}");
        assert_eq!(informer.stats().lists, 1, "code {code}");
        assert_eq!(informer.stats().errors, 0, "code {code}");
        assert!(
            clock.recorded_sleeps().is_empty(),
            "fallback must not sleep/backoff for code {code}"
        );

        // Trigger 410 Gone relist: fallback must remain latched (no second sendInitialEvents=true).
        w1_tx.push_event(ClientWatchEvent::Error(Box::new(Status {
            status: "Failure".to_owned(),
            reason: "Expired".to_owned(),
            code: 410,
            ..Status::default()
        })));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while informer.stats().lists < 2 && tokio::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(informer.stats().lists, 2, "410 relist used list");
        assert_eq!(
            informer.stats().watch_list_fallbacks,
            1,
            "latched fallback does not re-probe WatchList"
        );
        let wl_attempts = client
            .recorded_watch_opts()
            .into_iter()
            .filter(|o| o.send_initial_events == Some(true))
            .count();
        assert_eq!(wl_attempts, 1, "only one WatchList attempt for code {code}");

        shut.shutdown();
        task.await.unwrap().expect("clean shutdown");
    }

    // 3. In-band Error event (422) before initial-events-end bookmark ALSO triggers fallback.
    {
        let mock = MockClient::new();
        TestPod::new("default", "inband-pod", "30").seed_into(&mock);
        let (wl_tx, wl_rx) = MockWatchStream::pair();
        wl_tx.push_event(ClientWatchEvent::Error(Box::new(Status {
            status: "Failure".to_owned(),
            reason: "Invalid".to_owned(),
            message: "sendInitialEvents is forbidden".to_owned(),
            code: 422,
            ..Status::default()
        })));
        let (_live_tx, live_rx) = MockWatchStream::pair();
        mock.enqueue_watch(wl_rx);
        mock.enqueue_watch(live_rx);

        let (cfg, clock) = fast_config();
        let cfg = cfg.with_sync_mode(SyncMode::WatchList);
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let shut = ShutdownController::new();
        let task = {
            let inf = informer.clone();
            let c = mock.clone();
            let sig = shut.signal();
            tokio::spawn(async move { inf.run(&c, sig).await })
        };

        tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
            .await
            .expect("in-band fallback sync")
            .expect("sync ok");
        assert!(informer.lister().get("default", "inband-pod").is_some());
        assert_eq!(informer.stats().watch_list_fallbacks, 1);
        assert_eq!(informer.stats().lists, 1);
        assert!(clock.recorded_sleeps().is_empty());

        shut.shutdown();
        task.await.unwrap().expect("clean shutdown");
    }

    // 4. Transient 500 error must NOT trigger fallback: informer retries WatchList.
    {
        let mock = MockClient::new();
        let (wl_tx, wl_rx) = MockWatchStream::pair();
        wl_tx.push_event(ClientWatchEvent::Added(
            TestPod::new("default", "retry-wl", "40").to_raw(),
        ));
        wl_tx.push_event(ClientWatchEvent::initial_events_end_bookmark("41"));
        mock.enqueue_watch(wl_rx);

        let client = WatchListCapableMock::new(mock);
        client.enqueue_watch_list_error(ClientError::from_status(Status::internal_error(
            "transient 500",
        )));

        let (cfg, clock) = fast_config();
        let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
        let shut = ShutdownController::new();
        let task = {
            let inf = informer.clone();
            let c = client.clone();
            let sig = shut.signal();
            tokio::spawn(async move { inf.run(&c, sig).await })
        };

        tokio::time::timeout(Duration::from_secs(2), informer.wait_for_sync())
            .await
            .expect("retry sync")
            .expect("sync ok");
        assert!(informer.lister().get("default", "retry-wl").is_some());
        assert_eq!(informer.stats().watch_list_fallbacks, 0);
        assert_eq!(informer.stats().lists, 0);
        assert_eq!(informer.stats().watches, 2);
        assert!(!clock.recorded_sleeps().is_empty());

        shut.shutdown();
        task.await.unwrap().expect("clean shutdown");
    }
}

#[tokio::test]
async fn lazy_soa_meta_index_defers_init_and_matches_after_queries_and_relists() {
    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    TestPod::new("default", "web-a", "1")
        .with_label("app", "web")
        .seed_into(&mock);
    TestPod::new("default", "db-a", "2")
        .with_label("app", "db")
        .seed_into(&mock);
    TestPod::new("prod", "web-b", "3")
        .with_label("app", "web")
        .seed_into(&mock);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    let shut = ShutdownController::new();
    let run_task = {
        let inf = informer.clone();
        let client = mock.clone();
        let sig = shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    informer.wait_for_sync().await.expect("initial sync");
    let lister = informer.lister();
    assert_eq!(lister.len(), 3);

    // SoA must remain uninitialized (`None`) across initial list and live watch events.
    assert_eq!(informer.stats().soa_memory_bytes, 0);
    assert_eq!(informer.stats().soa_live_symbols, 0);

    w1_tx.push_event(ClientWatchEvent::Added(
        TestPod::new("prod", "web-c", "4")
            .with_label("app", "web")
            .to_raw(),
    ));
    w1_tx.push_event(ClientWatchEvent::Deleted(
        TestPod::new("default", "db-a", "5")
            .with_label("app", "db")
            .to_raw(),
    ));
    w1_tx.push_event(ClientWatchEvent::bookmark("6"));

    for _ in 0..200 {
        if lister.last_resource_version() == "6" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lister.len(), 3);
    assert_eq!(informer.stats().soa_memory_bytes, 0);
    assert_eq!(informer.stats().soa_live_symbols, 0);

    // First selector query lazily initializes SoA (test concurrent readers too).
    let sel = LabelSelector::parse("app=web").expect("parse selector");
    let mut readers = Vec::new();
    for _ in 0..4 {
        let l = lister.clone();
        let s = sel.clone();
        readers.push(tokio::spawn(async move { l.list_by_selector(&s) }));
    }
    for r in readers {
        let hits = r.await.unwrap();
        let names: Vec<(&str, &str)> = hits
            .iter()
            .map(|p| (p.meta.namespace.as_str(), p.meta.name.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![("default", "web-a"), ("prod", "web-b"), ("prod", "web-c")]
        );
    }
    assert!(informer.stats().soa_live_symbols > 0);
    assert!(informer.stats().soa_memory_bytes > 0);

    let prod_hits: Vec<String> = lister
        .list_namespace_by_selector("prod", &sel)
        .into_iter()
        .map(|p| p.meta.name.clone())
        .collect();
    assert_eq!(prod_hits, vec!["web-b", "web-c"]);

    // Subsequent watch mutations keep SoA updated incrementally.
    w1_tx.push_event(ClientWatchEvent::Modified(
        TestPod::new("prod", "web-b", "7")
            .with_label("app", "db")
            .to_raw(),
    ));
    w1_tx.push_event(ClientWatchEvent::bookmark("8"));
    for _ in 0..200 {
        if lister.last_resource_version() == "8" {
            break;
        }
        tokio::task::yield_now().await;
    }
    let prod_hits: Vec<String> = lister
        .list_namespace_by_selector("prod", &sel)
        .into_iter()
        .map(|p| p.meta.name.clone())
        .collect();
    assert_eq!(prod_hits, vec!["web-c"]);

    // Relist rebuilds initialized SoA cleanly.
    let del_ctx = RequestContext::default();
    for (ns, name) in [("default", "web-a"), ("default", "db-a"), ("prod", "web-b")] {
        mock.delete(
            &del_ctx,
            &TestPod::new(ns, name, "1").obj_ref(),
            &DeleteOptions::default(),
        )
        .await
        .expect("delete");
    }
    TestPod::new("default", "web-z", "20")
        .with_label("app", "web")
        .seed_into(&mock);
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("compacted")));
    for _ in 0..200 {
        if lister.relist_generation() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let post_relist: Vec<String> = lister
        .list_by_selector(&sel)
        .into_iter()
        .map(|p| p.meta.name.clone())
        .collect();
    assert_eq!(post_relist, vec!["web-z"]);

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
    drop(w2_tx);
}

#[tokio::test]
async fn ingest_transform_and_strip_managed_fields_apply_before_arc_storage() {
    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    TestPod::new("default", "p1", "1")
        .with_phase("VerbosePhase")
        .with_managed_field("kubectl")
        .with_managed_field("controller")
        .seed_into(&mock);

    let (base_cfg, _clock) = fast_config();
    let cfg = base_cfg.with_strip_managed_fields(true);
    let factory = SharedInformerFactory::with_default_config(mock.clone(), cfg);
    let informer = factory
        .for_type_with_transform::<TestPod>(Arc::new(|pod: &mut TestPod| {
            pod.phase.clear();
        }))
        .expect("factory informer with transform");

    let mut sub = informer
        .subscribe(SubscriptionConfig::new(16))
        .expect("subscribe");
    let handle = factory.start().expect("start");
    handle.wait_for_cache_sync().await.expect("sync");

    // Initial list object is stripped before Arc::new and shared by pointer identity.
    let added = sub.recv().await.expect("initial Added");
    let InformerEvent::Added(ev_p1) = added else {
        panic!("expected Added");
    };
    let cached_p1 = informer.lister().get("default", "p1").expect("cached p1");
    assert!(Arc::ptr_eq(&ev_p1, &cached_p1));
    assert!(cached_p1.meta.managed_fields.is_empty());
    assert!(cached_p1.phase.is_empty());

    // Live watch Added/Modified/Deleted also run strip_managed_fields + transform.
    w1_tx.push_event(ClientWatchEvent::Modified(
        TestPod::new("default", "p1", "2")
            .with_phase("StillVerbose")
            .with_managed_field("kubelet")
            .to_raw(),
    ));
    let modified = sub.recv().await.expect("watch Modified");
    let InformerEvent::Modified { new: ev_mod, .. } = modified else {
        panic!("expected Modified");
    };
    assert!(ev_mod.meta.managed_fields.is_empty());
    assert!(ev_mod.phase.is_empty());

    w1_tx.push_event(ClientWatchEvent::Deleted(
        TestPod::new("default", "p1", "3")
            .with_phase("DeletePayload")
            .with_managed_field("gc")
            .to_raw(),
    ));
    let deleted = sub.recv().await.expect("watch Deleted");
    let InformerEvent::Deleted(ev_del) = deleted else {
        panic!("expected Deleted");
    };
    assert!(ev_del.meta.managed_fields.is_empty());
    assert!(ev_del.phase.is_empty());

    // Relist also strips before storing.
    mock.delete(
        &RequestContext::default(),
        &TestPod::new("default", "p1", "1").obj_ref(),
        &DeleteOptions::default(),
    )
    .await
    .expect("delete p1");
    TestPod::new("default", "p2", "10")
        .with_phase("RelistVerbose")
        .with_managed_field("apiserver")
        .seed_into(&mock);
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("gone")));
    let relist_added = sub.recv().await.expect("relist Added");
    let InformerEvent::Added(ev_p2) = relist_added else {
        panic!("expected relist Added");
    };
    assert!(ev_p2.meta.managed_fields.is_empty());
    assert!(ev_p2.phase.is_empty());

    handle.shutdown_and_join().await;
    drop(w2_tx);

    // Default `strip_managed_fields: false` preserves managed_fields.
    let mock2 = MockClient::new();
    let (_w3_tx, w3_rx) = MockWatchStream::pair();
    mock2.enqueue_watch(w3_rx);
    TestPod::new("default", "keep", "1")
        .with_managed_field("kubectl")
        .seed_into(&mock2);
    let (default_cfg, _clock2) = fast_config();
    assert!(!default_cfg.strip_managed_fields);
    let inf2 = SharedIndexInformer::<TestPod>::new(default_cfg).expect("inf2");
    let shut2 = ShutdownController::new();
    let run2 = {
        let inf = inf2.clone();
        let client = mock2.clone();
        let sig = shut2.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf2.wait_for_sync().await.expect("sync2");
    let kept = inf2.lister().get("default", "keep").expect("kept");
    assert_eq!(kept.meta.managed_fields.len(), 1);
    assert_eq!(kept.meta.managed_fields[0].manager, "kubectl");
    shut2.shutdown();
    run2.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn opt_in_compact_last_relist_keys_and_binary_search_lookup() {
    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    for name in ["alpha", "middle", "omega"] {
        TestPod::new("default", name, "1").seed_into(&mock);
    }
    TestPod::new("kube-system", "coredns", "2").seed_into(&mock);

    // Default `track_relist_keys: false` skips building last_relist_keys.
    let (cfg_off, _clock_off) = fast_config();
    assert!(!cfg_off.track_relist_keys);
    let inf_off = SharedIndexInformer::<TestPod>::new(cfg_off).expect("inf_off");
    let (_w_off_tx, w_off_rx) = MockWatchStream::pair();
    let mock_off = MockClient::new();
    TestPod::new("default", "alpha", "1").seed_into(&mock_off);
    mock_off.enqueue_watch(w_off_rx);
    let shut_off = ShutdownController::new();
    let run_off = {
        let inf = inf_off.clone();
        let client = mock_off.clone();
        let sig = shut_off.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_off.wait_for_sync().await.expect("sync off");
    assert!(!inf_off.lister().last_relist_contains("default", "alpha"));
    assert!(
        !inf_off
            .lister()
            .snapshot()
            .last_relist_contains("default", "alpha")
    );
    shut_off.shutdown();
    run_off.await.unwrap().expect("clean shutdown off");

    // Opt-in `track_relist_keys: true` tracks exact sorted slices per namespace.
    let (cfg_on, _clock_on) = fast_config();
    let inf =
        SharedIndexInformer::<TestPod>::new(cfg_on.with_track_relist_keys(true)).expect("inf on");
    let shut = ShutdownController::new();
    let run_task = {
        let inf_c = inf.clone();
        let client = mock.clone();
        let sig = shut.signal();
        tokio::spawn(async move { inf_c.run(&client, sig).await })
    };
    inf.wait_for_sync().await.expect("sync on");

    let lister = inf.lister();
    let snap = lister.snapshot();
    assert!(snap.last_relist_contains("default", "alpha"));
    assert!(snap.last_relist_contains("default", "middle"));
    assert!(snap.last_relist_contains("default", "omega"));
    assert!(snap.last_relist_contains("kube-system", "coredns"));
    assert!(!snap.last_relist_contains("default", "aaa"));
    assert!(!snap.last_relist_contains("default", "beta"));
    assert!(!snap.last_relist_contains("default", "zzz"));
    assert!(!snap.last_relist_contains("other", "alpha"));

    // Live watch mutations must NOT alter last_relist_keys.
    w1_tx.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "watch-only", "5").to_raw(),
    ));
    w1_tx.push_event(ClientWatchEvent::Deleted(
        TestPod::new("default", "middle", "6").to_raw(),
    ));
    w1_tx.push_event(ClientWatchEvent::bookmark("7"));
    for _ in 0..200 {
        if lister.last_resource_version() == "7" {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(lister.last_relist_contains("default", "middle"));
    assert!(!lister.last_relist_contains("default", "watch-only"));

    // Relist atomically replaces last_relist_keys.
    let del_ctx = RequestContext::default();
    for (ns, name) in [
        ("default", "alpha"),
        ("default", "middle"),
        ("default", "omega"),
        ("kube-system", "coredns"),
    ] {
        mock.delete(
            &del_ctx,
            &TestPod::new(ns, name, "1").obj_ref(),
            &DeleteOptions::default(),
        )
        .await
        .expect("delete");
    }
    TestPod::new("default", "after-relist", "20").seed_into(&mock);
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("gone")));
    for _ in 0..200 {
        if lister.relist_generation() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(lister.last_relist_contains("default", "after-relist"));
    assert!(!lister.last_relist_contains("default", "alpha"));
    assert!(!lister.last_relist_contains("default", "middle"));
    assert!(!lister.last_relist_contains("kube-system", "coredns"));

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
    drop(w2_tx);
}

#[tokio::test]
async fn storeless_reflector_delivers_exact_events_and_relist_tombstones_without_pinning_objects() {
    // Config & API guards for storeless mode.
    let err = SharedIndexInformer::<TestPod>::new(InformerConfig::new().with_retain_store(false))
        .expect_err("retain_store=false without tombstone must fail");
    assert_eq!(err.kind(), InformerErrorKind::InvalidConfig);

    let err = SharedIndexInformer::<TestPod>::new_storeless(
        InformerConfig::new().with_resync_period(Some(Duration::from_secs(10))),
    )
    .expect_err("resync_period with retain_store=false must fail");
    assert_eq!(err.kind(), InformerErrorKind::InvalidConfig);

    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    TestPod::new("default", "stay", "10")
        .with_uid("uid-stay")
        .seed_into(&mock);
    TestPod::new("default", "modify-me", "11")
        .with_uid("uid-mod")
        .seed_into(&mock);
    TestPod::new("default", "recreate-me", "12")
        .with_uid("uid-old")
        .seed_into(&mock);
    TestPod::new("default", "vanish-me", "13")
        .with_uid("uid-vanish")
        .seed_into(&mock);

    let (base_cfg, _clock) = fast_config();
    let factory = SharedInformerFactory::with_default_config(mock.clone(), base_cfg);
    // Factory isolates retained vs storeless informers for the same type.
    let storeless = factory
        .storeless_informer::<TestPod>()
        .expect("storeless informer");
    let retained = factory.informer::<TestPod>().expect("retained informer");
    assert_eq!(factory.registered_count(), 2);
    assert!(!storeless.config().retain_store);
    assert!(retained.config().retain_store);

    // Secondary indexes and seeded subscriptions are rejected in storeless mode.
    assert_eq!(
        storeless
            .add_index(IndexDef::by_owner_uid())
            .expect_err("index rejected")
            .kind(),
        InformerErrorKind::InvalidConfig
    );
    assert_eq!(
        storeless
            .subscribe(SubscriptionConfig::new(8).with_initial_snapshot(true))
            .expect_err("seeded sub rejected")
            .kind(),
        InformerErrorKind::InvalidConfig
    );

    let mut sub = storeless
        .subscribe(SubscriptionConfig::new(32).with_overflow_policy(OverflowPolicy::Wait))
        .expect("unseeded sub");

    let shut = ShutdownController::new();
    let run_task = {
        let inf = storeless.clone();
        let client = mock.clone();
        let sig = shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    storeless.wait_for_sync().await.expect("storeless synced");
    assert!(storeless.has_synced());
    assert_eq!(storeless.lister().len(), 0);
    assert!(storeless.lister().list_all().is_empty());
    assert_eq!(storeless.stats().objects_cached, 0);

    // Drain initial 4 Added events and prove zero Arc<TestPod> references are pinned in store!
    let mut weaks = Vec::new();
    let mut initial_names = Vec::new();
    for _ in 0..4 {
        let ev = sub.recv().await.expect("initial Added");
        let InformerEvent::Added(obj) = ev else {
            panic!("expected initial Added, got {ev:?}");
        };
        initial_names.push(obj.meta.name.clone());
        weaks.push(Arc::downgrade(&obj));
        drop(obj);
    }
    assert_eq!(
        initial_names,
        vec!["modify-me", "recreate-me", "stay", "vanish-me"]
    );
    for w in &weaks {
        assert!(
            w.upgrade().is_none(),
            "storeless informer must not pin Arc<T> inside store or LastRv"
        );
    }

    // Live watch Added, Modified, Deleted (and verify zero pinning after live upsert too).
    w1_tx.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "live-pod", "20")
            .with_uid("uid-live")
            .to_raw(),
    ));
    let ev = sub.recv().await.expect("live Added");
    let live_weak = match ev {
        InformerEvent::Added(obj) => {
            assert_eq!(obj.meta.name, "live-pod");
            Arc::downgrade(&obj)
        }
        other => panic!("expected live Added, got {other:?}"),
    };
    assert!(
        live_weak.upgrade().is_none(),
        "live watch upsert must not pin Arc<T> in LastRv"
    );

    w1_tx.push_event(ClientWatchEvent::Modified(
        TestPod::new("default", "live-pod", "21")
            .with_uid("uid-live")
            .with_phase("Running")
            .to_raw(),
    ));
    let ev = sub.recv().await.expect("live Modified");
    assert!(matches!(
        ev,
        InformerEvent::Modified { ref new, .. }
            if new.meta.name == "live-pod" && new.phase == "Running"
    ));

    w1_tx.push_event(ClientWatchEvent::Deleted(
        TestPod::new("default", "live-pod", "22")
            .with_uid("uid-live")
            .to_raw(),
    ));
    let ev = sub.recv().await.expect("live Deleted");
    assert!(matches!(
        ev,
        InformerEvent::Deleted(ref obj)
            if obj.meta.name == "live-pod" && obj.meta.uid == "uid-live"
    ));

    // 410 Gone relist:
    // - `stay` unchanged -> NO event
    // - `modify-me` RV changed -> Modified
    // - `recreate-me` UID changed -> Deleted(tombstone uid-old@12), Added(uid-new@31)
    // - `vanish-me` removed -> Deleted(tombstone uid-vanish@13) LAST
    mock.delete(
        &RequestContext::default(),
        &TestPod::new("default", "vanish-me", "13").obj_ref(),
        &DeleteOptions::default(),
    )
    .await
    .expect("delete vanish-me");
    TestPod::new("default", "stay", "10")
        .with_uid("uid-stay")
        .seed_into(&mock);
    TestPod::new("default", "modify-me", "30")
        .with_uid("uid-mod")
        .with_phase("Running")
        .seed_into(&mock);
    TestPod::new("default", "recreate-me", "31")
        .with_uid("uid-new")
        .seed_into(&mock);
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("compacted")));

    let mut relist_events = Vec::new();
    for _ in 0..4 {
        relist_events.push(sub.recv().await.expect("relist delta"));
    }

    // 1. Install: Modified(modify-me@30)
    match &relist_events[0] {
        InformerEvent::Modified { new, .. } => {
            assert_eq!(new.meta.name, "modify-me");
            assert_eq!(new.meta.resource_version, "30");
        }
        other => panic!("expected relist Modified first, got {other:?}"),
    }
    // 2. Replacement: Deleted(tombstone recreate-me uid-old@12), then Added(recreate-me uid-new@31)
    match &relist_events[1] {
        InformerEvent::Deleted(tomb) => {
            assert_eq!(tomb.meta.namespace, "default");
            assert_eq!(tomb.meta.name, "recreate-me");
            assert_eq!(tomb.meta.uid, "uid-old");
            assert_eq!(tomb.meta.resource_version, "12");
        }
        other => panic!("expected replacement Deleted tombstone, got {other:?}"),
    }
    match &relist_events[2] {
        InformerEvent::Added(new) => {
            assert_eq!(new.meta.name, "recreate-me");
            assert_eq!(new.meta.uid, "uid-new");
            assert_eq!(new.meta.resource_version, "31");
        }
        other => panic!("expected replacement Added, got {other:?}"),
    }
    // 3. Vanished: Deleted(tombstone vanish-me uid-vanish@13) LAST
    match &relist_events[3] {
        InformerEvent::Deleted(tomb) => {
            assert_eq!(tomb.meta.namespace, "default");
            assert_eq!(tomb.meta.name, "vanish-me");
            assert_eq!(tomb.meta.uid, "uid-vanish");
            assert_eq!(tomb.meta.resource_version, "13");
        }
        other => panic!("expected vanished Deleted tombstone last, got {other:?}"),
    }
    assert_eq!(storeless.lister().len(), 0);
    assert_eq!(storeless.stats().objects_cached, 0);

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
    drop(w2_tx);
}
#[tokio::test]
async fn namespace_len_and_relist_skips_index_extraction_for_retained_items() {
    let mock = MockClient::new();
    let mut p1 = TestPod::new("ns-a", "p1", "10");
    p1.meta.uid = "uid-1".to_owned();
    p1.node_name = Some("node-1".to_owned());
    p1.seed_into(&mock);

    let mut p2 = TestPod::new("ns-a", "p2", "11");
    p2.meta.uid = "uid-2".to_owned();
    p2.node_name = Some("node-1".to_owned());
    p2.seed_into(&mock);

    let mut p3 = TestPod::new("ns-b", "p3", "12");
    p3.meta.uid = "uid-3".to_owned();
    p3.node_name = Some("node-2".to_owned());
    p3.seed_into(&mock);

    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (_w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);

    let extract_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let extract_calls_ref = Arc::clone(&extract_calls);
    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
    informer
        .add_index(
            IndexDef::single("by_node", move |pod: &TestPod| {
                extract_calls_ref.fetch_add(1, Ordering::Relaxed);
                pod.node_name.clone()
            })
            .expect("index"),
        )
        .expect("add_index");
    let lister = informer.lister();

    let shut = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shut.signal();
    let run_task = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    assert_eq!(lister.namespace_len("ns-a"), 2);
    assert_eq!(lister.namespace_len("ns-b"), 1);
    assert_eq!(lister.namespace_len("ns-missing"), 0);
    assert_eq!(lister.snapshot().namespace_len("ns-a"), 2);
    assert_eq!(extract_calls.load(Ordering::Relaxed), 3);

    // Modify only p2, keep p1 and p3 unchanged (same RV and UID), then trigger 410 relist.
    let mut p2_mod = TestPod::new("ns-a", "p2", "20");
    p2_mod.meta.uid = "uid-2".to_owned();
    p2_mod.node_name = Some("node-2".to_owned());
    p2_mod.seed_into(&mock);

    let before_relist = extract_calls.load(Ordering::Relaxed);
    let prev_relist_gen = lister.relist_generation();
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("relist")));
    for _ in 0..200 {
        if lister.relist_generation() > prev_relist_gen {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(lister.relist_generation() > prev_relist_gen);
    // Only the 1 modified object (p2) should be extracted; retained p1 and p3 are skipped!
    assert_eq!(extract_calls.load(Ordering::Relaxed) - before_relist, 1);

    let node1 = lister.by_index("by_node", "node-1").expect("node-1");
    let node2 = lister.by_index("by_node", "node-2").expect("node-2");
    assert_eq!(node1.len(), 1);
    assert_eq!(node1[0].meta.name, "p1");
    assert_eq!(node2.len(), 2);

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
}

/// LIST page `resourceVersion` validation must run before ingest transforms or
/// capacity enforcement so invalid/inconsistent pages fail with a protocol error
/// without invoking user callbacks or tripping `CapacityExceeded`.
#[tokio::test]
async fn list_page_rv_validated_before_ingest_transform_and_capacity() {
    use std::sync::atomic::AtomicUsize;

    let mock = ScriptedListWatchClient::default();
    // Invalid RV "0" with 2 items while max_objects == 1.
    mock.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "0".to_owned(),
            ..ListMeta::default()
        },
        vec![
            TestPod::new("default", "p1", "1").to_raw(),
            TestPod::new("default", "p2", "2").to_raw(),
        ],
    )));
    // Valid page 1 (RV "10") followed by mismatched continuation page 2 (RV "11")
    // that would also exceed max_objects == 1 if staged before RV validation.
    mock.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "10".to_owned(),
            continue_: "tok-2".to_owned(),
            ..ListMeta::default()
        },
        vec![TestPod::new("default", "p1", "10").to_raw()],
    )));
    mock.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "11".to_owned(),
            ..ListMeta::default()
        },
        vec![TestPod::new("default", "p2", "11").to_raw()],
    )));
    // Valid third attempt to unblock sync and terminate cleanly.
    mock.enqueue_list_page(Ok(ListResult::new(
        ListMeta {
            resource_version: "12".to_owned(),
            ..ListMeta::default()
        },
        vec![TestPod::new("default", "ok-pod", "12").to_raw()],
    )));
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let transform_calls = Arc::new(AtomicUsize::new(0));
    let transform_calls_cb = Arc::clone(&transform_calls);
    let cfg = InformerConfig::new()
        .with_sync_mode(SyncMode::ListWatch)
        .with_max_objects(1)
        .with_clock(InformerClock::Manual(ManualClock::instant()))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(1),
            max: Duration::from_millis(4),
            multiplier_x100: 200,
            jitter_percent: 0,
            seed: 1,
        });
    let informer = SharedIndexInformer::<TestPod>::with_transform(
        cfg,
        Arc::new(move |_pod: &mut TestPod| {
            transform_calls_cb.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .unwrap();

    let shut = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shut.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.unwrap();
    let stats = informer.stats();
    assert_eq!(
        stats.capacity_rejections, 0,
        "invalid/mismatched list RVs must fail protocol validation before capacity checks"
    );
    assert_eq!(
        transform_calls.load(Ordering::SeqCst),
        2,
        "ingest transform should run only on valid page 1 (p1) and final valid page (ok-pod)"
    );
    assert!(informer.lister().get("default", "ok-pod").is_some());

    shut.shutdown();
    runner.await.unwrap().expect("clean shutdown");
    drop(w_tx);
}

/// When an inline sync callback triggers shutdown during a live event, an
/// `OverflowPolicy::Wait` subscriber (even with spare buffer capacity) must
/// observe biased shutdown cancellation and be flagged `needs_resync`.
#[tokio::test]
async fn sync_callback_triggering_shutdown_preempts_wait_channel_delivery() {
    let mock = MockClient::new();
    TestPod::new("default", "seed", "1").seed_into(&mock);
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let cfg = InformerConfig::new()
        .with_sync_mode(SyncMode::ListWatch)
        .with_clock(InformerClock::Manual(ManualClock::instant()));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(16).with_overflow_policy(OverflowPolicy::Wait))
        .unwrap();

    let shut = ShutdownController::new();
    let shut_cb = shut.clone();
    let _guard = informer.add_sync_handler(move |ev| {
        if ev.object().meta.name == "trigger-stop" {
            shut_cb.shutdown();
        }
    });

    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shut.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.unwrap();
    let seed = sub.recv().await.expect("initial seed event");
    assert_eq!(seed.object().meta.name, "seed");
    assert!(!sub.needs_resync());

    w_tx.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "trigger-stop", "2").to_raw(),
    ));
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("runner stops promptly on shutdown")
        .unwrap()
        .expect("clean shutdown");

    assert!(informer.lister().get("default", "trigger-stop").is_some());
    assert!(
        sub.try_recv().is_err(),
        "biased shutdown triggered by sync callback must preempt Wait channel delivery"
    );
    assert!(
        sub.needs_resync(),
        "preempted Wait subscriber must be marked needs_resync"
    );
    assert_eq!(sub.dropped_events(), 1);
    drop(w_tx);
}

#[tokio::test]
async fn relist_incremental_soa_tracks_selectors_turnover_and_shrink() {
    let mock = MockClient::new();
    let ctx = RequestContext::new(Identity::apiserver());

    // Initial state: mixed namespaces, labels, and a pod with empty metadata.namespace
    // (which canonicalizes to "default").
    let keep = TestPod::new("default", "keep", "1")
        .with_uid("uid-keep")
        .with_label("app", "stable");
    let status_mod = TestPod::new("default", "status-mod", "2")
        .with_uid("uid-status")
        .with_label("app", "web");
    let label_mod = TestPod::new("kube-system", "label-mod", "3")
        .with_uid("uid-label")
        .with_label("app", "old-tier");
    let reborn = TestPod::new("default", "reborn", "4")
        .with_uid("uid-reborn-1")
        .with_label("app", "before-uid");
    let gone = TestPod::new("kube-system", "gone", "5")
        .with_uid("uid-gone")
        .with_label("app", "ephemeral");
    let mut implicit_default = TestPod::new("", "implicit-ns", "6")
        .with_uid("uid-implicit")
        .with_label("app", "implicit");
    implicit_default.meta.namespace.clear();

    keep.seed_into(&mock);
    status_mod.seed_into(&mock);
    label_mod.seed_into(&mock);
    reborn.seed_into(&mock);
    gone.seed_into(&mock);
    mock.seed_object(
        &ObjectRef::namespaced(TestPod::gvr(), "default", "implicit-ns"),
        implicit_default.to_raw(),
    )
    .expect("seed implicit-ns");

    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    let (w3_tx, w3_rx) = MockWatchStream::pair();
    let (w4_tx, w4_rx) = MockWatchStream::pair();
    let (_w5_tx, w5_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);
    mock.enqueue_watch(w3_rx);
    mock.enqueue_watch(w4_rx);
    mock.enqueue_watch(w5_rx);

    let (cfg, _clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("informer");
    let lister = informer.lister();

    let shut = ShutdownController::new();
    let run_task = {
        let inf = informer.clone();
        let client = mock.clone();
        let sig = shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    informer.wait_for_sync().await.expect("initial sync");
    let keep_before = lister.get("default", "keep").expect("keep before");
    assert_eq!(
        lister
            .list_namespace_by_selector("default", &LabelSelector::parse("app=implicit").unwrap())
            .len(),
        1
    );

    // Relist #1: exercise every delta kind simultaneously.
    mock.delete(&ctx, &gone.obj_ref(), &DeleteOptions::default())
        .await
        .expect("delete gone");
    mock.delete(
        &ctx,
        &ObjectRef::namespaced(TestPod::gvr(), "default", "implicit-ns"),
        &DeleteOptions::default(),
    )
    .await
    .expect("delete implicit-ns");
    TestPod::new("default", "status-mod", "20")
        .with_uid("uid-status")
        .with_label("app", "web")
        .with_phase("Running")
        .seed_into(&mock);
    TestPod::new("kube-system", "label-mod", "21")
        .with_uid("uid-label")
        .with_label("app", "new-tier")
        .seed_into(&mock);
    TestPod::new("default", "reborn", "22")
        .with_uid("uid-reborn-2")
        .with_label("app", "after-uid")
        .seed_into(&mock);
    TestPod::new("kube-system", "fresh", "23")
        .with_uid("uid-fresh")
        .with_label("app", "web")
        .seed_into(&mock);

    let relist1_target = lister.relist_generation() + 1;
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("relist 1")));
    for _ in 0..500 {
        if lister.relist_generation() >= relist1_target {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lister.relist_generation(), relist1_target);

    // Unchanged pointer identity preserved and every selector view matches exactly.
    assert!(Arc::ptr_eq(
        &keep_before,
        &lister.get("default", "keep").expect("keep after")
    ));
    let names_for = |expr: &str| -> Vec<(String, String)> {
        lister
            .list_by_selector(&LabelSelector::parse(expr).unwrap())
            .into_iter()
            .map(|p| (p.meta.namespace.clone(), p.meta.name.clone()))
            .collect()
    };
    assert_eq!(
        names_for("app=stable"),
        vec![("default".to_owned(), "keep".to_owned())]
    );
    assert_eq!(
        names_for("app=web"),
        vec![
            ("default".to_owned(), "status-mod".to_owned()),
            ("kube-system".to_owned(), "fresh".to_owned()),
        ]
    );
    assert!(names_for("app=old-tier").is_empty());
    assert_eq!(
        names_for("app=new-tier"),
        vec![("kube-system".to_owned(), "label-mod".to_owned())]
    );
    assert!(names_for("app=before-uid").is_empty());
    assert_eq!(
        names_for("app=after-uid"),
        vec![("default".to_owned(), "reborn".to_owned())]
    );
    assert!(names_for("app=ephemeral").is_empty());
    assert!(names_for("app=implicit").is_empty());

    // Relist #2: full 100% key turnover into 512 brand-new pods.
    for (ns, name) in [
        ("default", "keep"),
        ("default", "status-mod"),
        ("kube-system", "label-mod"),
        ("default", "reborn"),
        ("kube-system", "fresh"),
    ] {
        mock.delete(
            &ctx,
            &ObjectRef::namespaced(TestPod::gvr(), ns, name),
            &DeleteOptions::default(),
        )
        .await
        .expect("delete old seed");
    }
    for i in 0..512usize {
        TestPod::new("default", &format!("turn-{i:04}"), &(100 + i).to_string())
            .with_label("wave", "two")
            .seed_into(&mock);
    }
    let relist2_target = lister.relist_generation() + 1;
    w2_tx.push_event(ClientWatchEvent::error(Status::expired("relist 2")));
    for _ in 0..500 {
        if lister.relist_generation() >= relist2_target {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lister.relist_generation(), relist2_target);
    assert_eq!(
        lister
            .list_by_selector(&LabelSelector::parse("wave=two").unwrap())
            .len(),
        512
    );
    assert!(names_for("app=web").is_empty());
    let stats_at_peak = informer.stats();
    assert!(
        stats_at_peak.soa_live_symbols <= 600,
        "full turnover should sweep old symbols, got {}",
        stats_at_peak.soa_live_symbols
    );

    // Neither individual relist drops more than 4x. Together they must
    // release the row storage allocated at the 512-object peak.
    for (tx, start, end) in [(w3_tx, 128, 512), (w4_tx, 32, 128)] {
        for i in start..end {
            mock.delete(
                &ctx,
                &ObjectRef::namespaced(TestPod::gvr(), "default", format!("turn-{i:04}")),
                &DeleteOptions::default(),
            )
            .await
            .expect("delete shrink");
        }
        let target = lister.relist_generation() + 1;
        tx.push_event(ClientWatchEvent::error(Status::expired("shrink")));
        for _ in 0..500 {
            if lister.relist_generation() >= target {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(lister.relist_generation(), target);
        assert_eq!(
            lister
                .list_by_selector(&LabelSelector::parse("wave=two").unwrap())
                .len(),
            start
        );
    }
    let stats_after_shrink = informer.stats();
    assert!(
        stats_after_shrink.soa_memory_bytes < stats_at_peak.soa_memory_bytes / 2,
        "expected SoA memory to shrink on 512 -> 128 -> 32 relists: before={}, after={}",
        stats_at_peak.soa_memory_bytes,
        stats_after_shrink.soa_memory_bytes
    );

    shut.shutdown();
    run_task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn watch_list_reconnects_from_progress_until_expiry() {
    let mock = MockClient::new();
    let (initial, stream) = MockWatchStream::pair();
    initial.push_event(ClientWatchEvent::initial_events_end_bookmark("10"));
    initial.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "old", "11").to_raw(),
    ));
    initial.push_event(ClientWatchEvent::bookmark("opaque-checkpoint"));
    initial.push_event(ClientWatchEvent::bookmark("0"));
    initial.close();
    mock.enqueue_watch(stream);

    let (limited, stream) = MockWatchStream::pair();
    limited.push_error(ClientError::from_status(Status::too_many_requests(
        "slow down",
        3,
    )));
    mock.enqueue_watch(stream);
    let (expired, stream) = MockWatchStream::pair();
    expired.push_event(ClientWatchEvent::error(Status::expired("compacted")));
    mock.enqueue_watch(stream);

    // The fresh snapshot is empty. Its end bookmark becomes the next cursor.
    let (fresh, stream) = MockWatchStream::pair();
    fresh.push_event(ClientWatchEvent::initial_events_end_bookmark("20"));
    fresh.close();
    mock.enqueue_watch(stream);
    let (live, stream) = MockWatchStream::pair();
    live.push_event(ClientWatchEvent::Added(
        TestPod::new("default", "new", "21").to_raw(),
    ));
    mock.enqueue_watch(stream);

    let client = WatchListCapableMock::new(mock);
    let (cfg, clock) = fast_config();
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let mut sub = informer.subscribe(SubscriptionConfig::new(8)).unwrap();
    let shutdown = ShutdownController::new();
    let inf = informer.clone();
    let c = client.clone();
    let signal = shutdown.signal();
    let task = tokio::spawn(async move { inf.run(&c, signal).await });
    let events = tokio::time::timeout(Duration::from_secs(2), async {
        (sub.recv().await, sub.recv().await, sub.recv().await)
    })
    .await;
    shutdown.shutdown();
    task.await.unwrap().unwrap();

    let (added, removed, resumed) = events.expect("reconnected watch must deliver the new object");
    assert!(matches!(added, Some(InformerEvent::Added(p)) if p.meta.name == "old"));
    assert!(matches!(removed, Some(InformerEvent::Deleted(p)) if p.meta.name == "old"));
    assert!(matches!(resumed, Some(InformerEvent::Added(p)) if p.meta.name == "new"));
    let opts = client.recorded_watch_opts();
    let requests: Vec<_> = opts
        .iter()
        .map(|o| (o.send_initial_events, o.resource_version.as_str()))
        .collect();
    assert_eq!(
        requests,
        [
            (Some(true), ""),
            (None, "opaque-checkpoint"),
            (None, "opaque-checkpoint"),
            (Some(true), ""),
            (None, "20"),
        ]
    );
    assert_eq!(informer.stats().lists, 0);
    assert_eq!(informer.stats().relists, 1);
    assert_eq!(informer.lister().last_resource_version(), "21");
    assert!(clock.recorded_sleeps().contains(&Duration::from_secs(3)));
}
