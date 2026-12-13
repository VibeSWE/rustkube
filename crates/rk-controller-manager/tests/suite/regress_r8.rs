//! Regression tests for Astra 6.2 R8 review findings (5 P1 + 1 P2 GC findings;
//! P2-7 and P2-8 runtime `SeedTracker` tests live in `rk-controller-runtime/tests/runtime_suite.rs`
//! and the informer-only store test for P1-3 also lives in `rk-informer/tests/suite/reflector.rs`):
//!
//! * P1-1: `reconcile_typed_gates` enforces `typed_gate_clears` (never clears on replayed RV 10)
//! * P1-2: dirty relist with paused delta delivery never opens the gate or finalizes owner
//! * P1-3: clean relist restoring UID at equal `resourceVersion` updates store, emits `Modified`, and clears GC gate
//! * P1-4: `resolve_virtual_owner` re-checks `sync_epoch` under graph lock before removing virtual owner `U`
//! * P1-5: multiple scoped informers per `(api_version, kind)` are isolated by unique `informer_id`
//! * P2-6: metadata monitor cache never erases cached `A` on stale `Deleted(B)` so a later empty relist withdraws `A`

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, Status, Time};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientWatchEvent, ContentFormat, NamespaceScope, RawObject, ResourceObject, RkClient,
};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, watch_kind};
use rk_controller_manager::resource::encode_message;
use rk_controller_manager::{ControllerContext, GarbageCollector, Kube, ResourceRegistry};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
use rk_informer::{
    InformerClock, InformerConfig, InformerEvent, ManualClock, OverflowPolicy, SharedIndexInformer,
    ShutdownController, SubscriptionConfig,
};

use super::fake::FakeServer;
use super::regress_r3::{gc, generic, in_graph, owner_ref, widgets};
use super::regress_r5::{gc_config, setup};
use super::{cm_with_owner, consistently, eventually, start, stop};

fn kube_cm(
    ns: &str,
    name: &str,
    uid: &str,
    rv: &str,
    owners: Vec<rk_api_meta::OwnerReference>,
) -> Kube<ConfigMap> {
    Kube::new(ConfigMap {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            resource_version: rv.to_owned(),
            owner_references: owners,
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    })
}

fn fg_deleting_cm(ns: &str, name: &str, uid: &str, rv: &str) -> Kube<ConfigMap> {
    Kube::new(ConfigMap {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            resource_version: rv.to_owned(),
            deletion_timestamp: Some(Time::from_unix_seconds(1_700_000_000)),
            finalizers: vec![FINALIZER_FOREGROUND.to_owned()],
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    })
}

fn seed_cm(mock: &MockClient, cm: &Kube<ConfigMap>) {
    let rv = cm.metadata().resource_version.clone();
    let raw = RawObject::from_body(cm.encode(ContentFormat::Json).unwrap());
    let raw = if rv.is_empty() {
        raw
    } else {
        raw.with_resource_version(rv)
    };
    mock.seed_object(&cm.object_ref().unwrap(), raw).unwrap();
}

fn raw_cm(cm: &Kube<ConfigMap>) -> RawObject {
    let rv = cm.metadata().resource_version.clone();
    let raw = RawObject::from_body(cm.encode(ContentFormat::Json).unwrap());
    if rv.is_empty() {
        raw
    } else {
        raw.with_resource_version(rv)
    }
}

fn gone_410_event() -> ClientWatchEvent<RawObject> {
    ClientWatchEvent::Error(Box::new(Status {
        status: "Failure".to_owned(),
        message: "too old resource version".to_owned(),
        reason: "Expired".to_owned(),
        code: 410,
        ..Status::default()
    }))
}

// ---------------------------------------------------------------------------
// P1-1: `reconcile_typed_gates` enforces `typed_gate_clears` on full informer path
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_p1_1_replayed_rv10_through_informer_never_clears_opaque_uidless_gate() {
    let ns = "r8p11";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_rv10 = kube_cm(ns, "dep", "uid-dep", "10", Vec::new());
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &dep_rv10);

    let inf_clock = ManualClock::paused();
    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(inf_clock))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let inf_shut = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r8-p1-1-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(state.monitors_synced()
            && in_graph(&state, "uid-owner")
            && in_graph(&state, "uid-dep"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial owner and dep observed");

    // Step 1: deliver UID-less update with opaque RV adding a blocking reference.
    let uidless_opaque = kube_cm(
        ns,
        "dep",
        "",
        "opaque-bad",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    watch_handle.push_event(ClientWatchEvent::Modified(raw_cm(&uidless_opaque)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less opaque-RV event must raise gate");

    // Step 2: transition owner into foreground deletion so the worker actively tries to finalize it.
    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    seed_cm(&api_mock, &owner_fg);
    watch_handle.push_event(ClientWatchEvent::Modified(raw_cm(&owner_fg)));

    // Step 3: replay the original nonblocking RV 10 through the informer (bumping store.generation
    // and invoking `observe_typed` + `reconcile_typed_gates` in the same informer callback).
    let gen_before_replay = informer.lister().generation();
    watch_handle.push_event(ClientWatchEvent::Modified(raw_cm(&dep_rv10)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().generation() <= gen_before_replay {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replayed RV 10 committed to informer store");

    // Gate MUST stay SHUT and owner MUST NOT finalize!
    consistently(
        "gate stays shut and owner does not finalize after replayed RV 10",
        Duration::from_millis(350),
        || !state.monitors_synced() && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0,
    )
    .await;

    // Step 4: genuinely newer RV 11 clears the gate and wires the blocking edge.
    let dep_rv11 = kube_cm(
        ns,
        "dep",
        "uid-dep",
        "11",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_rv11);
    watch_handle.push_event(ClientWatchEvent::Modified(raw_cm(&dep_rv11)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !state.monitors_synced() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("strictly newer RV 11 must clear the gate");

    assert_eq!(
        state.stats.finalizers_removed.load(Ordering::Relaxed),
        0,
        "owner must still be blocked by dep@11"
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-2: Dirty relist with paused delta delivery never opens gate or finalizes owner
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_p1_2_dirty_relist_with_paused_deltas_never_opens_gate_or_finalizes_owner() {
    let ns = "r8p12";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (_w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    // Seed foreground-deleting owner, a filler `a-blocker-pause` to pause delta delivery
    // on the Wait channel BEFORE `Deleted(x)` / `Added(y)` reach sync handlers, and UID-less `x`.
    let owner = fg_deleting_cm(ns, "owner", "uid-owner", "1");
    let pause_filler = kube_cm(ns, "a-pause", "uid-a-pause", "2", Vec::new());
    let uidless_x = kube_cm(
        ns,
        "x-dep",
        "",
        "3",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &pause_filler);
    seed_cm(&api_mock, &uidless_x);

    let inf_clock = ManualClock::instant();
    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(inf_clock))
            .with_track_relist_keys(true),
    )
    .unwrap();

    // Attach a capacity-1 Wait subscriber so we can deterministically pause relist delta delivery!
    let mut wait_sub = informer
        .subscribe(SubscriptionConfig::new(1).with_overflow_policy(OverflowPolicy::Wait))
        .unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r8-p1-2-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

    let inf_shut = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    // Drain the 3 initial list events so initial sync completes.
    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(5), wait_sub.recv())
            .await
            .expect("initial event received")
            .expect("channel open");
    }
    informer.wait_for_sync().await.unwrap();

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced() || !in_graph(&state, "uid-owner") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less x raised gate and owner entered graph");

    // Prepare dirty relist: remove `a-pause` and `x-dep`, add a brand-new UID-less blocker `y-dep`!
    // In `replace_map`:
    //   delta 0 = Deleted(a-pause) -> fills capacity-1 Wait channel
    //   delta 1 = Deleted(x-dep)   -> pauses on Wait channel BEFORE Added(y-dep) reaches sync_cb!
    //   delta 2 = Added(y-dep)     -> NOT YET DELIVERED while worker runs!
    api_mock
        .delete(
            &rk_client_api::RequestContext::default(),
            &pause_filler.object_ref().unwrap(),
            &rk_api_meta::DeleteOptions::default(),
        )
        .await
        .unwrap();
    api_mock
        .delete(
            &rk_client_api::RequestContext::default(),
            &uidless_x.object_ref().unwrap(),
            &rk_api_meta::DeleteOptions::default(),
        )
        .await
        .unwrap();
    let uidless_y = kube_cm(
        ns,
        "y-dep",
        "",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &uidless_y);

    // Trigger relist while NOT draining `wait_sub` -> store commits new snapshot
    // (omitting `x-dep`, containing UID-less `y-dep`), while delta delivery pauses!
    let gen_before_relist = informer.lister().generation();
    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().generation() <= gen_before_relist {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dirty relist snapshot committed to store");

    // Confirm store snapshot already omits `x-dep` and contains UID-less `y-dep`.
    assert!(informer.lister().get(ns, "x-dep").is_none());
    assert!(
        informer
            .lister()
            .get(ns, "y-dep")
            .is_some_and(|o| o.metadata().uid.is_empty())
    );

    // Run foreground owner worker repeatedly while delta delivery is still paused:
    // `reconcile_typed_gates` MUST scan the full cache snapshot, detect UID-less `y-dep`,
    // keep the gate SHUT, and NEVER finalize `owner`!
    consistently(
        "dirty relist with paused deltas keeps gate shut and owner unfinalized",
        Duration::from_millis(400),
        || !state.monitors_synced() && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0,
    )
    .await;

    // Drop the paused subscriber so delta delivery completes cleanly on shutdown.
    drop(wait_sub);
    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-3: Clean relist restoring UID at equal RV updates store, emits Modified, clears GC gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_p1_3_clean_relist_restoring_uid_at_equal_rv_updates_store_and_clears_gc_gate() {
    let ns = "r8p13";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (_w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_uidless = kube_cm(
        ns,
        "dep",
        "",
        "10",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &dep_uidless);

    let inf_clock = ManualClock::instant();
    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(inf_clock))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let mut sub = informer.subscribe(SubscriptionConfig::new(32)).unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r8-p1-3-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

    let inf_shut = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced() || !in_graph(&state, "uid-owner") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less dep@10 raised gate");

    // Drain both initial Added events (dep and owner) deterministically so the
    // channel is empty before triggering the relist.
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), sub.recv())
            .await
            .expect("initial Added event delivered")
            .expect("subscription open");
    }

    // Restore UID on `dep` at the EXACT SAME resourceVersion "10" and force a relist!
    let dep_repaired = kube_cm(
        ns,
        "dep",
        "uid-dep",
        "10",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_repaired);
    w1_handle.push_event(gone_410_event());

    // Store must update, `Modified` must fire, and GC gate must clear cleanly!
    let ev = tokio::time::timeout(Duration::from_secs(5), sub.recv())
        .await
        .expect("relist Modified event emitted")
        .expect("subscription open");
    match ev {
        InformerEvent::Modified { old, new } => {
            assert!(
                old.metadata().uid.is_empty(),
                "old must be the UID-less object"
            );
            assert_eq!(new.metadata().uid, "uid-dep", "new must have restored UID");
            assert_eq!(old.metadata().resource_version, "10");
            assert_eq!(new.metadata().resource_version, "10");
        }
        other => panic!("expected Modified on UID repair at equal RV, got {other:?}"),
    }

    assert_eq!(
        informer
            .lister()
            .get(ns, "dep")
            .expect("dep in store")
            .metadata()
            .uid,
        "uid-dep"
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(state.monitors_synced() && in_graph(&state, "uid-dep")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("GC gate cleared and repaired dep entered graph");

    let blockers = state.graph.lock().unwrap().blocking_dependents("uid-owner");
    assert_eq!(blockers.len(), 1);
    assert_eq!(blockers[0].uid.as_ref(), "uid-dep");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-4: Check `sync_epoch` under graph lock before removing virtual owner `U`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_4_virtual_owner_survives_v2_registration_during_paused_404_get() {
    let server = FakeServer::new();
    let ns = "r8p14";
    setup(&server, ns).await;

    // Create real owner `w` (UID `u`) served through `v2`, while `v1` returns 404.
    let w = server
        .create_generic(
            "example.com",
            "v2",
            "widgets",
            generic("example.com/v2", "Widget", ns, "w"),
        )
        .await;
    let u = w.uid.clone();
    server.fail_version_reads("example.com", "v1", "widgets");

    // Start GC manager with ONLY `v1` registered (so `v1` gets 404 on LIST and marks synced).
    let cfg = gc_config();
    let registry = cfg.registry.clone();
    cfg.registry.register(widgets("v1"));
    let h = start(&server, cfg).await;
    let state = gc(&h);
    eventually(&server, ns, "v1 monitor synced", || state.monitors_synced()).await;

    // Pause the virtual-owner resolution GET on `v1` for `w`.
    let release_get = server.pause_get("example.com", "widgets", "w");

    // Create blocking dependent referencing virtual owner `u` via `example.com/v1`.
    let mut dep = cm_with_owner(ns, "dep", &[]);
    dep.metadata.owner_references = vec![owner_ref("example.com/v1", "Widget", "w", &u, true)];
    let dep = server.create_obj(dep).await;

    // Wait until `resolve_virtual_owner` has parked on the `v1` GET for `w`.
    eventually(&server, ns, "virtual owner GET paused", || {
        server.hung_gets.load(Ordering::SeqCst) >= 1
    })
    .await;

    // Hold `v2`'s initial LIST, then register `v2` mid-flight (bumping `sync_epoch` & gating GC).
    let (v2_list_entered, release_v2_list) = server.pause_list("example.com", "v2", "widgets");
    let wait_v2_list = v2_list_entered.notified();
    tokio::pin!(wait_v2_list);
    wait_v2_list.as_mut().enable();

    registry.register(widgets("v2"));
    assert!(
        !state.monitors_synced(),
        "registering v2 must immediately raise monitor gate"
    );

    tokio::time::timeout(Duration::from_secs(5), wait_v2_list)
        .await
        .expect("v2 monitor reached initial LIST and parked");

    // Now release the paused `v1` GET — it returns 404!
    release_get.notify_one();

    // Virtual owner `u` and its blocking dependent edge MUST survive while `v2` is still unsynced!
    consistently(
        "virtual owner U and dependent edge survive 404 after v2 registration",
        Duration::from_millis(300),
        || {
            let g = state.graph.lock().unwrap();
            let node_present = g.node(&u).is_some_and(|n| !n.observed);
            let blockers = g.blocking_dependents(&u);
            node_present && blockers.len() == 1 && blockers[0].uid.as_ref() == dep.metadata.uid
        },
    )
    .await;

    // Now let `v2`'s initial LIST complete: `u` becomes observed with `dep`'s blocking edge intact!
    release_v2_list.notify_one();
    eventually(&server, ns, "v2 synced and observed owner U", || {
        state.monitors_synced()
            && state
                .graph
                .lock()
                .unwrap()
                .node(&u)
                .is_some_and(|n| n.observed)
    })
    .await;

    {
        let g = state.graph.lock().unwrap();
        let blockers = g.blocking_dependents(&u);
        assert_eq!(
            blockers.len(),
            1,
            "dependent blocking edge was lost when v2 observed U: {blockers:?}"
        );
        assert_eq!(blockers[0].uid.as_ref(), dep.metadata.uid);
    }

    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5: Multiple scoped informers per `(api_version, kind)` isolated by `informer_id`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_p1_5_scoped_informers_same_kind_isolated_typed_gates() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_a_tx, watch_a_rx) = MockWatchStream::pair();
    let (watch_b_tx, watch_b_rx) = MockWatchStream::pair();

    let owner_a = fg_deleting_cm("ns-a", "owner-a", "uid-owner-a", "1");
    let dep_a = kube_cm(
        "ns-a",
        "dep-a",
        "uid-dep-a",
        "2",
        vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
    );
    let cm_b = kube_cm("ns-b", "cm-b", "uid-cm-b", "3", Vec::new());
    seed_cm(&api_mock, &owner_a);
    seed_cm(&api_mock, &dep_a);
    seed_cm(&api_mock, &cm_b);

    let inf_clock_a = ManualClock::paused();
    let inf_a = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced("ns-a".to_owned()))
            .with_clock(InformerClock::Manual(inf_clock_a))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let inf_clock_b = ManualClock::paused();
    let inf_b = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced("ns-b".to_owned()))
            .with_clock(InformerClock::Manual(inf_clock_b))
            .with_track_relist_keys(true),
    )
    .unwrap();

    // Start informer A first so it consumes watch_a_rx, then informer B consumes watch_b_rx.
    api_mock.enqueue_watch(watch_a_rx);
    let shut_a = ShutdownController::new();
    let task_a = {
        let inf = inf_a.clone();
        let client = api_mock.clone();
        let sig = shut_a.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_a.wait_for_sync().await.unwrap();

    api_mock.enqueue_watch(watch_b_rx);
    let shut_b = ShutdownController::new();
    let task_b = {
        let inf = inf_b.clone();
        let client = api_mock.clone();
        let sig = shut_b.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_b.wait_for_sync().await.unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r8-p1-5-gc"))
        .unwrap();

    // Register informer A first, then informer B (same `(api_version, kind)` = `("v1", "ConfigMap")`).
    watch_kind(&ctrl, &inf_a);
    watch_kind(&ctrl, &inf_b);

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(state.monitors_synced()
            && in_graph(&state, "uid-owner-a")
            && in_graph(&state, "uid-dep-a")
            && in_graph(&state, "uid-cm-b"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both scoped informers seeded graph");

    // Raise UID-less gate in namespace `ns-a`.
    let dep_a_uidless = kube_cm(
        "ns-a",
        "dep-a",
        "",
        "10",
        vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
    );
    watch_a_tx.push_event(ClientWatchEvent::Modified(raw_cm(&dep_a_uidless)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less dep-a raised gate");

    // Update unrelated ConfigMap in namespace `ns-b` (bumps informer B's generation and
    // triggers `reconcile_typed_gates`). Informer B's cache does NOT contain `ns-a/dep-a`!
    let cm_b_v2 = kube_cm("ns-b", "cm-b", "uid-cm-b", "11", Vec::new());
    watch_b_tx.push_event(ClientWatchEvent::Modified(raw_cm(&cm_b_v2)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while inf_b
            .lister()
            .get("ns-b", "cm-b")
            .is_none_or(|o| o.metadata().resource_version != "11")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cm-b update committed to informer B");

    // `ns-a`'s gate MUST stay SHUT, `uid-dep-a` MUST NOT be withdrawn, and `owner-a` MUST NOT finalize!
    consistently(
        "ns-a gate stays shut and dep-a stays blocking after unrelated update in ns-b",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            !state.monitors_synced()
                && g.node("uid-dep-a").is_some_and(|n| n.observed)
                && g.blocking_dependents("uid-owner-a").len() == 1
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // Repair `dep-a` in informer A -> gate clears cleanly while `dep-a` remains a blocker.
    let dep_a_repaired = kube_cm(
        "ns-a",
        "dep-a",
        "uid-dep-a",
        "12",
        vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
    );
    watch_a_tx.push_event(ClientWatchEvent::Modified(raw_cm(&dep_a_repaired)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !state.monitors_synced() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("repaired dep-a in informer A clears gate");

    assert_eq!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner-a")
            .len(),
        1
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    shut_a.shutdown();
    task_a.await.unwrap().unwrap();
    shut_b.shutdown();
    task_b.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P2-6: Monitor cache must not erase cached `A` on stale `Deleted(B)`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p2_6_monitor_cache_keeps_a_on_stale_deleted_b_and_empty_relist_withdraws_a() {
    let server = FakeServer::new();
    let ns = "r8p26";
    setup(&server, ns).await;

    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    let h = start(&server, cfg).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let mut w_a = generic("example.com/v1", "Widget", ns, "w");
    w_a.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        true,
    )];
    let w_a_meta = server
        .create_generic("example.com", "v1", "widgets", w_a)
        .await;
    let rv_a: u64 = w_a_meta.resource_version.parse().expect("numeric RV");
    assert!(rv_a >= 2, "need RV >= 2 so rv_a - 1 is valid");

    eventually(&server, ns, "blocking widget A observed in graph", || {
        state.monitors_synced()
            && in_graph(&state, &w_a_meta.uid)
            && state
                .graph
                .lock()
                .unwrap()
                .blocking_dependents(&owner.metadata.uid)
                .len()
                == 1
    })
    .await;

    // Push stale `Deleted(B)` at RV `rv_a - 1` for the SAME `(ns, name)` ("w")
    // with a different UID (`uid-stale-b`). Graph keeps `A`; monitor cache MUST also keep `A`!
    let mut stale_b = generic("example.com/v1", "Widget", ns, "w");
    stale_b.0.metadata.uid = "uid-stale-b".to_owned();
    stale_b.0.metadata.resource_version = (rv_a - 1).to_string();
    let stale_b_raw =
        RawObject::from_body(encode_message(&stale_b.0, ContentFormat::Json).unwrap())
            .with_resource_version((rv_a - 1).to_string());
    server.push_raw_watch_event(
        "example.com",
        "v1",
        "widgets",
        &ClientWatchEvent::Deleted(stale_b_raw),
    );

    // Push a marker widget through the same watch stream and wait until it enters the graph,
    // guaranteeing the monitor has already processed `Deleted(B)`!
    let marker = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            generic("example.com/v1", "Widget", ns, "marker"),
        )
        .await;
    eventually(
        &server,
        ns,
        "marker processed after stale Deleted(B)",
        || in_graph(&state, &marker.uid),
    )
    .await;

    // `A` must still be in the graph after stale `Deleted(B)`.
    assert!(
        in_graph(&state, &w_a_meta.uid),
        "stale Deleted(B) must not remove A from graph"
    );

    // Simulate watch gap + empty relist: silently remove `w` (and `marker`) from the server
    // WITHOUT emitting a watch delete, then reset the watch so the monitor performs a relist!
    server.remove_silent("example.com", "widgets", ns, "w");
    server.remove_silent("example.com", "widgets", ns, "marker");
    server.error_watches("example.com", "widgets");

    // The empty relist MUST withdraw `A` from the graph (proving `A` stayed in monitor cache)!
    eventually(
        &server,
        ns,
        "empty relist withdrew A after stale Deleted(B)",
        || {
            state.monitors_synced()
                && !in_graph(&state, &w_a_meta.uid)
                && state
                    .graph
                    .lock()
                    .unwrap()
                    .blocking_dependents(&owner.metadata.uid)
                    .is_empty()
        },
    )
    .await;

    stop(h).await;
}
