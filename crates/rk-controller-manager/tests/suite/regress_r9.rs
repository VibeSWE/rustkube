//! Regression tests for Astra 6.2 R9 review findings (6 P1 + 1 P2):
//!
//! * P1-1: `Deleted` must NEVER bypass `typed_gate_clears` RV check (including relist replacement `B@15 < 20`)
//! * P1-2: Pending relist synthetic `Deleted(A)` must NEVER evict replacement `B` already present in cache (opaque RVs)
//! * P1-3: Clearing a gate (repair or `Deleted`) ALWAYS scans that informer's full snapshot (never guarded by `gates.len() == 1`)
//! * P1-4: Graph observations are scoped by unique `source_id`, not shared `api_version` alone
//! * P1-5: `reconcile_typed_relist` ingests ALL clean snapshot items & raises gates for ALL UID-less items before clearing any gate
//! * P1-6: `remove_virtual_if_stable` locks `gate` then `graph` together (strict lock order, zero race/deadlock)
//! * P2-7: `gc_monitor::apply_list` must NOT downgrade a cached item's RV on a stale relist

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, Status, Time};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientWatchEvent, ContentFormat, NamespaceScope, RawObject, ResourceObject, RkClient,
};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, GcState, watch_kind};
use rk_controller_manager::resource::encode_message;
use rk_controller_manager::{
    ControllerContext, GarbageCollector, Kube, ResourceInfo, ResourceRegistry,
};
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

fn kube_cm_labeled(
    ns: &str,
    name: &str,
    uid: &str,
    rv: &str,
    labels: BTreeMap<String, String>,
    owners: Vec<rk_api_meta::OwnerReference>,
) -> Kube<ConfigMap> {
    Kube::new(ConfigMap {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            resource_version: rv.to_owned(),
            labels: Some(labels),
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
// P1-1: `Deleted` must NEVER bypass `typed_gate_clears` RV check
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_p1_1_deleted_never_bypasses_typed_gate_clears_rv_check() {
    // Part A: full informer path:
    // A@10 -> UID-less@20 -> replay A@10 -> relist B@15 (emits Deleted(A@10) + Added(B@15))
    // -> gate MUST stay SHUT -> advance to B@20 -> gate opens!
    let ns = "r9p11";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    let owner = fg_deleting_cm(ns, "owner", "uid-owner", "5");
    let dep_a10 = kube_cm(
        ns,
        "dep",
        "uid-a",
        "10",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &dep_a10);

    let inf_clock = ManualClock::instant();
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
        .into_controller(ControllerConfig::new("r9-p1-1-gc"))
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
            && in_graph(&state, "uid-a"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial owner and A@10 observed");

    // Step 1: deliver UID-less update at RV 20 -> raises gate with gate_rv = Some(20).
    let uidless_20 = kube_cm(
        ns,
        "dep",
        "",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&uidless_20)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less@20 must raise gate");

    // Step 2: replay A@10 -> store reverts to A@10, gate stays shut at gate_rv = Some(20).
    let gen_before_replay = informer.lister().generation();
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&dep_a10)));
    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().generation() <= gen_before_replay {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replay A@10 committed to store");
    assert!(!state.monitors_synced(), "replay A@10 must keep gate shut");

    // Step 3: relist same coordinate as B@15 (non-blocking!). Informer emits
    // Deleted(A@10) then Added(B@15). Because 15 < 20, gate MUST STAY SHUT!
    let dep_b15 = kube_cm(ns, "dep", "uid-b", "15", Vec::new());
    seed_cm(&api_mock, &dep_b15);
    let gen_before_relist = informer.lister().generation();
    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().generation() <= gen_before_relist {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("relist B@15 committed to store");

    assert_eq!(
        informer
            .lister()
            .get(ns, "dep")
            .expect("dep in store")
            .metadata()
            .uid,
        "uid-b"
    );

    consistently(
        "gate stays shut and owner never finalizes after relist B@15 < gate_rv 20",
        Duration::from_millis(350),
        || !state.monitors_synced() && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0,
    )
    .await;

    // Step 4: advance to B@20 -> gate opens and B@20 enters graph!
    let dep_b20 = kube_cm(
        ns,
        "dep",
        "uid-b",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_b20);
    w2_handle.push_event(ClientWatchEvent::Modified(raw_cm(&dep_b20)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(state.monitors_synced() && in_graph(&state, "uid-b")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("B@20 must clear the gate and enter graph");

    assert_eq!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner")
            .len(),
        1
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();

    // Part B: direct observe_typed Deleted(A@10) must also respect gate_rv = Some(20).
    let direct = GcState::default();
    direct.observe_typed("v1", "ConfigMap", dep_a10.metadata(), None, false);
    direct.observe_typed(
        "v1",
        "ConfigMap",
        uidless_20.metadata(),
        Some(dep_a10.metadata()),
        false,
    );
    assert!(!direct.monitors_synced());
    direct.observe_typed("v1", "ConfigMap", dep_a10.metadata(), None, true);
    assert!(
        !direct.monitors_synced(),
        "stale Deleted(A@10) bypassed gate_rv 20 on direct observe_typed"
    );
    let mut del_20 = dep_a10.metadata().clone();
    del_20.resource_version = "20".to_owned();
    direct.observe_typed("v1", "ConfigMap", &del_20, None, true);
    assert!(direct.monitors_synced(), "Deleted@20 must clear gate_rv 20");
}

// ---------------------------------------------------------------------------
// P1-2: Pending relist `Deleted(A)` must NEVER evict replacement `B` (opaque RVs)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_p1_2_pending_relist_deleted_a_never_evicts_replacement_b_opaque_rvs() {
    let ns = "r9p12";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (_w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    // Initial state: foreground-deleting owner, UID-less `a-x` (gated), and non-blocking `dep` = A (opaque RV).
    let owner = fg_deleting_cm(ns, "owner", "uid-owner", "opaque-owner-1");
    let uidless_x = kube_cm(ns, "a-x", "", "opaque-x-1", Vec::new());
    let dep_a = kube_cm(ns, "dep", "uid-a", "opaque-a-1", Vec::new());
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &uidless_x);
    seed_cm(&api_mock, &dep_a);

    let inf_clock = ManualClock::instant();
    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(inf_clock))
            .with_track_relist_keys(true),
    )
    .unwrap();

    // Capacity-1 Wait subscriber to deterministically pause after Deleted(A) and BEFORE Added(B)!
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
        .into_controller(ControllerConfig::new("r9-p1-2-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

    // Probe registered AFTER `watch_kind` to verify exact sync-callback delivery order.
    let deleted_a_seen = Arc::new(AtomicUsize::new(0));
    let added_b_seen = Arc::new(AtomicUsize::new(0));
    let da = Arc::clone(&deleted_a_seen);
    let ab = Arc::clone(&added_b_seen);
    let _probe_guard = informer.add_sync_handler(move |ev| match ev {
        InformerEvent::Deleted(o) if o.metadata().uid == "uid-a" => {
            da.fetch_add(1, Ordering::SeqCst);
        }
        InformerEvent::Added(o) if o.metadata().uid == "uid-b" => {
            ab.fetch_add(1, Ordering::SeqCst);
        }
        _ => {}
    });

    let inf_shut = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shut.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(5), wait_sub.recv())
            .await
            .expect("initial event")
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
        while state.monitors_synced()
            || !in_graph(&state, "uid-owner")
            || !in_graph(&state, "uid-a")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial owner, A, and UID-less x gate ready");

    // Clean relist: update `owner`, omit `a-x`, replace `dep` (UID A -> blocking UID B, opaque RV!).
    // `replace_map` emits installs first, then the adjacent same-key replacement
    // pair, then absent-key withdrawals:
    //   0: Modified(owner) -> sync_cb reconciles gates: scans the clean snapshot,
    //                         ingests B, opens the `a-x` gate -> fills Wait buffer (1/1)
    //   1: Deleted(A)      -> sync_cb runs observe_deleted_for_source -> BLOCKS on Wait buffer!
    //   2: Added(B)        -> PAUSED (has NOT run sync_cb yet)!
    //   3: Deleted(a-x)    -> PAUSED
    seed_cm(
        &api_mock,
        &fg_deleting_cm(ns, "owner", "uid-owner", "opaque-owner-2"),
    );
    api_mock
        .delete(
            &rk_client_api::RequestContext::default(),
            &uidless_x.object_ref().unwrap(),
            &rk_api_meta::DeleteOptions::default(),
        )
        .await
        .unwrap();
    let dep_b = kube_cm(
        ns,
        "dep",
        "uid-b",
        "opaque-b-2",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_b);

    w1_handle.push_event(gone_410_event());

    // Wait until synthetic Deleted(A) HAS ALREADY run through watch_kind!
    tokio::time::timeout(Duration::from_secs(5), async {
        while deleted_a_seen.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("synthetic Deleted(A) ran through sync handler");

    assert_eq!(
        added_b_seen.load(Ordering::SeqCst),
        0,
        "test precondition: Added(B) must still be paused behind Wait subscriber"
    );
    assert!(
        state.monitors_synced(),
        "clean relist omitting a-x must have opened the gate"
    );

    // While paused after Deleted(A) and BEFORE Added(B):
    // B and its blocking edge MUST remain intact and owner MUST NOT finalize!
    consistently(
        "replacement B and blocking edge survive synthetic Deleted(A) before Added(B)",
        Duration::from_millis(400),
        || {
            let g = state.graph.lock().unwrap();
            let b_present = g.node("uid-b").is_some_and(|n| n.observed);
            let blockers = g.blocking_dependents("uid-owner");
            added_b_seen.load(Ordering::SeqCst) == 0
                && b_present
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-b"
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    drop(wait_sub);
    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-3: Always scan snapshot when clearing a gate on `Deleted` (no `gates.len() == 1` guard)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_p1_3_clearing_gate_on_deleted_always_scans_snapshot_even_with_multiple_gates() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_a1_tx, watch_a1_rx) = MockWatchStream::pair();
    let (_watch_a2_tx, watch_a2_rx) = MockWatchStream::pair();
    let (watch_b_tx, watch_b_rx) = MockWatchStream::pair();

    // Informer A (ns-a): foreground-deleting owner-a, filler `a-filler` (to pause after Deleted(x)),
    // and UID-less `x-dep`.
    let owner_a = fg_deleting_cm("ns-a", "owner-a", "uid-owner-a", "1");
    let filler_a = kube_cm("ns-a", "a-filler", "uid-filler-a", "2", Vec::new());
    let uidless_x = kube_cm(
        "ns-a",
        "x-dep",
        "",
        "3",
        vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
    );
    // Informer B (ns-b): UID-less `z-dep` (so gates.len() == 2!).
    let uidless_z = kube_cm("ns-b", "z-dep", "", "4", Vec::new());

    seed_cm(&api_mock, &owner_a);
    seed_cm(&api_mock, &filler_a);
    seed_cm(&api_mock, &uidless_x);
    seed_cm(&api_mock, &uidless_z);

    let inf_a = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced("ns-a".to_owned()))
            .with_clock(InformerClock::Manual(ManualClock::instant()))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let inf_b = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced("ns-b".to_owned()))
            .with_clock(InformerClock::Manual(ManualClock::paused()))
            .with_track_relist_keys(true),
    )
    .unwrap();

    // Capacity-1 Wait subscriber on Informer A so relist pauses AFTER Deleted(x-dep)
    // and BEFORE Added(y-dep)!
    let mut wait_sub_a = inf_a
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
        .into_controller(ControllerConfig::new("r9-p1-3-gc"))
        .unwrap();
    watch_kind(&ctrl, &inf_a);
    watch_kind(&ctrl, &inf_b);

    let repaired_x_seen = Arc::new(AtomicUsize::new(0));
    let added_y_seen = Arc::new(AtomicUsize::new(0));
    let dx = Arc::clone(&repaired_x_seen);
    let ay = Arc::clone(&added_y_seen);
    let _probe_a = inf_a.add_sync_handler(move |ev| match ev {
        InformerEvent::Modified { new, .. }
            if new.metadata().name == "x-dep" && !new.metadata().uid.is_empty() =>
        {
            dx.fetch_add(1, Ordering::SeqCst);
        }
        InformerEvent::Added(o) if o.metadata().name == "y-dep" => {
            ay.fetch_add(1, Ordering::SeqCst);
        }
        _ => {}
    });

    // Start Informer A (consumes watch_a1_rx), drain its 3 initial events.
    api_mock.enqueue_watch(watch_a1_rx);
    let shut_a = ShutdownController::new();
    let task_a = {
        let inf = inf_a.clone();
        let client = api_mock.clone();
        let sig = shut_a.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(5), wait_sub_a.recv())
            .await
            .expect("initial event on informer A")
            .expect("channel open");
    }
    inf_a.wait_for_sync().await.unwrap();

    // Start Informer B (consumes watch_b_rx).
    api_mock.enqueue_watch(watch_b_rx);
    let shut_b = ShutdownController::new();
    let task_b = {
        let inf = inf_b.clone();
        let client = api_mock.clone();
        let sig = shut_b.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_b.wait_for_sync().await.unwrap();

    // Enqueue watch_a2_rx for Informer A's upcoming relist.
    api_mock.enqueue_watch(watch_a2_rx);

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced()
            || !in_graph(&state, "uid-owner-a")
            || state.stats.integrity_violations.load(Ordering::Relaxed) < 2
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both informers raised their UID-less gates (gates.len() == 2)");

    // Informer A relists: updates `a-filler`, repairs `x-dep` (now UID-bearing,
    // clearing its gate), adds UID-less blocker `y-dep`! Relist installs are
    // delivered in key order BEFORE any withdrawal:
    // Delta 0 = Modified(a-filler) -> fills capacity-1 Wait buffer
    // Delta 1 = Modified(x-dep)    -> clears x's gate in watch_kind (gates.len() == 2!) then
    //                                 blocks on Wait buffer
    // Delta 2 = Added(y-dep)       -> NOT YET DELIVERED!
    seed_cm(
        &api_mock,
        &kube_cm("ns-a", "a-filler", "uid-filler-a", "5", Vec::new()),
    );
    seed_cm(
        &api_mock,
        &kube_cm(
            "ns-a",
            "x-dep",
            "uid-x",
            "6",
            vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
        ),
    );
    let uidless_y = kube_cm(
        "ns-a",
        "y-dep",
        "",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner-a", "uid-owner-a", true)],
    );
    seed_cm(&api_mock, &uidless_y);

    watch_a1_tx.push_event(gone_410_event());

    // Wait until the gate-clearing repair Modified(x-dep) has finished
    // watch_kind while Added(y-dep) is still paused.
    tokio::time::timeout(Duration::from_secs(5), async {
        while repaired_x_seen.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Modified(x-dep) repair processed on Informer A");
    assert_eq!(
        added_y_seen.load(Ordering::SeqCst),
        0,
        "test precondition: Added(y-dep) must still be paused"
    );

    // Now repair `z-dep` in Informer B!
    // If clearing x-dep's gate had skipped scanning A's snapshot due to `gates.len() == 2`,
    // repairing B would now open GC while UID-less `y-dep` is undelivered!
    let repaired_z = kube_cm("ns-b", "z-dep", "uid-z", "21", Vec::new());
    seed_cm(&api_mock, &repaired_z);
    watch_b_tx.push_event(ClientWatchEvent::Modified(raw_cm(&repaired_z)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !in_graph(&state, "uid-z") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Informer B repaired z-dep");

    // GC MUST stay GATED because `y-dep` was discovered in A's snapshot, and owner-a MUST NOT finalize!
    consistently(
        "GC stays gated on discovered UID-less y-dep after B is repaired",
        Duration::from_millis(400),
        || {
            added_y_seen.load(Ordering::SeqCst) == 0
                && !state.monitors_synced()
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    drop(wait_sub_a);
    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    shut_a.shutdown();
    task_a.await.unwrap().unwrap();
    shut_b.shutdown();
    task_b.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-4: Scope graph observations by unique `source_id`, not shared `api_version`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_p1_4_overlapping_unfiltered_and_filtered_informers_keep_blocking_edge_on_label_removal()
{
    let ns = "r9p14";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (unfiltered_tx, unfiltered_rx) = MockWatchStream::pair();
    let (filtered_tx, filtered_rx) = MockWatchStream::pair();

    let mut tracked = BTreeMap::new();
    tracked.insert("app".to_owned(), "tracked".to_owned());

    let owner = fg_deleting_cm(ns, "owner", "uid-owner", "1");
    let dep_d_labeled = kube_cm_labeled(
        ns,
        "dep-d",
        "uid-d",
        "10",
        tracked,
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &dep_d_labeled);

    let inf_unfiltered = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced(ns.to_owned()))
            .with_clock(InformerClock::Manual(ManualClock::paused()))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let inf_filtered = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced(ns.to_owned()))
            .with_label_selector("app=tracked")
            .with_clock(InformerClock::Manual(ManualClock::paused()))
            .with_track_relist_keys(true),
    )
    .unwrap();

    api_mock.enqueue_watch(unfiltered_rx);
    let shut_u = ShutdownController::new();
    let task_u = {
        let inf = inf_unfiltered.clone();
        let client = api_mock.clone();
        let sig = shut_u.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_unfiltered.wait_for_sync().await.unwrap();

    api_mock.enqueue_watch(filtered_rx);
    let shut_f = ShutdownController::new();
    let task_f = {
        let inf = inf_filtered.clone();
        let client = api_mock.clone();
        let sig = shut_f.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    inf_filtered.wait_for_sync().await.unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r9-p1-4-gc"))
        .unwrap();

    // Register BOTH overlapping informers for the SAME GVK ("v1", "ConfigMap").
    watch_kind(&ctrl, &inf_unfiltered);
    watch_kind(&ctrl, &inf_filtered);

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Wait until BOTH informers have observed blocking dependent D (2 distinct source_id entries).
    tokio::time::timeout(Duration::from_secs(5), async {
        while !state
            .graph
            .lock()
            .unwrap()
            .node("uid-d")
            .is_some_and(|n| n.observed && n.observations.len() == 2)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both unfiltered and filtered informers observed D");

    // Remove the label from D (RV 11, still blocking `owner`):
    // 1. Unfiltered informer receives Modified(D@11).
    let dep_d_unlabeled = kube_cm(
        ns,
        "dep-d",
        "uid-d",
        "11",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_d_unlabeled);
    unfiltered_tx.push_event(ClientWatchEvent::Modified(raw_cm(&dep_d_unlabeled)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while inf_unfiltered
            .lister()
            .get(ns, "dep-d")
            .is_none_or(|o| o.metadata().resource_version != "11")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("unfiltered informer processed Modified(D@11)");

    // 2. Filtered informer receives Deleted(D@11) because D no longer matches `app=tracked`!
    filtered_tx.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_d_unlabeled)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while inf_filtered.lister().get(ns, "dep-d").is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("filtered informer processed Deleted(D@11)");

    // D and its blocking edge MUST stay intact via the unfiltered informer's source_id,
    // and `owner` MUST NOT finalize!
    consistently(
        "D and its blocking edge survive filtered informer's Deleted",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let d_ok = g
                .node("uid-d")
                .is_some_and(|n| n.observed && n.observations.len() == 1);
            let blockers = g.blocking_dependents("uid-owner");
            d_ok && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-d"
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // 3. Genuine deletion on the unfiltered informer withdraws the last observation -> D leaves graph!
    let dep_d_gone = kube_cm(ns, "dep-d", "uid-d", "12", Vec::new());
    unfiltered_tx.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_d_gone)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while in_graph(&state, "uid-d") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("unfiltered Deleted removed D from graph");

    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner")
            .is_empty()
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    shut_u.shutdown();
    task_u.await.unwrap().unwrap();
    shut_f.shutdown();
    task_f.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-5: `reconcile_typed_relist` ingests ALL clean items before clearing gates
// ---------------------------------------------------------------------------

#[test]
fn r9_p1_5_reconcile_typed_relist_ingests_all_clean_items_before_clearing_gate() {
    let state = GcState::default();
    let owner = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "owner".to_owned(),
        uid: "uid-owner".to_owned(),
        resource_version: "1".to_owned(),
        deletion_timestamp: Some(Time::from_unix_seconds(1_700_000_000)),
        finalizers: vec![FINALIZER_FOREGROUND.to_owned()],
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &owner, None, false);
    assert!(state.monitors_synced());

    // Raise typed-integrity gate with UID-less `x`.
    let uidless_x = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "x".to_owned(),
        uid: String::new(),
        resource_version: "2".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &uidless_x, None, false);
    assert!(!state.monitors_synced(), "UID-less x must raise gate");

    // Clean snapshot omitting `x` and containing brand-new blocking dependent `y`.
    let blocking_y = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "y".to_owned(),
        uid: "uid-y".to_owned(),
        resource_version: "3".to_owned(),
        owner_references: vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
        ..ObjectMeta::default()
    };
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner.clone(), blocking_y]);

    assert!(
        state.monitors_synced(),
        "clean relist omitting x must clear gate"
    );
    let g = state.graph.lock().unwrap();
    assert!(
        g.node("uid-y").is_some_and(|n| n.observed),
        "new blocking dependent y must be observed into the graph"
    );
    let blockers = g.blocking_dependents("uid-owner");
    assert_eq!(
        blockers.len(),
        1,
        "y must block owner before GC opens: {blockers:?}"
    );
    assert_eq!(blockers[0].uid.as_ref(), "uid-y");
    drop(g);

    // Dirty snapshot containing a new UID-less `z` must keep gate shut even when `w` was gated.
    let uidless_w = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "w".to_owned(),
        uid: String::new(),
        resource_version: "4".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &uidless_w, None, false);
    assert!(!state.monitors_synced());
    let uidless_z = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "z".to_owned(),
        uid: String::new(),
        resource_version: "5".to_owned(),
        ..ObjectMeta::default()
    };
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner, uidless_z]);
    assert!(
        !state.monitors_synced(),
        "dirty relist containing UID-less z must keep gate shut"
    );
}

// ---------------------------------------------------------------------------
// P1-6: `remove_virtual_if_stable` locks `gate` + `graph` together (no race / no deadlock)
// ---------------------------------------------------------------------------

#[test]
fn r9_p1_6_remove_virtual_if_stable_aborts_on_gate_raise_and_never_deadlocks() {
    // Part A: deterministic abort when a gate rises before virtual removal.
    let state = GcState::default();
    let dep = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "dep".to_owned(),
        uid: "uid-dep".to_owned(),
        resource_version: "1".to_owned(),
        owner_references: vec![owner_ref("example.com/v1", "Widget", "w", "uid-virt", true)],
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &dep, None, false);
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .node("uid-virt")
            .is_some_and(|n| !n.observed)
    );

    let mut checked = BTreeSet::new();
    checked.insert((
        "example.com/v1".to_owned(),
        "Widget".to_owned(),
        "ns".to_owned(),
        "w".to_owned(),
    ));

    let epoch_before = state.sync_epoch();
    // Raise typed-integrity gate (which acquires `typed_uidless` -> `gate` via `monitor_started`).
    let uidless = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "other".to_owned(),
        uid: String::new(),
        resource_version: "2".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &uidless, None, false);
    assert!(!state.stable_since(epoch_before));

    // `remove_virtual_if_stable` with stale `epoch_before` MUST abort and preserve `uid-virt`!
    assert!(
        state
            .remove_virtual_if_stable(epoch_before, "uid-virt", &checked)
            .is_none(),
        "remove_virtual_if_stable must abort when gate rose since epoch"
    );
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .node("uid-virt")
            .is_some_and(|n| !n.observed),
        "virtual node must survive aborted removal"
    );
    assert_eq!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-virt")
            .len(),
        1
    );

    // Clear the gate, read fresh epoch, and confirm `remove_virtual_if_stable` succeeds cleanly.
    let repaired = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "other".to_owned(),
        uid: "uid-other".to_owned(),
        resource_version: "3".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &repaired, Some(&uidless), false);
    assert!(state.monitors_synced());
    let fresh_epoch = state.sync_epoch();
    let keys = state
        .remove_virtual_if_stable(fresh_epoch, "uid-virt", &checked)
        .expect("stable epoch must permit virtual removal");
    assert!(!keys.is_empty());
    assert!(state.graph.lock().unwrap().node("uid-virt").is_none());

    // Part B: concurrent stress test across `typed_uidless`, `gate`, and `graph` locks
    // verifying strict lock order (`typed_uidless -> gate -> graph`) never deadlocks!
    let stress_state = GcState::default();
    let stress_registry = ResourceRegistry::empty();
    let s1 = stress_state.clone();
    let s2 = stress_state.clone();
    let s3 = stress_state.clone();
    let r2 = stress_registry.clone();

    let t1 = std::thread::spawn(move || {
        for i in 0..200u32 {
            let vuid = format!("virt-{i}");
            let dep = ObjectMeta {
                namespace: "ns".to_owned(),
                name: format!("dep-{i}"),
                uid: format!("dep-uid-{i}"),
                resource_version: "1".to_owned(),
                owner_references: vec![owner_ref("example.com/v1", "Widget", "w", &vuid, true)],
                ..ObjectMeta::default()
            };
            s1.observe_typed("v1", "ConfigMap", &dep, None, false);
            let epoch = s1.sync_epoch();
            let mut set = BTreeSet::new();
            set.insert((
                "example.com/v1".to_owned(),
                "Widget".to_owned(),
                "ns".to_owned(),
                "w".to_owned(),
            ));
            let _ = s1.remove_virtual_if_stable(epoch, &vuid, &set);
        }
    });

    let t2 = std::thread::spawn(move || {
        for i in 0..200u32 {
            let blank = ObjectMeta {
                namespace: "ns".to_owned(),
                name: format!("gate-{i}"),
                uid: String::new(),
                resource_version: (i + 1).to_string(),
                ..ObjectMeta::default()
            };
            s2.observe_typed("v1", "ConfigMap", &blank, None, false);
            let ver = format!("v{i}");
            let plural = format!("widgets{i}");
            let kind = format!("Widget{i}");
            r2.register(ResourceInfo::new("example.com", &ver, &plural, &kind, true));
            let fixed = ObjectMeta {
                namespace: "ns".to_owned(),
                name: format!("gate-{i}"),
                uid: format!("gate-uid-{i}"),
                resource_version: (i + 2).to_string(),
                ..ObjectMeta::default()
            };
            s2.observe_typed("v1", "ConfigMap", &fixed, Some(&blank), false);
        }
    });

    let t3 = std::thread::spawn(move || {
        for i in 0..200u32 {
            let clean = ObjectMeta {
                namespace: "ns".to_owned(),
                name: format!("clean-{i}"),
                uid: format!("clean-uid-{i}"),
                resource_version: (i + 1).to_string(),
                ..ObjectMeta::default()
            };
            let _ = s3.reconcile_typed_relist("v1", "ConfigMap", &[clean]);
        }
    });

    t1.join().expect("virtual-removal thread panicked");
    t2.join().expect("gate-raise thread panicked");
    t3.join().expect("relist thread panicked");
}

// ---------------------------------------------------------------------------
// P2-7: `gc_monitor::apply_list` must NOT downgrade cached RV on stale relist
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_p2_7_monitor_apply_list_never_downgrades_cached_rv_on_stale_relist() {
    let server = FakeServer::new();
    let ns = "r9p27";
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
    // Server stores A at `rv_10`.
    let w_a_meta = server
        .create_generic("example.com", "v1", "widgets", w_a.clone())
        .await;
    let rv_10: u64 = w_a_meta.resource_version.parse().expect("numeric RV");
    let rv_15 = rv_10 + 5;
    let rv_20 = rv_10 + 10;

    eventually(&server, ns, "blocking widget A@10 observed", || {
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

    // Step 1: deliver newer watch Modified(A@20) so both monitor cache and graph advance to rv_20,
    // while the server's list backing store STILL holds A at stale rv_10!
    let mut a_rv20 = generic("example.com/v1", "Widget", ns, "w");
    a_rv20.0.metadata = w_a_meta.clone();
    a_rv20.0.metadata.resource_version = rv_20.to_string();
    let a_rv20_raw = RawObject::from_body(encode_message(&a_rv20.0, ContentFormat::Json).unwrap())
        .with_resource_version(rv_20.to_string());
    server.push_raw_watch_event(
        "example.com",
        "v1",
        "widgets",
        &ClientWatchEvent::Modified(a_rv20_raw),
    );

    eventually(&server, ns, "graph observed A@20", || {
        state
            .graph
            .lock()
            .unwrap()
            .node(&w_a_meta.uid)
            .is_some_and(|n| {
                n.observations
                    .values()
                    .any(|o| o.resource_version == rv_20.to_string())
            })
    })
    .await;

    // Step 2: advance the server's collection RV to >= rv_20 (via unrelated objects)
    // while `w_a` itself in the server store STILL carries stale item RV `rv_10`,
    // then trigger a relist returning A@10 (while graph & cache already have A@20)!
    // Monitor `apply_list` MUST retain A@20 in its cache instead of downgrading to A@10.
    for i in 0..10u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("bump-rv-{i}"), &[]))
            .await;
    }
    let epoch_before_relist = state.sync_epoch();
    server.error_watches("example.com", "widgets");
    eventually(
        &server,
        ns,
        "relist with stale item RV completed and re-synced",
        || state.sync_epoch() > epoch_before_relist && state.monitors_synced(),
    )
    .await;

    // Step 3: push Deleted(B@15) at the same (ns, "w") with a different UID (`uid-b`).
    // Because 15 < 20 (even though 15 >= 10!), BOTH graph AND monitor cache MUST keep A@20!
    let mut del_b15 = generic("example.com/v1", "Widget", ns, "w");
    del_b15.0.metadata.uid = "uid-b".to_owned();
    del_b15.0.metadata.resource_version = rv_15.to_string();
    let del_b15_raw =
        RawObject::from_body(encode_message(&del_b15.0, ContentFormat::Json).unwrap())
            .with_resource_version(rv_15.to_string());
    server.push_raw_watch_event(
        "example.com",
        "v1",
        "widgets",
        &ClientWatchEvent::Deleted(del_b15_raw),
    );

    // Push a marker widget and wait until it enters the graph, proving Deleted(B@15) was processed.
    let marker = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            generic("example.com/v1", "Widget", ns, "marker"),
        )
        .await;
    eventually(&server, ns, "marker processed after Deleted(B@15)", || {
        in_graph(&state, &marker.uid)
    })
    .await;

    assert!(
        in_graph(&state, &w_a_meta.uid),
        "A@20 must survive Deleted(B@15)"
    );

    // Step 4: silently remove `w` and `marker` and force an empty relist!
    // If `apply_list` had downgraded cache to A@10, Deleted(B@15) would have evicted A
    // from the monitor cache and this empty relist would leave A as a phantom blocker!
    server.remove_silent("example.com", "widgets", ns, "w");
    server.remove_silent("example.com", "widgets", ns, "marker");
    server.error_watches("example.com", "widgets");

    eventually(
        &server,
        ns,
        "empty relist withdraws A (no phantom blocker)",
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
