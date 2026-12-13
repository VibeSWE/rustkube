//! Regression tests for Astra 6.2 R10 review findings (5 P1 + 1 P2):
//!
//! * P1-1: Track full-relist generation + list RV separately from watch
//!   generation so stale watch `Deleted(A@10)` NEVER clears a gate via
//!   `reconcile_typed_gates`; only a genuine clean relist newer than the gate
//!   clears an absent gated coordinate.
//! * P1-2: `observe_typed_deleted_from` ingests live replacement `B` FIRST
//!   (under the same graph lock) before withdrawing `A` on synthetic
//!   `Deleted(A)` so pausing before `Added(B)` never creates a 0-blocker gap.
//! * P1-3: `reconcile_typed_relist` ingests ALL clean UID-bearing ungated
//!   items even in a mixed relist containing a UID-less item.
//! * P2-6: Clean `reconcile_typed_relist` withdraws ALL previously-observed
//!   source-0 `(api_version, kind)` items absent from `present` (not just gated
//!   coordinates).
//! * P1-4: `ObservedFetch::Absent` routes virtual-tombstone removal through
//!   `remove_virtual_if_stable` (holding `gate` before `graph`) so a virtual
//!   tombstone and its blocking edge survive when a new served version raises
//!   the gate mid-flight.
//! * P1-5: Metadata monitor rejects stale `LIST` responses whose
//!   `list_rv < max_seen_rv` (keeping `B@20` intact and GC gated) until a
//!   fresh relist with `list_rv >= max_seen_rv` succeeds.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_api_meta::{DeleteOptions, ObjectMeta, Status, Time};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientWatchEvent, ContentFormat, GetOptions, RawObject, RequestContext, ResourceObject,
    RkClient,
};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, GcKey, GcState, watch_kind};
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
// P1-1: Stale watch `Deleted(A@10)` NEVER clears gate via `reconcile_typed_gates`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_p1_1_stale_watch_deleted_never_clears_gate_via_reconcile_typed_gates() {
    let ns = "r10p11";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (w2_handle, w2_stream) = MockWatchStream::pair();
    let (_w3_handle, w3_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);
    api_mock.enqueue_watch(w3_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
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
        RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r10-p1-1-gc"))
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
    .expect("initial owner and blocking A@10 observed");

    let initial_relist_gen = informer.lister().relist_generation();
    assert_eq!(
        initial_relist_gen, 1,
        "initial list bumps relist_generation once"
    );

    // Step 1: UID-less watch update at RV 20 raises typed-integrity gate (`gate_rv = 20`).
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
    .expect("UID-less@20 raised gate");
    assert_eq!(
        informer.lister().relist_generation(),
        initial_relist_gen,
        "watch Modified must NOT bump relist_generation"
    );

    // Transition owner into foreground deletion now that the gate is up so any
    // premature gate opening would immediately finalize `owner`.
    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    seed_cm(&api_mock, &owner_fg);
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&owner_fg)));

    // Step 2: stale watch `Deleted(A@10)` through the registered informer!
    // Store deletes `dep` and bumps `generation`, but MUST NOT bump `relist_generation`.
    // Neither `observe_typed_deleted_from` nor `reconcile_typed_gates` may clear the gate or
    // withdraw `A`.
    w1_handle.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_a10)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().get(ns, "dep").is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watch Deleted(A@10) committed to informer store");
    assert_eq!(
        informer.lister().relist_generation(),
        initial_relist_gen,
        "watch Deleted must NOT bump relist_generation"
    );

    consistently(
        "stale watch Deleted(A@10) keeps gate shut and A blocking",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents("uid-owner");
            !state.monitors_synced()
                && g.node("uid-a").is_some_and(|n| n.observed)
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-a"
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // Step 3: a STALE relist (list_rv < 20) omitting `dep` must ALSO keep gate shut!
    api_mock
        .delete(
            &RequestContext::default(),
            &dep_a10.object_ref().unwrap(),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        api_mock.current_revision() < 19,
        "test precondition: mock revision {} must be < 19 for stale relist",
        api_mock.current_revision()
    );
    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().relist_generation() <= initial_relist_gen {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stale relist committed to store");

    let stale_relist_gen = informer.lister().relist_generation();
    consistently(
        "stale relist with list_rv < 20 omitting dep keeps gate shut and A intact",
        Duration::from_millis(300),
        || {
            let g = state.graph.lock().unwrap();
            !state.monitors_synced()
                && g.node("uid-a").is_some_and(|n| n.observed)
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // Step 4: advance mock revision past 21 and trigger a CLEAN relist omitting `dep` ->
    // `relist_generation > raised_relist_gen` AND `last_relist_rv >= 21 >= 20` clears the gate
    // and withdraws `A` cleanly!
    while api_mock.current_revision() < 21 {
        let _ = api_mock
            .get(
                &RequestContext::default(),
                &owner.object_ref().unwrap(),
                &GetOptions::default(),
            )
            .await
            .unwrap();
    }
    w2_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(informer.lister().relist_generation() > stale_relist_gen
            && state.monitors_synced()
            && !in_graph(&state, "uid-a"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("clean relist at RV >= 21 omitting dep must clear gate and withdraw A");

    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner")
            .is_empty(),
        "A must be withdrawn after clean relist at RV >= 21"
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-2: Synthetic `Deleted(A)` ingests live replacement `B` BEFORE withdrawing `A`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_p1_2_synthetic_deleted_a_ingests_live_replacement_b_before_withdrawing_a() {
    let ns = "r10p12";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (_w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    // Ungated blocking A (NO UID-less gate at all), foreground-deleting owner,
    // and a filler `a-filler` that fills the capacity-1 Wait channel right before `Deleted(A)`
    // so delivery pauses AFTER `Deleted(A)` runs sync handlers and BEFORE `Added(B)` runs!
    let owner = fg_deleting_cm(ns, "owner", "uid-owner", "5");
    let filler = kube_cm(ns, "a-filler", "uid-filler", "6", Vec::new());
    let dep_a = kube_cm(
        ns,
        "dep",
        "uid-a",
        "10",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &filler);
    seed_cm(&api_mock, &dep_a);

    let inf_clock = ManualClock::instant();
    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(inf_clock))
            .with_track_relist_keys(true),
    )
    .unwrap();
    let mut wait_sub = informer
        .subscribe(SubscriptionConfig::new(1).with_overflow_policy(OverflowPolicy::Wait))
        .unwrap();

    let ctx = ControllerContext::new(
        api_mock.clone(),
        LiveWriteSink::new(api_mock.clone()),
        RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r10-p1-2-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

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
        while !(state.monitors_synced()
            && in_graph(&state, "uid-owner")
            && in_graph(&state, "uid-a"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial ungated blocking A observed");

    // Single relist: update `a-filler` and replace `dep` (ungated blocking A -> blocking B).
    // `replace_map` emits installs first, then the adjacent same-key replacement pair:
    //   0: Modified(a-filler) -> sync_cb runs, fills Wait channel (1/1)
    //   1: Deleted(A)         -> sync_cb runs `observe_typed_deleted_from`, then BLOCKS on Wait!
    //   2: Added(B)           -> PAUSED (sync_cb has NOT run yet)!
    seed_cm(
        &api_mock,
        &kube_cm(ns, "a-filler", "uid-filler", "7", Vec::new()),
    );
    let dep_b = kube_cm(
        ns,
        "dep",
        "uid-b",
        "12",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_b);

    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while deleted_a_seen.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("synthetic Deleted(A) ran through watch_kind");

    assert_eq!(
        added_b_seen.load(Ordering::SeqCst),
        0,
        "test precondition: Added(B) must still be paused behind Wait subscriber"
    );
    assert!(
        state.monitors_synced(),
        "ungated relist keeps GC monitors synced"
    );

    // Immediately after Deleted(A) and BEFORE Added(B):
    // B MUST ALREADY be in `blocking_dependents(owner)`, and owner MUST NOT finalize!
    consistently(
        "replacement B already blocks owner immediately after synthetic Deleted(A) before Added(B)",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents("uid-owner");
            added_b_seen.load(Ordering::SeqCst) == 0
                && g.node("uid-a").is_none()
                && g.node("uid-b").is_some_and(|n| n.observed)
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-b"
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // Drain Wait subscriber so Added(B) finishes cleanly.
    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(5), wait_sub.recv())
            .await
            .expect("relist delta")
            .expect("channel open");
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while added_b_seen.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Added(B) delivered after unpausing");

    assert_eq!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner")
            .len(),
        1
    );
    assert_eq!(state.stats.finalizers_removed.load(Ordering::Relaxed), 0);

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-3: Mixed `reconcile_typed_relist` ingests clean blocker `Y` BEFORE returning
// ---------------------------------------------------------------------------

#[test]
fn r10_p1_3_mixed_reconcile_typed_relist_ingests_clean_blocker_before_returning() {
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

    // Mixed relist: UID-less `X@20` + brand-new clean blocking dependent `Y`!
    let uidless_x20 = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "x".to_owned(),
        uid: String::new(),
        resource_version: "20".to_owned(),
        ..ObjectMeta::default()
    };
    let blocking_y = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "y".to_owned(),
        uid: "uid-y".to_owned(),
        resource_version: "19".to_owned(),
        owner_references: vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
        ..ObjectMeta::default()
    };
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner.clone(), uidless_x20, blocking_y]);

    assert!(
        !state.monitors_synced(),
        "mixed relist containing UID-less X@20 must keep gate shut"
    );
    {
        let g = state.graph.lock().unwrap();
        let blockers = g.blocking_dependents("uid-owner");
        assert_eq!(
            blockers.len(),
            1,
            "clean blocker Y must ALREADY be ingested even on a mixed relist: {blockers:?}"
        );
        assert_eq!(blockers[0].uid.as_ref(), "uid-y");
    }

    // Repair X via `observe_typed(X@21)` -> clears the last gate; Y MUST still block owner!
    let x21 = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "x".to_owned(),
        uid: "uid-x".to_owned(),
        resource_version: "21".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &x21, None, false);

    assert!(
        state.monitors_synced(),
        "observe_typed(X@21) must clear X's gate"
    );
    let g = state.graph.lock().unwrap();
    let blockers = g.blocking_dependents("uid-owner");
    assert_eq!(
        blockers.len(),
        1,
        "Y must be in blocking_dependents(owner) when X@21 clears the gate: {blockers:?}"
    );
    assert_eq!(blockers[0].uid.as_ref(), "uid-y");
}

// ---------------------------------------------------------------------------
// P2-6: Clean `reconcile_typed_relist` withdraws absent ungated source-0 items
// ---------------------------------------------------------------------------

#[test]
fn r10_p2_6_clean_reconcile_typed_relist_withdraws_absent_ungated_items() {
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
    let blocking_y = ObjectMeta {
        namespace: "ns".to_owned(),
        name: "y".to_owned(),
        uid: "uid-y".to_owned(),
        resource_version: "2".to_owned(),
        owner_references: vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
        ..ObjectMeta::default()
    };

    // First clean relist installs `[owner, Y]` (neither gated).
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner.clone(), blocking_y]);
    assert!(state.monitors_synced());
    {
        let g = state.graph.lock().unwrap();
        assert!(g.node("uid-y").is_some_and(|n| n.observed));
        assert_eq!(g.blocking_dependents("uid-owner").len(), 1);
    }

    // Second clean relist omits previously-installed ungated `Y` -> `Y` MUST be withdrawn!
    let keys = state.reconcile_typed_relist("v1", "ConfigMap", &[owner]);
    assert!(state.monitors_synced());
    assert!(
        keys.contains(&GcKey::Delete(Arc::from("uid-owner"))),
        "withdrawing blocking Y must enqueue foreground owner: {keys:?}"
    );
    let g = state.graph.lock().unwrap();
    assert!(
        g.node("uid-y").is_none(),
        "absent ungated Y must be withdrawn by second clean relist"
    );
    assert!(
        g.blocking_dependents("uid-owner").is_empty(),
        "blocking_dependents(owner) must be empty after Y is withdrawn"
    );
}

// ---------------------------------------------------------------------------
// P1-4: `ObservedFetch::Absent` routes through `remove_virtual_if_stable`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_4_observed_fetch_absent_preserves_virtual_tombstone_when_gate_raised() {
    let server = FakeServer::new();
    let ns = "r10p14";
    setup(&server, ns).await;

    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let state = gc(&h);

    // Create observed owner `w` on `example.com/v1` and blocking dependent `dep`.
    let w_meta = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            generic("example.com/v1", "Widget", ns, "w"),
        )
        .await;
    let u = w_meta.uid.clone();
    let dep = server
        .create_obj(cm_with_owner(ns, "dep", &[("w", &u, true)]))
        .await;
    // Patch `dep`'s ownerRef to point at `example.com/v1 Widget w` (same UID `u`).
    let mut dep_updated = dep.clone();
    dep_updated.metadata.owner_references =
        vec![owner_ref("example.com/v1", "Widget", "w", &u, true)];
    server.update_now(dep_updated);

    eventually(
        &server,
        ns,
        "observed owner w and blocking dep in graph",
        || {
            let g = state.graph.lock().unwrap();
            state.monitors_synced()
                && g.node(&u).is_some_and(|n| n.observed)
                && g.blocking_dependents(&u)
                    .iter()
                    .any(|d| d.uid.as_ref() == dep.metadata.uid)
        },
    )
    .await;

    // Pause the worker's live GET in `fetch_observed_for_delete(&node)` AFTER it reads the
    // observed owner node and initial `epoch`.
    let hung_before = server.hung_gets.load(Ordering::SeqCst);
    let release_get = server.pause_get("example.com", "widgets", "w");
    state.enqueue_all([GcKey::Delete(Arc::from(u.as_str()))]);

    eventually(
        &server,
        ns,
        "worker paused inside fetch_observed_for_delete GET",
        || server.hung_gets.load(Ordering::SeqCst) > hung_before,
    )
    .await;

    // While worker is parked mid-lookup:
    // 1. Pause `v2`'s initial LIST and register new served version `v2` (raising gate + bumping epoch).
    let (_v2_entered, release_v2_list) = server.pause_list("example.com", "v2", "widgets");
    registry.register(widgets("v2"));
    assert!(
        !state.monitors_synced(),
        "registering v2 must raise gate synchronously"
    );

    // 2. Unserve `v1` and trigger `v1` relist -> `v1` gets 404 and withdraws its observation of `u`,
    //    leaving `u` as a virtual tombstone with `dep` still blocking it!
    server.unserve_version("example.com", "v1", "widgets");
    server.error_watches("example.com", "widgets");

    eventually(
        &server,
        ns,
        "v1 withdrawal leaves virtual tombstone for u",
        || {
            let g = state.graph.lock().unwrap();
            g.node(&u).is_some_and(|n| !n.observed)
                && g.blocking_dependents(&u)
                    .iter()
                    .any(|d| d.uid.as_ref() == dep.metadata.uid)
        },
    )
    .await;

    // 3. Make the paused lookup finish `ObservedFetch::Absent` across served versions
    //    (v1 answers 404, v2 GET answers mismatched UID -> `ObservedFetch::Absent`) while
    //    `w` remains live in server storage for `v2`'s LIST.
    server.mangle_get(
        "example.com",
        "widgets",
        "w",
        Some(|m: &mut ObjectMeta| {
            m.uid = "uid-replaced-transient".to_owned();
        }),
    );

    // Resume the worker! It executes `ObservedFetch::Absent` while `u` is a virtual tombstone
    // and `v2`'s gate is raised.
    release_get.notify_one();

    // Tombstone `u` and its blocking edge from `dep` MUST survive!
    consistently(
        "virtual tombstone u and blocking edge survive ObservedFetch::Absent under raised gate",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            !state.monitors_synced()
                && g.node(&u).is_some_and(|n| !n.observed)
                && g.blocking_dependents(&u)
                    .iter()
                    .any(|d| d.uid.as_ref() == dep.metadata.uid)
                && server.get::<ConfigMap>(ns, "dep").is_some()
        },
    )
    .await;

    // Clear mangle and release `v2`'s LIST -> `u` becomes observed again with `dep`'s blocking edge intact!
    server.mangle_get("example.com", "widgets", "w", None);
    release_v2_list.notify_one();
    eventually(&server, ns, "v2 synced and re-observed owner u", || {
        let g = state.graph.lock().unwrap();
        state.monitors_synced()
            && g.node(&u).is_some_and(|n| n.observed)
            && g.blocking_dependents(&u)
                .iter()
                .any(|d| d.uid.as_ref() == dep.metadata.uid)
    })
    .await;

    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5: Metadata monitor rejects stale `LIST` with `list_rv < max_seen_rv`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_p1_5_monitor_rejects_stale_list_rv_and_recovers_on_fresh_relist() {
    let server = FakeServer::new();
    let ns = "r10p15";
    setup(&server, ns).await;

    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    let h = start(&server, cfg).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    // Predecessor `A@rv_10` at `(ns, "w")` (NON-blocking!) in server backing store.
    let w_a_meta = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            generic("example.com/v1", "Widget", ns, "w"),
        )
        .await;
    let rv_10: u64 = w_a_meta.resource_version.parse().expect("numeric RV");
    let rv_20 = rv_10 + 10;

    eventually(&server, ns, "predecessor A@10 observed", || {
        state.monitors_synced() && in_graph(&state, &w_a_meta.uid)
    })
    .await;

    // Advance server's collection RV to `rv_15 = rv_10 + 5` (still < rv_20, still holding `A@10`).
    for i in 0..5u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("rv-step-{i}"), &[]))
            .await;
    }

    // Deliver watch event for replacement blocking `B@rv_20` at the SAME name `(ns, "w")`!
    let mut b_rv20 = generic("example.com/v1", "Widget", ns, "w");
    b_rv20.0.metadata.uid = "uid-b-20".to_owned();
    b_rv20.0.metadata.resource_version = rv_20.to_string();
    b_rv20.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        true,
    )];
    let b_rv20_raw = RawObject::from_body(encode_message(&b_rv20.0, ContentFormat::Json).unwrap())
        .with_resource_version(rv_20.to_string());
    server.push_raw_watch_event(
        "example.com",
        "v1",
        "widgets",
        &ClientWatchEvent::Modified(b_rv20_raw),
    );

    eventually(&server, ns, "blocking B@20 observed in graph", || {
        let g = state.graph.lock().unwrap();
        g.node("uid-b-20").is_some_and(|n| n.observed)
            && !g.node(&w_a_meta.uid).is_some_and(|n| n.observed)
            && g.blocking_dependents(&owner.metadata.uid)
                .iter()
                .any(|d| d.uid.as_ref() == "uid-b-20")
    })
    .await;

    // Start foreground deletion on `owner` so reopening GC without `B` would finalize `owner`!
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();

    // Trigger relist: server returns STALE `list_rv = rv_15 < rv_20` containing predecessor `A@10`!
    let lists_before = server.list_log("example.com", "widgets").len();
    server.error_watches("example.com", "widgets");

    eventually(&server, ns, "stale relist at list_rv=15 attempted", || {
        server.list_log("example.com", "widgets").len() > lists_before
    })
    .await;

    // Monitor MUST reject the stale LIST completely:
    // - monitor stays UNSYNCED (does NOT reopen GC)
    // - `B@20` stays intact in graph and blocking `owner`
    // - predecessor `A@10` is NOT re-installed
    // - `owner` is NOT finalized!
    consistently(
        "stale LIST at rv_15 < rv_20 is rejected, keeping B@20 intact and GC gated",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents(&owner.metadata.uid);
            !state.monitors_synced()
                && g.node("uid-b-20").is_some_and(|n| n.observed)
                && g.node(&w_a_meta.uid).is_none()
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-b-20"
                && server.get::<ConfigMap>(ns, "owner").is_some()
        },
    )
    .await;

    // Now advance server storage to a fresh snapshot (`list_rv >= rv_21`) containing a live
    // blocking widget `w` (held by a finalizer so GC observes it without instantly deleting it)
    // so the retry LIST succeeds cleanly and reopens GC!
    server.remove_silent("example.com", "widgets", ns, "w");
    for i in 0..8u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("rv-fresh-{i}"), &[]))
            .await;
    }
    let mut w_fresh = generic("example.com/v1", "Widget", ns, "w");
    w_fresh.0.metadata.finalizers = vec!["test.example.com/hold".to_owned()];
    w_fresh.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        true,
    )];
    let w_fresh_meta = server
        .create_generic("example.com", "v1", "widgets", w_fresh)
        .await;

    eventually(
        &server,
        ns,
        "fresh relist at rv >= 21 succeeds and re-syncs",
        || {
            let g = state.graph.lock().unwrap();
            state.monitors_synced()
                && g.node(&w_fresh_meta.uid).is_some_and(|n| n.observed)
                && g.blocking_dependents(&owner.metadata.uid)
                    .iter()
                    .any(|d| d.uid.as_ref() == w_fresh_meta.uid)
        },
    )
    .await;

    assert!(
        server.get::<ConfigMap>(ns, "owner").is_some(),
        "foreground owner must remain blocked by fresh widget"
    );

    stop(h).await;
}
