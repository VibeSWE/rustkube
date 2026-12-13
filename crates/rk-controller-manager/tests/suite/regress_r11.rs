//! Regression tests for Astra 6.2 R11 review findings (7 P1):
//!
//! 1. Stale relist omitting a cached UID-less object emits synthetic
//!    `Deleted(old_object@20)` which must evaluate `typed_gate_clears` against
//!    `list_rv` (15), never `old_object.resource_version` (20).
//! 2. Stale watch `Deleted(A@10)` after a LIST RV 25 that *contained* the
//!    coordinate cannot borrow that earlier LIST's RV in
//!    `reconcile_typed_gates` (`!last_relist_contains` required).
//! 3. Rejected stale replacement ingestion (`B@10` against ungated `A@20`) in
//!    `observe_typed_deleted_from` must NOT withdraw `A@20`.
//! 4. Rejected stale replacement ingestion (`B@10` against `A@20`) in source-0
//!    `reconcile_typed_relist` must NOT erase `A@20` during absent-UID cleanup.
//! 5. `fetch_observed_for_delete` must NOT insert unqueried alternate versions
//!    into `checked` on primary UID mismatch (preserving virtual tombstone &
//!    blocking edge until unqueried alternate version is actually fetched).
//! 6. UID-less watch event at RV 20 in `gc_monitor` must record its numeric
//!    watermark BEFORE returning `Corrupt`, so a stale LIST at RV 15 is
//!    rejected instead of reopening GC.
//! 7. Fresh collection RV (25) in `gc_monitor::apply_list` carrying stale
//!    predecessor `A@10` across UIDs at the same coordinate as cached `B@20`
//!    must reject `A@10` and preserve `B@20` (no withdrawal of `B@20`, no
//!    reinstallation of `A@10`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_api_meta::{DeleteOptions, ObjectMeta, Status, Time};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteResult, EncodedBody, GetOptions,
    ListOptions, ListResult, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext,
    ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, GcKey, GcState, watch_kind};
use rk_controller_manager::resource::encode_message;
use rk_controller_manager::{ControllerContext, GarbageCollector, Kube, ResourceRegistry};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
use rk_informer::{
    InformerClock, InformerConfig, ManualClock, SharedIndexInformer, ShutdownController,
};
use tokio::sync::Notify;

use super::fake::FakeServer;
use super::regress_r3::{gc, generic, in_graph, owner_ref, widgets};
use super::regress_r5::{gc_config, setup};
use super::{cm_with_owner, consistently, eventually, start, stop};

pub(super) fn kube_cm(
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

pub(super) fn fg_deleting_cm(ns: &str, name: &str, uid: &str, rv: &str) -> Kube<ConfigMap> {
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

pub(super) fn seed_cm(mock: &MockClient, cm: &Kube<ConfigMap>) {
    let rv = cm.metadata().resource_version.clone();
    let raw = RawObject::from_body(cm.encode(ContentFormat::Json).unwrap());
    let raw = if rv.is_empty() {
        raw
    } else {
        raw.with_resource_version(rv)
    };
    mock.seed_object(&cm.object_ref().unwrap(), raw).unwrap();
}

pub(super) fn raw_cm(cm: &Kube<ConfigMap>) -> RawObject {
    let rv = cm.metadata().resource_version.clone();
    let raw = RawObject::from_body(cm.encode(ContentFormat::Json).unwrap());
    if rv.is_empty() {
        raw
    } else {
        raw.with_resource_version(rv)
    }
}

pub(super) fn gone_410_event() -> ClientWatchEvent<RawObject> {
    ClientWatchEvent::Error(Box::new(Status {
        status: "Failure".to_owned(),
        message: "too old resource version".to_owned(),
        reason: "Expired".to_owned(),
        code: 410,
        ..Status::default()
    }))
}

pub(super) async fn bump_mock_revision(mock: &MockClient, ns: &str, target: u64) {
    let mut i = 0u64;
    while mock.current_revision() < target {
        let rev = mock.current_revision();
        let cm = kube_cm(
            ns,
            &format!("bump-{rev}-{i}"),
            &format!("uid-bump-{rev}-{i}"),
            "",
            Vec::new(),
        );
        let _ = mock
            .create(
                &RequestContext::default(),
                &cm.collection_ref(),
                cm.encode(ContentFormat::Json).unwrap(),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Finding #1: Stale relist synthetic delete does NOT clear gate using old_object.rv
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_1_stale_relist_synthetic_delete_does_not_clear_gate() {
    let ns = "r11f1";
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

    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(ManualClock::instant()))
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
        .into_controller(ControllerConfig::new("r11-1-gc"))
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

    // Step 1: cache UID-less object at RV 20 (still cached in informer store!).
    let uidless_20 = kube_cm(
        ns,
        "dep",
        "",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&uidless_20)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.monitors_synced()
            || !informer.lister().get(ns, "dep").is_some_and(|o| {
                o.metadata().uid.is_empty() && o.metadata().resource_version == "20"
            })
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("UID-less@20 cached and raised gate");

    // Transition owner to foreground deletion now that the gate is raised so any
    // premature gate opening would immediately finalize `owner`.
    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    seed_cm(&api_mock, &owner_fg);
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&owner_fg)));

    // Step 2: remove `dep` on server while server's list_rv is STILL < 20 (e.g. ~15),
    // then force a relist omitting `dep`.
    // `replace_map` emits synthetic `Deleted(uidless_20)` whose payload carries RV 20,
    // while the LIST itself is at stale `list_rv < 20`.
    api_mock
        .delete(
            &RequestContext::default(),
            &dep_a10.object_ref().unwrap(),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    bump_mock_revision(&api_mock, ns, 15).await;
    assert!(
        api_mock.current_revision() < 19,
        "test precondition: list_rv {} must be < 19",
        api_mock.current_revision()
    );

    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().relist_generation() <= initial_relist_gen {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stale relist at RV < 20 committed");
    assert!(
        informer.lister().get(ns, "dep").is_none(),
        "stale relist omitted dep from informer store"
    );

    // Gate MUST stay SHUT, blocker A MUST stay intact, and owner MUST NOT finalize!
    consistently(
        "stale relist synthetic Deleted(uidless@20) at list_rv < 20 keeps gate shut and A blocking",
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

    // Step 3: advance server list_rv >= 21 and trigger a clean relist omitting `dep` ->
    // gate clears cleanly and withdraws A!
    let stale_relist_gen = informer.lister().relist_generation();
    bump_mock_revision(&api_mock, ns, 21).await;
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
    .expect("fresh relist at RV >= 21 clears gate and withdraws A");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// Finding #2: Stale watch Deleted(A@10) cannot borrow earlier LIST RV 25
//             that CONTAINED the coordinate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_2_stale_watch_delete_cannot_borrow_earlier_list_rv() {
    let ns = "r11f2";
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

    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(ManualClock::instant()))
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
        .into_controller(ControllerConfig::new("r11-2-gc"))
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

    // Step 1: raise gate at RV 20 via UID-less watch update.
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

    // Transition owner to foreground deletion now that the gate is up so any
    // premature gate opening would immediately finalize `owner`.
    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    seed_cm(&api_mock, &owner_fg);
    w1_handle.push_event(ClientWatchEvent::Modified(raw_cm(&owner_fg)));

    // Step 2: advance server revision to >= 25 while `dep` on server STILL has
    // stale item RV 10 (`A@10`), then trigger a relist at `list_rv >= 25` that
    // CONTAINS `(ns, "dep")` at item RV 10!
    bump_mock_revision(&api_mock, ns, 25).await;
    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().relist_generation() <= initial_relist_gen {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("relist at list_rv >= 25 containing dep@10 committed");

    let relist_gen_with_dep = informer.lister().relist_generation();
    let snap_after_list = informer.lister().snapshot();
    assert!(
        snap_after_list
            .last_relist_resource_version()
            .parse::<u64>()
            .unwrap()
            >= 25,
        "list_rv must be >= 25"
    );
    assert!(
        snap_after_list.last_relist_contains(ns, "dep"),
        "last_relist_keys must record that LIST RV 25 contained dep"
    );
    assert!(
        !state.monitors_synced(),
        "gate must remain shut after LIST RV 25 containing dep at item RV 10 < 20"
    );

    // Step 3: push stale watch `Deleted(A@10)` removing `(ns, "dep")` from live store!
    // `reconcile_typed_gates` MUST NOT borrow earlier LIST RV 25 because LIST RV 25
    // CONTAINED `(ns, "dep")`.
    w2_handle.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_a10)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().get(ns, "dep").is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watch Deleted(A@10) committed to store");

    assert!(
        informer.lister().last_relist_contains(ns, "dep"),
        "single-object watch Deleted must NOT mutate last_relist_keys"
    );
    state.reconcile_typed_gates();

    consistently(
        "stale watch Deleted(A@10) cannot borrow earlier LIST RV 25 that contained dep",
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

    // Step 4: delete `dep` on server and trigger a clean relist omitting `dep` ->
    // now `!last_relist_contains(ns, "dep")` holds and gate clears cleanly!
    api_mock
        .delete(
            &RequestContext::default(),
            &dep_a10.object_ref().unwrap(),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    w2_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(informer.lister().relist_generation() > relist_gen_with_dep
            && state.monitors_synced()
            && !in_graph(&state, "uid-a"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("clean relist omitting dep clears gate and withdraws A");
    assert!(!informer.lister().last_relist_contains(ns, "dep"));

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// Finding #3: Rejected stale replacement preserves existing ungated blocker A@20
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_3_rejected_stale_replacement_preserves_existing_blocker_on_delete() {
    let ns = "r11f3";
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (w1_handle, w1_stream) = MockWatchStream::pair();
    let (w2_handle, w2_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(w1_stream);
    api_mock.enqueue_watch(w2_stream);

    // Ungated blocking A@20 and owner (initially non-deleting so GC doesn't delete
    // `dep` on MockClient before our relist test step).
    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_a20 = kube_cm(
        ns,
        "dep",
        "uid-a",
        "20",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &owner);
    seed_cm(&api_mock, &dep_a20);

    let informer = SharedIndexInformer::<Kube<ConfigMap>>::new(
        InformerConfig::new()
            .with_clock(InformerClock::Manual(ManualClock::instant()))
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
        .into_controller(ControllerConfig::new("r11-3-gc"))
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
    .expect("initial owner and blocking A@20 observed");

    // Relist replaces `(ns, "dep")` in server store with stale non-blocking B@10
    // and transitions `owner` into foreground deletion!
    // `replace_map` emits synthetic `Deleted(A@20)` + `Added(B@10)`.
    // `observe_checked_from_source(B@10)` rejects B as stale against A@20,
    // so the delete handler MUST preserve A@20 and NOT withdraw it!
    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    let dep_b10 = kube_cm(ns, "dep", "uid-b", "10", Vec::new());
    seed_cm(&api_mock, &owner_fg);
    seed_cm(&api_mock, &dep_b10);
    let relist_gen_before = informer.lister().relist_generation();
    w1_handle.push_event(gone_410_event());

    tokio::time::timeout(Duration::from_secs(5), async {
        while informer.lister().relist_generation() <= relist_gen_before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("relist with B@10 committed to store");

    consistently(
        "rejected stale replacement B@10 preserves existing ungated blocker A@20",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents("uid-owner");
            g.node("uid-a").is_some_and(|n| n.observed)
                && g.node("uid-b").is_none()
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-a"
                && state.stats.finalizers_removed.load(Ordering::Relaxed) == 0
        },
    )
    .await;

    // A genuinely newer replacement B@25 (blocking) is accepted and replaces A@20 cleanly.
    let dep_b25 = kube_cm(
        ns,
        "dep",
        "uid-b",
        "25",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    seed_cm(&api_mock, &dep_b25);
    w2_handle.push_event(ClientWatchEvent::Modified(raw_cm(&dep_b25)));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !in_graph(&state, "uid-b") || in_graph(&state, "uid-a") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("newer B@25 replaces A@20 cleanly");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// Finding #4: Source-0 `reconcile_typed_relist` preserves A@20 when B@10 rejected
// ---------------------------------------------------------------------------

#[test]
fn r11_4_reconcile_typed_relist_preserves_newer_blocker_when_replacement_rejected() {
    let state = GcState::default();
    let ns = "r11f4";

    let owner = ObjectMeta {
        namespace: ns.to_owned(),
        name: "owner".to_owned(),
        uid: "uid-owner".to_owned(),
        resource_version: "5".to_owned(),
        deletion_timestamp: Some(Time::from_unix_seconds(1_700_000_000)),
        finalizers: vec![FINALIZER_FOREGROUND.to_owned()],
        ..ObjectMeta::default()
    };
    let a_20 = ObjectMeta {
        namespace: ns.to_owned(),
        name: "dep".to_owned(),
        uid: "uid-a".to_owned(),
        resource_version: "20".to_owned(),
        owner_references: vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
        ..ObjectMeta::default()
    };
    let unrelated_gone = ObjectMeta {
        namespace: ns.to_owned(),
        name: "gone".to_owned(),
        uid: "uid-gone".to_owned(),
        resource_version: "8".to_owned(),
        ..ObjectMeta::default()
    };

    state.observe_typed("v1", "ConfigMap", &owner, None, false);
    state.observe_typed("v1", "ConfigMap", &a_20, None, false);
    state.observe_typed("v1", "ConfigMap", &unrelated_gone, None, false);
    assert!(state.monitors_synced());

    // Clean relist containing stale non-blocking predecessor `B@10` at `(ns, "dep")`
    // and omitting `unrelated_gone`.
    let b_10 = ObjectMeta {
        namespace: ns.to_owned(),
        name: "dep".to_owned(),
        uid: "uid-b".to_owned(),
        resource_version: "10".to_owned(),
        ..ObjectMeta::default()
    };
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner.clone(), b_10]);

    let g = state.graph.lock().unwrap();
    let blockers = g.blocking_dependents("uid-owner");
    assert!(
        g.node("uid-a").is_some_and(|n| n.observed),
        "A@20 must be preserved when stale replacement B@10 is rejected"
    );
    assert!(
        g.node("uid-b").is_none(),
        "stale replacement B@10 must not enter the graph"
    );
    assert_eq!(blockers.len(), 1);
    assert_eq!(blockers[0].uid.as_ref(), "uid-a");
    assert!(
        g.node("uid-gone").is_none(),
        "truly absent unrelated item must still be withdrawn by clean relist"
    );
}

// ---------------------------------------------------------------------------
// Finding #5: `fetch_observed_for_delete` only marks actually-queried coords
//             in `checked` (never unqueried alternate versions)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SplitVersionGetClient {
    inner: MockClient,
    v1_entered: Arc<Notify>,
    v1_release: Arc<Notify>,
    v1_paused_once: Arc<AtomicBool>,
    v2_gets: Arc<AtomicUsize>,
}

impl RkClient for SplitVersionGetClient {
    type Watch = <MockClient as RkClient>::Watch;
    type TypedWatch<T: ResourceObject> = <MockClient as RkClient>::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        if target.gvr.group == "example.com" && target.gvr.resource == "widgets" {
            if target.gvr.version == "v1" && !self.v1_paused_once.swap(true, Ordering::SeqCst) {
                self.v1_entered.notify_one();
                self.v1_release.notified().await;
            } else if target.gvr.version == "v2" {
                self.v2_gets.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.inner.get(ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.inner.list(ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.create(ctx, collection, body, opts).await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.update(ctx, target, body, opts).await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.patch(ctx, target, patch, opts).await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        self.inner.delete(ctx, target, opts).await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.inner.delete_collection(ctx, collection, opts).await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.inner.watch(ctx, collection, opts).await
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        scope: rk_client_api::NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        self.inner.watch_typed(ctx, scope, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .get_subresource(ctx, target, subresource, opts)
            .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
            .await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_5_fetch_observed_for_delete_only_marks_actually_queried_coords() {
    let ns = "r11f5";
    let mock = MockClient::with_format(ContentFormat::Json);

    // Seed `example.com/v1` widget `w` with a DIFFERENT UID (impostor),
    // while `example.com/v2` widget `w` STILL holds the real `uid-owner`!
    let mut w_v1_impostor = generic("example.com/v1", "Widget", ns, "w");
    w_v1_impostor.0.metadata.uid = "uid-impostor".to_owned();
    w_v1_impostor.0.metadata.resource_version = "10".to_owned();
    let v1_ref = ObjectRef::new(
        widgets("v1").gvr,
        rk_client_api::NamespaceScope::namespaced(ns),
        "w",
    );
    mock.seed_object(
        &v1_ref,
        RawObject::from_body(encode_message(&w_v1_impostor.0, ContentFormat::Json).unwrap())
            .with_resource_version("10"),
    )
    .unwrap();

    let mut w_v2_real = generic("example.com/v2", "Widget", ns, "w");
    w_v2_real.0.metadata.uid = "uid-owner".to_owned();
    w_v2_real.0.metadata.resource_version = "12".to_owned();
    let v2_ref = ObjectRef::new(
        widgets("v2").gvr,
        rk_client_api::NamespaceScope::namespaced(ns),
        "w",
    );
    mock.seed_object(
        &v2_ref,
        RawObject::from_body(encode_message(&w_v2_real.0, ContentFormat::Json).unwrap())
            .with_resource_version("12"),
    )
    .unwrap();

    // Seed dependent ConfigMap referencing `example.com/v2 Widget w` (`uid-owner`).
    let dep_cm = kube_cm(
        ns,
        "dep",
        "uid-dep",
        "11",
        vec![owner_ref(
            "example.com/v2",
            "Widget",
            "w",
            "uid-owner",
            true,
        )],
    );
    seed_cm(&mock, &dep_cm);

    let v1_entered = Arc::new(Notify::new());
    let v1_release = Arc::new(Notify::new());
    let v2_gets = Arc::new(AtomicUsize::new(0));
    let client = SplitVersionGetClient {
        inner: mock,
        v1_entered: Arc::clone(&v1_entered),
        v1_release: Arc::clone(&v1_release),
        v1_paused_once: Arc::new(AtomicBool::new(false)),
        v2_gets: Arc::clone(&v2_gets),
    };

    let registry = ResourceRegistry::builtin();
    registry.register(widgets("v1"));
    registry.register(widgets("v2"));

    let ctx = ControllerContext::new(
        client.clone(),
        LiveWriteSink::new(client.clone()),
        RequestContext::default(),
        RuntimeClock::default(),
    );
    let gc_reconciler = GarbageCollector::new(ctx, registry);
    let state = gc_reconciler.state();
    let ctrl = gc_reconciler
        .into_controller(ControllerConfig::new("r11-5-gc"))
        .unwrap();

    // Populate the graph directly: `uid-owner` is observed via `example.com/v1`,
    // and blocking dependent `uid-dep` references `uid-owner` via `example.com/v2`.
    let owner_v1_meta = ObjectMeta {
        namespace: ns.to_owned(),
        name: "w".to_owned(),
        uid: "uid-owner".to_owned(),
        resource_version: "9".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("example.com/v1", "Widget", &owner_v1_meta, None, false);
    state.observe_typed("v1", "ConfigMap", dep_cm.metadata(), None, false);
    assert!(state.monitors_synced());
    let epoch_before = state.sync_epoch();

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Enqueue `uid-owner` while it is observed on `v1`, and wait for the worker
    // to enter `fetch_observed_for_delete`'s GET on `example.com/v1`.
    let wait_entered = v1_entered.notified();
    state.enqueue_all([GcKey::Delete(Arc::from("uid-owner"))]);
    tokio::time::timeout(Duration::from_secs(5), wait_entered)
        .await
        .expect("worker entered primary v1 GET in fetch_observed_for_delete");

    // While the primary `v1` GET is in flight, an ordinary watch deletion on `v1`
    // turns `uid-owner` into a virtual tombstone WITHOUT changing `sync_epoch`!
    state.observe_typed("example.com/v1", "Widget", &owner_v1_meta, None, true);
    assert_eq!(
        state.sync_epoch(),
        epoch_before,
        "ordinary watch withdrawal must leave sync_epoch unchanged"
    );
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .node("uid-owner")
            .is_some_and(|n| !n.observed),
        "uid-owner must now be a virtual tombstone"
    );

    // Release primary `v1` GET -> returns `Present(uid-impostor)` (UID mismatch).
    // `fetch_observed_for_delete` must NOT mark unqueried `example.com/v2` as checked!
    // Therefore `remove_virtual_if_stable` must requeue, and `resolve_virtual_owner`
    // must actually GET `example.com/v2`, find `uid-owner`, and keep the blocking edge!
    v1_release.notify_one();

    tokio::time::timeout(Duration::from_secs(5), async {
        while v2_gets.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("resolve_virtual_owner must actually issue a GET on unqueried alternate v2");

    consistently(
        "virtual owner uid-owner and dep's blocking edge survive after v2 GET confirms uid-owner",
        Duration::from_millis(300),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents("uid-owner");
            g.node("uid-owner").is_some()
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-dep"
        },
    )
    .await;

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// Finding #6: UID-less watch event at RV 20 records numeric watermark BEFORE
//             returning Corrupt, so stale LIST at RV 15 is rejected
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_6_uidless_watch_event_records_numeric_watermark_before_corrupt() {
    let server = FakeServer::new();
    let ns = "r11f6";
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
    let rv_10: u64 = w_a_meta.resource_version.parse().expect("numeric RV");
    let rv_20 = rv_10 + 10;

    eventually(&server, ns, "blocking A@10 observed", || {
        let g = state.graph.lock().unwrap();
        state.monitors_synced()
            && g.node(&w_a_meta.uid).is_some_and(|n| n.observed)
            && g.blocking_dependents(&owner.metadata.uid).len() == 1
    })
    .await;

    // Start foreground deletion on `owner`, and silently remove `w` on server while
    // server collection RV is still ~rv_15 (< rv_20). If a stale LIST at rv_15 were
    // accepted, it would withdraw `w_a` and finalize `owner`!
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();
    server.remove_silent("example.com", "widgets", ns, "w");
    for i in 0..3u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("rv-step-{i}"), &[]))
            .await;
    }

    // Push a decodable UID-less watch event at RV 20 (`uid == ""`, `rv == rv_20`).
    // `apply_event` MUST record `rv_20` BEFORE returning `EventOutcome::Corrupt`!
    let lists_before = server.list_log("example.com", "widgets").len();
    let mut uidless_20 = generic("example.com/v1", "Widget", ns, "w");
    uidless_20.0.metadata.uid.clear();
    uidless_20.0.metadata.resource_version = rv_20.to_string();
    let uidless_20_raw =
        RawObject::from_body(encode_message(&uidless_20.0, ContentFormat::Json).unwrap())
            .with_resource_version(rv_20.to_string());
    server.push_raw_watch_event(
        "example.com",
        "v1",
        "widgets",
        &ClientWatchEvent::Modified(uidless_20_raw),
    );

    eventually(
        &server,
        ns,
        "stale relist attempted after UID-less@20",
        || server.list_log("example.com", "widgets").len() > lists_before,
    )
    .await;

    // Monitor MUST stay UNSYNCED (rejecting stale LIST at RV < rv_20),
    // keeping `w_a` blocking and `owner` unfinalized!
    consistently(
        "stale LIST RV < 20 rejected after UID-less watch event at RV 20",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents(&owner.metadata.uid);
            !state.monitors_synced()
                && g.node(&w_a_meta.uid).is_some_and(|n| n.observed)
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == w_a_meta.uid
                && server.get::<ConfigMap>(ns, "owner").is_some()
        },
    )
    .await;

    // Now advance server collection RV past `rv_20` -> clean relist succeeds and reopens GC!
    for i in 0..10u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("rv-fresh-{i}"), &[]))
            .await;
    }
    eventually(
        &server,
        ns,
        "fresh LIST RV >= 20 succeeds and reopens GC",
        || state.monitors_synced() && !in_graph(&state, &w_a_meta.uid),
    )
    .await;

    stop(h).await;
}

// ---------------------------------------------------------------------------
// Finding #7: Fresh collection RV (25) in `gc_monitor` cannot reinstall stale
//             predecessor `A@10` across UIDs over cached `B@20`
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_7_gc_monitor_fresh_list_rv_cannot_reinstall_stale_predecessor_across_uids() {
    let server = FakeServer::new();
    let ns = "r11f7";
    setup(&server, ns).await;

    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    let h = start(&server, cfg).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    // Non-blocking predecessor `A@rv_10` at `(ns, "w")` in server backing store.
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

    // Deliver watch event for blocking replacement `B@rv_20` at the SAME coordinate `(ns, "w")`!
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

    eventually(
        &server,
        ns,
        "blocking B@20 observed and replaced A@10",
        || {
            let g = state.graph.lock().unwrap();
            g.node("uid-b-20").is_some_and(|n| n.observed)
                && g.node(&w_a_meta.uid).is_none()
                && g.blocking_dependents(&owner.metadata.uid)
                    .iter()
                    .any(|d| d.uid.as_ref() == "uid-b-20")
        },
    )
    .await;

    // Start foreground deletion on `owner`.
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();

    // Advance server's collection RV well past `rv_20` (>= rv_25) via unrelated objects,
    // while `(ns, "w")` in server backing store STILL holds stale predecessor `A@rv_10`!
    for i in 0..15u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("bump-rv-{i}"), &[]))
            .await;
    }

    // Trigger relist: server returns fresh `list_rv >= rv_25` containing stale `A@rv_10`!
    // Monitor MUST reject stale predecessor `A@rv_10` across UIDs and preserve `B@rv_20`!
    let epoch_before = state.sync_epoch();
    server.error_watches("example.com", "widgets");
    eventually(
        &server,
        ns,
        "fresh LIST RV >= 25 completed and re-synced",
        || state.sync_epoch() > epoch_before && state.monitors_synced(),
    )
    .await;

    consistently(
        "fresh LIST RV >= 25 containing stale A@10 preserves blocking B@20 and never installs A@10",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents(&owner.metadata.uid);
            state.monitors_synced()
                && g.node("uid-b-20").is_some_and(|n| n.observed)
                && g.node(&w_a_meta.uid).is_none()
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == "uid-b-20"
                && server.get::<ConfigMap>(ns, "owner").is_some()
        },
    )
    .await;

    // Finally, verify clean withdrawal when `(ns, "w")` truly disappears in a subsequent
    // empty relist (proving `B@20` stayed tracked in the monitor's cache — no phantom blocker).
    server.remove_silent("example.com", "widgets", ns, "w");
    let epoch_before_empty = state.sync_epoch();
    server.error_watches("example.com", "widgets");
    eventually(
        &server,
        ns,
        "empty relist cleanly withdraws preserved B@20",
        || {
            state.sync_epoch() > epoch_before_empty
                && state.monitors_synced()
                && !in_graph(&state, "uid-b-20")
        },
    )
    .await;

    stop(h).await;
}
