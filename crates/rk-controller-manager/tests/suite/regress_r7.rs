//! Regression tests for all 8 Astra 6.2 R7 review findings (5 P1 + 3 P2):
//!
//! * P1-1: startup seed replay must never evict a newer live opaque-RV replacement
//! * P1-2: UID-less gate without numeric RV must not clear on pre-corruption RV replay
//! * P1-3: virtual owner resolution checks ALL distinct referenced coordinates
//! * P1-4: cleanup PATCH removes ONLY exact `(apiVersion, kind, name, uid)` dangling refs
//! * P1-5: UID-less seed + live delete and clean relist reconciliation never stall GC
//! * P2-6: cleanup PATCH 404 retry reads & patches across all surviving served versions
//! * P2-7: `Deleted(B)` at `(apiVersion, kind, ns, name)` evicts any prior UID `A` there
//! * P2-8: UID repair on `Modified` after UID-less update schedules orphan / foreground work

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, Time};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{ClientWatchEvent, ContentFormat, RawObject, ResourceObject};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, FINALIZER_ORPHAN, watch_kind};
use rk_controller_manager::{
    ControllerContext, GarbageCollector, GcKey, GcState, Kube, ResourceRegistry,
};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
use rk_informer::{
    InformerClock, InformerConfig, ManualClock, SharedIndexInformer, ShutdownController,
};

use super::fake::FakeServer;
use super::regress_r3::{gc, in_graph, owner_ref};
use super::regress_r5::{gc_config, setup, widget_via_v1_and_v2};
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

fn seed_filler_cms(api_mock: &MockClient, ns: &str) {
    for (prefix, base) in [("a", 1u64), ("b", 100u64)] {
        for idx in 0..64u64 {
            let cm = kube_cm(
                ns,
                &format!("{prefix}-{idx:03}"),
                &format!("uid-{prefix}-{idx:03}"),
                &(base + idx).to_string(),
                Vec::new(),
            );
            api_mock
                .seed_object(
                    &cm.object_ref().unwrap(),
                    RawObject::from_body(cm.encode(ContentFormat::Json).unwrap())
                        .with_resource_version((base + idx).to_string()),
                )
                .unwrap();
        }
    }
}

/// Runs a `SharedIndexInformer<Kube<ConfigMap>>` + `GarbageCollector` (`watch_kind`)
/// through startup seeding with 128 filler objects + `target_initial`, injecting
/// `on_mid_seed` right after batch 1 (64 items) yields and waiting until `live_done`
/// fires and seeding finishes.
async fn run_mid_seed_gc_scenario(
    ns: &str,
    extra_initial: Vec<Kube<ConfigMap>>,
    live_events: Vec<ClientWatchEvent<RawObject>>,
) -> GcState {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    seed_filler_cms(&api_mock, ns);
    for obj in extra_initial {
        let rv = obj.metadata().resource_version.clone();
        let raw = RawObject::from_body(obj.encode(ContentFormat::Json).unwrap());
        let raw = if rv.is_empty() {
            raw
        } else {
            raw.with_resource_version(rv)
        };
        api_mock
            .seed_object(&obj.object_ref().unwrap(), raw)
            .unwrap();
    }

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
        .into_controller(ControllerConfig::new("r7-seed-gc"))
        .unwrap();
    watch_kind(&ctrl, &informer);

    // Watch progress via a separate inline counter on the same informer?
    // No — observe when batch 1 of seeding reaches the graph (64 filler objects)!
    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Wait until batch 1 (`a-000..a-063`) has entered the GC graph and yielded.
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.graph.lock().unwrap().node("uid-a-063").is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("batch 1 seeded into GC graph");

    // Push live events while seeding is mid-flight (before batch 3 `z-*` objects).
    for ev in live_events {
        watch_handle.push_event(ev);
    }

    // Wait until batch 2 (`b-063`) and the rest of seeding have completed.
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.graph.lock().unwrap().node("uid-b-063").is_none() {
            tokio::task::yield_now().await;
        }
        // Let remaining seed items and watch events settle.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("remaining seed batches completed");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shut.shutdown();
    inf_task.await.unwrap().unwrap();
    state
}

// ---------------------------------------------------------------------------
// P1-1: Opaque-RV live replacement B not evicted by stale startup seed A
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn r7_p1_1_opaque_rv_live_replacement_not_evicted_by_startup_seed() {
    let ns = "r7p11";
    let owner = kube_cm(ns, "a-owner", "uid-owner", "opaque-0", Vec::new());
    let seed_a = kube_cm(ns, "z-dep", "uid-a", "opaque-1", Vec::new());
    let live_b = kube_cm(
        ns,
        "z-dep",
        "uid-b",
        "opaque-2",
        vec![owner_ref("v1", "ConfigMap", "a-owner", "uid-owner", true)],
    );
    let live_ev = ClientWatchEvent::Modified(
        RawObject::from_body(live_b.encode(ContentFormat::Json).unwrap())
            .with_resource_version("opaque-2"),
    );

    let state = run_mid_seed_gc_scenario(ns, vec![owner, seed_a], vec![live_ev]).await;

    let g = state.graph.lock().unwrap();
    assert!(
        g.node("uid-b").is_some_and(|n| n.observed),
        "live opaque-RV replacement uid-b was evicted by stale startup seed uid-a"
    );
    assert!(
        g.node("uid-a").is_none(),
        "stale startup seed uid-a was resurrected over live replacement uid-b"
    );
    let blockers = g.blocking_dependents("uid-owner");
    assert_eq!(
        blockers.len(),
        1,
        "uid-b's blocking edge was lost: {blockers:?}"
    );
    assert_eq!(blockers[0].uid.as_ref(), "uid-b");
}

// ---------------------------------------------------------------------------
// P1-2: UID-less gate without numeric RV not cleared by replayed RV 10
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn r7_p1_2_uidless_gate_without_numeric_rv_not_cleared_by_replayed_rv_10() {
    // Part A: direct GcState::observe_typed (numeric pre-gate RV 10 + opaque/empty UID-less).
    for bad_rv in ["", "opaque-bad"] {
        let state = GcState::default();
        let mut rv10 = ObjectMeta {
            namespace: "ns".to_owned(),
            name: "dep".to_owned(),
            uid: "uid-dep".to_owned(),
            resource_version: "10".to_owned(),
            ..ObjectMeta::default()
        };
        state.observe_typed("v1", "ConfigMap", &rv10, None, false);
        assert!(state.monitors_synced());

        let mut uidless = rv10.clone();
        uidless.uid.clear();
        uidless.resource_version = bad_rv.to_owned();
        state.observe_typed("v1", "ConfigMap", &uidless, Some(&rv10), false);
        assert!(!state.monitors_synced(), "gate must rise on UID-less event");

        // Replaying the pre-corruption RV 10 (or older RV 9, or empty/opaque RV)
        // must NEVER reopen the gate.
        state.observe_typed("v1", "ConfigMap", &rv10, None, false);
        assert!(
            !state.monitors_synced(),
            "replayed pre-corruption RV 10 cleared gate (bad_rv={bad_rv:?})"
        );
        rv10.resource_version = "9".to_owned();
        state.observe_typed("v1", "ConfigMap", &rv10, None, false);
        assert!(!state.monitors_synced());
        rv10.resource_version.clear();
        state.observe_typed("v1", "ConfigMap", &rv10, None, false);
        assert!(!state.monitors_synced());

        // A genuinely strictly newer RV 11 clears the gate.
        rv10.resource_version = "11".to_owned();
        state.observe_typed("v1", "ConfigMap", &rv10, None, false);
        assert!(
            state.monitors_synced(),
            "strictly newer RV 11 must clear the gate (bad_rv={bad_rv:?})"
        );
    }

    // Part B: end-to-end mid-seed replay of RV 10 after live opaque-RV UID-less update.
    let ns = "r7p12";
    let seed_rv10 = kube_cm(ns, "z-dep", "uid-dep", "10", Vec::new());
    let live_uidless = kube_cm(
        ns,
        "z-dep",
        "",
        "opaque-bad",
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    );
    let live_ev = ClientWatchEvent::Modified(
        RawObject::from_body(live_uidless.encode(ContentFormat::Json).unwrap())
            .with_resource_version("opaque-bad"),
    );

    let state = run_mid_seed_gc_scenario(ns, vec![seed_rv10], vec![live_ev]).await;
    assert!(
        !state.monitors_synced(),
        "stale RV 10 startup seed reopened gate raised by opaque-RV UID-less update"
    );
}

// ---------------------------------------------------------------------------
// P1-5: UID-less seed + live delete and clean relist never stall GC
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn r7_p1_5_uidless_seed_live_delete_and_clean_relist_never_stall_gc() {
    // Part A: mid-seed live Deleted of a UID-less object in the startup snapshot
    // must NOT be followed by the stale UID-less seed re-raising `typed_uidless`.
    let ns = "r7p15";
    let uidless_seed = kube_cm(ns, "z-ghost", "", "500", Vec::new());
    let delete_ev = ClientWatchEvent::Deleted(
        RawObject::from_body(uidless_seed.encode(ContentFormat::Json).unwrap())
            .with_resource_version("501"),
    );
    let state = run_mid_seed_gc_scenario(ns, vec![uidless_seed], vec![delete_ev]).await;
    assert!(
        state.monitors_synced(),
        "stale UID-less startup seed re-raised typed_uidless after live Deleted"
    );

    // Part B: clean full relist reconciliation drops absent `typed_uidless` entries
    // while a dirty relist (containing a UID-less item) keeps the gate shut.
    let state = GcState::default();
    let owner = ObjectMeta {
        namespace: ns.to_owned(),
        name: "owner".to_owned(),
        uid: "uid-owner".to_owned(),
        resource_version: "1".to_owned(),
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &owner, None, false);
    let blocker = ObjectMeta {
        namespace: ns.to_owned(),
        name: "ghost".to_owned(),
        uid: "uid-ghost".to_owned(),
        resource_version: "2".to_owned(),
        owner_references: vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &blocker, None, false);
    let mut uidless = blocker.clone();
    uidless.uid.clear();
    uidless.resource_version = "3".to_owned();
    state.observe_typed("v1", "ConfigMap", &uidless, Some(&blocker), false);
    assert!(!state.monitors_synced());

    // Dirty relist still containing a UID-less item must NOT lower the gate.
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner.clone(), uidless]);
    assert!(
        !state.monitors_synced(),
        "dirty relist with UID-less item must keep gate shut"
    );

    // Clean relist omitting `ghost` lowers the gate and withdraws `uid-ghost`.
    state.reconcile_typed_relist("v1", "ConfigMap", &[owner]);
    assert!(
        state.monitors_synced(),
        "clean full relist must clear absent typed_uidless entry"
    );
    assert!(
        state.graph.lock().unwrap().node("uid-ghost").is_none(),
        "absent ghost node must be withdrawn by clean relist"
    );
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents("uid-owner")
            .is_empty()
    );
}

/// Part C of P1-5: end-to-end typed informer clean relist after a UID-less
/// object disappears unblocks GC and lets foreground deletion finalize.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_5_end_to_end_typed_relist_unblocks_gc() {
    let server = FakeServer::new();
    let ns = "r7p15e2e";
    setup(&server, ns).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    eventually(&server, ns, "owner observed", || {
        state.monitors_synced() && in_graph(&state, &owner.metadata.uid)
    })
    .await;

    server.blank_uid("", "configmaps", "ghost", true);
    server
        .create_obj(cm_with_owner(
            ns,
            "ghost",
            &[("owner", &owner.metadata.uid, true)],
        ))
        .await;
    eventually(&server, ns, "typed gate raised", || {
        !state.monitors_synced()
    })
    .await;

    // Delete `ghost` while forcing a watch reset -> clean relist completes without `ghost`.
    server.blank_uid("", "configmaps", "ghost", false);
    server.delete_now::<ConfigMap>(ns, "ghost");
    server.error_watches("", "configmaps");

    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, ns, "owner finalized after clean relist", || {
        state.monitors_synced() && server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-3: Virtual owner resolution checks ALL referenced coordinates
// ---------------------------------------------------------------------------

/// Astra's exact P1-3 sequence: D1 creates virtual owner `U` under
/// `wrong-owner`, D2 attaches to `U` with a blocking ref under `real-owner`.
/// Before `U` is observed by any informer, the virtual owner worker resolves
/// `U`: `wrong-owner` answers 404, `real-owner` answers 200 with UID `U`.
/// Virtual node `U` and D2's blocking edge MUST survive, so subsequent
/// foreground deletion of `U` blocks until D2 is gone!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_3_virtual_owner_checks_all_referenced_coordinates() {
    let server = FakeServer::new();
    let ns = "r7p13";
    setup(&server, ns).await;

    let real_owner = server
        .create_obj(cm_with_owner(ns, "real-owner", &[]))
        .await;
    let u = real_owner.metadata.uid.clone();

    let mut d1_obj = cm_with_owner(ns, "d1-wrong", &[]);
    d1_obj.metadata.owner_references = vec![owner_ref("v1", "ConfigMap", "wrong-owner", &u, false)];
    let d1 = server.create_obj(d1_obj).await;

    let mut d2_obj = cm_with_owner(ns, "d2-real-blocking", &[]);
    d2_obj.metadata.owner_references = vec![owner_ref("v1", "ConfigMap", "real-owner", &u, true)];
    let d2 = server.create_obj(d2_obj).await;

    let ctx = ControllerContext::new(
        server.clone(),
        LiveWriteSink::new(server.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let collector = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = collector.state();
    let ctrl = collector
        .into_controller(ControllerConfig::new("r7-p1-3-gc"))
        .unwrap();

    // Observe D1 (wrong-owner) FIRST, then D2 (real-owner, blocking) — BEFORE `real-owner`!
    state.observe_typed("v1", "ConfigMap", &d1.metadata, None, false);
    state.observe_typed("v1", "ConfigMap", &d2.metadata, None, false);
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .node(&u)
            .is_some_and(|n| !n.observed && n.name == "wrong-owner" && n.dependents.len() == 2)
    );

    // Run the GC worker on virtual owner `U` (issues real GETs against FakeServer).
    let run_shut = ShutdownController::new();
    ctrl.enqueue(GcKey::Delete(Arc::from(u.as_str())));
    let run_task = {
        let c = Arc::clone(&ctrl);
        let sig = run_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Wait for virtual worker to resolve `U` (updating its coordinates to `real-owner`)
    // AND for D1 (whose only ref is dangling `wrong-owner`) to be collected.
    eventually(&server, ns, "virtual node updated and D1 collected", || {
        state
            .graph
            .lock()
            .unwrap()
            .node(&u)
            .is_some_and(|n| !n.observed && n.name == "real-owner")
            && server.get::<ConfigMap>(ns, "d1-wrong").is_none()
    })
    .await;

    // D2 MUST still exist and its blocking edge on virtual node `U` MUST be intact!
    assert!(
        server.get::<ConfigMap>(ns, "d2-real-blocking").is_some(),
        "valid dependent D2 was collected"
    );
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .node(&u)
            .is_some_and(|n| n.dependents.contains(d2.metadata.uid.as_str())),
        "D2's reverse blocking edge was dropped from virtual node U"
    );

    // Now `real-owner`'s informer event arrives, followed by foreground deletion!
    state.observe_typed("v1", "ConfigMap", &real_owner.metadata, None, false);
    assert_eq!(
        state.graph.lock().unwrap().blocking_dependents(&u).len(),
        1,
        "D2 blocking edge missing after real-owner observed"
    );
    server
        .delete_obj::<ConfigMap>(ns, "real-owner", Some("Foreground"))
        .await
        .unwrap();
    let deleting_owner = server.get::<ConfigMap>(ns, "real-owner").unwrap();
    let keys = state.observe_typed(
        "v1",
        "ConfigMap",
        &deleting_owner.metadata,
        Some(&real_owner.metadata),
        false,
    );
    for k in keys {
        ctrl.enqueue(k);
    }

    // Foreground deletion enqueues D2 (deleted on server) while `real-owner`
    // stays blocked until D2's deletion reaches the graph.
    eventually(&server, ns, "GC deletes D2", || {
        server.get::<ConfigMap>(ns, "d2-real-blocking").is_none()
    })
    .await;
    consistently(
        "real-owner stays blocked by D2 until D2 deletion reaches the graph",
        Duration::from_millis(250),
        || server.get::<ConfigMap>(ns, "real-owner").is_some(),
    )
    .await;

    // Now deliver D2's deletion event -> `real-owner` finalizes cleanly!
    let keys = state.observe_typed("v1", "ConfigMap", &d2.metadata, None, true);
    for k in keys {
        ctrl.enqueue(k);
    }
    eventually(&server, ns, "real-owner finalized after D2 gone", || {
        server.get::<ConfigMap>(ns, "real-owner").is_none()
    })
    .await;

    run_shut.shutdown();
    run_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P1-4: Cleanup PATCH strips ONLY exact (apiVersion, kind, name, uid) entry
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_4_cleanup_patch_preserves_solid_ref_with_same_uid() {
    let server = FakeServer::new();
    let ns = "r7p14";
    setup(&server, ns).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "real-name", &[])).await;
    let u = owner.metadata.uid.clone();
    eventually(&server, ns, "owner observed", || {
        state.monitors_synced() && in_graph(&state, &u)
    })
    .await;

    // Dependent carries TWO ownerReferences with the SAME UID `u`:
    // one naming the live owner `real-name` (solid) and one naming `wrong-name` (dangling).
    let mut dep = cm_with_owner(ns, "dep", &[]);
    dep.metadata.owner_references = vec![
        owner_ref("v1", "ConfigMap", "real-name", &u, true),
        owner_ref("v1", "ConfigMap", "wrong-name", &u, false),
    ];
    server.create_obj(dep).await;

    eventually(&server, ns, "dangling alias stripped", || {
        server
            .get::<ConfigMap>(ns, "dep")
            .is_some_and(|c| c.metadata.owner_references.len() == 1)
    })
    .await;

    let patched = server.get::<ConfigMap>(ns, "dep").unwrap();
    assert_eq!(patched.metadata.owner_references.len(), 1);
    let kept = &patched.metadata.owner_references[0];
    assert_eq!(kept.uid, u);
    assert_eq!(kept.name, "real-name");
    assert_eq!(kept.block_owner_deletion, Some(true));

    consistently(
        "solid same-UID ownerRef survives",
        Duration::from_millis(300),
        || {
            server.get::<ConfigMap>(ns, "dep").is_some_and(|c| {
                c.metadata.owner_references.len() == 1
                    && c.metadata.owner_references[0].name == "real-name"
                    && c.metadata.owner_references[0].uid == u
            })
        },
    )
    .await;

    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-6: Cleanup PATCH 404 retry reads across ALL served versions
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p2_6_cleanup_patch_404_retires_v1_and_patches_via_v2() {
    let server = FakeServer::new();
    let ns = "r7p26";
    setup(&server, ns).await;

    let solid = server
        .create_obj(cm_with_owner(ns, "solid-owner", &[]))
        .await;
    let temp = server
        .create_obj(cm_with_owner(ns, "temp-owner", &[]))
        .await;
    let refs = vec![
        owner_ref("v1", "ConfigMap", "solid-owner", &solid.metadata.uid, true),
        owner_ref("v1", "ConfigMap", "temp-owner", &temp.metadata.uid, false),
    ];
    let (h, _state, dep) = widget_via_v1_and_v2(&server, ns, "dep", refs).await;

    let hits = server.unserved_hits.load(Ordering::SeqCst);
    // Retire `v1` reads/writes right when the cleanup PATCH fires while keeping `v1`'s watch open.
    server.on_write("example.com", "widgets", "dep", |s| {
        s.fail_version_reads("example.com", "v1", "widgets");
    });

    // Deleting `temp-owner` makes its ownerRef dangling while `solid-owner` stays solid,
    // triggering the cleanup PATCH on `dep` (addressed through `v1`).
    server
        .delete_obj::<ConfigMap>(ns, "temp-owner", None)
        .await
        .unwrap();

    eventually(&server, ns, "dangling ref removed via surviving v2", || {
        server
            .get_meta("example.com", "widgets", ns, "dep")
            .is_some_and(|m| m.owner_references.len() == 1)
    })
    .await;

    assert!(
        server.unserved_hits.load(Ordering::SeqCst) > hits,
        "cleanup PATCH never hit retired v1"
    );
    let m = server
        .get_meta("example.com", "widgets", ns, "dep")
        .unwrap();
    assert_eq!(m.uid, dep.uid);
    assert_eq!(m.owner_references.len(), 1);
    assert_eq!(m.owner_references[0].uid, solid.metadata.uid);
    assert_eq!(m.owner_references[0].name, "solid-owner");
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-7: Deleted(B) at (apiVersion, kind, ns, name) evicts prior UID A
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p2_7_deleted_new_uid_evicts_prior_uid_at_same_coordinates() {
    let server = FakeServer::new();
    let ns = "r7p27";
    setup(&server, ns).await;

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let ctx = ControllerContext::new(
        server.clone(),
        LiveWriteSink::new(server.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let collector = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = collector.state();
    let ctrl = collector
        .into_controller(ControllerConfig::new("r7-p2-7-gc"))
        .unwrap();

    // 1. Observe owner and blocking UID `A` at (ns, "dep").
    state.observe_typed("v1", "ConfigMap", &owner.metadata, None, false);
    let dep_a = ObjectMeta {
        namespace: ns.to_owned(),
        name: "dep".to_owned(),
        uid: "uid-a".to_owned(),
        resource_version: "5".to_owned(),
        owner_references: vec![owner_ref(
            "v1",
            "ConfigMap",
            "owner",
            &owner.metadata.uid,
            true,
        )],
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &dep_a, None, false);
    assert_eq!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents(&owner.metadata.uid)
            .len(),
        1
    );

    // 2. Start foreground deletion on `owner`.
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();
    let deleting_owner = server.get::<ConfigMap>(ns, "owner").unwrap();
    state.observe_typed(
        "v1",
        "ConfigMap",
        &deleting_owner.metadata,
        Some(&owner.metadata),
        false,
    );

    // 3. Deliver UID-less replacement at (ns, "dep") (raises gate, leaves `A` in graph).
    let mut uidless = dep_a.clone();
    uidless.uid.clear();
    uidless.resource_version = "6".to_owned();
    state.observe_typed("v1", "ConfigMap", &uidless, Some(&dep_a), false);
    assert!(!state.monitors_synced());

    // 4. Deliver `Deleted(B)` at (ns, "dep") BEFORE any UID-bearing add for `B`.
    let dep_b = ObjectMeta {
        namespace: ns.to_owned(),
        name: "dep".to_owned(),
        uid: "uid-b".to_owned(),
        resource_version: "7".to_owned(),
        ..ObjectMeta::default()
    };
    let keys = state.observe_typed("v1", "ConfigMap", &dep_b, None, true);
    assert!(
        state.monitors_synced(),
        "Deleted(B) must lower the coordinate gate"
    );
    assert!(
        state.graph.lock().unwrap().node("uid-a").is_none(),
        "prior UID A was left alive after Deleted(B) at the same coordinates"
    );
    assert!(
        state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents(&owner.metadata.uid)
            .is_empty(),
        "prior UID A still blocks owner after Deleted(B)"
    );
    assert!(
        keys.contains(&GcKey::Delete(Arc::from(owner.metadata.uid.as_str()))),
        "owner must be enqueued for finalization: {keys:?}"
    );

    // 5. Run GC worker and verify `owner` finalizes cleanly!
    for k in keys {
        ctrl.enqueue(k);
    }
    let shut = ShutdownController::new();
    let run_task = {
        let c = Arc::clone(&ctrl);
        let sig = shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };
    eventually(&server, ns, "owner finalized after Deleted(B)", || {
        server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
    shut.shutdown();
    run_task.await.unwrap().unwrap();
}

// ---------------------------------------------------------------------------
// P2-8: UID repair on Modified schedules orphan and foreground work
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p2_8_uid_repair_on_modified_schedules_orphan_and_foreground() {
    // Part A: end-to-end Orphan flow through real FakeServer + ControllerManager.
    let server = FakeServer::new();
    let ns = "r7p28";
    setup(&server, ns).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let dep = server
        .create_obj(cm_with_owner(
            ns,
            "dep",
            &[("owner", &owner.metadata.uid, false)],
        ))
        .await;
    eventually(&server, ns, "owner and dep observed", || {
        state.monitors_synced()
            && in_graph(&state, &owner.metadata.uid)
            && in_graph(&state, &dep.metadata.uid)
    })
    .await;

    // Next watch update on `owner` is UID-less AND sets `deletionTimestamp` + `orphan`.
    server.blank_uid("", "configmaps", "owner", true);
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Orphan"))
        .await
        .unwrap();
    eventually(&server, ns, "gate raised on UID-less orphan update", || {
        !state.monitors_synced()
    })
    .await;

    // Now repair the UID via a `Modified` watch event while keeping `deletionTimestamp` + `orphan`.
    server.blank_uid("", "configmaps", "owner", false);
    let mut repaired_owner = server.get::<ConfigMap>(ns, "owner").unwrap();
    repaired_owner
        .metadata
        .annotations
        .get_or_insert_default()
        .insert("repair".to_owned(), "true".to_owned());
    server.update_now(repaired_owner);

    // GC MUST queue `GcKey::Orphan`, strip `dep`'s ownerRef, and finalize `owner`!
    eventually(&server, ns, "owner orphaned and finalized", || {
        state.monitors_synced() && server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
    let surviving_dep = server.get::<ConfigMap>(ns, "dep").unwrap();
    assert!(
        surviving_dep.metadata.owner_references.is_empty(),
        "dep still has ownerReferences after orphan repair: {:?}",
        surviving_dep.metadata.owner_references
    );
    stop(h).await;

    // Part B: Foreground transition via UID repair on Modified also queues owner + dependents.
    let state = GcState::default();
    let owner_meta = ObjectMeta {
        namespace: ns.to_owned(),
        name: "fg-owner".to_owned(),
        uid: "uid-fg-owner".to_owned(),
        resource_version: "1".to_owned(),
        ..ObjectMeta::default()
    };
    let dep_meta = ObjectMeta {
        namespace: ns.to_owned(),
        name: "fg-dep".to_owned(),
        uid: "uid-fg-dep".to_owned(),
        resource_version: "2".to_owned(),
        owner_references: vec![owner_ref(
            "v1",
            "ConfigMap",
            "fg-owner",
            "uid-fg-owner",
            true,
        )],
        ..ObjectMeta::default()
    };
    state.observe_typed("v1", "ConfigMap", &owner_meta, None, false);
    state.observe_typed("v1", "ConfigMap", &dep_meta, None, false);

    let mut uidless_fg = owner_meta.clone();
    uidless_fg.uid.clear();
    uidless_fg.resource_version = "3".to_owned();
    uidless_fg.deletion_timestamp = Some(Time::from_unix_seconds(10));
    uidless_fg.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
    assert!(
        state
            .observe_typed("v1", "ConfigMap", &uidless_fg, Some(&owner_meta), false)
            .is_empty()
    );
    assert!(!state.monitors_synced());

    let mut repaired_fg = uidless_fg.clone();
    repaired_fg.uid = "uid-fg-owner".to_owned();
    repaired_fg.resource_version = "4".to_owned();
    let keys = state.observe_typed("v1", "ConfigMap", &repaired_fg, Some(&uidless_fg), false);
    assert!(state.monitors_synced());
    assert!(
        keys.contains(&GcKey::Delete(Arc::from("uid-fg-owner"))),
        "repaired foreground owner not enqueued: {keys:?}"
    );
    assert!(
        keys.contains(&GcKey::Delete(Arc::from("uid-fg-dep"))),
        "dependent of repaired foreground owner not enqueued: {keys:?}"
    );

    // Same for Orphan on direct observe_typed.
    let state = GcState::default();
    state.observe_typed("v1", "ConfigMap", &owner_meta, None, false);
    let mut uidless_orph = owner_meta.clone();
    uidless_orph.uid.clear();
    uidless_orph.resource_version = "3".to_owned();
    uidless_orph.deletion_timestamp = Some(Time::from_unix_seconds(10));
    uidless_orph.finalizers = vec![FINALIZER_ORPHAN.to_owned()];
    state.observe_typed("v1", "ConfigMap", &uidless_orph, Some(&owner_meta), false);
    let mut repaired_orph = uidless_orph.clone();
    repaired_orph.uid = "uid-fg-owner".to_owned();
    repaired_orph.resource_version = "4".to_owned();
    let keys = state.observe_typed(
        "v1",
        "ConfigMap",
        &repaired_orph,
        Some(&uidless_orph),
        false,
    );
    assert!(state.monitors_synced());
    assert!(
        keys.contains(&GcKey::Orphan(Arc::from("uid-fg-owner"))),
        "repaired orphan owner not enqueued: {keys:?}"
    );
}
