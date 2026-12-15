//! Regression tests for the Astra 6.2 R4 review findings: P1-1..P1-7
//! merge blockers and P2-8 / P2-9 correctness. Each test names the finding
//! it pins; the pure-logic halves (P1-1 `continue` accounting, P1-4
//! integrity gate, P1-5 atomic dispatch, P1-7 per-version observations,
//! P2-8 switch requeue, P2-9 hook ids) are also unit-tested next to the
//! code.

use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::{ConfigMap, Namespace};
use rk_controller_manager::ControllerName;
use rk_controller_manager::namespace::cond;

use super::fake::FakeServer;
use super::regress_r3::{
    being_deleted, blocker, finish_foreground, gc, generic, has_foreground_finalizer, in_graph,
    owner_ref, release_generic, release_job_blocker, sinks, widgets,
};
use super::{base_config, cm_with_owner, consistently, eventually, make_ns, start, stop};

fn gc_config() -> rk_controller_manager::ControllerManagerConfig {
    base_config(&[ControllerName::GarbageCollector])
}

/// `(observer count, addressed apiVersion)` of `uid`'s graph node.
fn observed_through(state: &rk_controller_manager::GcState, uid: &str) -> Option<(usize, String)> {
    state
        .graph
        .lock()
        .unwrap()
        .node(uid)
        .filter(|n| n.observed)
        .map(|n| (n.observations.len(), n.api_version.to_string()))
}

// ---------------------------------------------------------------------------
// P1-1 Namespace: empty collection-delete page with `metadata.continue`
// ---------------------------------------------------------------------------

/// R4 P1-1: an unlistable resource's collection `DELETE` answers an EMPTY
/// page that still carries `metadata.continue` (the finalizer-held `Sink`
/// sits on a later page). The namespace must stay `Terminating` until a
/// collection `DELETE` returns no items AND no `continue`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_1_empty_collection_delete_page_with_continue_blocks_namespace() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "sinks", true);
    make_ns(&server, "paged").await;
    let cfg = base_config(&[ControllerName::Namespace]);
    cfg.registry.register(sinks());
    let h = start(&server, cfg).await;
    let mut sink = generic("example.com/v1", "Sink", "paged", "s1");
    sink.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server
        .create_generic("example.com", "v1", "sinks", sink)
        .await;
    server.forbid_list("example.com", "sinks", true);
    server.page_collection_delete("example.com", "sinks", true);
    server
        .delete_obj::<Namespace>("", "paged", None)
        .await
        .unwrap();
    eventually(&server, "paged", "sink collection-deleted", || {
        being_deleted(&server, "example.com", "sinks", "paged", "s1")
    })
    .await;
    consistently(
        "namespace keeps `kubernetes` while a continue token is outstanding",
        Duration::from_millis(800),
        || {
            server
                .get::<Namespace>("", "paged")
                .is_some_and(|ns| ns.spec.finalizers.iter().any(|f| f == "kubernetes"))
        },
    )
    .await;
    let ns = server.get::<Namespace>("", "paged").unwrap();
    assert!(
        ns.status
            .conditions
            .iter()
            .any(|c| c.type_ == cond::CONTENT_REMAINING && c.status == "True"),
        "{:?}",
        ns.status.conditions
    );
    release_generic(&server, "example.com", "v1", "sinks", "paged", "s1");
    eventually(&server, "paged", "namespace finalized once empty", || {
        server.get::<Namespace>("", "paged").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-2 Any watch exit re-gates the GC before the replacement LIST
// ---------------------------------------------------------------------------

/// Ends the jobs watch with `end`, then creates a blocker while the
/// (delayed) replacement LIST is pending: the GC must already be gated.
async fn watch_exit_regates(ns: &str, end: impl FnOnce(&FakeServer)) {
    let server = FakeServer::new();
    make_ns(&server, ns).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    eventually(&server, ns, "monitors synced", || state.monitors_synced()).await;
    let epoch = state.sync_epoch();
    server.delay_list("batch", "jobs", Duration::from_millis(1_500));
    end(&server);
    eventually(&server, ns, "watch exit re-gates the GC", || {
        !state.monitors_synced()
    })
    .await;
    assert!(
        state.sync_epoch() > epoch,
        "re-gating did not bump the epoch"
    );
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", ns, "blocker", &owner),
        )
        .await;
    finish_foreground(&server, ns, Duration::from_millis(800)).await;
    release_job_blocker(&server, ns).await;
    stop(h).await;
}

/// R4 P1-2: an in-band watch `ERROR` event (`410 Expired`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_2_watch_error_event_regates_gc_before_relist() {
    watch_exit_regates("werr", |s| s.error_watches("batch", "jobs")).await;
}

/// Clean end of the watch stream (`None`) resumes `watch_metadata` from the
/// latest observed RV without triggering a full relist or re-gating GC, while
/// still observing blockers created across the reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_2_clean_watch_eof_resumes_from_rv_without_relist() {
    let server = FakeServer::new();
    let ns = "weof";
    make_ns(&server, ns).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    eventually(&server, ns, "monitors synced", || state.monitors_synced()).await;
    let lists_before = server.list_log("batch", "jobs").len();
    let epoch = state.sync_epoch();
    server.end_watches("batch", "jobs");
    // Blocker created right as the watch reconnects is still delivered via RV resume.
    let b = server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", ns, "blocker", &owner),
        )
        .await;
    eventually(&server, ns, "blocker observed via resumed watch", || {
        in_graph(&state, &b.uid)
    })
    .await;
    assert!(
        state.monitors_synced(),
        "clean EOF resume must not stall GC"
    );
    assert_eq!(
        state.sync_epoch(),
        epoch,
        "clean EOF resume must not bump sync epoch"
    );
    assert_eq!(
        server.list_log("batch", "jobs").len(),
        lists_before,
        "clean EOF resume must not issue a full relist"
    );
    finish_foreground(&server, ns, Duration::from_millis(800)).await;
    release_job_blocker(&server, ns).await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-3 Mixed-revision LIST pages
// ---------------------------------------------------------------------------

/// R4 P1-3: page 1 of the relist is served at the current revision while
/// its continuation comes from an OLDER snapshot that misses the blocker.
/// The monitor must stay unsynced (the watch from page 1's revision would
/// never replay the blocker) until a consistent LIST completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_3_mixed_revision_pages_never_sync_the_monitor() {
    let server = FakeServer::new();
    make_ns(&server, "mixrv").await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);
    let owner = server
        .create_obj(cm_with_owner("mixrv", "owner", &[]))
        .await;
    let filler = server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            generic("batch/v1", "Job", "mixrv", "a-filler"),
        )
        .await;
    eventually(&server, "mixrv", "filler in graph, synced", || {
        state.monitors_synced() && in_graph(&state, &filler.uid)
    })
    .await;
    let stale: u64 = filler.resource_version.parse().unwrap();
    server.page_kind("batch", "jobs", 1, false);
    server.stale_continue_pages("batch", "jobs", Some(stale));
    server.delay_list("batch", "jobs", Duration::from_millis(1_000));
    server.error_watches("batch", "jobs");
    eventually(&server, "mixrv", "relist pending, gated", || {
        !state.monitors_synced()
    })
    .await;
    let b = server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "mixrv", "blocker", &owner),
        )
        .await;
    eventually(
        &server,
        "mixrv",
        "mixed-revision continuation served",
        || {
            server
                .list_log("batch", "jobs")
                .iter()
                .any(|(_, cont)| !cont.is_empty())
        },
    )
    .await;
    finish_foreground(&server, "mixrv", Duration::from_millis(1_500)).await;
    assert!(!state.monitors_synced(), "mixed-revision LIST synced");
    assert!(!in_graph(&state, &b.uid));
    server.stale_continue_pages("batch", "jobs", None);
    release_job_blocker(&server, "mixrv").await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-4 UID-less objects on the typed informer path
// ---------------------------------------------------------------------------

/// R4 P1-4: the typed ConfigMap informer's initial LIST delivers a blocker
/// without `metadata.uid`; the GC stays gated (the owner keeps
/// `foregroundDeletion`) until a UID-bearing observation replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_4_uid_less_typed_blocker_gates_gc() {
    let server = FakeServer::new();
    make_ns(&server, "tnouid").await;
    let owner = server
        .create_obj(cm_with_owner("tnouid", "owner", &[]))
        .await;
    let mut b = cm_with_owner(
        "tnouid",
        "blocker",
        &[("owner", owner.metadata.uid.as_str(), true)],
    );
    b.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server.blank_uid("", "configmaps", "blocker", true);
    server.create_obj(b).await;
    let h = start(&server, gc_config()).await;
    let state = gc(&h);
    tokio::time::sleep(Duration::from_millis(300)).await;
    consistently(
        "UID-less typed blocker keeps the GC gated",
        Duration::from_millis(500),
        || !state.monitors_synced(),
    )
    .await;
    assert!(state.stats.integrity_violations.load(Ordering::Relaxed) > 0);
    finish_foreground(&server, "tnouid", Duration::from_millis(800)).await;
    server.blank_uid("", "configmaps", "blocker", false);
    let mut cur = server.get::<ConfigMap>("tnouid", "blocker").unwrap();
    cur.metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert("touched".to_owned(), "1".to_owned());
    server.update_obj(cur).await.unwrap();
    eventually(
        &server,
        "tnouid",
        "blocker seen and deleted by the GC",
        || {
            server
                .get::<ConfigMap>("tnouid", "blocker")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_some())
        },
    )
    .await;
    assert!(has_foreground_finalizer(&server, "tnouid", "owner"));
    let mut cur = server.get::<ConfigMap>("tnouid", "blocker").unwrap();
    cur.metadata.finalizers.clear();
    server.update_obj(cur).await.unwrap();
    eventually(&server, "tnouid", "owner released", || {
        server.get::<ConfigMap>("tnouid", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5 Registration between the gate check and the PATCH dispatch
// ---------------------------------------------------------------------------

/// R4 P1-5: the worker is parked right AFTER its first `stable_since`
/// check (owner GET already done); a kind holding a blocker is registered;
/// on resume the finalizer PATCH must be aborted at the dispatch boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_5_registration_after_gate_check_aborts_finalizer_patch() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "race").await;
    let cfg = gc_config();
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("race", "owner", &[])).await;
    server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "race", "w", &owner),
        )
        .await;
    eventually(&server, "race", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    let parked = state.paused_dispatches();
    let release = state.pause_next_finalize_dispatch();
    server
        .delete_obj::<ConfigMap>("race", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "race", "worker parked before the PATCH", || {
        state.paused_dispatches() > parked
    })
    .await;
    let aborted = state.stats.aborted_finalizations.load(Ordering::Relaxed);
    server.delay_list("example.com", "widgets", Duration::from_millis(1_500));
    registry.register(widgets("v1"));
    release.notify_one();
    consistently(
        "owner keeps foregroundDeletion across the resumed dispatch",
        Duration::from_millis(1_000),
        || has_foreground_finalizer(&server, "race", "owner"),
    )
    .await;
    assert!(
        state.stats.aborted_finalizations.load(Ordering::Relaxed) > aborted,
        "the parked finalizer PATCH was not aborted"
    );
    eventually(
        &server,
        "race",
        "new monitor synced; blocker deleted",
        || being_deleted(&server, "example.com", "widgets", "race", "w"),
    )
    .await;
    assert!(has_foreground_finalizer(&server, "race", "owner"));
    release_generic(&server, "example.com", "v1", "widgets", "race", "w");
    eventually(&server, "race", "owner released", || {
        server.get::<ConfigMap>("race", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6 Owner references naming a retired version
// ---------------------------------------------------------------------------

/// R4 P1-6: the dependent names its owner as `example.com/v1`; `v1` is
/// retired while the same owner UID stays served through `v2`. Classifying
/// the dependent must verify the owner through `v2` (only the genuinely
/// dangling `ghost` reference is dropped) and never delete it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p1_6_retired_reference_version_is_verified_through_survivor() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "retire").await;
    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    cfg.registry.register(widgets("v2"));
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let w = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            generic("example.com/v1", "Widget", "retire", "w"),
        )
        .await;
    eventually(
        &server,
        "retire",
        "owner observed through v1 and v2",
        || state.monitors_synced() && observed_through(&state, &w.uid).is_some_and(|(n, _)| n == 2),
    )
    .await;
    server.unserve_version("example.com", "v1", "widgets");
    eventually(&server, "retire", "v1 withdrawn, v2 survives", || {
        state.monitors_synced()
            && observed_through(&state, &w.uid)
                .is_some_and(|(n, v)| n == 1 && v == "example.com/v2")
    })
    .await;
    let mut dep = cm_with_owner("retire", "dep", &[("ghost", "uid-ghost", false)]);
    dep.metadata
        .owner_references
        .insert(0, owner_ref("example.com/v1", "Widget", "w", &w.uid, false));
    server.create_obj(dep).await;
    eventually(
        &server,
        "retire",
        "ghost dropped, retired-version owner kept",
        || {
            server.get::<ConfigMap>("retire", "dep").is_some_and(|c| {
                c.metadata.owner_references.len() == 1
                    && c.metadata
                        .owner_references
                        .first()
                        .is_some_and(|r| r.uid == w.uid)
            })
        },
    )
    .await;
    consistently(
        "dependent of an owner alive under v2 is never deleted",
        Duration::from_millis(600),
        || {
            server
                .get::<ConfigMap>("retire", "dep")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_none())
        },
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-8 Switching to a surviving version re-enqueues the node
// ---------------------------------------------------------------------------

/// R4 P2-8 (upgraded by R7 P2-6): the blocker's live GET hits retired `v1`
/// (`404`) BEFORE the `v1` monitor withdraws. The delete worker falls back to
/// surviving `v2` immediately to collect the blocker, and when `v1` withdraws
/// the node switches cleanly to `v2` so the foreground owner does not
/// terminate forever once the blocker's finalizer is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_p2_8_version_switch_requeues_blocker_through_survivor() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "switch").await;
    let cfg = gc_config();
    let registry = cfg.registry.clone();
    cfg.registry.register(widgets("v1"));
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server
        .create_obj(cm_with_owner("switch", "owner", &[]))
        .await;
    let w = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "switch", "w", &owner),
        )
        .await;
    eventually(&server, "switch", "blocker in graph via v1", || {
        state.monitors_synced() && in_graph(&state, &w.uid)
    })
    .await;
    registry.register(widgets("v2"));
    eventually(
        &server,
        "switch",
        "observed via both, addressed via v1",
        || {
            state.monitors_synced()
                && observed_through(&state, &w.uid)
                    .is_some_and(|(n, v)| n == 2 && v == "example.com/v1")
        },
    )
    .await;
    let hits = server.unserved_hits.load(Ordering::SeqCst);
    server.fail_version_reads("example.com", "v1", "widgets");
    server
        .delete_obj::<ConfigMap>("switch", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "switch", "blocker GET answered 404 via v1", || {
        server.unserved_hits.load(Ordering::SeqCst) > hits
    })
    .await;
    eventually(&server, "switch", "blocker collected through v2", || {
        being_deleted(&server, "example.com", "widgets", "switch", "w")
    })
    .await;
    assert!(has_foreground_finalizer(&server, "switch", "owner"));
    // The v1 watchers notice now: relist `404` -> withdraw -> switch to v2.
    server.unserve_version("example.com", "v1", "widgets");
    eventually(&server, "switch", "node switched to v2", || {
        observed_through(&state, &w.uid).is_some_and(|(n, v)| n == 1 && v == "example.com/v2")
    })
    .await;
    assert!(has_foreground_finalizer(&server, "switch", "owner"));
    release_generic(&server, "example.com", "v2", "widgets", "switch", "w");
    eventually(&server, "switch", "owner released", || {
        server.get::<ConfigMap>("switch", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// R4 P0-2: replacement gate invalidates in-flight dependent DELETE & PATCH
// ---------------------------------------------------------------------------

/// R4 P0-2 (DELETE + ownerReference PATCH): GC starts an owner lookup against
/// retired plural `widgetas`, receives 404 across the CRD replacement to
/// `widgetbs` (where the same owner UID is live). Both an in-flight dependent
/// DELETE (single owner) and an in-flight ownerReference PATCH (solid + widget
/// owner) must abort and reclassify against `widgetbs`, never deleting or
/// modifying the live dependents.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_served_p0_2_inflight_404_across_crd_replacement_aborts_delete_and_patch() {
    use rk_api_meta::OwnerReference;
    use rk_controller_manager::ResourceInfo;
    use std::sync::Arc;

    // --- Part 1: in-flight 404 during lookup_owner aborts dependent DELETE ---
    {
        let server = FakeServer::new();
        server.serve_generic("example.com", "widgetas", true);
        server.serve_generic("example.com", "widgetbs", true);
        make_ns(&server, "crd-del").await;

        let owner_b = server
            .create_generic(
                "example.com",
                "v1",
                "widgetbs",
                generic("example.com/v1", "Widget", "crd-del", "owner"),
            )
            .await;

        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = Arc::clone(&phase);
        let cfg = gc_config();
        let registry = cfg.registry.clone();
        registry.set_discovery_source(Arc::new(move || {
            let step = p2.load(Ordering::SeqCst);
            Box::pin(async move {
                let mut all = rk_controller_manager::ResourceRegistry::builtin().all();
                let plural = if step == 0 { "widgetas" } else { "widgetbs" };
                all.push(ResourceInfo::new(
                    "example.com",
                    "v1",
                    plural,
                    "Widget",
                    true,
                ));
                Ok(all)
            })
        }));

        let h = start(&server, cfg).await;
        let state = gc(&h);
        eventually(&server, "crd-del", "initial widgetas synced", || {
            state.monitors_synced()
                && registry
                    .lookup_kind("example.com/v1", "Widget")
                    .is_some_and(|r| r.gvr.resource == "widgetas")
        })
        .await;

        let parked = server.hung_gets.load(Ordering::SeqCst);
        let release = server.pause_get("example.com", "widgetas", "owner");
        let owner_ref = OwnerReference {
            api_version: "example.com/v1".to_owned(),
            kind: "Widget".to_owned(),
            name: "owner".to_owned(),
            uid: owner_b.uid.clone(),
            ..OwnerReference::default()
        };
        let mut dep_del = cm_with_owner("crd-del", "dep-del", &[]);
        dep_del.metadata.owner_references = vec![owner_ref];
        server.create_obj(dep_del).await;

        eventually(
            &server,
            "crd-del",
            "owner lookup paused on obsolete plural widgetas",
            || server.hung_gets.load(Ordering::SeqCst) > parked,
        )
        .await;

        // Replace CRD plural in discovery while the old GET is still in flight.
        server.delay_list("example.com", "widgetbs", Duration::from_millis(600));
        phase.store(1, Ordering::SeqCst);
        registry.refresh().await.unwrap();

        // Old lookup now returns 404: DELETE must be aborted, not dispatched.
        release.notify_one();
        consistently(
            "dep-del survives 404 across CRD replacement",
            Duration::from_millis(900),
            || server.get::<ConfigMap>("crd-del", "dep-del").is_some(),
        )
        .await;
        eventually(&server, "crd-del", "replacement widgetbs synced", || {
            state.monitors_synced()
        })
        .await;
        consistently(
            "dep-del still live after reclassifying against widgetbs",
            Duration::from_millis(300),
            || server.get::<ConfigMap>("crd-del", "dep-del").is_some(),
        )
        .await;
        stop(h).await;
    }

    // --- Part 2: in-flight 404 during lookup_owner aborts ownerRef PATCH ---
    {
        let server = FakeServer::new();
        server.serve_generic("example.com", "widgetas", true);
        server.serve_generic("example.com", "widgetbs", true);
        make_ns(&server, "crd-patch").await;

        let solid = server
            .create_obj(cm_with_owner("crd-patch", "solid", &[]))
            .await;
        let owner_b = server
            .create_generic(
                "example.com",
                "v1",
                "widgetbs",
                generic("example.com/v1", "Widget", "crd-patch", "owner"),
            )
            .await;

        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = Arc::clone(&phase);
        let cfg = gc_config();
        let registry = cfg.registry.clone();
        registry.set_discovery_source(Arc::new(move || {
            let step = p2.load(Ordering::SeqCst);
            Box::pin(async move {
                let mut all = rk_controller_manager::ResourceRegistry::builtin().all();
                let plural = if step == 0 { "widgetas" } else { "widgetbs" };
                all.push(ResourceInfo::new(
                    "example.com",
                    "v1",
                    plural,
                    "Widget",
                    true,
                ));
                Ok(all)
            })
        }));

        let h = start(&server, cfg).await;
        let state = gc(&h);
        eventually(&server, "crd-patch", "initial widgetas synced", || {
            state.monitors_synced()
                && registry
                    .lookup_kind("example.com/v1", "Widget")
                    .is_some_and(|r| r.gvr.resource == "widgetas")
        })
        .await;

        let parked = server.hung_gets.load(Ordering::SeqCst);
        let release = server.pause_get("example.com", "widgetas", "owner");
        let solid_ref = OwnerReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "solid".to_owned(),
            uid: solid.metadata.uid.clone(),
            ..OwnerReference::default()
        };
        let widget_ref = OwnerReference {
            api_version: "example.com/v1".to_owned(),
            kind: "Widget".to_owned(),
            name: "owner".to_owned(),
            uid: owner_b.uid.clone(),
            ..OwnerReference::default()
        };
        let mut dep_patch = cm_with_owner("crd-patch", "dep-patch", &[]);
        dep_patch.metadata.owner_references = vec![solid_ref, widget_ref];
        server.create_obj(dep_patch).await;

        eventually(
            &server,
            "crd-patch",
            "owner lookup paused on obsolete plural widgetas",
            || server.hung_gets.load(Ordering::SeqCst) > parked,
        )
        .await;

        server.delay_list("example.com", "widgetbs", Duration::from_millis(600));
        phase.store(1, Ordering::SeqCst);
        registry.refresh().await.unwrap();

        release.notify_one();
        let has_widget_ref = || {
            server
                .get::<ConfigMap>("crd-patch", "dep-patch")
                .is_some_and(|cm| {
                    cm.metadata
                        .owner_references
                        .iter()
                        .any(|r| r.uid == owner_b.uid && r.kind == "Widget")
                })
        };
        consistently(
            "dep-patch keeps Widget ownerRef across 404 + CRD replacement",
            Duration::from_millis(900),
            has_widget_ref,
        )
        .await;
        eventually(&server, "crd-patch", "replacement widgetbs synced", || {
            state.monitors_synced()
        })
        .await;
        consistently(
            "dep-patch still keeps Widget ownerRef after reclassifying against widgetbs",
            Duration::from_millis(300),
            has_widget_ref,
        )
        .await;
        stop(h).await;
    }

    // --- Part 3: dispatch-boundary transition aborts DELETE & ownerRef PATCH ---
    for with_solid in [false, true] {
        let ns = if with_solid {
            "crd-disp-patch"
        } else {
            "crd-disp-del"
        };
        let server = FakeServer::new();
        server.serve_generic("example.com", "widgetas", true);
        server.serve_generic("example.com", "widgetbs", true);
        make_ns(&server, ns).await;

        let solid = server.create_obj(cm_with_owner(ns, "solid", &[])).await;
        let owner_b = server
            .create_generic(
                "example.com",
                "v1",
                "widgetbs",
                generic("example.com/v1", "Widget", ns, "owner"),
            )
            .await;

        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = Arc::clone(&phase);
        let cfg = gc_config();
        let registry = cfg.registry.clone();
        registry.set_discovery_source(Arc::new(move || {
            let step = p2.load(Ordering::SeqCst);
            Box::pin(async move {
                let mut all = rk_controller_manager::ResourceRegistry::builtin().all();
                let plural = if step == 0 { "widgetas" } else { "widgetbs" };
                all.push(ResourceInfo::new(
                    "example.com",
                    "v1",
                    plural,
                    "Widget",
                    true,
                ));
                Ok(all)
            })
        }));

        let h = start(&server, cfg).await;
        let state = gc(&h);
        eventually(&server, ns, "initial widgetas synced", || {
            state.monitors_synced()
                && registry
                    .lookup_kind("example.com/v1", "Widget")
                    .is_some_and(|r| r.gvr.resource == "widgetas")
        })
        .await;

        // Arm dispatch pause AFTER classify finishes with 404 on widgetas,
        // right before DELETE or ownerRef PATCH is dispatched.
        let parked = state.paused_dispatches();
        let release = state.pause_next_finalize_dispatch();
        let mut refs = Vec::new();
        if with_solid {
            refs.push(OwnerReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "solid".to_owned(),
                uid: solid.metadata.uid.clone(),
                ..OwnerReference::default()
            });
        }
        refs.push(OwnerReference {
            api_version: "example.com/v1".to_owned(),
            kind: "Widget".to_owned(),
            name: "owner".to_owned(),
            uid: owner_b.uid.clone(),
            ..OwnerReference::default()
        });
        let mut dep = cm_with_owner(ns, "dep", &[]);
        dep.metadata.owner_references = refs;
        server.create_obj(dep).await;

        eventually(&server, ns, "parked at write dispatch boundary", || {
            state.paused_dispatches() > parked
        })
        .await;

        server.delay_list("example.com", "widgetbs", Duration::from_millis(400));
        phase.store(1, Ordering::SeqCst);
        registry.refresh().await.unwrap();
        release.notify_one();

        let intact = || {
            server.get::<ConfigMap>(ns, "dep").is_some_and(|cm| {
                cm.metadata
                    .owner_references
                    .iter()
                    .any(|r| r.uid == owner_b.uid && r.kind == "Widget")
            })
        };
        consistently(
            "dep untouched across dispatch-boundary CRD replacement",
            Duration::from_millis(800),
            intact,
        )
        .await;
        eventually(&server, ns, "replacement widgetbs synced", || {
            state.monitors_synced()
        })
        .await;
        assert!(intact());
        stop(h).await;
    }
}

// ---------------------------------------------------------------------------
// R5 served P1-1: the cycle-breaking `blockOwnerDeletion` PATCH is gated
// ---------------------------------------------------------------------------

/// R5 served P1-1: foreground-deleting `cyc-a` in the true blocking cycle
/// `cyc-a <-> cyc-b` makes `cyc-b`'s delete worker take the cycle-breaking
/// branch, which `unblock()`s `cyc-a`'s reference to `cyc-b` before deleting
/// `cyc-b`. A CRD replacement (plural `widgetas` -> `widgetbs`) lands either
/// WHILE `unblock()`'s metadata GET of `cyc-a` is in flight, or right at the
/// unblock PATCH dispatch boundary. Either way the PATCH must be aborted by
/// the `(epoch, reg_gen)` gate: `blockOwnerDeletion` stays `true` and
/// `cyc-b` survives while the replacement monitor syncs. The node is then
/// requeued and the cycle resolves against the settled discovery state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_served_p1_1_gc_unblock_aborts_and_requeues_across_crd_replacement() {
    use rk_controller_manager::ResourceInfo;
    use std::sync::Arc;

    for at_dispatch in [false, true] {
        let ns = if at_dispatch {
            "unblock-disp"
        } else {
            "unblock-get"
        };
        let server = FakeServer::new();
        server.serve_generic("example.com", "widgetas", true);
        server.serve_generic("example.com", "widgetbs", true);
        make_ns(&server, ns).await;

        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = Arc::clone(&phase);
        let cfg = gc_config();
        let registry = cfg.registry.clone();
        registry.set_discovery_source(Arc::new(move || {
            let step = p2.load(Ordering::SeqCst);
            Box::pin(async move {
                let mut all = rk_controller_manager::ResourceRegistry::builtin().all();
                let plural = if step == 0 { "widgetas" } else { "widgetbs" };
                all.push(ResourceInfo::new(
                    "example.com",
                    "v1",
                    plural,
                    "Widget",
                    true,
                ));
                Ok(all)
            })
        }));

        let h = start(&server, cfg).await;
        let state = gc(&h);
        eventually(&server, ns, "initial widgetas synced", || {
            state.monitors_synced()
                && registry
                    .lookup_kind("example.com/v1", "Widget")
                    .is_some_and(|r| r.gvr.resource == "widgetas")
        })
        .await;

        // True blocking cycle: cyc-a <-> cyc-b.
        let a = server.create_obj(cm_with_owner(ns, "cyc-a", &[])).await;
        let b = server
            .create_obj(cm_with_owner(
                ns,
                "cyc-b",
                &[("cyc-a", &a.metadata.uid, true)],
            ))
            .await;
        let mut a2 = server.get::<ConfigMap>(ns, "cyc-a").unwrap();
        a2.metadata.owner_references = cm_with_owner(ns, "x", &[("cyc-b", &b.metadata.uid, true)])
            .metadata
            .owner_references;
        server.update_obj(a2).await.unwrap();
        let b_uid = b.metadata.uid.clone();
        eventually(&server, ns, "cycle visible in graph", || {
            state.monitors_synced()
                && state
                    .graph
                    .lock()
                    .unwrap()
                    .is_true_cycle(&b_uid, &a.metadata.uid)
        })
        .await;

        // `cyc-a`'s reference to `cyc-b` still blocks owner deletion.
        let a_blocks_b = || {
            server.get::<ConfigMap>(ns, "cyc-a").is_some_and(|cm| {
                cm.metadata
                    .owner_references
                    .iter()
                    .any(|r| r.uid == b_uid && r.block_owner_deletion == Some(true))
            })
        };
        let b_intact = || {
            server
                .get::<ConfigMap>(ns, "cyc-b")
                .is_some_and(|cm| cm.metadata.deletion_timestamp.is_none())
        };

        let release = if at_dispatch {
            // The first GC write dispatch of this scenario is `cyc-b`'s
            // unblock PATCH (cyc-a's worker only enqueues cyc-b).
            let parked = state.paused_dispatches();
            let release = state.pause_next_finalize_dispatch();
            server
                .delete_obj::<ConfigMap>(ns, "cyc-a", Some("Foreground"))
                .await
                .unwrap();
            eventually(&server, ns, "parked at unblock PATCH dispatch", || {
                state.paused_dispatches() > parked
            })
            .await;
            release
        } else {
            // Hold cyc-b's delete worker at its own read so the GETs of cyc-a
            // that follow are, in order, its owner classification and then
            // unblock()'s metadata fetch.
            let parked = server.hung_gets.load(Ordering::SeqCst);
            let hold_b = server.pause_get("", "configmaps", "cyc-b");
            server
                .delete_obj::<ConfigMap>(ns, "cyc-a", Some("Foreground"))
                .await
                .unwrap();
            eventually(&server, ns, "cyc-b worker parked at its read", || {
                server.hung_gets.load(Ordering::SeqCst) > parked
            })
            .await;
            let parked = server.hung_gets.load(Ordering::SeqCst);
            let classify = server.pause_get("", "configmaps", "cyc-a");
            hold_b.notify_one();
            eventually(&server, ns, "owner classification GET parked", || {
                server.hung_gets.load(Ordering::SeqCst) > parked
            })
            .await;
            let parked = server.hung_gets.load(Ordering::SeqCst);
            let fetch = server.pause_get("", "configmaps", "cyc-a");
            classify.notify_one();
            eventually(&server, ns, "unblock metadata GET parked", || {
                server.hung_gets.load(Ordering::SeqCst) > parked
            })
            .await;
            assert!(a_blocks_b(), "nothing unblocked before the fetch answers");
            fetch
        };

        // CRD replacement while the unblock decision is in flight; the
        // replacement monitor's LIST is slow, so the gate stays raised.
        server.delay_list("example.com", "widgetbs", Duration::from_millis(700));
        phase.store(1, Ordering::SeqCst);
        registry.refresh().await.unwrap();
        release.notify_one();

        consistently(
            "blockOwnerDeletion kept and cyc-b not deleted across CRD replacement",
            Duration::from_millis(500),
            || a_blocks_b() && b_intact(),
        )
        .await;
        // Requeued, not dropped: once the replacement monitor syncs, cyc-b is
        // re-decided and the cycle is broken against the settled state.
        eventually(&server, ns, "replacement widgetbs synced", || {
            state.monitors_synced()
        })
        .await;
        eventually(&server, ns, "cycle resolves after requeue", || {
            server.get::<ConfigMap>(ns, "cyc-a").is_none()
                && server.get::<ConfigMap>(ns, "cyc-b").is_none()
        })
        .await;
        stop(h).await;
    }
}
