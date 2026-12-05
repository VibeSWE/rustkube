//! Regression tests for the Astra 6.2 R6 review findings: P1-1..P1-6
//! merge blockers and P2-7..P2-8 correctness. Each test names the finding
//! it pins; the pure-logic halves (P1-3 surviving matching references,
//! P1-4 RV-carrying typed-integrity gate, P1-5 page consistency, P2-8
//! same-coordinates UID replacement) are unit-tested next to the code in
//! `gc.rs` / `namespace.rs`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::{ConfigMap, Namespace};
use rk_controller_manager::{ControllerName, ResourceInfo};

use super::fake::FakeServer;
use super::regress_r3::{gc, generic, in_graph, owner_ref, widgets};
use super::regress_r5::{gc_config, setup, widget_via_v1_and_v2};
use super::{base_config, cm_with_owner, consistently, eventually, make_ns, start, stop};

/// Cluster-scoped `example.com/v1` `Gizmo`.
fn gizmos() -> ResourceInfo {
    ResourceInfo::new("example.com", "v1", "gizmos", "Gizmo", false)
}

// ---------------------------------------------------------------------------
// P1-1 Orphan PATCH answering 404 on a retiring version
// ---------------------------------------------------------------------------

/// R6 P1-1: the orphan worker reads the dependent widget through `v1`,
/// then `v1` retires BEFORE its ownerReferences PATCH lands (the PATCH
/// answers `404`) while `v2` still serves the same UID. The `404` must not
/// count as "dependent gone": the reference is stripped through `v2`
/// before the owner's `orphan` finalizer is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_1_orphan_patch_404_on_retiring_version_is_not_success() {
    let server = FakeServer::new();
    let ns = "orph404";
    setup(&server, ns).await;
    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let refs = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        false,
    )];
    let (h, _state, d) = widget_via_v1_and_v2(&server, ns, "d", refs).await;
    let hits = server.unserved_hits.load(Ordering::SeqCst);
    // `v1` retires between the dependent's GET and its PATCH.
    server.on_write("example.com", "widgets", "d", |s| {
        s.fail_version_reads("example.com", "v1", "widgets");
    });
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Orphan"))
        .await
        .unwrap();
    eventually(&server, ns, "owner released", || {
        server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
    assert!(
        server.unserved_hits.load(Ordering::SeqCst) > hits,
        "the orphan PATCH never hit the retired version"
    );
    let m = server.get_meta("example.com", "widgets", ns, "d").unwrap();
    assert_eq!(m.uid, d.uid);
    assert!(
        m.owner_references.is_empty(),
        "orphan finalizer released over a dependent still referencing it: {:?}",
        m.owner_references
    );
    assert!(m.deletion_timestamp.is_none());
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-2 Cross-scope references resolved through an alternate version
// ---------------------------------------------------------------------------

/// R6 P1-2: cluster-scoped Gizmos reference a NAMESPACED `Widget` through
/// retired `example.com/v1` while only `v2` is registered — one created
/// before the collector starts, one after under ANOTHER name for the same
/// owner UID (so it is verified as soon as it is observed). Scope must be
/// taken from `v2`: the references are invalid cross-scope references and
/// the Gizmos are NEVER collected. A
/// namespaced ConfigMap with the same dangling reference is the control
/// (it IS collected, proving the references were processed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_2_alternate_version_scope_keeps_cluster_scoped_dependent() {
    let server = FakeServer::new();
    let ns = "xscope";
    setup(&server, ns).await;
    server.serve_generic("example.com", "gizmos", false);
    let gizmo = |name: &str, owner: &str| {
        let mut g = generic("example.com/v1", "Gizmo", "", name);
        g.0.metadata.owner_references = vec![owner_ref(
            "example.com/v1",
            "Widget",
            owner,
            "uid-widget",
            false,
        )];
        g
    };
    let early = server
        .create_generic("example.com", "v1", "gizmos", gizmo("early", "w"))
        .await;
    let cfg = gc_config();
    cfg.registry.register(widgets("v2"));
    cfg.registry.register(gizmos());
    let h = start(&server, cfg).await;
    let state = gc(&h);
    eventually(&server, ns, "early gizmo in graph", || {
        state.monitors_synced() && in_graph(&state, &early.uid)
    })
    .await;
    let late = server
        .create_generic("example.com", "v1", "gizmos", gizmo("late", "w-alias"))
        .await;
    let mut control = cm_with_owner(ns, "control", &[]);
    control.metadata.owner_references = vec![owner_ref(
        "example.com/v1",
        "Widget",
        "w",
        "uid-widget",
        false,
    )];
    server.create_obj(control).await;
    eventually(&server, ns, "gizmos in graph", || {
        state.monitors_synced() && in_graph(&state, &early.uid) && in_graph(&state, &late.uid)
    })
    .await;
    eventually(&server, ns, "namespaced control collected", || {
        server.get::<ConfigMap>(ns, "control").is_none()
    })
    .await;
    consistently(
        "cluster-scoped dependents of a namespaced owner are never collected",
        Duration::from_millis(800),
        || {
            ["early", "late"].iter().all(|n| {
                server
                    .get_meta("example.com", "gizmos", "", n)
                    .is_some_and(|m| m.deletion_timestamp.is_none())
            })
        },
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-7 Virtual owner whose reference version is unregistered
// ---------------------------------------------------------------------------

/// R6 P2-7: after startup, a dependent is created whose SOLE ownerRef names
/// an absent `Widget` through unregistered `example.com/v1` while `v2` is
/// served. The virtual owner worker must resolve the owner through `v2`,
/// prove it absent, and collect the dependent; a sibling referencing a
/// LIVE `v2` widget through `v1` is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p2_7_virtual_owner_resolves_through_served_alternate_version() {
    let server = FakeServer::new();
    let ns = "virtalt";
    setup(&server, ns).await;
    let cfg = gc_config();
    cfg.registry.register(widgets("v2"));
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let w = server
        .create_generic(
            "example.com",
            "v2",
            "widgets",
            generic("example.com/v2", "Widget", ns, "w"),
        )
        .await;
    eventually(&server, ns, "live widget in graph", || {
        state.monitors_synced() && in_graph(&state, &w.uid)
    })
    .await;
    let mut dangling = cm_with_owner(ns, "dangling", &[]);
    dangling.metadata.owner_references = vec![owner_ref(
        "example.com/v1",
        "Widget",
        "ghost",
        "uid-ghost",
        false,
    )];
    server.create_obj(dangling).await;
    let mut kept = cm_with_owner(ns, "kept", &[]);
    kept.metadata.owner_references =
        vec![owner_ref("example.com/v1", "Widget", "w", &w.uid, false)];
    server.create_obj(kept).await;
    eventually(&server, ns, "dangling dependent collected", || {
        server.get::<ConfigMap>(ns, "dangling").is_none()
    })
    .await;
    assert!(
        state.graph.lock().unwrap().node("uid-ghost").is_none(),
        "absent virtual owner left in the graph"
    );
    consistently(
        "dependent of a live owner kept",
        Duration::from_millis(400),
        || {
            server
                .get::<ConfigMap>(ns, "kept")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_none())
        },
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5 Mixed-resourceVersion namespace listings
// ---------------------------------------------------------------------------

/// R6 P1-5: page 1 of the namespace's ConfigMap LIST is empty with a
/// `continue` token at the current RV, page 2 is served from an OLDER
/// snapshot that predates the child. Mixed-RV pages must never be accepted
/// as "empty": the child is not lost, the namespace stays terminating, and
/// it finalizes only once the listing is consistent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_5_mixed_rv_pages_never_finalize_the_namespace() {
    let server = FakeServer::new();
    let ns = "mixrvns";
    make_ns(&server, ns).await;
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;
    let child = server.create_obj(cm_with_owner(ns, "child", &[])).await;
    let rv: u64 = child.metadata.resource_version.parse().unwrap();
    server.empty_first_page("", "configmaps", true);
    server.stale_continue_pages("", "configmaps", Some(rv - 1));
    server.delete_obj::<Namespace>("", ns, None).await.unwrap();
    eventually(&server, ns, "mixed-RV continuation served", || {
        server
            .list_log("", "configmaps")
            .iter()
            .any(|(_, cont)| !cont.is_empty())
    })
    .await;
    consistently(
        "namespace kept (and its child) while pages disagree on resourceVersion",
        Duration::from_millis(700),
        || {
            server.get::<Namespace>("", ns).is_some()
                && server.get::<ConfigMap>(ns, "child").is_some()
        },
    )
    .await;
    server.stale_continue_pages("", "configmaps", None);
    eventually(&server, ns, "child deleted", || {
        server.get::<ConfigMap>(ns, "child").is_none()
    })
    .await;
    eventually(&server, ns, "namespace finalized", || {
        server.get::<Namespace>("", ns).is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6 Continuation-page 404
// ---------------------------------------------------------------------------

/// R6 P1-6: page 1 of the namespace's ConfigMap LIST returns a child plus a
/// `continue` token, and every continuation answers `404`. That is a
/// listing failure — NOT "resource unserved" — on both the deletion and
/// the verification pass: the namespace stays terminating (children
/// intact) and finalizes only once the continuation succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_6_continuation_404_is_a_listing_failure() {
    let server = FakeServer::new();
    let ns = "cont404";
    make_ns(&server, ns).await;
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;
    server.create_obj(cm_with_owner(ns, "a", &[])).await;
    server.create_obj(cm_with_owner(ns, "b", &[])).await;
    server.page_kind("", "configmaps", 1, false);
    server.not_found_continue("", "configmaps", true);
    server.delete_obj::<Namespace>("", ns, None).await.unwrap();
    eventually(&server, ns, "continuation answered 404", || {
        server
            .list_log("", "configmaps")
            .iter()
            .any(|(_, cont)| !cont.is_empty())
    })
    .await;
    consistently(
        "namespace kept while a continuation page answers 404",
        Duration::from_millis(700),
        || {
            server.get::<Namespace>("", ns).is_some()
                && server.get::<ConfigMap>(ns, "a").is_some()
                && server.get::<ConfigMap>(ns, "b").is_some()
        },
    )
    .await;
    server.not_found_continue("", "configmaps", false);
    eventually(&server, ns, "children deleted", || {
        server.get::<ConfigMap>(ns, "a").is_none() && server.get::<ConfigMap>(ns, "b").is_none()
    })
    .await;
    eventually(&server, ns, "namespace finalized", || {
        server.get::<Namespace>("", ns).is_none()
    })
    .await;
    stop(h).await;
}
