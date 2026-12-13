//! Regression tests for the Astra 6.2 R5 review findings: P1-1..P1-6
//! merge blockers and P2-7..P2-10 correctness. Each test names the finding
//! it pins; the pure-logic halves (P1-1 per-poll gate check, P1-2 gate
//! ordering, P1-3 surviving edges, P1-4 stale same-version RVs, P1-6
//! strict identity, P2-8 orphan requeue, P2-9 UID-less deletion) are
//! unit-tested next to the code in `gc.rs`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::{ConfigMap, Namespace};
use rk_api_meta::{DeleteOptions, ObjectMeta};
use rk_client_api::{GroupVersionResource, ObjectRef, RequestContext, RkClient};
use rk_controller_manager::{ControllerManagerConfig, ControllerName, GcState};

use super::fake::FakeServer;
use super::regress_r3::{gc, generic, in_graph, owner_ref, widgets};
use super::{base_config, cm_with_owner, consistently, eventually, make_ns, start, stop};

pub(super) fn gc_config() -> ControllerManagerConfig {
    base_config(&[ControllerName::GarbageCollector])
}

/// `(observer count, addressed apiVersion)` of `uid`'s graph node.
fn observed_through(state: &GcState, uid: &str) -> Option<(usize, String)> {
    state
        .graph
        .lock()
        .unwrap()
        .node(uid)
        .filter(|n| n.observed)
        .map(|n| (n.observations.len(), n.api_version.to_string()))
}

/// Deletes widget `ns/name` through served version `version`.
async fn delete_widget(server: &FakeServer, version: &str, ns: &str, name: &str, policy: &str) {
    let target = ObjectRef::namespaced(
        GroupVersionResource::new("example.com", version, "widgets"),
        ns,
        name,
    );
    let opts = DeleteOptions {
        propagation_policy: Some(policy.to_owned()),
        ..DeleteOptions::default()
    };
    server
        .delete(&RequestContext::default(), &target, &opts)
        .await
        .unwrap();
}

/// Serves widgets and creates namespace `ns`.
pub(super) async fn setup(server: &FakeServer, ns: &str) {
    server.serve_generic("example.com", "widgets", true);
    make_ns(server, ns).await;
}

/// Starts a GC-only manager serving widgets through `v1` (see [`setup`]),
/// creates widget `ns/name` (with `owners`), then registers `v2` and waits until the
/// widget is observed through BOTH versions while still addressed through
/// `v1`. Returns the handle, the GC state, and the widget's metadata.
pub(super) async fn widget_via_v1_and_v2(
    server: &FakeServer,
    ns: &str,
    name: &str,
    owners: Vec<rk_api_meta::OwnerReference>,
) -> (rk_controller_manager::ManagerHandle, GcState, ObjectMeta) {
    let cfg = gc_config();
    let registry = cfg.registry.clone();
    cfg.registry.register(widgets("v1"));
    let h = start(server, cfg).await;
    let state = gc(&h);
    let mut w = generic("example.com/v1", "Widget", ns, name);
    w.0.metadata.owner_references = owners;
    let w = server
        .create_generic("example.com", "v1", "widgets", w)
        .await;
    eventually(server, ns, "widget in graph via v1", || {
        state.monitors_synced() && in_graph(&state, &w.uid)
    })
    .await;
    registry.register(widgets("v2"));
    eventually(
        server,
        ns,
        "widget observed via v1 + v2, addressed via v1",
        || {
            state.monitors_synced()
                && observed_through(&state, &w.uid)
                    .is_some_and(|(n, v)| n == 2 && v == "example.com/v1")
        },
    )
    .await;
    (h, state, w)
}

// ---------------------------------------------------------------------------
// P1-5 Orphaning a dependent whose addressed version answers 404
// ---------------------------------------------------------------------------

/// R5 P1-5: the dependent widget's addressed `v1` endpoint retires (404)
/// before the `v1` monitor withdraws it, while `v2` still serves it. The
/// orphan worker must strip the ownerReference THROUGH `v2` before it
/// removes the owner's `orphan` finalizer — never leave the surviving
/// dependent with a dangling reference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_5_orphan_strips_ref_through_surviving_version() {
    let server = FakeServer::new();
    let ns = "orph";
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
    server.fail_version_reads("example.com", "v1", "widgets");
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Orphan"))
        .await
        .unwrap();
    eventually(&server, ns, "owner released", || {
        server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
    let m = server.get_meta("example.com", "widgets", ns, "d").unwrap();
    assert_eq!(m.uid, d.uid);
    assert!(
        m.owner_references.is_empty(),
        "surviving dependent kept a dangling ownerReference: {:?}",
        m.owner_references
    );
    assert!(m.deletion_timestamp.is_none());
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6 Unverifiable / mismatched alternate GETs
// ---------------------------------------------------------------------------

/// The owner widget `w` is served through `v1` + `v2`; `v1` answers `404`
/// and every `v2` GET of `w` is passed through `rewrite`. A dependent
/// ConfigMap referencing `w` (via `v1`) plus a genuinely dangling `ghost`
/// must be left COMPLETELY untouched (not deleted, `ghost` not dropped)
/// while the alternate answer is unverifiable, and only reconciled once
/// `v2` answers with the exact identity again.
async fn unverifiable_alternate_is_uncertain(ns: &str, rewrite: fn(&mut ObjectMeta)) {
    let server = FakeServer::new();
    setup(&server, ns).await;
    let (h, state, w) = widget_via_v1_and_v2(&server, ns, "w", Vec::new()).await;
    server.fail_version_reads("example.com", "v1", "widgets");
    server.mangle_get("example.com", "widgets", "w", Some(rewrite));
    let before = state.stats.unverifiable_reads.load(Ordering::Relaxed);
    let mut dep = cm_with_owner(ns, "dep", &[("ghost", "uid-ghost", false)]);
    dep.metadata
        .owner_references
        .insert(0, owner_ref("example.com/v1", "Widget", "w", &w.uid, false));
    server.create_obj(dep).await;
    eventually(&server, ns, "the GC hit the unverifiable GET", || {
        state.stats.unverifiable_reads.load(Ordering::Relaxed) > before
    })
    .await;
    consistently(
        "dependent untouched while the owner's identity is unverifiable",
        Duration::from_millis(700),
        || {
            server.get::<ConfigMap>(ns, "dep").is_some_and(|c| {
                c.metadata.deletion_timestamp.is_none() && c.metadata.owner_references.len() == 2
            })
        },
    )
    .await;
    server.mangle_get("example.com", "widgets", "w", None);
    eventually(&server, ns, "ghost dropped once v2 answers exactly", || {
        server.get::<ConfigMap>(ns, "dep").is_some_and(|c| {
            c.metadata.owner_references.len() == 1
                && c.metadata
                    .owner_references
                    .first()
                    .is_some_and(|r| r.uid == w.uid)
        })
    })
    .await;
    consistently(
        "dependent of a verified live owner is never deleted",
        Duration::from_millis(400),
        || {
            server
                .get::<ConfigMap>(ns, "dep")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_none())
        },
    )
    .await;
    stop(h).await;
}

/// R5 P1-6(a): the alternate `v2` GET returns the owner WITHOUT
/// `metadata.uid`: uncertain (retry), never `Absent` (which would delete
/// the dependent).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_6_uid_less_alternate_get_is_never_absent() {
    Box::pin(unverifiable_alternate_is_uncertain("nouidalt", |m| {
        m.uid.clear();
    }))
    .await;
}

/// R5 P1-6(b): the alternate `v2` GET returns the owner's UID under
/// ANOTHER name: never accepted as the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_6_mismatched_name_alternate_get_is_not_accepted() {
    Box::pin(unverifiable_alternate_is_uncertain("renamed", |m| {
        "imposter".clone_into(&mut m.name);
    }))
    .await;
}

// ---------------------------------------------------------------------------
// P2-7 Reference version missing from discovery
// ---------------------------------------------------------------------------

/// R5 P2-7: the manager starts with only `example.com/v2` widgets in
/// discovery; a blocking dependent references its owner through retired
/// `example.com/v1`. Foreground deletion of the owner (through `v2`) must
/// resolve the reference through `v2` (owner waiting), delete the
/// dependent, and complete — not classify the reference as solid forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p2_7_undiscovered_reference_version_resolves_through_v2() {
    let server = FakeServer::new();
    let ns = "undisc";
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
    let mut dep = cm_with_owner(ns, "dep", &[]);
    dep.metadata.owner_references = vec![owner_ref("example.com/v1", "Widget", "w", &w.uid, true)];
    let dep = server.create_obj(dep).await;
    eventually(&server, ns, "owner + dependent in graph", || {
        state.monitors_synced()
            && in_graph(&state, &w.uid)
            && in_graph(&state, &dep.metadata.uid)
            && state
                .graph
                .lock()
                .unwrap()
                .blocking_dependents(&w.uid)
                .len()
                == 1
    })
    .await;
    delete_widget(&server, "v2", ns, "w", "Foreground").await;
    eventually(
        &server,
        ns,
        "blocking dependent collected, owner released",
        || {
            server.get::<ConfigMap>(ns, "dep").is_none()
                && server.get_meta("example.com", "widgets", ns, "w").is_none()
        },
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-8 Orphaning owner addressed through a retired version
// ---------------------------------------------------------------------------

/// R5 P2-8: an ORPHANING owner widget is addressed through `v1`, whose
/// reads answer `404` while `v2` still serves it with the `orphan`
/// finalizer. The orphan worker must orphan the dependent and remove the
/// finalizer through `v2` (and a later `v1` withdrawal re-enqueues the
/// orphan item), so the owner never sticks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p2_8_orphaning_owner_on_retired_version_is_released() {
    let server = FakeServer::new();
    let ns = "orphw";
    setup(&server, ns).await;
    let (h, state, w) = widget_via_v1_and_v2(&server, ns, "w", Vec::new()).await;
    let mut dep = cm_with_owner(ns, "dep", &[]);
    dep.metadata.owner_references = vec![owner_ref("example.com/v1", "Widget", "w", &w.uid, false)];
    let dep = server.create_obj(dep).await;
    eventually(&server, ns, "dependent in graph", || {
        in_graph(&state, &dep.metadata.uid)
    })
    .await;
    let hits = server.unserved_hits.load(Ordering::SeqCst);
    server.fail_version_reads("example.com", "v1", "widgets");
    // F-176: the GC addresses a node through its NEWEST observation. Were
    // the deletion delivered through `v2` first, the orphan worker would
    // (correctly) read and release the owner through `v2` and the `v1` 404
    // this test is about would never happen (the wait below then timed out
    // at 20 s on a loaded runner). Holding `v2`'s watch makes `v1` observe
    // the deletion first, deterministically.
    server.hold_version_watch_events("example.com", "v2", "widgets");
    delete_widget(&server, "v2", ns, "w", "Orphan").await;
    // The orphan worker reads the owner through retired `v1` (404) BEFORE
    // the v1 monitor notices the retirement.
    eventually(&server, ns, "owner read answered 404 via v1", || {
        server.unserved_hits.load(Ordering::SeqCst) > hits
    })
    .await;
    server.release_version_watch_events("example.com", "widgets");
    tokio::time::sleep(Duration::from_millis(300)).await;
    server.unserve_version("example.com", "v1", "widgets");
    eventually(&server, ns, "orphaning owner released", || {
        server.get_meta("example.com", "widgets", ns, "w").is_none()
    })
    .await;
    let c = server.get::<ConfigMap>(ns, "dep").unwrap();
    assert!(
        c.metadata.owner_references.is_empty(),
        "{:?}",
        c.metadata.owner_references
    );
    assert!(c.metadata.deletion_timestamp.is_none());
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-10 Namespace deletion follows `metadata.continue`
// ---------------------------------------------------------------------------

/// R5 P2-10: a listable resource answers an EMPTY page 1 with a
/// `continue` token; the deletable child is on page 2. Namespace deletion
/// must follow the token, delete the child, verify through every page, and
/// finalize the namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p2_10_namespace_deletion_follows_continue_tokens() {
    let server = FakeServer::new();
    make_ns(&server, "paged2").await;
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;
    server
        .create_obj(cm_with_owner("paged2", "child", &[]))
        .await;
    server.empty_first_page("", "configmaps", true);
    server
        .delete_obj::<Namespace>("", "paged2", None)
        .await
        .unwrap();
    eventually(&server, "paged2", "child on page 2 deleted", || {
        server.get::<ConfigMap>("paged2", "child").is_none()
    })
    .await;
    eventually(&server, "paged2", "namespace finalized", || {
        server.get::<Namespace>("", "paged2").is_none()
    })
    .await;
    assert!(
        server
            .list_log("", "configmaps")
            .iter()
            .any(|(limit, cont)| *limit > 0 && cont == "/"),
        "the continue token was never followed"
    );
    stop(h).await;
}
