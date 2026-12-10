//! White-box regression tests for the Astra R27 blockers closed in R28,
//! against real in-process `rk-apiserver` clusters (and, where a network
//! await must be frozen, the scriptable [`crate::test_stub`] server).
//! R28 P1-10 is covered by `target.rs` and `preflight.rs`.
#![allow(clippy::panic)]

use core::time::Duration;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use rk_apiserver::{ApiPipeline, ApiServer, ServerHandle};
use rk_client_api::{
    DeleteOptions, GroupVersionResource, ObjectRef, RequestContext, RkClient as _,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_informer::{ObjectKey, ShutdownController};
use rk_mvcc_cacher::MvccCacher;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::r6_tests::{
    CRD_NAME, Cluster, admin_client, crd_res, create, delete, get, test_ctx, wait_crd_gone,
    wait_established, widget_crd, widget_res,
};
use super::r9_tests::{cm_res, create_default_ns};
use super::{
    ControlLoop, Flow, MirrorConfig, MirrorContext, MirrorEngine, Mirrored, Pending,
    TargetIsolation, TopologyStep, converge_key, crd_name_set, drop_crd_stream_for_reconnect,
    finish_pending_topology, mirror_object, open_crd_stream, reconcile_crds_full,
    reconcile_topology_after_upsert, reresolve_after_reconnect, retry_pending,
    run_phased_bootstrap, take_bootstrap_deferral,
};
use crate::discovery::{DiscoveryFilter, GroupCatalog, crd_gvr, resolve_filter_against_clusters};
use crate::normalize::{object_uid, source_uid_annotation};
use crate::owners::OwnerUse;
use crate::preflight::TargetCapabilities;
use crate::source::ReadOnlySource;
use crate::target::TargetClient;
use crate::test_stub::{StubReply, spawn_stub};

/// The two-part group of the `widgets.w.example.io` fixtures.
const W: &str = "w.example.io";
/// The `stable` resource of group [`W`] (the `--exclude-gvr w.example.io/stable`
/// rule resolves to it).
const STABLE_CRD: &str = "stable.w.example.io";

/// A [`MirrorContext`] on `source_url` / `target_url` with `filter` installed
/// on the target write gate (`ExclusivePassive`, like `r6_tests::test_ctx`).
pub(super) async fn ctx_with_filter(
    source_url: &str,
    target_url: &str,
    filter: DiscoveryFilter,
) -> (MirrorContext, ShutdownController) {
    let src = ReadOnlySource::from_config(RemoteClientConfig::new(source_url).expect("cfg"))
        .expect("ro source");
    let tgt = TargetClient::from_config(RemoteClientConfig::new(target_url).expect("cfg"))
        .expect("target");
    let cfg = MirrorConfig {
        filter: filter.clone(),
        target_isolation: TargetIsolation::ExclusivePassive,
        ..MirrorConfig::default()
    };
    let engine = MirrorEngine::new(src, tgt, cfg.clone());
    let root = ShutdownController::new();
    let ctx = engine.build_context(
        root.signal(),
        cfg,
        engine.target.clone(),
        TargetCapabilities::default(),
    );
    ctx.target.update_write_filter(filter).await;
    (ctx, root)
}

/// A control-loop state with the CRD phase established.
pub(super) fn control(
    crd: Option<(crate::discovery::DiscoveredResource, String)>,
    pending: Pending,
) -> ControlLoop {
    ControlLoop {
        crd,
        crd_names: BTreeSet::new(),
        pending,
        crd_phase_established: true,
        initial_stream: None,
        initial_needs_relist: false,
        deferred_topology: None,
    }
}

/// Runs the post-watch phase of `state` for `crds` (the live CRD watch is
/// open).
pub(super) async fn post_watch(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crds: &[Value],
) -> TopologyStep {
    let mut backoff = ctx.config.backoff.state();
    let mut root = ctx.root_shutdown.clone();
    Box::pin(finish_pending_topology(
        ctx,
        state,
        crds,
        true,
        &mut backoff,
        &mut root,
    ))
    .await
}

/// The `stable.w.example.io` CRD (plural `stable`, version `version`).
fn stable_crd(version: &str) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": STABLE_CRD},
        "spec": {
            "group": W,
            "scope": "Namespaced",
            "names": {"plural": "stable", "singular": "stable", "kind": "Stable"},
            "versions": [{"name": version, "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object",
                    "properties": {"spec": {"type": "object",
                        "x-kubernetes-preserve-unknown-fields": true}}}}}]
        }
    })
}

pub(super) fn is_deleting(obj: &Value) -> bool {
    obj.pointer("/metadata/deletionTimestamp").is_some()
}

/// Polls `check` for up to 15 s.
pub(super) async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// `--exclude-gvr w.example.io/stable` resolved against both clusters (to the
/// `stable` resource): the filter published on the gate.
async fn resolve_stable_exclusion(ctx: &MirrorContext) {
    let mut filter = ctx.active_filter();
    Box::pin(resolve_filter_against_clusters(
        &mut filter,
        &ctx.source,
        &ctx.target,
    ))
    .await
    .expect("w.example.io/stable resolves to the stable resource");
    assert!(!filter.has_unresolved_rule_for_group(W));
    let widgets = widget_res().gvr;
    assert!(!filter.is_excluded(&widgets), "only `stable` is excluded");
    ctx.target.update_write_filter(filter).await;
}

fn stable_exclusion() -> DiscoveryFilter {
    let mut filter = DiscoveryFilter::default();
    filter.exclude(format!("{W}/stable"));
    filter
}

// R28 P0-1 ------------------------------------------------------------------

/// Source CRD `widgets` is terminating (instance `held` keeps a finalizer)
/// while its target CRD is still active. The CONTINUOUS bootstrap's CRD sync
/// runs inside the relist deferral window: it neither marks the target CRD
/// terminating nor spawns the Widget watcher (both would outlive a stalled
/// first CRD watch open); the work is handed to the post-watch phase — which
/// then establishes the CRD phase and terminates the target CRD — or
/// discarded when the initial watch open fails.
#[tokio::test]
async fn r28_p0_01_continuous_bootstrap_defers_child_writer_until_first_crd_watch_opens() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let _ = wait_established(&source.admin, CRD_NAME).await;
    let held = json!({"apiVersion": "w.example.io/v1", "kind": "Widget",
        "metadata": {"name": "held", "namespace": "default", "finalizers": ["example.io/hold"]},
        "spec": {"x": 1}});
    let _ = create(&source.admin, widget_res().gvr, Some("default"), &held).await;

    let (mut ctx, _root) = test_ctx(&source, &target);
    let _ = Box::pin(reconcile_crds_full(&ctx, &crd_res(), None))
        .await
        .expect("mirror the active CRD");
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    eventually("source CRD terminating", || async {
        get(&source.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_some_and(|c| is_deleting(&c))
    })
    .await;

    ctx.continuous = true;
    let mut boot = Box::pin(run_phased_bootstrap(&ctx, true))
        .await
        .expect("continuous bootstrap");
    let tgt = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD");
    assert!(
        !is_deleting(&tgt),
        "no target CRD termination before the first CRD watch is open: {tgt}"
    );
    assert!(
        !ctx.watchers.resources().iter().any(|r| r.gvr.group == W),
        "no Widget watcher before the first CRD watch is open"
    );
    assert!(
        ctx.crd_deferral.has_work(),
        "the terminating CRD is deferred"
    );
    // R29 P1-1: the deferred CRD is out of the converged set, so Phase 3
    // never synced its child collection.
    assert!(
        !boot.gvr_phases.iter().any(|(r, _)| r.gvr.group == W),
        "Phase 3 synced the deferred child collection"
    );
    assert!(!boot.crd_names.contains(CRD_NAME));

    // The initial CRD watch opened: the work becomes the post-watch topology
    // and the CRD phase is NOT yet established.
    let mut established = true;
    let crds = take_bootstrap_deferral(&ctx, true, &mut established, &mut boot.crds)
        .expect("deferred topology handed off");
    assert!(
        !established,
        "/readyz stays 503 until the deferred work ran"
    );
    let mut state = control(boot.crd_phase.clone(), boot.pending.clone());
    state.crd_phase_established = established;
    state.crd_names = boot.crd_names.clone();
    let step = post_watch(&ctx, &mut state, &crds).await;
    assert!(matches!(step, TopologyStep::Done));
    assert!(state.crd_phase_established);
    eventually("target CRD terminating after the watch opened", || async {
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_some_and(|c| is_deleting(&c))
    })
    .await;

    // A failed initial watch open discards deferred work (the recovery
    // relist recomputes it) and leaves no deferred topology.
    {
        let _scope = ctx.crd_deferral.begin();
        assert!(ctx.crd_deferral.defer_terminating(&widget_crd(None)));
    }
    let mut established = false;
    let mut leftover = vec![widget_crd(None)];
    assert!(take_bootstrap_deferral(&ctx, false, &mut established, &mut leftover).is_none());
    assert!(!ctx.crd_deferral.has_work());
}

// R28 P0-2 ------------------------------------------------------------------

/// `--exclude-gvr <g>/stable` is resolved for groups A, B and C. A live CRD
/// event's topology LIST shows group A's CRD VANISHED (B listed); catalog
/// discovery then STALLS. Group A is already fail-closed during that stall —
/// the union of vanished and listed groups is invalidated from the actual
/// LIST before discovery is awaited — while untouched C keeps its resolution.
#[tokio::test]
async fn r28_p0_02_live_event_topology_list_invalidates_vanished_groups_before_discovery() {
    const A: &str = "a.r28p02.example.io";
    const B: &str = "b.r28p02.example.io";
    const C: &str = "c.r28p02.example.io";
    let crd_of = |group: &str, plural: &str| {
        json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": format!("{plural}.{group}"), "uid": format!("uid-{plural}")},
            "spec": {"group": group, "names": {"plural": plural},
                "versions": [{"name": "stable", "served": true, "storage": true}]}})
    };
    let listed = json!({"apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinitionList", "metadata": {"resourceVersion": "7"},
        "items": [crd_of(B, "gadgets")]})
    .to_string();
    let source = spawn_stub(move |req| {
        if req.method == "GET"
            && req.path() == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
            && !req.target.contains("watch=")
        {
            StubReply::Json(200, listed.clone())
        } else {
            // Catalog discovery stalls.
            StubReply::Stall
        }
    })
    .await;

    let mut filter = DiscoveryFilter::default();
    for group in [A, B, C] {
        filter.exclude(format!("{group}/stable"));
    }
    let catalog: GroupCatalog = [A, B, C]
        .into_iter()
        .map(|g| {
            (
                g.to_owned(),
                (BTreeSet::from(["stable".to_owned()]), BTreeSet::new()),
            )
        })
        .collect();
    filter.resolve_with_catalog(&catalog).expect("resolved");
    let (ctx, _root) = ctx_with_filter(&source.url, "http://127.0.0.1:1", filter).await;
    for group in [A, B, C] {
        assert!(!ctx.active_filter().has_unresolved_rule_for_group(group));
    }

    let mut state = control(Some((crd_res(), "7".to_owned())), Pending::default());
    state.crd_names = [format!("widgets.{A}"), format!("gadgets.{B}")]
        .into_iter()
        .collect();
    let stalled = tokio::time::timeout(
        Duration::from_secs(2),
        Box::pin(reconcile_topology_after_upsert(
            &ctx,
            &mut state,
            &crd_res(),
            None,
        )),
    )
    .await;
    assert!(stalled.is_err(), "catalog discovery is stalled");
    assert!(
        source.requests().iter().any(|r| r.path() == "/apis"),
        "the stall is in catalog discovery, after the LIST: {:?}",
        source.requests()
    );
    let active = ctx.active_filter();
    assert!(
        active.has_unresolved_rule_for_group(A),
        "group A (lost its last CRD) fails closed BEFORE discovery is awaited"
    );
    assert!(active.has_unresolved_rule_for_group(B), "listed group B");
    assert!(
        !active.has_unresolved_rule_for_group(C),
        "untouched group C keeps its resolution"
    );
}

// R28 P1-3 ------------------------------------------------------------------

/// `--exclude-gvr w.example.io/stable` resolves to the `stable` resource, so
/// target-only orphan `widgets.w.example.io` is prunable. A relist (CRD watch
/// down) defers its drain; the post-watch phase refreshes the filter BEFORE
/// draining it: it is pruned — never held by the relist's unresolved rule
/// (which protects all of `w.example.io`).
#[tokio::test]
async fn r28_p1_03_post_open_refreshes_filter_before_draining_deferred_orphans() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let _ = create(&source.admin, crd_gvr(), None, &stable_crd("v1")).await;
    let _ = wait_established(&source.admin, STABLE_CRD).await;
    let _ = create(
        &target.admin,
        crd_gvr(),
        None,
        &widget_crd(Some("r28-gone-source-uid")),
    )
    .await;
    let _ = wait_established(&target.admin, CRD_NAME).await;
    let (ctx, _root) = ctx_with_filter(&source.url, &target.url, stable_exclusion()).await;
    resolve_stable_exclusion(&ctx).await;

    let crd_r = crd_res();
    let mut pending = Pending::default();
    let (rv, crds) = {
        let _scope = ctx.crd_deferral.begin();
        Box::pin(reconcile_crds_full(&ctx, &crd_r, Some(&mut pending)))
            .await
            .expect("relist")
    };
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_some(),
        "the orphan drain is deferred while the CRD watch is down"
    );
    assert!(ctx.crd_deferral.has_work());
    assert!(ctx.held.is_empty(), "{:?}", ctx.held.describe());

    let mut state = control(Some((crd_r, rv)), pending);
    state.crd_names = crd_name_set(&crds);
    let step = post_watch(&ctx, &mut state, &crds).await;
    assert!(matches!(step, TopologyStep::Done));
    assert!(
        ctx.held.is_empty(),
        "the refreshed filter allows pruning the orphan: {:?}",
        ctx.held.describe()
    );
    wait_crd_gone(&target.admin, CRD_NAME).await;
    assert!(!ctx.active_filter().has_unresolved_rule_for_group(W));
}

// R28 P1-4 ------------------------------------------------------------------

/// Source `widgets.w.example.io` was recreated while the CRD watch was down:
/// the target still holds the OLD incarnation. The relist queues the
/// replacement (nothing torn down, nothing held, its child writer stays
/// suspended); the post-watch phase revalidates both incarnations under the
/// refreshed filter and replaces the target CRD.
#[tokio::test]
async fn r28_p1_04_deferred_replacement_crd_revalidates_and_converges_after_watch_open() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let _ = create(&source.admin, crd_gvr(), None, &stable_crd("v1")).await;
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let _ = wait_established(&source.admin, STABLE_CRD).await;
    let src_widgets = wait_established(&source.admin, CRD_NAME).await;
    let _ = create(
        &target.admin,
        crd_gvr(),
        None,
        &widget_crd(Some("r28-old-source-uid")),
    )
    .await;
    let old = wait_established(&target.admin, CRD_NAME).await;
    let (ctx, _root) = ctx_with_filter(&source.url, &target.url, stable_exclusion()).await;
    resolve_stable_exclusion(&ctx).await;

    let crd_r = crd_res();
    let mut pending = Pending::default();
    let (rv, crds) = {
        let _scope = ctx.crd_deferral.begin();
        Box::pin(reconcile_crds_full(&ctx, &crd_r, Some(&mut pending)))
            .await
            .expect("relist")
    };
    assert!(
        !crd_name_set(&crds).contains(CRD_NAME),
        "the queued replacement is not converged (its child writer stays suspended)"
    );
    assert!(
        ctx.held.is_empty(),
        "queued, not held: {:?}",
        ctx.held.describe()
    );
    assert!(ctx.crd_deferral.has_work());
    let still = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("old target incarnation untouched");
    assert_eq!(object_uid(&still), object_uid(&old));

    let mut state = control(Some((crd_r, rv)), pending);
    state.crd_names = crd_name_set(&crds);
    let step = post_watch(&ctx, &mut state, &crds).await;
    assert!(matches!(step, TopologyStep::Done));
    assert!(ctx.held.is_empty(), "{:?}", ctx.held.describe());
    let now = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("replacement target CRD");
    assert_ne!(
        object_uid(&now),
        object_uid(&old),
        "old incarnation replaced"
    );
    assert_eq!(
        source_uid_annotation(&now),
        Some(object_uid(&src_widgets)),
        "the replacement mirrors the CURRENT source incarnation"
    );
}

// R28 P1-5 ------------------------------------------------------------------

/// A target enforcing `NamespaceLifecycle` (a create in a missing Namespace
/// answers `404`).
struct LifecycleCluster {
    _server: ServerHandle,
    url: String,
    admin: RemoteClient,
}

async fn start_lifecycle_cluster() -> LifecycleCluster {
    let admission = rk_admission::AdmissionChain::with_config(
        rk_admission::AdmissionConfig::none()
            .with_plugin(rk_admission::BuiltinPlugin::NamespaceLifecycle, true),
    );
    let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_crds().with_config(
        rk_apiserver::PipelineConfig {
            elide_noop_updates: true,
            admission: Some(admission),
        },
    ));
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let server = ApiServer::new(pipeline)
        .bind(addr)
        .await
        .expect("bind rk-apiserver");
    let url = format!("http://{}", server.local_addr());
    let admin = admin_client(&url);
    LifecycleCluster {
        _server: server,
        url,
        admin,
    }
}

/// An ACTIVE source ConfigMap is replayed on attempt zero (no first-`POST`
/// source re-check). Its `POST` answers a Namespace `404`; it is finalized on
/// source before the retry. The retry after the Namespace repair re-checks
/// the source under the dispatch fence: `Stale`, nothing created.
#[tokio::test]
async fn r28_p1_05_namespace_repair_retry_arms_fenced_source_recheck() {
    const NS: &str = "r28ns";
    let source = Cluster::start().await;
    let target = start_lifecycle_cluster().await;
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let _ = create(
        &source.admin,
        ns_gvr.clone(),
        None,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}),
    )
    .await;
    let cm = create(
        &source.admin,
        cm_res().gvr,
        Some(NS),
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "cm", "namespace": NS}, "data": {"k": "v"}}),
    )
    .await;
    // Finalized on source (the replay below holds the stale event).
    let _ = source
        .admin
        .delete(
            &RequestContext::default(),
            &ObjectRef::namespaced(cm_res().gvr, NS, "cm"),
            &DeleteOptions::default(),
        )
        .await
        .expect("delete source ConfigMap");

    let (ctx, _root) = ctx_with_filter(&source.url, &target.url, DiscoveryFilter::default()).await;
    let replayed = Box::pin(mirror_object(&ctx, &cm_res(), &cm, false))
        .await
        .expect("replay");
    assert!(
        matches!(replayed, Mirrored::Stale),
        "the retry POST after the Namespace repair must re-check the source"
    );
    assert!(
        get(&target.admin, cm_res().gvr, Some(NS), "cm")
            .await
            .is_none(),
        "a finalized source object is never recreated"
    );
    assert!(
        get(&target.admin, ns_gvr, None, NS).await.is_some(),
        "the Namespace repair itself ran"
    );
}

// R28 P1-6 ------------------------------------------------------------------

/// Owner ConfigMap A (source uid `OLD`) had a dependent translated to A's
/// target uid; source ConfigMap B now holds A's name. `converge_key` (the
/// `--once` path with A's stale uid) mirrors B AND evicts A's obsolete owner
/// mapping, routing the dependent's repair.
#[tokio::test]
async fn r28_p1_06_once_evicts_obsolete_owner_uid_when_source_key_reused() {
    const OLD: &str = "r28-owner-a-source-uid";
    const DEAD: &str = "r28-owner-a-target-uid";
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let owner_b = create(
        &source.admin,
        cm_res().gvr,
        Some("default"),
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "owner", "namespace": "default"}, "data": {"k": "b"}}),
    )
    .await;
    assert_ne!(object_uid(&owner_b), OLD);

    let (ctx, _root) = test_ctx(&source, &target);
    assert!(ctx.owners.record_mapping(OLD, DEAD));
    let dep = ObjectKey::namespaced("default", "dep");
    let _ = ctx.owners.record_dependent(
        &cm_res(),
        &dep,
        vec![OwnerUse {
            source_uid: OLD.to_owned(),
            target_uid: Some(DEAD.to_owned()),
        }],
    );
    let _queued = ctx.owners.take_repairs();

    let key = ObjectKey::namespaced("default", "owner");
    let _ = Box::pin(converge_key(&ctx, &cm_res(), &key, None, Some(OLD)))
        .await
        .expect("converge the reused key");
    let mirrored = get(&target.admin, cm_res().gvr, Some("default"), "owner")
        .await
        .expect("B mirrored");
    assert_eq!(source_uid_annotation(&mirrored), Some(object_uid(&owner_b)));
    assert!(
        ctx.owners.target_uid_of(OLD).is_none(),
        "A's obsolete owner mapping is evicted on the replacement path"
    );
    assert!(
        ctx.repairs
            .take_deferred()
            .iter()
            .any(|(res, k)| res.gvr == cm_res().gvr && *k == dep),
        "the dependent of A is routed for repair"
    );
}

// R28 P1-7 ------------------------------------------------------------------

/// CRDs are not watched (no CRD stream). A fresh topology failure recorded
/// in `crd_reconcile` survives every control-loop pass through
/// `open_crd_stream` (`/readyz` `503`, retry timer armed) and is cleared only
/// by a clean `retry_pending` topology pass.
#[tokio::test]
async fn r28_p1_07_no_crd_watch_preserves_topology_failure_until_clean_retry() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let (ctx, _root) = test_ctx(&source, &target);
    ctx.metrics.set_bootstrap_complete(true);
    let mut state = control(
        None,
        Pending {
            crd_reconcile: Some("two-part GVR filter refresh failed: injected".to_owned()),
            ..Pending::default()
        },
    );
    state.pending.publish(&ctx.metrics);
    assert!(!ctx.metrics.is_ready());

    let mut root = ctx.root_shutdown.clone();
    let mut stream = None;
    let mut needs_relist = false;
    for _pass in 0..3 {
        let flow = Box::pin(open_crd_stream(
            &ctx,
            &mut state,
            &mut root,
            &mut stream,
            &mut needs_relist,
        ))
        .await;
        assert!(matches!(flow, Flow::Next));
        state.pending.publish(&ctx.metrics);
        assert!(
            state.pending.crd_reconcile.is_some(),
            "no CRD watch handoff clears a topology failure"
        );
        assert!(!ctx.metrics.is_ready());
    }
    Box::pin(retry_pending(&ctx, &mut state))
        .await
        .expect("clean retry");
    assert!(
        state.pending.crd_reconcile.is_none(),
        "a clean topology retry clears it"
    );
}

// R28 P1-8 ------------------------------------------------------------------

/// A clean CRD watch EOF invalidates the resolved two-part group: the mirror
/// is unready (counted pending) for the whole — possibly stalled — reopen,
/// and ready again only once the re-resolution after the reopen succeeded.
#[tokio::test]
async fn r28_p1_08_stalled_clean_eof_reconnect_is_unready_until_reresolved() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let mut filter = stable_exclusion();
    let catalog: GroupCatalog = [(
        W.to_owned(),
        (
            BTreeSet::from(["v1".to_owned()]),
            BTreeSet::from(["stable".to_owned()]),
        ),
    )]
    .into_iter()
    .collect();
    filter.resolve_with_catalog(&catalog).expect("resolved");
    let (ctx, _root) = ctx_with_filter(&source.url, &target.url, filter).await;
    ctx.metrics.set_bootstrap_complete(true);
    let mut state = control(None, Pending::default());
    state.pending.publish(&ctx.metrics);
    assert!(ctx.metrics.is_ready());

    let mut stream = None;
    Box::pin(drop_crd_stream_for_reconnect(&ctx, &mut state, &mut stream)).await;
    assert!(ctx.active_filter().has_unresolved_rule_for_group(W));
    assert!(state.pending.crd_reresolve);
    assert!(
        !ctx.metrics.is_ready(),
        "writes to the group are suspended: unready during the reopen"
    );

    Box::pin(reresolve_after_reconnect(&ctx, &mut state)).await;
    assert!(!state.pending.crd_reresolve);
    assert!(state.pending.crd_reconcile.is_none(), "{:?}", state.pending);
    assert!(ctx.metrics.is_ready(), "ready once re-resolved");
}

// R28 P1-9 ------------------------------------------------------------------

/// `--exclude-gvr w.example.io/stable` where `stable` is BOTH a served
/// version and a served resource (an ambiguous rule): the bootstrap filter
/// refresh fails. The failure is COUNTED pending state, so `--once` cannot
/// report success (and `/readyz` cannot turn `200`) with the filter
/// unclassified — even when the group adds nothing to `pending.watchers`.
#[tokio::test]
async fn r28_p1_09_bootstrap_filter_refresh_failure_counted_in_pending() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let _ = create(&source.admin, crd_gvr(), None, &stable_crd("stable")).await;
    let _ = wait_established(&source.admin, STABLE_CRD).await;
    let (ctx, _root) = ctx_with_filter(&source.url, &target.url, stable_exclusion()).await;

    let state = Box::pin(run_phased_bootstrap(&ctx, false))
        .await
        .expect("bootstrap pass");
    assert!(
        state.pending.crd_reconcile.is_some(),
        "the failed filter refresh is recorded in counted pending state: {}",
        state.pending.describe()
    );
    assert!(!state.pending.is_empty(), "--once must not report success");
}
