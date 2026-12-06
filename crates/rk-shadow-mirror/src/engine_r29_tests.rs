//! White-box regression tests for the Astra R28 blocker closed in R29,
//! against real in-process `rk-apiserver` clusters fronted by the logging,
//! fault-injecting [`crate::test_stub::spawn_proxy`].
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_client_api::GroupVersionResource;
use rk_client_remote::RemoteClientConfig;
use rk_informer::BackoffConfig;
use serde_json::json;

use super::r6_tests::{
    CRD_NAME, Cluster, crd_res, create, delete, get, test_ctx, wait_established, widget_crd,
    widget_res,
};
use super::r9_tests::{cm_res, create_default_ns};
use super::r28_tests::{control, ctx_with_filter, eventually, is_deleting, post_watch};
use super::{
    MirrorConfig, MirrorEngine, TargetIsolation, TopologyStep, reconcile_crds_full,
    run_phased_bootstrap, take_bootstrap_deferral,
};
use crate::discovery::{DiscoveryFilter, crd_gvr, group_resource};
use crate::source::ReadOnlySource;
use crate::target::TargetClient;
use crate::test_stub::{StubReply, StubRequest, spawn_proxy};

/// The group of the `widgets.w.example.io` fixtures.
const W: &str = "w.example.io";

/// A source `LIST` of the Widget child collection (any scope).
fn is_widget_list(r: &StubRequest) -> bool {
    r.method == "GET"
        && r.path().starts_with("/apis/w.example.io/")
        && r.path().ends_with("/widgets")
        && !r.target.contains("watch=")
}

/// A source CRD watch request.
fn is_crd_watch(r: &StubRequest) -> bool {
    r.method == "GET"
        && r.path() == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
        && r.target.contains("watch=")
}

/// The `500` a child `LIST` answers while its conversion webhook is down
/// (operator removal).
fn conversion_webhook_down() -> StubReply {
    StubReply::Json(
        500,
        json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "message": "conversion webhook for w.example.io/v1, Kind=Widget failed: connection refused",
            "reason": "InternalError", "code": 500})
        .to_string(),
    )
}

/// A logging proxy in front of `source` whose Widget `LIST`s answer `500`
/// while the returned flag is set.
async fn failing_child_list_proxy(
    source: &Cluster,
) -> (crate::test_stub::StubServer, Arc<AtomicBool>) {
    let fail = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&fail);
    let proxy = spawn_proxy(&source.url, move |r| {
        (flag.load(Ordering::SeqCst) && is_widget_list(r)).then(conversion_webhook_down)
    })
    .await;
    (proxy, fail)
}

/// Source CRD `widgets` is TERMINATING (instance `held` keeps a finalizer)
/// while its mirrored target CRD is still active; the unrelated ConfigMap
/// `unrelated` exists on source.
async fn terminating_source_crd_fixture(source: &Cluster, target: &Cluster) {
    create_default_ns(source).await;
    create_default_ns(target).await;
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let _ = wait_established(&source.admin, CRD_NAME).await;
    let held = json!({"apiVersion": "w.example.io/v1", "kind": "Widget",
        "metadata": {"name": "held", "namespace": "default", "finalizers": ["example.io/hold"]},
        "spec": {"x": 1}});
    let _ = create(&source.admin, widget_res().gvr, Some("default"), &held).await;
    let unrelated = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "unrelated", "namespace": "default"}, "data": {"k": "v"}});
    let _ = create(&source.admin, cm_res().gvr, Some("default"), &unrelated).await;

    let (ctx, _root) = test_ctx(source, target);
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
}

// R29 P1-1 ------------------------------------------------------------------

/// The continuous bootstrap defers a terminating source CRD (target CRD
/// active) — and keeps it OUT of its converged set: Phase 3 issues ZERO child
/// `LIST`s for it, so a child `LIST` answering `500` (conversion webhook down
/// during operator removal) cannot abort bootstrap; the unrelated ConfigMap
/// collection syncs. The child's first `LIST` happens only after the first
/// CRD watch opened, in the post-watch phase, which re-adds the CRD to the
/// topology (its watcher survives) and to `crd_names` (R28 P2).
#[tokio::test]
async fn r29_p1_01_bootstrap_never_lists_deferred_terminating_child_before_first_crd_watch() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    Box::pin(terminating_source_crd_fixture(&source, &target)).await;
    let (proxy, fail) = failing_child_list_proxy(&source).await;
    let (mut ctx, _root) =
        ctx_with_filter(&proxy.url, &target.url, DiscoveryFilter::default()).await;
    ctx.continuous = true;

    let mut boot = Box::pin(run_phased_bootstrap(&ctx, true))
        .await
        .expect("bootstrap succeeds: the deferred child collection is never listed");
    assert!(
        !proxy.requests().iter().any(is_widget_list),
        "child LIST before the first CRD watch: {:?}",
        proxy.requests()
    );
    assert!(
        ctx.crd_deferral.has_work(),
        "the terminating CRD is deferred"
    );
    assert!(!boot.crd_names.contains(CRD_NAME));
    assert!(
        !boot.gvr_phases.iter().any(|(r, _)| r.gvr.group == W),
        "Phase 3 synced the deferred child collection"
    );
    assert!(
        boot.pending
            .watchers
            .contains_key(&group_resource(&widget_res())),
        "the deferred child collection stays pending"
    );
    assert!(
        boot.gvr_phases.iter().any(|(r, _)| r.gvr == cm_res().gvr),
        "the unrelated collection synced"
    );
    assert!(
        get(&target.admin, cm_res().gvr, Some("default"), "unrelated")
            .await
            .is_some()
    );

    // The first CRD watch opens (the `start_inner` handoff).
    let (crd_res_, rv) = boot.crd_phase.clone().expect("CRD phase");
    let _stream = ctx
        .source
        .watch(&crd_res_.gvr, &rv, None)
        .await
        .expect("first CRD watch");
    let watch_at = proxy
        .requests()
        .iter()
        .position(is_crd_watch)
        .expect("CRD watch logged");
    assert!(!proxy.requests().iter().any(is_widget_list));

    // The conversion webhook is back; the post-watch phase runs the work.
    fail.store(false, Ordering::SeqCst);
    let mut established = true;
    let crds = take_bootstrap_deferral(&ctx, true, &mut established, &mut boot.crds)
        .expect("deferred topology handed off");
    assert!(!established);
    let mut state = control(boot.crd_phase.clone(), boot.pending.clone());
    state.crd_phase_established = established;
    state.crd_names = boot.crd_names.clone();
    let step = post_watch(&ctx, &mut state, &crds).await;
    assert!(matches!(step, TopologyStep::Done));
    assert!(state.crd_phase_established);
    let reqs = proxy.requests();
    let first_list = reqs
        .iter()
        .position(is_widget_list)
        .expect("the deferred child sync ran");
    assert!(
        first_list > watch_at,
        "first child LIST (#{first_list}) precedes the CRD watch (#{watch_at})"
    );
    assert!(
        state.crd_names.contains(CRD_NAME),
        "R28 P2: counted at once"
    );
    assert_eq!(
        ctx.metrics.crds_mirrored.get(),
        i64::try_from(state.crd_names.len()).expect("count")
    );
    assert!(
        ctx.watchers.resources().iter().any(|r| r.gvr.group == W),
        "the terminated CRD's child watcher survives the post-watch topology"
    );
    assert!(
        !state
            .pending
            .watchers
            .contains_key(&group_resource(&widget_res()))
    );
    eventually("target CRD terminating after the watch opened", || async {
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_some_and(|c| is_deleting(&c))
    })
    .await;
}

/// End to end: `MirrorEngine::start` with the terminating source CRD's child
/// `LIST` answering `500` still starts, opens the CRD watch and mirrors the
/// unrelated ConfigMap collection continuously; the child is first listed
/// only after the CRD watch opened, and the target CRD is terminated once
/// the child `LIST` recovers.
#[tokio::test]
async fn r29_p1_01_continuous_start_survives_deferred_child_list_500() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    for cluster in [&source, &target] {
        let _ = create(
            &cluster.admin,
            GroupVersionResource::core_v1("namespaces"),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system"}}),
        )
        .await;
    }
    Box::pin(terminating_source_crd_fixture(&source, &target)).await;
    let (proxy, fail) = failing_child_list_proxy(&source).await;

    let src = ReadOnlySource::from_config(RemoteClientConfig::new(&proxy.url).expect("cfg"))
        .expect("ro source");
    let tgt = TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("cfg"))
        .expect("target");
    let cfg = MirrorConfig {
        target_isolation: TargetIsolation::ExclusivePassive,
        reconcile_interval: None,
        backoff: BackoffConfig {
            initial: Duration::from_millis(25),
            max: Duration::from_millis(300),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    };
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("continuous start succeeds although the child LIST answers 500");
    assert!(
        proxy.requests().iter().any(is_crd_watch),
        "the first CRD watch opened"
    );
    assert!(
        handle
            .watched_resources()
            .iter()
            .any(|r| r.gvr == cm_res().gvr),
        "the unrelated collection is mirrored continuously"
    );
    let late = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "late", "namespace": "default"}, "data": {"k": "v"}});
    let _ = create(&source.admin, cm_res().gvr, Some("default"), &late).await;
    eventually("late ConfigMap mirrored", || async {
        get(&target.admin, cm_res().gvr, Some("default"), "late")
            .await
            .is_some()
    })
    .await;
    assert!(
        !get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_some_and(|c| is_deleting(&c)),
        "the target CRD is never terminated while its child LIST fails"
    );

    fail.store(false, Ordering::SeqCst);
    eventually(
        "target CRD terminating once the child LIST recovers",
        || async {
            get(&target.admin, crd_gvr(), None, CRD_NAME)
                .await
                .is_some_and(|c| is_deleting(&c))
        },
    )
    .await;
    let reqs = proxy.requests();
    let watch_at = reqs.iter().position(is_crd_watch).expect("CRD watch");
    let first_list = reqs.iter().position(is_widget_list).expect("child listed");
    assert!(
        first_list > watch_at,
        "first child LIST (#{first_list}) precedes the first CRD watch (#{watch_at})"
    );
    handle.shutdown().await;
}
