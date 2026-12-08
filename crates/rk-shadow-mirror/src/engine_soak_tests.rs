//! White-box regression tests for the homelab shadow-soak bootstrap abort:
//! a target object that keeps changing under every provenance-pinned write
//! (a Node whose target copy a live heartbeat / node-lifecycle writer keeps
//! mutating) is DEFERRED as a [`MirrorErrorKind::Contended`] hold — the
//! continuous bootstrap completes, `--once` reports `Incomplete` — and the
//! provenance rule still refuses a foreign target object. Real in-process
//! `rk-apiserver` clusters, the target fronted by the fault-injecting
//! [`crate::test_stub::spawn_proxy`].
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rk_client_api::{
    ContentFormat, EncodedBody, GroupVersionResource, ObjectRef, RequestContext, RkClient as _,
    Subresource, UpdateOptions,
};
use rk_client_remote::RemoteClientConfig;
use rk_informer::BackoffConfig;
use serde_json::{Value, json};

use super::r6_tests::{Cluster, create, get};
use super::r9_tests::{cm_res, create_default_ns};
use super::r28_tests::ctx_with_filter;
use super::{
    MAX_OBJECT_PROVENANCE_ATTEMPTS, MirrorConfig, MirrorEngine, Mirrored, TargetIsolation,
    mirror_object, provenance_backoff, reconcile_gvr_full, run_phased_bootstrap,
};
use crate::discovery::{DiscoveredResource, DiscoveryFilter};
use crate::error::{MirrorError, MirrorErrorKind};
use crate::normalize::{SOURCE_UID_ANNOTATION, object_uid};
use crate::source::ReadOnlySource;
use crate::target::TargetClient;
use crate::test_stub::{StubReply, StubRequest, StubServer, spawn_proxy};

/// The Node whose target copy keeps changing.
const NODE: &str = "churny";

fn nodes_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("nodes")
}

fn node_res() -> DiscoveredResource {
    DiscoveredResource {
        gvr: nodes_gvr(),
        kind: "Node".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: false,
    }
}

/// A kubelet heartbeat on SOURCE: `status` of [`NODE`] with heartbeat `beat`.
async fn heartbeat(cluster: &Cluster, beat: u32) {
    let mut node = get(&cluster.admin, nodes_gvr(), None, NODE)
        .await
        .expect("source Node");
    let status = json!({"conditions": [{"type": "Ready", "status": "True",
        "reason": "KubeletReady", "message": "kubelet is posting ready status",
        "lastHeartbeatTime": format!("2026-12-07T10:00:{beat:02}Z"),
        "lastTransitionTime": "2026-12-07T09:00:00Z"}]});
    let _prev = node
        .as_object_mut()
        .expect("Node object")
        .insert("status".to_owned(), status);
    let body = EncodedBody::new(
        ContentFormat::Json,
        serde_json::to_vec(&node).expect("encode Node"),
    );
    let _updated = cluster
        .admin
        .update_subresource(
            &RequestContext::default(),
            &ObjectRef::cluster(nodes_gvr(), NODE),
            &Subresource::Status,
            body,
            &UpdateOptions::default(),
        )
        .await
        .expect("source heartbeat");
}

/// The `Ready` heartbeat time of `node`.
fn heartbeat_of(node: &Value) -> Option<&str> {
    node.pointer("/status/conditions/0/lastHeartbeatTime")
        .and_then(Value::as_str)
}

fn is_node_status_put(r: &StubRequest) -> bool {
    r.method == "PUT" && r.path() == "/api/v1/nodes/churny/status"
}

/// Any request that would delete [`NODE`] on target.
fn is_node_delete(r: &StubRequest) -> bool {
    r.method == "DELETE" && r.path() == "/api/v1/nodes/churny"
}

/// What a live target-side writer leaves behind: every target `PUT
/// /status` of [`NODE`] answers `200` with a main body a concurrent
/// node-lifecycle writer already changed (an `unreachable` taint), so every
/// provenance-pinned attempt observes the target changed under it.
fn churned_node_reply() -> StubReply {
    StubReply::Json(
        200,
        json!({"apiVersion": "v1", "kind": "Node",
            "metadata": {"name": NODE, "uid": "churned", "resourceVersion": "999"},
            "spec": {"taints": [{"key": "node.kubernetes.io/unreachable",
                "effect": "NoSchedule"}]},
            "status": {}})
        .to_string(),
    )
}

/// A proxy in front of `target` that churns [`NODE`] while the returned
/// flag is set, counting the churned `PUT /status`.
async fn churning_target(target: &Cluster) -> (StubServer, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let churn = Arc::new(AtomicBool::new(false));
    let churned = Arc::new(AtomicUsize::new(0));
    let (flag, count) = (Arc::clone(&churn), Arc::clone(&churned));
    let proxy = spawn_proxy(&target.url, move |r| {
        if flag.load(Ordering::SeqCst) && is_node_status_put(r) {
            let _prev = count.fetch_add(1, Ordering::SeqCst);
            return Some(churned_node_reply());
        }
        None
    })
    .await;
    (proxy, churn, churned)
}

/// Source: Node [`NODE`] (heartbeat 1) and ConfigMap `default/calm`; target:
/// the `default` Namespace. Both carry `kube-system` (cluster identity).
async fn fixture(source: &Cluster, target: &Cluster) {
    for cluster in [source, target] {
        create_default_ns(cluster).await;
        let _ = create(
            &cluster.admin,
            GroupVersionResource::core_v1("namespaces"),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system"}}),
        )
        .await;
    }
    let _ = create(
        &source.admin,
        nodes_gvr(),
        None,
        &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": NODE},
            "spec": {"podCIDR": "10.42.0.0/24"}}),
    )
    .await;
    heartbeat(source, 1).await;
    let calm = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "calm", "namespace": "default"}, "data": {"k": "v"}});
    let _ = create(&source.admin, cm_res().gvr, Some("default"), &calm).await;
}

#[test]
fn contended_is_a_per_object_hold_and_target_changed_is_not() {
    let err = MirrorError::contended("target object kept changing");
    assert_eq!(err.kind(), MirrorErrorKind::Contended);
    assert!(
        err.holds_object(),
        "a contended object is held, never fatal"
    );
    assert!(err.to_string().starts_with("contended: "), "{err}");
    // A single `TargetChanged` restarts the provenance rule; it is never
    // booked as a hold by itself.
    assert!(!MirrorError::target_changed("x").holds_object());
    assert!(!MirrorError::codec("x").holds_object());
}

#[test]
fn provenance_backoff_is_bounded_and_jittered() {
    let mut total = Duration::ZERO;
    for attempt in 0..8_usize {
        let shift = u32::try_from(attempt.min(4)).expect("shift");
        let base = super::OBJECT_PROVENANCE_BACKOFF.saturating_mul(1_u32 << shift);
        let pause = provenance_backoff(attempt);
        assert!(
            (base..=base.saturating_mul(2)).contains(&pause),
            "attempt {attempt}: {pause:?} outside [{base:?}, 2x]"
        );
        if attempt + 1 < MAX_OBJECT_PROVENANCE_ATTEMPTS {
            total = total.saturating_add(pause);
        }
    }
    assert!(
        total <= Duration::from_millis(300),
        "one object's restarts stay sub-second: {total:?}"
    );
}

/// The live failure: the CONTINUOUS bootstrap meets a target Node that
/// changes under every pinned `/status` write. Before the fix the 4th
/// restart was a fatal `codec` error that aborted the whole bootstrap (and
/// burned the unit's start limit). Now the Node is held (`/readyz` `503`,
/// metric), every other collection syncs, the target incarnation is never
/// replaced or deleted, and once the target holds still the next relist of
/// the collection converges the Node and releases the hold.
#[tokio::test]
async fn churning_target_node_is_deferred_not_fatal_in_continuous_bootstrap() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    Box::pin(fixture(&source, &target)).await;
    let (proxy, churn, churned) = churning_target(&target).await;

    // A clean first mirror of the Node (the target copy carries provenance).
    let (seed, _seed_root) =
        ctx_with_filter(&source.url, &proxy.url, DiscoveryFilter::default()).await;
    let _rv = Box::pin(reconcile_gvr_full(&seed, &node_res()))
        .await
        .expect("clean first mirror");
    let mirrored = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node");
    let target_uid = object_uid(&mirrored).to_owned();
    assert_eq!(heartbeat_of(&mirrored), Some("2026-12-07T10:00:01Z"));

    // The source heartbeats; every target `/status` write now races a live
    // target-side writer.
    heartbeat(&source, 2).await;
    let before_churn = proxy.requests().len();
    churn.store(true, Ordering::SeqCst);
    let (mut ctx, _root) =
        ctx_with_filter(&source.url, &proxy.url, DiscoveryFilter::default()).await;
    ctx.continuous = true;
    let _boot = Box::pin(run_phased_bootstrap(&ctx, true))
        .await
        .expect("bootstrap completes although one target Node never holds still");

    // Attempt 0 starts unlooked-up (`POST` -> 409 AlreadyExists -> TargetChanged);
    // attempts 1..MAX_OBJECT_PROVENANCE_ATTEMPTS each hit `PUT /status` and meet the churn.
    assert!(
        churned.load(Ordering::SeqCst) >= MAX_OBJECT_PROVENANCE_ATTEMPTS - 1,
        "every lookup attempt met the churn (got {}, held={:?})",
        churned.load(Ordering::SeqCst),
        ctx.held.describe()
    );
    let held = ctx.held.describe().expect("the churning Node is held");
    assert!(held.contains(NODE), "{held}");
    assert!(held.contains("contended"), "{held}");
    assert!(held.contains("kept changing"), "{held}");
    assert_eq!(ctx.metrics.held_objects.get(), 1, "{held}");
    assert!(ctx.metrics.contended_deferrals_total.get() >= 1);
    assert!(!ctx.metrics.is_ready(), "/readyz stays 503 while held");
    assert!(
        get(&target.admin, cm_res().gvr, Some("default"), "calm")
            .await
            .is_some(),
        "the other collections still sync"
    );
    let after = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node kept");
    assert_eq!(object_uid(&after), target_uid, "never replaced");
    assert!(
        !proxy
            .requests()
            .get(before_churn..)
            .unwrap_or_default()
            .iter()
            .any(is_node_delete),
        "a contended object is never deleted: {:?}",
        proxy.requests().get(before_churn..).unwrap_or_default()
    );

    // The target holds still again: the held-object relist converges it.
    churn.store(false, Ordering::SeqCst);
    let _rv = Box::pin(reconcile_gvr_full(&ctx, &node_res()))
        .await
        .expect("relist of the held collection");
    assert!(ctx.held.describe().is_none(), "the hold is released");
    assert_eq!(ctx.metrics.held_objects.get(), 0);
    let converged = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node");
    assert_eq!(object_uid(&converged), target_uid);
    assert_eq!(heartbeat_of(&converged), Some("2026-12-07T10:00:02Z"));
}

/// `--once` with the same churning target Node: no abort mid-pass, every
/// other object is written, and the run ends with a clear `Incomplete`
/// naming the held Node (non-zero exit) — never success over a divergent
/// target. A later run against a quiet target converges and succeeds.
#[tokio::test]
async fn churning_target_node_makes_once_incomplete_not_codec() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    Box::pin(fixture(&source, &target)).await;
    let (proxy, churn, churned) = churning_target(&target).await;
    let engine = || {
        let src = ReadOnlySource::from_config(RemoteClientConfig::new(&source.url).expect("cfg"))
            .expect("ro source");
        let tgt = TargetClient::from_config(RemoteClientConfig::new(&proxy.url).expect("cfg"))
            .expect("target");
        let cfg = MirrorConfig {
            target_isolation: TargetIsolation::ExclusivePassive,
            reconcile_interval: None,
            agent_probe_window: Duration::from_millis(200),
            backoff: BackoffConfig {
                initial: Duration::from_millis(25),
                max: Duration::from_millis(300),
                ..BackoffConfig::default()
            },
            ..MirrorConfig::default()
        };
        MirrorEngine::new(src, tgt, cfg)
    };

    let _summary = engine().sync_once().await.expect("clean first --once");
    let mirrored = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node");
    let target_uid = object_uid(&mirrored).to_owned();
    heartbeat(&source, 2).await;
    let late = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "late", "namespace": "default"}, "data": {"k": "v"}});
    let _ = create(&source.admin, cm_res().gvr, Some("default"), &late).await;

    let before_churn = proxy.requests().len();
    churn.store(true, Ordering::SeqCst);
    let err = engine()
        .sync_once()
        .await
        .expect_err("a held Node is never --once success");
    assert_eq!(err.kind(), MirrorErrorKind::Incomplete, "{err}");
    let msg = err.to_string();
    assert!(msg.contains(NODE), "{msg}");
    assert!(msg.contains("kept changing"), "{msg}");
    assert!(churned.load(Ordering::SeqCst) >= MAX_OBJECT_PROVENANCE_ATTEMPTS - 1);
    assert!(
        get(&target.admin, cm_res().gvr, Some("default"), "late")
            .await
            .is_some(),
        "the pass carried on past the held Node"
    );
    let after = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node kept");
    assert_eq!(object_uid(&after), target_uid, "never replaced");
    assert!(
        !proxy
            .requests()
            .get(before_churn..)
            .unwrap_or_default()
            .iter()
            .any(is_node_delete)
    );

    churn.store(false, Ordering::SeqCst);
    let _summary = engine()
        .sync_once()
        .await
        .expect("a quiet target converges");
    let converged = get(&target.admin, nodes_gvr(), None, NODE)
        .await
        .expect("target Node");
    assert_eq!(heartbeat_of(&converged), Some("2026-12-07T10:00:02Z"));
}

/// Deferral never weakens the provenance rule: a target object annotated
/// as the mirror of ANOTHER source incarnation, replayed from an event
/// whose incarnation is gone on source, is left untouched (`Stale`) — no
/// write, no delete — even while target writes are being churned.
#[tokio::test]
async fn foreign_target_object_is_still_refused_under_churn() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    Box::pin(fixture(&source, &target)).await;
    let (proxy, churn, _churned) = churning_target(&target).await;
    churn.store(true, Ordering::SeqCst);
    let foreign = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "foreign", "namespace": "default",
            "annotations": {SOURCE_UID_ANNOTATION: "someone-elses-source-uid"}},
        "data": {"owner": "not-the-mirror"}});
    let _ = create(&target.admin, cm_res().gvr, Some("default"), &foreign).await;

    let (ctx, _root) = ctx_with_filter(&source.url, &proxy.url, DiscoveryFilter::default()).await;
    // A buffered event of a source incarnation that no longer exists.
    let stale = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "foreign", "namespace": "default", "uid": "gone-source-uid",
            "resourceVersion": "7"},
        "data": {"owner": "clobbered"}});
    let replayed = Box::pin(mirror_object(&ctx, &cm_res(), &stale, true))
        .await
        .expect("replay");
    assert!(matches!(replayed, Mirrored::Stale), "{replayed:?}");
    let kept = get(&target.admin, cm_res().gvr, Some("default"), "foreign")
        .await
        .expect("foreign object kept");
    assert_eq!(kept.pointer("/data/owner"), Some(&json!("not-the-mirror")));
    assert_eq!(
        kept.pointer("/metadata/annotations")
            .and_then(|a| a.get(SOURCE_UID_ANNOTATION)),
        Some(&json!("someone-elses-source-uid"))
    );
    assert!(
        !proxy
            .requests()
            .iter()
            .any(|r| r.method != "GET" && r.path().ends_with("/configmaps/foreign")),
        "nothing was written to the foreign object: {:?}",
        proxy.requests()
    );
    assert!(ctx.held.describe().is_none(), "a stale event holds nothing");
}
