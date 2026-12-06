//! Lightweight in-process single-node controllers, every write running over
//! authenticated `Loopback` with its own least-privilege component identity
//! (never `system:masters`):
//!
//! * **RBAC Snapshot Syncer**: watches the four `rbac.authorization.k8s.io`
//!   prefixes directly on the local in-process [`RaftStore`] (just like
//!   `kube-apiserver`'s own RBAC authorizer reads its local storage directly so
//!   policy refresh can never self-deadlock on stale grants), atomically
//!   recompiling [`rk_authz::SnapshotStore`] from an empty cache at ONE
//!   consistent revision, retrying failed refreshes with bounded exponential
//!   backoff (`50ms..2s`) via a `dirty` flag, and degrading `/readyz` while
//!   refresh fails.
//! * **Node Lifecycle / Taint Reconciler** (`system:controller:node-controller`):
//!   bidirectionally reconciles `node.kubernetes.io/not-ready:NoSchedule`
//!   (removing ONLY on `local_node_name` when `Ready=True`, applying on
//!   `local_node_name` when not Ready and ALWAYS applying on abandoned former
//!   Nodes whose name `!= local_node_name`, which are also cordoned with
//!   `spec.unschedulable = true`) and assigns `spec.podCIDR` from `--pod-cidr`.
//!   While the in-process `rk-controller-manager` NodeLifecycle controller
//!   runs, it is the single owner of the condition taints (upstream
//!   `doNoScheduleTaintingPass` / `doNoExecuteTaintingPass`) and this
//!   reconciler leaves them alone ([`TaintOwner::NodeLifecycle`]).
//! * **Default ServiceAccount Controller** (`system:controller:serviceaccount-controller`):
//!   watches BOTH `Namespaces` and `ServiceAccounts` (recreating `default` if
//!   deleted in an active namespace) and retries failed creates with bounded
//!   exponential backoff.
//! * **ClusterRole Aggregation Controller**
//!   (`system:rk-clusterrole-aggregation-controller`): upstream
//!   `pkg/controller/clusterroleaggregation` — writes every aggregated
//!   `ClusterRole`'s `.rules` (server-side apply, field manager
//!   `clusterrole-aggregation-controller`, `force`) whenever any
//!   `ClusterRole` changes.

use core::future::Future;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{Node, Taint};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, PolicyRule};
use rk_authz::aggregation::{AGGREGATION_FIELD_MANAGER, AggregationSync, sync_cluster_role};
use rk_authz::{RbacObjectCache, SnapshotStore};
use rk_client_api::{
    ClientError, CreateOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions,
    RequestContext, RkClient, UpdateOptions,
};
use rk_informer::{
    InformerConfig, InformerEvent, OverflowPolicy, SharedInformerFactory, ShutdownSignal,
    SubscriptionConfig,
};
use rk_kubelet::api::{LeaseObj, NodeObj, Typed};
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore, Revision, StoreError, WatchCursor};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::authz::{
    PREFIX_CLUSTERROLEBINDINGS, PREFIX_CLUSTERROLES, PREFIX_ROLEBINDINGS, PREFIX_ROLES,
    load_rbac_snapshot_from_store,
};
pub use crate::authz::{
    clusterrole_aggregation_identity, node_controller_identity, rbac_syncer_identity,
    serviceaccount_controller_identity,
};
use crate::bootstrap::{ClusterRoleObj, NamespaceObj, ServiceAccountObj, default_service_account};
use crate::config::Ipv4Cidr;
use crate::error::ServerError;

const TAINT_NOT_READY: &str = "node.kubernetes.io/not-ready";
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const TAINT_UNSCHEDULABLE: &str = "node.kubernetes.io/unschedulable";
const EFFECT_NO_SCHEDULE: &str = "NoSchedule";
/// Standard kubelet-managed node conditions marked `Unknown` when a node stops
/// heartbeating (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:995`).
/// `NetworkUnavailable` and custom conditions are never overwritten.
const MONITORED_NODE_CONDITIONS: [&str; 4] =
    ["Ready", "MemoryPressure", "DiskPressure", "PIDPressure"];
/// Marks a `spec.unschedulable` cordon applied by the node controller to an
/// abandoned former Node (lifted automatically if that Node becomes active again).
pub const ANNOTATION_ABANDONED_CORDON: &str = "rustkube.io/abandoned-node-cordon";

const RBAC_RETRY_INITIAL: Duration = Duration::from_millis(50);
const RBAC_RETRY_MAX: Duration = Duration::from_secs(2);
const RBAC_COMPACT_FAST_RETRIES: usize = 3;

const SA_RETRY_INITIAL: Duration = Duration::from_millis(50);
const SA_RETRY_MAX: Duration = Duration::from_secs(2);

/// Authoritative single-revision RBAC snapshot reader used by the live RBAC
/// policy syncer (implemented for in-process [`RaftStore`], and injectable in
/// tests for deterministic transient refresh failure verification).
pub trait RbacSnapshotSource: Send + Sync + 'static {
    /// Loads all four RBAC collections at one consistent MVCC revision.
    fn load_snapshot(
        &self,
    ) -> impl Future<Output = Result<(RbacObjectCache, Revision), ServerError>> + Send;
}

impl RbacSnapshotSource for RaftStore {
    fn load_snapshot(
        &self,
    ) -> impl Future<Output = Result<(RbacObjectCache, Revision), ServerError>> + Send {
        load_rbac_snapshot_from_store(self)
    }
}

/// Publishes compiled RBAC snapshots into the shared [`SnapshotStore`] in
/// NON-DECREASING store-revision order.
///
/// Both the live RBAC syncer and the degraded-boot post-bootstrap refresh
/// publish through it, so a slower syncer pass that loaded an OLDER revision
/// (e.g. one still containing a renamed node's stale
/// `ClusterRoleBinding/system:node` subject) can never overwrite a newer
/// post-bootstrap snapshot.
#[derive(Debug)]
pub struct RbacSnapshotPublisher {
    snapshot_store: Arc<SnapshotStore>,
    published: Mutex<Option<Revision>>,
}

impl RbacSnapshotPublisher {
    /// Wraps `snapshot_store` (nothing published through the publisher yet).
    #[must_use]
    pub const fn new(snapshot_store: Arc<SnapshotStore>) -> Self {
        Self {
            snapshot_store,
            published: Mutex::new(None),
        }
    }

    /// The wrapped snapshot store.
    #[must_use]
    pub const fn snapshot_store(&self) -> &Arc<SnapshotStore> {
        &self.snapshot_store
    }

    /// Store revision of the newest snapshot published through `self`.
    #[must_use]
    pub fn published_revision(&self) -> Option<Revision> {
        *self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Compiles and publishes `cache` (loaded at store revision `rev`) unless
    /// a snapshot of a NEWER revision was already published. Returns `true`
    /// if published, `false` if discarded as stale (the live snapshot then
    /// already reflects every write up to a revision `> rev`).
    pub fn publish(&self, cache: &RbacObjectCache, rev: Revision) -> bool {
        let compiled = cache.compile();
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if published.is_some_and(|p| rev < p) {
            return false;
        }
        self.snapshot_store.store(compiled);
        *published = Some(rev);
        true
    }
}

type RbacWatchQuad = (
    <RaftStore as KvStore>::Watch,
    <RaftStore as KvStore>::Watch,
    <RaftStore as KvStore>::Watch,
    <RaftStore as KvStore>::Watch,
);

fn subscribe_rbac_watches(
    store: &RaftStore,
    from_rev: Revision,
) -> Result<RbacWatchQuad, StoreError> {
    Ok((
        store.subscribe(PREFIX_CLUSTERROLES, from_rev)?,
        store.subscribe(PREFIX_CLUSTERROLEBINDINGS, from_rev)?,
        store.subscribe(PREFIX_ROLES, from_rev)?,
        store.subscribe(PREFIX_ROLEBINDINGS, from_rev)?,
    ))
}

/// Runs the live storage-backed RBAC snapshot syncer until `shutdown`.
///
/// Reads authoritative single-revision snapshots directly from `store` (so
/// deleting or modifying `system:rk-rbac-syncer` grants in storage can never
/// wedge policy refresh), retries any failed refresh with bounded exponential
/// backoff (`50ms..2s`) without requiring another RBAC write, and sets
/// `healthy` to `false` (degrading `/readyz` to `503`) whenever refresh fails.
pub async fn run_rbac_syncer(
    store: RaftStore,
    snapshot_store: Arc<SnapshotStore>,
    healthy: Arc<AtomicBool>,
    ready_tx: Option<oneshot::Sender<bool>>,
    shutdown: ShutdownSignal,
) {
    let source = store.clone();
    Box::pin(run_rbac_syncer_with_source(
        store,
        source,
        Arc::new(RbacSnapshotPublisher::new(snapshot_store)),
        healthy,
        ready_tx,
        shutdown,
    ))
    .await;
}

/// Same as [`run_rbac_syncer`] with an explicit [`RbacSnapshotSource`]
/// (allowing tests to inject transient refresh failures deterministically),
/// publishing through a shared revision-monotonic [`RbacSnapshotPublisher`].
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub async fn run_rbac_syncer_with_source<S>(
    store: RaftStore,
    source: S,
    publisher: Arc<RbacSnapshotPublisher>,
    healthy: Arc<AtomicBool>,
    ready_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    S: RbacSnapshotSource,
{
    let mut ready_tx = ready_tx;

    // Initial authoritative snapshot + storage watch subscription at the same revision.
    // Transient failures keep `healthy = false` (`/readyz` 503) and retry with
    // cancellable bounded exponential backoff (`50ms..2s`) instead of aborting startup.
    let mut init_backoff = RBAC_RETRY_INITIAL;
    let mut compact_fast_retries = 0usize;
    let (mut cr_w, mut crb_w, mut r_w, mut rb_w) = loop {
        let loaded = tokio::select! {
            () = shutdown.cancelled() => {
                healthy.store(false, Ordering::Release);
                if let Some(tx) = ready_tx.take() {
                    let _sent = tx.send(false);
                }
                return;
            }
            res = source.load_snapshot() => res,
        };
        match loaded {
            Ok((cache, rev)) => match subscribe_rbac_watches(&store, rev) {
                Ok(quad) => {
                    publisher.publish(&cache, rev);
                    break quad;
                }
                Err(StoreError::Compacted { .. })
                    if compact_fast_retries < RBAC_COMPACT_FAST_RETRIES =>
                {
                    compact_fast_retries += 1;
                    healthy.store(false, Ordering::Release);
                    continue;
                }
                Err(_) => {
                    healthy.store(false, Ordering::Release);
                }
            },
            Err(_) => {
                healthy.store(false, Ordering::Release);
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => {
                if let Some(tx) = ready_tx.take() {
                    let _sent = tx.send(false);
                }
                return;
            }
            () = tokio::time::sleep(init_backoff) => {}
        }
        init_backoff = (init_backoff * 2).min(RBAC_RETRY_MAX);
    };

    healthy.store(true, Ordering::Release);
    if let Some(tx) = ready_tx.take() {
        let _sent = tx.send(true);
    }

    let mut dirty = false;
    let mut needs_resubscribe = false;
    let mut backoff = RBAC_RETRY_INITIAL;
    let mut next_retry: Option<Instant> = None;

    loop {
        if !dirty {
            let ev = tokio::select! {
                () = shutdown.cancelled() => break,
                r = cr_w.next_event() => r,
                r = crb_w.next_event() => r,
                r = r_w.next_event() => r,
                r = rb_w.next_event() => r,
            };
            dirty = true;
            if ev.is_err() {
                needs_resubscribe = true;
            }
        } else if let Some(deadline) = next_retry {
            // Keep `dirty = true` across backoff waits so a transient failure on
            // the final revocation still converges without another RBAC write.
            let mut retry_due = false;
            while !retry_due {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep_until(deadline) => {
                        retry_due = true;
                    }
                    r = cr_w.next_event(), if !needs_resubscribe => {
                        if r.is_err() {
                            needs_resubscribe = true;
                        }
                    }
                    r = crb_w.next_event(), if !needs_resubscribe => {
                        if r.is_err() {
                            needs_resubscribe = true;
                        }
                    }
                    r = r_w.next_event(), if !needs_resubscribe => {
                        if r.is_err() {
                            needs_resubscribe = true;
                        }
                    }
                    r = rb_w.next_event(), if !needs_resubscribe => {
                        if r.is_err() {
                            needs_resubscribe = true;
                        }
                    }
                }
            }
        }

        // Coalesce burst events already queued before taking one atomic snapshot.
        // Any mutation committed *after* this drain stays queued for the next pass.
        if !needs_resubscribe {
            for w in [&mut cr_w, &mut crb_w, &mut r_w, &mut rb_w] {
                loop {
                    match w.try_next() {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(_) => {
                            needs_resubscribe = true;
                            break;
                        }
                    }
                }
            }
        }

        let refreshed = tokio::select! {
            () = shutdown.cancelled() => break,
            res = source.load_snapshot() => res,
        };
        match refreshed {
            Ok((cache, rev)) => {
                publisher.publish(&cache, rev);
                if needs_resubscribe {
                    match subscribe_rbac_watches(&store, rev) {
                        Ok((w1, w2, w3, w4)) => {
                            cr_w = w1;
                            crb_w = w2;
                            r_w = w3;
                            rb_w = w4;
                            needs_resubscribe = false;
                        }
                        Err(_) => {
                            healthy.store(false, Ordering::Release);
                            next_retry = Some(Instant::now() + backoff);
                            backoff = (backoff * 2).min(RBAC_RETRY_MAX);
                            continue;
                        }
                    }
                }
                dirty = false;
                next_retry = None;
                backoff = RBAC_RETRY_INITIAL;
                healthy.store(true, Ordering::Release);
            }
            Err(_) => {
                // Do NOT clear `dirty`; degrade `/readyz` and retry with bounded exponential backoff.
                healthy.store(false, Ordering::Release);
                next_retry = Some(Instant::now() + backoff);
                backoff = (backoff * 2).min(RBAC_RETRY_MAX);
            }
        }
    }
}

/// Returns `true` when `node` reports condition `Ready=True`.
#[must_use]
pub fn node_is_ready(node: &Node) -> bool {
    node.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

/// Returns `true` when `node` carries the `node.kubernetes.io/not-ready:NoSchedule` taint.
#[must_use]
pub fn node_has_not_ready_taint(node: &Node) -> bool {
    node.spec
        .taints
        .iter()
        .any(|t| t.key == TAINT_NOT_READY && t.effect == EFFECT_NO_SCHEDULE)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// `Some(true)` when the joined worker `node` posted EITHER a fresh `Ready`
/// status heartbeat OR a fresh `kube-node-lease` Lease renewal within `grace`
/// (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:931-960`); a
/// Node younger than `grace` without a Lease yet is still fresh. `None` on a
/// transient Lease read error.
async fn node_health_fresh<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &Node,
    grace: Duration,
) -> Option<bool> {
    let grace = i64::try_from(grace.as_secs()).unwrap_or(i64::MAX);
    let now = unix_now();
    // Upstream `node_lifecycle_controller.go:931`: a fresh Ready status
    // heartbeat keeps the node healthy even if its Lease is not renewed.
    if let Some(ready) = node.status.conditions.iter().find(|c| c.type_ == "Ready") {
        let hb = ready.last_heartbeat_time.unix_seconds();
        if hb > 0 && now.saturating_sub(hb) < grace {
            return Some(true);
        }
    }
    let last = match client
        .get_typed::<LeaseObj>(
            ctx,
            NamespaceScope::Namespaced(rk_authz::NODE_LEASE_NAMESPACE.to_owned()),
            &node.metadata.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(lease) => lease
            .0
            .spec
            .renew_time
            .as_ref()
            .map_or(0, rk_api_meta::MicroTime::unix_seconds),
        Err(e) if e.is_not_found() => node.metadata.creation_timestamp.unix_seconds(),
        Err(_) => return None,
    };
    Some(now.saturating_sub(last) < grace)
}

/// Joined-worker lease monitoring: `Some(grace)` in agent-join mode.
type LeaseGrace = Option<Duration>;

/// Who owns node health (`Unknown` conditions) and the
/// `node.kubernetes.io/not-ready` / `unreachable` / `unschedulable` NoSchedule
/// taints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaintOwner {
    /// This reconciler (no NodeLifecycle controller runs, e.g.
    /// `--no-controllers`): it handles agent-join health monitoring and
    /// applies / removes condition taints (and removes stale `unschedulable`
    /// taints on uncordon) itself.
    Server,
    /// `rk-controller-manager`'s NodeLifecycle controller (upstream
    /// `pkg/controller/nodelifecycle/node_lifecycle_controller.go`), which is
    /// the sole owner of node health (`Unknown` conditions) and condition /
    /// `unschedulable` taints. Running a separate Lease check or writing those
    /// taints here would fight it (e.g. falsely marking a status-heartbeating
    /// worker `Unknown`). Only cordoning abandoned nodes and `spec.podCIDR`
    /// stay here.
    NodeLifecycle,
}

async fn reconcile_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    local_node_name: &str,
    pod_cidr: Ipv4Cidr,
    lease_grace: LeaseGrace,
    taints: TaintOwner,
) -> bool {
    // When `NodeLifecycle` is running, it alone decides node health (status
    // heartbeat OR Lease renewal) and owns the four standard conditions +
    // taints (`node_lifecycle_controller.go:931,995`). Only when controllers
    // are disabled (`TaintOwner::Server`) does this reconciler perform the
    // joined-worker health check.
    let reachable = match (taints, lease_grace) {
        (TaintOwner::Server, Some(grace)) if node_name != local_node_name => {
            let Ok(node) = client
                .get_typed::<NodeObj>(
                    ctx,
                    NamespaceScope::Cluster,
                    node_name,
                    &GetOptions::default(),
                )
                .await
            else {
                return false;
            };
            match node_health_fresh(client, ctx, &node.0, grace).await {
                Some(fresh) => fresh,
                None => return false,
            }
        }
        _ => true,
    };
    let spec_ok = Box::pin(reconcile_node_spec(
        client,
        ctx,
        node_name,
        local_node_name,
        pod_cidr,
        lease_grace.is_some(),
        // `None`: NodeLifecycle owns the condition taints.
        (taints == TaintOwner::Server).then_some(reachable),
    ))
    .await;
    if reachable || taints == TaintOwner::NodeLifecycle {
        spec_ok
    } else {
        Box::pin(mark_node_status_unknown(client, ctx, node_name)).await && spec_ok
    }
}

/// Upstream `NodeLifecycleController.tryUpdateNodeHealth`
/// (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:995-1027`):
/// marks ONLY the four standard kubelet conditions (`Ready`, `MemoryPressure`,
/// `DiskPressure`, `PIDPressure`) `Unknown` / `NodeStatusUnknown` when a
/// worker stops heartbeating (used only when `--no-controllers` disables
/// `NodeLifecycle`). `NetworkUnavailable` and custom conditions are never
/// modified.
async fn mark_node_status_unknown<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
) -> bool {
    for _ in 0..5 {
        let Ok(mut node) = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
        else {
            return false;
        };
        let now = rk_api_meta::Time::from_unix_seconds(unix_now());
        let mut changed = false;
        for c in &mut node.0.status.conditions {
            if MONITORED_NODE_CONDITIONS.contains(&c.type_.as_str()) && c.status != "Unknown" {
                c.status = "Unknown".to_owned();
                c.reason = "NodeStatusUnknown".to_owned();
                c.message = "Kubelet stopped posting node status.".to_owned();
                c.last_transition_time = now;
                changed = true;
            }
        }
        if !changed {
            return true;
        }
        match client
            .update_status(ctx, &Typed(node.0), &UpdateOptions::default())
            .await
        {
            Err(e) if e.is_conflict() => {}
            Ok(_) => return true,
            Err(_) => return false,
        }
    }
    false
}

async fn reconcile_node_spec<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    local_node_name: &str,
    pod_cidr: Ipv4Cidr,
    agent_join: bool,
    condition_taints: Option<bool>,
) -> bool {
    let cidr_str = pod_cidr.to_string();
    for _ in 0..5 {
        let Ok(mut node) = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
        else {
            return false;
        };

        let is_local = node_name == local_node_name;
        // Agent-join mode: every Node is a live cluster member (a joined
        // `rustkube agent` reports its own Ready condition and podCIDR).
        let is_member = is_local || agent_join;
        // An unreachable worker (expired Lease) is tainted
        // `unreachable:NoSchedule`: no new Pods are scheduled onto it.
        let mut changed = false;
        // `condition_taints` is `Some(reachable)` while this reconciler owns
        // the condition taints ([`TaintOwner::Server`]); `None` while
        // NodeLifecycle derives them, so none of these three branches runs.
        if condition_taints == Some(false) {
            if !node
                .0
                .spec
                .taints
                .iter()
                .any(|t| t.key == TAINT_UNREACHABLE && t.effect == EFFECT_NO_SCHEDULE)
            {
                node.0.spec.taints.push(Taint {
                    key: TAINT_UNREACHABLE.to_owned(),
                    value: String::new(),
                    effect: EFFECT_NO_SCHEDULE.to_owned(),
                    time_added: None,
                });
                changed = true;
            }
        } else if condition_taints.is_some() && is_member && node_is_ready(&node.0) {
            let before = node.0.spec.taints.len();
            node.0.spec.taints.retain(|t| {
                !((t.key == TAINT_NOT_READY || t.key == TAINT_UNREACHABLE)
                    && t.effect == EFFECT_NO_SCHEDULE)
            });
            if node.0.spec.taints.len() != before {
                changed = true;
            }
        } else if condition_taints.is_some() && !node_has_not_ready_taint(&node.0) {
            // Bidirectional reconciliation: apply `not-ready:NoSchedule` when
            // the local node is not Ready OR when the node is an abandoned
            // former node (`node_name != local_node_name`) so `rk-scheduler`
            // cannot bind pods to an abandoned node after a rename.
            node.0.spec.taints.push(Taint {
                key: TAINT_NOT_READY.to_owned(),
                value: String::new(),
                effect: EFFECT_NO_SCHEDULE.to_owned(),
                time_added: None,
            });
            changed = true;
        }
        if is_local && node.0.spec.pod_cidr.is_empty() {
            node.0.spec.pod_cidr = cidr_str.clone();
            node.0.spec.pod_cidrs = vec![cidr_str.clone()];
            changed = true;
        }
        let annotations = node
            .0
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new);
        if !is_member && !node.0.spec.unschedulable {
            // Cordon abandoned former Nodes so API consumers observe
            // `NotReady,SchedulingDisabled` (the single-node scheduler itself
            // never admits any Node other than `local_node_name` as a binding
            // candidate via `SchedulerOptions::allowed_node`), recording that the
            // cordon is controller-owned so a rename back can lift it.
            node.0.spec.unschedulable = true;
            annotations.insert(ANNOTATION_ABANDONED_CORDON.to_owned(), "true".to_owned());
            changed = true;
        } else if is_member
            && annotations
                .get(ANNOTATION_ABANDONED_CORDON)
                .map(String::as_str)
                == Some("true")
        {
            // Renamed back: lift ONLY our own abandoned-node cordon (an admin
            // cordon carries no annotation and is preserved).
            annotations.remove(ANNOTATION_ABANDONED_CORDON);
            node.0.spec.unschedulable = false;
            changed = true;
        }
        // When controllers are disabled (`--no-controllers`, `TaintOwner::Server`),
        // an `unschedulable:NoSchedule` taint persisted while `NodeLifecycle`
        // previously ran must be cleared once the node is uncordoned.
        if condition_taints.is_some() && !node.0.spec.unschedulable {
            let before = node.0.spec.taints.len();
            node.0
                .spec
                .taints
                .retain(|t| !(t.key == TAINT_UNSCHEDULABLE && t.effect == EFFECT_NO_SCHEDULE));
            if node.0.spec.taints.len() != before {
                changed = true;
            }
        }
        if node
            .0
            .metadata
            .annotations
            .as_ref()
            .is_some_and(BTreeMap::is_empty)
        {
            node.0.metadata.annotations = None;
        }
        if !changed {
            return true;
        }
        match client
            .update_typed(ctx, &Typed(node.0), &UpdateOptions::default())
            .await
        {
            Err(e) if e.is_conflict() => {}
            Ok(_) => return true,
            Err(_) => return false,
        }
    }
    false
}

/// Runs the in-process node-lifecycle controller (`system:controller:node-controller`)
/// bidirectionally reconciling `not-ready` taints and `spec.podCIDR` until `shutdown`.
pub async fn run_node_controller<C>(
    client: C,
    local_node_name: String,
    pod_cidr: Ipv4Cidr,
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_node_controller_with_ready(client, local_node_name, pod_cidr, None, shutdown).await;
}

/// [`run_node_controller_with_join`] for a single-node server.
pub async fn run_node_controller_with_ready<C>(
    client: C,
    local_node_name: String,
    pod_cidr: Ipv4Cidr,
    initial_reconcile_tx: Option<oneshot::Sender<bool>>,
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_node_controller_with_join(
        client,
        local_node_name,
        pod_cidr,
        None,
        TaintOwner::Server,
        initial_reconcile_tx,
        shutdown,
    )
    .await;
}

/// Same as [`run_node_controller`], signaling `initial_reconcile_tx` with `true`
/// once the initial pass over all persisted Nodes (including tainting every
/// abandoned Node with `name != local_node_name`) has completed cleanly.
///
/// With `lease_grace` (agent-join mode), Nodes other than `local_node_name`
/// are joined agents: never cordoned as abandoned, the `not-ready` taint
/// follows their Ready condition, and every node-monitor period
/// (`min(5s, grace / 2)`) a worker whose `kube-node-lease` Lease is older
/// than `grace` is tainted `node.kubernetes.io/unreachable:NoSchedule` until
/// it renews again, so a powered-off worker stops receiving new Pods.
///
/// With [`TaintOwner::NodeLifecycle`] none of those taints is written here
/// (the NodeLifecycle controller derives them from the conditions this
/// reconciler and the kubelets post).
pub async fn run_node_controller_with_join<C>(
    client: C,
    local_node_name: String,
    pod_cidr: Ipv4Cidr,
    lease_grace: LeaseGrace,
    taints: TaintOwner,
    mut initial_reconcile_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(node_controller_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let Ok(node_inf) = factory.informer::<NodeObj>() else {
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let Ok(mut node_sub) = node_inf.subscribe(sub) else {
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let Ok(handle) = factory.start() else {
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(false);
        }
        handle.shutdown_and_join().await;
        return;
    }

    let mut init_ok = true;
    for node in node_inf.lister().snapshot().list_all() {
        if !reconcile_node(
            &client,
            &ctx,
            &node.0.metadata.name,
            &local_node_name,
            pod_cidr,
            lease_grace,
            taints,
        )
        .await
        {
            init_ok = false;
        }
    }
    if let Some(tx) = initial_reconcile_tx.take() {
        let _sent = tx.send(init_ok);
    }
    if !init_ok {
        handle.shutdown_and_join().await;
        return;
    }

    let monitor_period = lease_grace.map_or(Duration::from_secs(3600), |g| {
        (g / 2).clamp(Duration::from_millis(100), Duration::from_secs(5))
    });
    let mut monitor = tokio::time::interval(monitor_period);
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let names = tokio::select! {
            () = shutdown.cancelled() => break,
            Some(ev) = node_sub.recv() => match ev {
                InformerEvent::Added(n) | InformerEvent::Resync(n) => vec![n.0.metadata.name.clone()],
                InformerEvent::Modified { new, .. } => vec![new.0.metadata.name.clone()],
                InformerEvent::Deleted(_) => Vec::new(),
            },
            _ = monitor.tick(), if lease_grace.is_some() => node_inf
                .lister()
                .snapshot()
                .list_all()
                .into_iter()
                .map(|n| n.0.metadata.name.clone())
                .filter(|n| *n != local_node_name)
                .collect(),
            else => break,
        };
        for name in names {
            let _ok = reconcile_node(
                &client,
                &ctx,
                &name,
                &local_node_name,
                pod_cidr,
                lease_grace,
                taints,
            )
            .await;
        }
    }
    handle.shutdown_and_join().await;
}

/// Runs the in-process default-ServiceAccount controller
/// (`system:controller:serviceaccount-controller`) watching BOTH `Namespaces`
/// and `ServiceAccounts` with bounded exponential backoff retries until `shutdown`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub async fn run_default_sa_controller<C>(client: C, automount: bool, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(serviceaccount_controller_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let (Ok(ns_inf), Ok(sa_inf)) = (
        factory.informer::<NamespaceObj>(),
        factory.informer::<ServiceAccountObj>(),
    ) else {
        return;
    };
    let (Ok(mut ns_sub), Ok(mut sa_sub)) = (ns_inf.subscribe(sub), sa_inf.subscribe(sub)) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }

    // `namespace -> (next_due, current_backoff)` for bounded exponential retry.
    let mut retries: BTreeMap<String, (Instant, Duration)> = BTreeMap::new();

    for ns in ns_inf.lister().snapshot().list_all() {
        if ns.0.metadata.deletion_timestamp.is_none() {
            let ns_name = &ns.0.metadata.name;
            let has_default = sa_inf.lister().snapshot().get(ns_name, "default").is_some();
            if !has_default {
                try_ensure_default_sa(&client, &ctx, ns_name, automount, &mut retries).await;
            }
        }
    }

    loop {
        let next_due = retries.values().map(|(at, _)| *at).min();
        enum Trigger {
            Ns(String),
            NsGone(String),
            SaDeleted(String),
            RetryDue,
            Stop,
        }
        let trigger = tokio::select! {
            () = shutdown.cancelled() => Trigger::Stop,
            ev = ns_sub.recv() => match ev {
                Some(InformerEvent::Added(n) | InformerEvent::Resync(n)) => {
                    if n.0.metadata.deletion_timestamp.is_none() {
                        Trigger::Ns(n.0.metadata.name.clone())
                    } else {
                        Trigger::NsGone(n.0.metadata.name.clone())
                    }
                }
                Some(InformerEvent::Modified { new, .. }) => {
                    if new.0.metadata.deletion_timestamp.is_none() {
                        Trigger::Ns(new.0.metadata.name.clone())
                    } else {
                        Trigger::NsGone(new.0.metadata.name.clone())
                    }
                }
                Some(InformerEvent::Deleted(n)) => Trigger::NsGone(n.0.metadata.name.clone()),
                None => Trigger::Stop,
            },
            ev = sa_sub.recv() => match ev {
                Some(InformerEvent::Deleted(sa)) if sa.0.metadata.name == "default" => {
                    Trigger::SaDeleted(sa.0.metadata.namespace.clone())
                }
                Some(_) => continue,
                None => Trigger::Stop,
            },
            () = async {
                match next_due {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => core::future::pending::<()>().await,
                }
            } => Trigger::RetryDue,
        };

        match trigger {
            Trigger::Stop => break,
            Trigger::NsGone(ns_name) => {
                retries.remove(&ns_name);
            }
            Trigger::Ns(ns_name) => {
                try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries).await;
            }
            Trigger::SaDeleted(ns_name) => {
                let ns_active = ns_inf
                    .lister()
                    .snapshot()
                    .get_cluster(&ns_name)
                    .is_some_and(|n| n.0.metadata.deletion_timestamp.is_none());
                if ns_active {
                    try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries).await;
                } else {
                    retries.remove(&ns_name);
                }
            }
            Trigger::RetryDue => {
                let now = Instant::now();
                let due: Vec<String> = retries
                    .iter()
                    .filter(|&(_, (at, _))| *at <= now)
                    .map(|(ns, _)| ns.clone())
                    .collect();
                for ns_name in due {
                    let ns_active = ns_inf
                        .lister()
                        .snapshot()
                        .get_cluster(&ns_name)
                        .is_some_and(|n| n.0.metadata.deletion_timestamp.is_none());
                    if ns_active {
                        try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries)
                            .await;
                    } else {
                        retries.remove(&ns_name);
                    }
                }
            }
        }
    }
    handle.shutdown_and_join().await;
}

async fn try_ensure_default_sa<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    namespace: &str,
    automount: bool,
    retries: &mut BTreeMap<String, (Instant, Duration)>,
) {
    let sa = default_service_account(namespace, automount);
    match client
        .create_typed(ctx, &sa, &CreateOptions::default())
        .await
    {
        Ok(_) => {
            retries.remove(namespace);
        }
        Err(e) if e.is_already_exists() || e.is_not_found() => {
            retries.remove(namespace);
        }
        Err(_) => {
            let next_backoff = retries
                .get(namespace)
                .map_or(SA_RETRY_INITIAL, |(_, cur)| (*cur * 2).min(SA_RETRY_MAX));
            retries.insert(
                namespace.to_owned(),
                (Instant::now() + next_backoff, next_backoff),
            );
        }
    }
}

/// First retry delay of a failed clusterrole-aggregation pass.
const AGGREGATION_RETRY_INITIAL: Duration = Duration::from_millis(50);
/// Retry delay cap of the clusterrole-aggregation controller.
const AGGREGATION_RETRY_MAX: Duration = Duration::from_secs(5);

/// Runs the in-process clusterrole-aggregation controller
/// (`system:rk-clusterrole-aggregation-controller`) until `shutdown`: a port
/// of upstream `pkg/controller/clusterroleaggregation`
/// (`clusterroleaggregation_controller.go`).
///
/// Like upstream's `enqueue` (`:221-243`), every `ClusterRole` add / update
/// / delete re-syncs every aggregated `ClusterRole` from the informer view
/// ([`sync_cluster_role`], `syncClusterRole` `:85-133`); a role whose
/// computed rules differ is written with server-side apply exactly like
/// `applyClusterRoles` (`:135-142`). Writes re-trigger the controller, so
/// nested aggregations (`admin` <- `edit` <- `view`) converge. Invalid
/// selectors and failed writes are reported and retried per target with
/// bounded exponential backoff (`50ms..5s`, matching `processNextWorkItem`
/// `:215-216`).
pub async fn run_clusterrole_aggregation_controller<C>(client: C, shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_clusterrole_aggregation_controller_with_reporter(client, shutdown, |name, err| {
        use std::io::Write as _;
        let mut stderr = std::io::stderr().lock();
        let _ignored = writeln!(
            stderr,
            "clusterrole-aggregation-controller: {name} failed with: {err}"
        );
    })
    .await;
}

/// Same as [`run_clusterrole_aggregation_controller`], invoking `on_error(name,
/// message)` whenever syncing an aggregated `ClusterRole` fails (invalid
/// `clusterRoleSelectors` or failed SSA apply), matching upstream
/// `utilruntime.HandleError(fmt.Errorf("%v failed with : %v", dsKey, err))`
/// (`clusterroleaggregation_controller.go:215`).
pub async fn run_clusterrole_aggregation_controller_with_reporter<C, F>(
    client: C,
    mut shutdown: ShutdownSignal,
    mut on_error: F,
) where
    C: RkClient + Clone + Send + Sync + 'static,
    F: FnMut(&str, &str),
{
    let ctx = RequestContext::new(clusterrole_aggregation_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);
    let Ok(informer) = factory.informer::<ClusterRoleObj>() else {
        return;
    };
    let Ok(mut events) = informer.subscribe(sub) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }

    // Drain any events queued during initial cache sync; the initial pass
    // immediately below syncs every aggregated role once.
    while events.try_recv().is_ok() {}

    // Per-target rate-limited retry schedule (`name -> (next_due, backoff)`),
    // matching upstream `c.queue.AddRateLimited(dsKey)` / `c.queue.Forget(dsKey)`.
    let mut retries: BTreeMap<String, (Instant, Duration)> = BTreeMap::new();
    let mut sync_all = true;
    loop {
        let roles: Vec<ClusterRole> = informer
            .lister()
            .snapshot()
            .list_all()
            .iter()
            .map(|o| o.0.clone())
            .collect();
        let now = Instant::now();
        let mut targets: Vec<&ClusterRole> = roles
            .iter()
            .filter(|r| r.aggregation_rule.is_some())
            .collect();
        targets.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        retries.retain(|name, _| targets.iter().any(|t| t.metadata.name == *name));
        let due_targets: Vec<&ClusterRole> = targets
            .into_iter()
            .filter(|t| match retries.get(&t.metadata.name) {
                Some((at, _)) => *at <= now,
                None => sync_all,
            })
            .collect();
        let stopped = tokio::select! {
            () = shutdown.cancelled() => true,
            () = aggregation_pass(&client, &ctx, &roles, &due_targets, &mut retries, &mut on_error) => false,
        };
        if stopped {
            break;
        }
        let next_due = retries.values().map(|(at, _)| *at).min();
        let clear_target_retry =
            |ev: &InformerEvent<ClusterRoleObj>,
             retries: &mut BTreeMap<String, (Instant, Duration)>| {
                let name = match ev {
                    InformerEvent::Added(r)
                    | InformerEvent::Resync(r)
                    | InformerEvent::Deleted(r) => &r.0.metadata.name,
                    InformerEvent::Modified { new, .. } => &new.0.metadata.name,
                };
                retries.remove(name);
            };
        tokio::select! {
            () = shutdown.cancelled() => break,
            ev = events.recv() => {
                let Some(ev) = ev else {
                    break;
                };
                clear_target_retry(&ev, &mut retries);
                sync_all = true;
            }
            () = async {
                match next_due {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => core::future::pending::<()>().await,
                }
            } => {
                sync_all = false;
            }
        }
        // Coalesce any burst of informer events (one pass covers every queued change).
        while let Ok(ev) = events.try_recv() {
            clear_target_retry(&ev, &mut retries);
            sync_all = true;
        }
    }
    handle.shutdown_and_join().await;
}

/// One sync pass over `targets` (name order), reporting invalid selectors and
/// apply errors via `on_error` and updating per-target exponential backoff.
async fn aggregation_pass<C: RkClient, F: FnMut(&str, &str)>(
    client: &C,
    ctx: &RequestContext,
    roles: &[ClusterRole],
    targets: &[&ClusterRole],
    retries: &mut BTreeMap<String, (Instant, Duration)>,
    on_error: &mut F,
) {
    for target in targets {
        let name = target.metadata.name.as_str();
        let err = match sync_cluster_role(roles, target) {
            AggregationSync::NotAggregated | AggregationSync::UpToDate => None,
            AggregationSync::InvalidSelector(msg) => Some(msg),
            AggregationSync::Apply(rules) => apply_aggregated_rules(client, ctx, name, rules)
                .await
                .err()
                .map(|e| e.to_string()),
        };
        if let Some(msg) = err {
            on_error(name, &msg);
            let next = retries
                .get(name)
                .map_or(AGGREGATION_RETRY_INITIAL, |(_, cur)| {
                    (*cur * 2).min(AGGREGATION_RETRY_MAX)
                });
            retries.insert(name.to_owned(), (Instant::now() + next, next));
        } else {
            retries.remove(name);
        }
    }
}

/// Encodes the SSA apply configuration for `ClusterRole/<name>` (upstream
/// `client-go/applyconfigurations/rbac/v1/clusterrole.go:39`,
/// `json:"rules,omitempty"`): when `rules` is empty, `"rules"` is omitted
/// completely (never `"rules": null`) so SSA releases ownership of `f:rules`
/// and `stripMeta` drops the empty `clusterrole-aggregation-controller`
/// `managedFields` entry (`apimachinery/pkg/util/managedfields/internal/stripmeta.go:84`).
fn encode_aggregated_rules_apply(
    name: &str,
    rules: Vec<PolicyRule>,
) -> Result<Vec<u8>, ClientError> {
    if rules.is_empty() {
        let body = serde_json::json!({
            "apiVersion": rk_api_rbac::API_VERSION,
            "kind": "ClusterRole",
            "metadata": { "name": name },
        });
        return serde_json::to_vec(&body)
            .map_err(|e| ClientError::codec(format!("encode empty ClusterRole apply: {e}")));
    }
    let body = ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(rules),
        aggregation_rule: None,
    };
    let mut out = Vec::with_capacity(512);
    rk_wire::encode_json(&body, &mut out)
        .map_err(|e| ClientError::codec(format!("encode ClusterRole apply: {e}")))?;
    Ok(out)
}

/// Upstream `applyClusterRoles` (`clusterroleaggregation_controller.go:135-142`):
/// server-side applies `{apiVersion, kind, metadata.name, rules?}` with field
/// manager `clusterrole-aggregation-controller` and `force: true` (an empty
/// aggregate omits `rules`, as `WithRules()` with no rules does).
async fn apply_aggregated_rules<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    rules: Vec<PolicyRule>,
) -> Result<(), ClientError> {
    let out = encode_aggregated_rules_apply(name, rules)?;
    let opts = PatchOptions {
        field_manager: AGGREGATION_FIELD_MANAGER.to_owned(),
        force: Some(true),
        ..PatchOptions::default()
    };
    client
        .patch_typed::<ClusterRoleObj>(
            ctx,
            NamespaceScope::Cluster,
            name,
            PatchBody::server_side_apply(out),
            &opts,
        )
        .await
        .map(drop)
}
