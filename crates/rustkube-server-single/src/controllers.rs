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
//! * **Node Lifecycle / Taint Reconciler** (`kube-system/node-controller` ServiceAccount):
//!   assigns `spec.podCIDR` from `--pod-cidr` and cordons abandoned former
//!   Nodes (name `!= local_node_name` outside agent-join mode) with
//!   `spec.unschedulable = true`. With `--no-controllers`
//!   ([`NodeHealthOwner::Server`]) it also owns node health: it
//!   bidirectionally reconciles every `NodeLifecycle`-managed condition
//!   `NoSchedule` taint (`not-ready`, `unreachable`, `memory-pressure`,
//!   `disk-pressure`, `pid-pressure`, `network-unavailable`, `unschedulable`),
//!   clears stale `not-ready` / `unreachable` `NoExecute` taints while strictly
//!   preserving unrelated user/admin taints, and marks joined workers whose
//!   newest valid Lease or `Ready` heartbeat expired `Unknown` +
//!   `unreachable:NoSchedule`.
//!   While the in-process `rk-controller-manager` NodeLifecycle controller
//!   runs ([`NodeHealthOwner::NodeLifecycle`]), node health — condition
//!   taints, `Unknown` marking on a stale heartbeat, taint eviction — is ITS
//!   job (two writers of the same taints would undo each other): abandoned
//!   Nodes are cordoned here but tainted by NodeLifecycle (which judges
//!   their persisted heartbeat age at start). The only health writes left
//!   here are the startup barrier — before the scheduler and NodeLifecycle
//!   start, a joined worker whose newest valid Lease or `Ready` heartbeat
//!   already expired has its kubelet-owned conditions marked `Unknown`
//!   (leaving externally owned conditions such as `NetworkUnavailable` intact)
//!   and is tainted `unreachable:NoSchedule`, and a worker leaves the barrier
//!   untainted only with a fresh heartbeat AND a current `Ready=True` (a
//!   Lease renewed while `Ready=Unknown` keeps `unreachable:NoSchedule`) —
//!   and the local Node's
//!   startup fallback in `wait_node_schedulable`
//!   ([`clear_ready_node_not_ready_taint`]).
//! * **Default ServiceAccount Controller** (`kube-system/service-account-controller` ServiceAccount):
//!   watches BOTH `Namespaces` and `ServiceAccounts` (recreating `default` if
//!   deleted in an active namespace) and retries failed creates with bounded
//!   exponential backoff.

use core::future::Future;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{Node, Pod, Taint};
use rk_api_meta::MicroTime;
use rk_api_resource::{DeviceTaintRule, ResourceClaim, ResourceClaimTemplate, ResourceSlice};
use rk_authz::{RbacObjectCache, SnapshotStore};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient,
    USER_AGENT_KUBE_CONTROLLER_MANAGER, UpdateOptions,
};
use rk_controller_manager::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_NOT_READY, TAINT_UNREACHABLE, TAINT_UNSCHEDULABLE,
    node_condition,
};
use rk_controller_manager::workloads::nodelifecycle::{
    MANAGED_NO_SCHEDULE, desired_no_execute, desired_no_schedule, mark_conditions_unknown,
};
use rk_controller_manager::{
    ControllerContext, DeviceTaintEvictionController, DeviceTaintEvictionInformers, Kube,
    ResourceClaimController, ResourceClaimInformers,
};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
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
    device_taint_eviction_controller_identity, node_controller_identity, rbac_syncer_identity,
    resourceclaim_controller_identity, serviceaccount_controller_identity,
};
use crate::bootstrap::{NamespaceObj, ServiceAccountObj, default_service_account};
use crate::error::ServerError;
use crate::log;
use crate::node_ipam::{Assignment, SharedIpam};
use crate::node_queue::{NodeQueue, SelfWrites};
use crate::store::{HaStoreHandle, ServerStore};

/// Upstream node-lifecycle `TaintNodesByCondition`: pressure condition →
/// `NoSchedule` taint key.
const PRESSURE_TAINTS: [(&str, &str); 3] = [
    ("MemoryPressure", "node.kubernetes.io/memory-pressure"),
    ("DiskPressure", "node.kubernetes.io/disk-pressure"),
    ("PIDPressure", "node.kubernetes.io/pid-pressure"),
];

/// Mirrors the pressure conditions the kubelet reports as `NoSchedule`
/// taints (added while a condition is `True`, lifted once it is not — i.e.
/// after the kubelet's eviction pressure transition period). `true` if the
/// taints changed.
pub fn reconcile_pressure_taints(node: &mut Node) -> bool {
    let mut changed = false;
    for (cond, key) in PRESSURE_TAINTS {
        let under = node
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == cond && c.status == "True");
        let has = node
            .spec
            .taints
            .iter()
            .any(|t| t.key == key && t.effect == NO_SCHEDULE);
        if under && !has {
            node.spec.taints.push(Taint {
                key: key.to_owned(),
                value: String::new(),
                effect: NO_SCHEDULE.to_owned(),
                time_added: None,
            });
            changed = true;
        } else if !under && has {
            node.spec
                .taints
                .retain(|t| !(t.key == key && t.effect == NO_SCHEDULE));
            changed = true;
        }
    }
    changed
}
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

impl RbacSnapshotSource for HaStoreHandle {
    fn load_snapshot(
        &self,
    ) -> impl Future<Output = Result<(RbacObjectCache, Revision), ServerError>> + Send {
        load_rbac_snapshot_from_store(self)
    }
}

impl RbacSnapshotSource for ServerStore {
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
/// post-bootstrap snapshot. The revision watermark lives in the
/// [`SnapshotStore`] itself ([`SnapshotStore::store_at`]), so the API
/// pipeline's post-write refresh (`ApiPipeline::with_rbac_snapshot_store`)
/// orders against the very same watermark (F-089).
#[derive(Debug)]
pub struct RbacSnapshotPublisher {
    snapshot_store: Arc<SnapshotStore>,
}

impl RbacSnapshotPublisher {
    /// Wraps `snapshot_store`.
    #[must_use]
    pub const fn new(snapshot_store: Arc<SnapshotStore>) -> Self {
        Self { snapshot_store }
    }

    /// The wrapped snapshot store.
    #[must_use]
    pub const fn snapshot_store(&self) -> &Arc<SnapshotStore> {
        &self.snapshot_store
    }

    /// Store revision of the newest snapshot published into the store.
    #[must_use]
    pub fn published_revision(&self) -> Option<Revision> {
        self.snapshot_store.revision().map(Revision)
    }

    /// Compiles and publishes `cache` (loaded at store revision `rev`) unless
    /// a snapshot of a NEWER revision was already published. Returns `true`
    /// if published, `false` if discarded as stale (the live snapshot then
    /// already reflects every write up to a revision `> rev`).
    pub fn publish(&self, cache: &RbacObjectCache, rev: Revision) -> bool {
        self.snapshot_store
            .store_at(Arc::new(cache.compile()), rev.get())
    }

    /// Certifies — atomically with the revision check every [`Self::publish`] makes —
    /// that the live snapshot is current through `through`, given the caller proved
    /// the RBAC objects did not change in `(basis, through]` **relative to the snapshot
    /// published at exactly `basis`** ([`SnapshotStore::certify_through`]).
    pub fn certify_current(&self, basis: Revision, through: Revision) -> bool {
        self.snapshot_store
            .certify_through(basis.get(), through.get())
    }
}

type RbacWatchQuad<K> = (
    <K as KvStore>::Watch,
    <K as KvStore>::Watch,
    <K as KvStore>::Watch,
    <K as KvStore>::Watch,
);

fn subscribe_rbac_watches<K: KvStore>(
    store: &K,
    from_rev: Revision,
) -> Result<RbacWatchQuad<K>, StoreError> {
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
pub async fn run_rbac_syncer<K>(
    store: K,
    snapshot_store: Arc<SnapshotStore>,
    healthy: Arc<AtomicBool>,
    ready_tx: Option<oneshot::Sender<bool>>,
    shutdown: ShutdownSignal,
) where
    K: KvStore + RbacSnapshotSource + Clone + 'static,
    K::Watch: 'static,
{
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
pub async fn run_rbac_syncer_with_source<K, S>(
    store: K,
    source: S,
    publisher: Arc<RbacSnapshotPublisher>,
    healthy: Arc<AtomicBool>,
    ready_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    K: KvStore + Clone + 'static,
    K::Watch: 'static,
    S: RbacSnapshotSource,
{
    let mut ready_tx = ready_tx;

    // Initial authoritative snapshot + storage watch subscription at the same revision.
    // Transient failures keep `healthy = false` (`/readyz` 503) and retry with
    // cancellable bounded exponential backoff (`50ms..2s`) instead of aborting startup.
    let mut init_backoff = RBAC_RETRY_INITIAL;
    let mut compact_fast_retries = 0usize;
    let mut logged_init_err = false;
    let (mut cr_w, mut crb_w, mut r_w, mut rb_w, init_rev) = loop {
        let loaded = tokio::select! {
            () = shutdown.cancelled() => {
                healthy.store(false, Ordering::Release);
                if let Some(tx) = ready_tx.take() {
                    let _sent = tx.send(false);
                }
                log::info("rbac-syncer", "stopped", "reason=cancelled_during_init");
                return;
            }
            res = source.load_snapshot() => res,
        };
        match loaded {
            Ok((cache, rev)) => match subscribe_rbac_watches(&store, rev) {
                Ok((w1, w2, w3, w4)) => {
                    publisher.publish(&cache, rev);
                    break (w1, w2, w3, w4, rev);
                }
                Err(StoreError::Compacted { .. })
                    if compact_fast_retries < RBAC_COMPACT_FAST_RETRIES =>
                {
                    compact_fast_retries += 1;
                    healthy.store(false, Ordering::Release);
                    continue;
                }
                Err(e) => {
                    healthy.store(false, Ordering::Release);
                    if !logged_init_err {
                        logged_init_err = true;
                        log::warn(
                            "rbac-syncer",
                            "init_failed",
                            format!("error={}", log::quote_value(&e.to_string())),
                        );
                    }
                }
            },
            Err(e) => {
                healthy.store(false, Ordering::Release);
                if !logged_init_err {
                    logged_init_err = true;
                    log::warn(
                        "rbac-syncer",
                        "init_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                }
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => {
                if let Some(tx) = ready_tx.take() {
                    let _sent = tx.send(false);
                }
                log::info("rbac-syncer", "stopped", "reason=cancelled_during_init");
                return;
            }
            () = tokio::time::sleep(init_backoff) => {}
        }
        init_backoff = (init_backoff * 2).min(RBAC_RETRY_MAX);
    };

    healthy.store(true, Ordering::Release);
    log::info("rbac-syncer", "started", format!("rev={init_rev}"));
    if let Some(tx) = ready_tx.take() {
        let _sent = tx.send(true);
    }

    let mut dirty = false;
    let mut needs_resubscribe = false;
    let mut in_error_streak = false;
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
                    () = shutdown.cancelled() => {
                        log::info("rbac-syncer", "stopped", "");
                        return;
                    }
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
                        Err(e) => {
                            healthy.store(false, Ordering::Release);
                            if !in_error_streak {
                                in_error_streak = true;
                                log::warn(
                                    "rbac-syncer",
                                    "refresh_failed",
                                    format!("error={}", log::quote_value(&e.to_string())),
                                );
                            }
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
                if in_error_streak {
                    in_error_streak = false;
                    log::info("rbac-syncer", "recovered", format!("rev={rev}"));
                }
            }
            Err(e) => {
                // Do NOT clear `dirty`; degrade `/readyz` and retry with bounded exponential backoff.
                healthy.store(false, Ordering::Release);
                if !in_error_streak {
                    in_error_streak = true;
                    log::warn(
                        "rbac-syncer",
                        "refresh_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                }
                next_retry = Some(Instant::now() + backoff);
                backoff = (backoff * 2).min(RBAC_RETRY_MAX);
            }
        }
    }
    log::info("rbac-syncer", "stopped", "");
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
    has_no_schedule(node, TAINT_NOT_READY)
}

fn has_no_schedule(node: &Node, key: &str) -> bool {
    node.spec
        .taints
        .iter()
        .any(|t| t.key == key && t.effect == NO_SCHEDULE)
}

/// Adds `key:NoSchedule` unless present; `true` on change.
fn add_no_schedule(node: &mut Node, key: &str) -> bool {
    if has_no_schedule(node, key) {
        return false;
    }
    node.spec.taints.push(Taint {
        key: key.to_owned(),
        value: String::new(),
        effect: NO_SCHEDULE.to_owned(),
        time_added: None,
    });
    true
}

/// Removes every `key:NoSchedule`; `true` on change.
fn remove_no_schedule(node: &mut Node, key: &str) -> bool {
    let before = node.spec.taints.len();
    node.spec
        .taints
        .retain(|t| !(t.key == key && t.effect == NO_SCHEDULE));
    node.spec.taints.len() != before
}

/// Mirrors `spec.unschedulable` as `node.kubernetes.io/unschedulable:NoSchedule`
/// (upstream NodeLifecycle `doNoScheduleTaintingPass`); `true` on change.
#[must_use]
pub fn sync_unschedulable_taint(node: &mut Node) -> bool {
    if node.spec.unschedulable {
        add_no_schedule(node, TAINT_UNSCHEDULABLE)
    } else {
        remove_no_schedule(node, TAINT_UNSCHEDULABLE)
    }
}

/// Reconciles every `NodeLifecycle`-managed `NoSchedule` condition taint
/// (and removes stale `not-ready` / `unreachable` `NoExecute` taints) in
/// `--no-controllers` fallback mode ([`NodeHealthOwner::Server`]), strictly
/// preserving unrelated user/admin taints. Returns `true` on change.
#[must_use]
pub fn sync_server_condition_taints(node: &mut Node, is_member: bool, reachable: bool) -> bool {
    let mut want_ns = desired_no_schedule(node);
    if !is_member {
        // Abandoned former node after a single-node rename: keep
        // `not-ready:NoSchedule` even if its persisted status still says Ready.
        if !want_ns.contains(&TAINT_NOT_READY) {
            want_ns.push(TAINT_NOT_READY);
        }
    } else if !reachable && !want_ns.contains(&TAINT_UNREACHABLE) {
        // Unreachable joined worker (expired heartbeat): ensure
        // `unreachable:NoSchedule` is applied even if status update has not
        // persisted `Ready=Unknown` yet.
        want_ns.push(TAINT_UNREACHABLE);
    }

    let want_ne = if !is_member {
        Some(TAINT_NOT_READY)
    } else if !reachable {
        Some(TAINT_UNREACHABLE)
    } else {
        desired_no_execute(node)
    };
    let before = node.spec.taints.len();
    node.spec.taints.retain(|t| {
        if t.effect == NO_SCHEDULE && MANAGED_NO_SCHEDULE.contains(&t.key.as_str()) {
            want_ns.contains(&t.key.as_str())
        } else if t.effect == NO_EXECUTE && (t.key == TAINT_NOT_READY || t.key == TAINT_UNREACHABLE)
        {
            want_ne == Some(t.key.as_str())
        } else {
            true
        }
    });
    let mut changed = node.spec.taints.len() != before;
    for key in want_ns {
        changed |= add_no_schedule(node, key);
    }
    changed
}

/// Startup fallback for the LOCAL Node while NodeLifecycle owns node health:
/// once its kubelet reports `Ready=True`, `not-ready:NoSchedule` is stale by
/// every owner's rules (NodeLifecycle removes it on exactly that
/// condition), so the independently authorized node controller lifts it
/// itself when NodeLifecycle has not — e.g. its ClusterRoleBinding was
/// revoked — instead of failing control-plane startup. Returns `true` once
/// the Node is `Ready=True` without the taint.
pub async fn clear_ready_node_not_ready_taint<C: RkClient>(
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
        if !node_is_ready(&node.0) {
            return false;
        }
        if !remove_no_schedule(&mut node.0, TAINT_NOT_READY) {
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

/// `Ready` condition reason while the server withholds its own kubelet
/// (F-326 D10).
pub const REASON_KUBELET_WITHHELD: &str = "KubeletWithheld";

/// F-326 D10: makes the server's own Node unschedulable the way upstream
/// treats a Node whose kubelet stopped reporting: `Ready=Unknown` (reason
/// [`REASON_KUBELET_WITHHELD`], message `why`) and the standard
/// `node.kubernetes.io/unreachable:NoSchedule` taint, written before the
/// scheduler starts. `spec.unschedulable` (an admin cordon) is never
/// touched. From then on both health owners keep the taints consistent with
/// `Ready=Unknown` as for any non-reporting kubelet (NodeLifecycle also
/// adds `unreachable:NoExecute`; its evictions are graceful deletes that
/// stay `Terminating` until a kubelet confirms them), and the kubelet's own
/// `Ready=True`, once it runs, clears both.
///
/// `Ok(false)`: no such Node (a Node only appears through its kubelet).
///
/// # Errors
/// A read or write failed (or kept conflicting).
pub async fn mark_node_kubelet_withheld<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    why: &str,
) -> Result<bool, rk_client_api::ClientError> {
    let opts = GetOptions::default();
    let get = || client.get_typed::<NodeObj>(ctx, NamespaceScope::Cluster, node_name, &opts);
    let mut status_done = false;
    for _ in 0..5 {
        let mut node = match get().await {
            Ok(n) => n,
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(e),
        };
        if !status_done {
            let now = rk_api_meta::Time::from_unix_seconds(unix_now());
            if set_ready_withheld(&mut node.0, why, now) {
                match client
                    .update_status(ctx, &Typed(node.0), &UpdateOptions::default())
                    .await
                {
                    Err(e) if e.is_conflict() => continue,
                    Err(e) => return Err(e),
                    Ok(_) => {}
                }
                status_done = true;
                continue;
            }
            status_done = true;
        }
        if !add_no_schedule(&mut node.0, TAINT_UNREACHABLE) {
            return Ok(true);
        }
        match client
            .update_typed(ctx, &Typed(node.0), &UpdateOptions::default())
            .await
        {
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(e),
            Ok(_) => return Ok(true),
        }
    }
    Err(rk_client_api::ClientError::from_status(
        rk_api_meta::Status::failure(
            409,
            rk_api_meta::status::reason::CONFLICT,
            format!("node {node_name}: kept conflicting while marking its kubelet withheld"),
        ),
    ))
}

/// Sets `Ready=Unknown` / [`REASON_KUBELET_WITHHELD`]; `true` on change.
fn set_ready_withheld(node: &mut Node, why: &str, now: rk_api_meta::Time) -> bool {
    let conds = &mut node.status.conditions;
    if let Some(c) = conds.iter_mut().find(|c| c.type_ == "Ready") {
        if c.status == "Unknown" && c.reason == REASON_KUBELET_WITHHELD && c.message == why {
            return false;
        }
        if c.status != "Unknown" {
            c.last_transition_time = now;
        }
        c.status = "Unknown".to_owned();
        c.reason = REASON_KUBELET_WITHHELD.to_owned();
        c.message = why.to_owned();
        return true;
    }
    conds.push(rk_api_core::NodeCondition {
        type_: "Ready".to_owned(),
        status: "Unknown".to_owned(),
        reason: REASON_KUBELET_WITHHELD.to_owned(),
        message: why.to_owned(),
        last_transition_time: now,
        ..rk_api_core::NodeCondition::default()
    });
    true
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Returns `true` when `node`'s newest valid heartbeat (`kube-node-lease`
/// `spec.renewTime` or `Ready.lastHeartbeatTime`, falling back to
/// `metadata.creationTimestamp` when neither is a positive Unix timestamp)
/// is strictly younger than `grace` at `now_unix`. Matches `NodeLifecycle`'s
/// [`rk_controller_manager::workloads::nodelifecycle::persisted_heartbeat_age`].
#[must_use]
pub fn heartbeat_is_fresh(
    node: &Node,
    renew: Option<MicroTime>,
    now_unix: i64,
    grace: Duration,
) -> bool {
    persisted_heartbeat_age(node, renew, now_unix) < grace
}

/// Wall-clock age of `node`'s newest valid heartbeat (see
/// [`heartbeat_is_fresh`]); a future-dated heartbeat (clock skew) is `0`.
fn persisted_heartbeat_age(node: &Node, renew: Option<MicroTime>, now_unix: i64) -> Duration {
    // A zero (`0001-01-01`) or pre-epoch time is no heartbeat.
    let renew = renew
        .as_ref()
        .map(MicroTime::unix_seconds)
        .filter(|s| *s > 0);
    let ready_hb = node_condition(node, "Ready")
        .map(|c| c.last_heartbeat_time.unix_seconds())
        .filter(|s| *s > 0);
    let last = renew
        .max(ready_hb)
        .unwrap_or_else(|| node.metadata.creation_timestamp.unix_seconds());
    Duration::from_secs(u64::try_from(now_unix.saturating_sub(last)).unwrap_or(0))
}

/// Last observed heartbeat of one Node incarnation ([`HeartbeatTracker`]).
#[derive(Debug)]
struct HeartbeatObservation {
    /// `metadata.uid` of the observed Node: a replacement Node under the same
    /// name (different UID) is re-seeded, never treated as a heartbeat.
    uid: String,
    /// `Ready.lastHeartbeatTime`.
    ready_heartbeat: Option<rk_api_meta::Time>,
    /// `Ready.status`.
    ready_status: Option<String>,
    /// Active `kube-node-lease` `spec.renewTime`: the newest renewal accepted
    /// as a heartbeat, or the baseline of an inherited Lease (see
    /// [`lease_renew_for`]) recorded on first sight WITHOUT crediting it, so
    /// the replacement kubelet's next advancing renewal is recognized.
    renew: Option<MicroTime>,
    /// Pending backward-step candidate: a `renewTime` OLDER than `renew`
    /// (the worker's clock stepped back, e.g. after running fast). It is not
    /// a heartbeat by itself (an unchanged or single stale value must still
    /// expire); a later renewal newer than it is promoted to `renew`.
    backward: Option<MicroTime>,
    /// Monotonic time the current heartbeat was first observed.
    probe: Instant,
    /// Age carried into `probe` (the clamped persisted age on first sight).
    carried: Duration,
}

impl HeartbeatObservation {
    /// First observation of `node`'s incarnation: seeded with its persisted
    /// wall-clock heartbeat age (clamped to `>= 0`). An `inherited` Lease's
    /// `renewTime` (possibly the dead predecessor's last renewal) is never
    /// credited here (the age comes from the Node's own `Ready` heartbeat or
    /// `creationTimestamp`) but is recorded as the `renew` baseline.
    fn seed(
        node: &Node,
        renew: Option<MicroTime>,
        inherited: bool,
        now_unix: i64,
        now: Instant,
    ) -> Self {
        let ready = node_condition(node, "Ready");
        let credited = renew.filter(|_| !inherited);
        Self {
            uid: node.metadata.uid.clone(),
            ready_heartbeat: ready.map(|c| c.last_heartbeat_time),
            ready_status: ready.map(|c| c.status.clone()),
            renew,
            backward: None,
            probe: now,
            carried: persisted_heartbeat_age(node, credited, now_unix),
        }
    }

    /// Restarts the age at zero (a real heartbeat was observed at `now`).
    fn heartbeat(&mut self, now: Instant) {
        self.probe = now;
        self.carried = Duration::ZERO;
    }

    /// Observes Lease `renewTime` `r`; returns `true` when it is a renewal.
    ///
    /// - The first `r` seen of an `inherited` Lease is only recorded as the
    ///   `renew` baseline, never a renewal (it may be the dead predecessor's
    ///   last renewal); later advances past it are the replacement's.
    /// - `r` newer than the active `renew` (or the first one seen of a Lease
    ///   that is not inherited) is a normal forward renewal and clears any
    ///   backward candidate.
    /// - `r` equal to the active `renew` or to the candidate is a re-read of
    ///   an unchanged Lease, never a renewal.
    /// - `r` newer than a pending backward candidate is the second advancing
    ///   renewal after a backward clock step: promoted to the active `renew`.
    /// - Any other older `r` only (re)records the backward candidate, so an
    ///   unchanged future `renewTime`, or a single backward value followed by
    ///   no further renewal, still expires after `grace`.
    fn observe_renew(&mut self, r: MicroTime, inherited: bool) -> bool {
        match self.renew {
            None if inherited => {
                self.renew = Some(r);
                false
            }
            // Not newer than the active renewal: only a value newer than a
            // pending backward candidate is an advancing renewal.
            Some(active) if r <= active => {
                let promoted = r < active && self.backward.is_some_and(|c| r > c);
                if promoted {
                    self.renew = Some(r);
                    self.backward = None;
                } else if r < active {
                    self.backward = Some(r);
                }
                promoted
            }
            // First renewal seen, or a normal forward renewal.
            _ => {
                self.renew = Some(r);
                self.backward = None;
                true
            }
        }
    }
}

/// Monotonic per-Node heartbeat age for the `--no-controllers` fallback
/// monitor and the startup barrier, mirroring `NodeLifecycle`'s probe
/// tracking (`rk_controller_manager::workloads::nodelifecycle`, `observe`): a
/// Node incarnation (name + `metadata.uid`) seen for the first time is seeded
/// with its persisted wall-clock heartbeat age clamped to `>= 0`; while its
/// heartbeat (`Ready.lastHeartbeatTime` + `Ready.status`, or an advancing
/// Lease `renewTime`, see [`HeartbeatObservation::observe_renew`]) is
/// unchanged the age then advances on the monotonic clock. A future-dated
/// heartbeat therefore expires `grace` after it was first observed, not
/// `grace` after its (possibly far-future) wall-clock timestamp, while a
/// worker whose fast clock was corrected keeps renewing successfully. An
/// inherited Lease (see [`lease_renew_for`]) is never credited on first
/// sight, but its later advancing renewals are heartbeats.
#[derive(Debug, Default)]
struct HeartbeatTracker(Mutex<HashMap<String, HeartbeatObservation>>);

impl HeartbeatTracker {
    /// [`Self::observe_lease`] for a Lease owned by `node` (not inherited).
    #[cfg(test)]
    fn observe(
        &self,
        node: &Node,
        renew: Option<MicroTime>,
        now_unix: i64,
        now: Instant,
    ) -> Duration {
        self.observe_lease(node, renew, false, now_unix, now)
    }

    /// Observes `node`'s current heartbeat at `now` (`renew`: its Lease
    /// `renewTime`; `inherited`: the Lease still names a previous Node
    /// incarnation, see [`lease_renew_for`]); returns its age.
    fn observe_lease(
        &self,
        node: &Node,
        renew: Option<MicroTime>,
        inherited: bool,
        now_unix: i64,
        now: Instant,
    ) -> Duration {
        let ready = node_condition(node, "Ready");
        let ready_heartbeat = ready.map(|c| c.last_heartbeat_time);
        let ready_status = ready.map(|c| c.status.as_str());
        let seed = || HeartbeatObservation::seed(node, renew, inherited, now_unix, now);
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = seen.entry(node.metadata.name.clone()).or_insert_with(seed);
        if entry.uid != node.metadata.uid {
            // A replacement Node under the same name: re-seed from ITS
            // persisted heartbeat age (a `Ready=True` differing from the
            // previous incarnation's `Unknown` is not a heartbeat).
            *entry = seed();
        }
        if entry.ready_heartbeat != ready_heartbeat || entry.ready_status.as_deref() != ready_status
        {
            entry.ready_heartbeat = ready_heartbeat;
            entry.ready_status = ready_status.map(str::to_owned);
            entry.heartbeat(now);
        }
        if renew.is_some_and(|r| entry.observe_renew(r, inherited)) {
            entry.heartbeat(now);
        }
        now.saturating_duration_since(entry.probe)
            .saturating_add(entry.carried)
    }

    /// Records our own `Unknown` condition write so it does not count as a
    /// heartbeat (the age keeps advancing).
    fn record_own_write(&self, node: &Node) {
        let ready = node_condition(node, "Ready");
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = seen
            .get_mut(&node.metadata.name)
            .filter(|e| e.uid == node.metadata.uid)
        {
            entry.ready_heartbeat = ready.map(|c| c.last_heartbeat_time);
            entry.ready_status = ready.map(|c| c.status.clone());
        }
    }

    /// Drops a deleted Node's observation ONLY when it belongs to the same
    /// incarnation (`uid`): a stale queued deletion of a replaced Node never
    /// erases its replacement's tracking state.
    fn forget(&self, name: &str, uid: &str) {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.get(name).is_some_and(|e| e.uid == uid) {
            seen.remove(name);
        }
    }
}

/// `lease`'s `spec.renewTime` and whether the Lease is INHERITED from a
/// previous incarnation of `node`: its `v1/Node` owner references all name a
/// DIFFERENT Node UID. The kubelet (v1.34 `setNodeOwnerFunc`) copies the
/// existing Lease on every renewal, advancing `renewTime`, and sets the Node
/// owner reference ONLY when the owner list is empty, so a healthy same-name
/// replacement Node keeps renewing a Lease that still names its
/// predecessor's UID. [`HeartbeatTracker::observe_lease`] therefore never
/// credits an inherited `renewTime` on first sight (it may be the dead
/// predecessor's last renewal) but recognizes every later advance as a
/// renewal. A Lease without a Node owner reference, one naming `node`'s UID,
/// or one read for a Node without a UID is never inherited.
fn lease_renew_for(lease: &rk_api_coordination::Lease, node: &Node) -> (Option<MicroTime>, bool) {
    let uid = node.metadata.uid.as_str();
    let mut owners = lease
        .metadata
        .owner_references
        .iter()
        .filter(|r| r.kind == "Node" && r.api_version == "v1" && !r.uid.is_empty())
        .peekable();
    let inherited = !uid.is_empty() && owners.peek().is_some() && !owners.any(|r| r.uid == uid);
    (lease.spec.renew_time, inherited)
}

/// `Some(true)` when the joined worker `node` has a valid Lease renewal OR
/// `Ready` condition heartbeat younger than `grace` (a Node younger than
/// `grace` with neither is still fresh); `Some(false)` when stale; `None` on
/// a read error. The age advances monotonically per [`HeartbeatTracker`].
async fn heartbeat_fresh<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node: &Node,
    grace: Duration,
) -> Option<bool> {
    let (renew, inherited) = match client
        .get_typed::<LeaseObj>(
            ctx,
            NamespaceScope::Namespaced(rk_authz::NODE_LEASE_NAMESPACE.to_owned()),
            &node.metadata.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(lease) => lease_renew_for(&lease.0, node),
        Err(e) if e.is_not_found() => (None, false),
        Err(_) => return None,
    };
    let age = tracker.observe_lease(node, renew, inherited, unix_now(), Instant::now());
    Some(age < grace)
}

/// Outcome of [`mark_node_status_unknown_if_stale`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StaleStatusResult {
    /// Worker's newest valid Lease or `Ready` heartbeat is fresh (no status write).
    Fresh,
    /// Worker confirmed stale; kubelet-owned conditions are `Unknown`.
    MarkedUnknown,
    /// Transient client error or conflict retries exhausted.
    Failed,
}

/// Joined-worker lease monitoring: `Some(grace)` in agent-join mode.
type LeaseGrace = Option<Duration>;

/// Which in-process component owns node health: the
/// `not-ready` / `unreachable` `NoSchedule` taints and, for joined workers,
/// Lease monitoring with `Unknown` condition marking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeHealthOwner {
    /// The server's own node reconciler (the controller manager is
    /// disabled, `--no-controllers`).
    Server,
    /// `rk-controller-manager`'s NodeLifecycle controller (upstream
    /// `nodelifecycle` + taint eviction): the server's reconciler only
    /// assigns `spec.podCIDR` and cordons abandoned Nodes.
    NodeLifecycle,
}

/// Which condition taints one reconciler pass may write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TaintPass {
    /// NodeLifecycle owns every condition taint: none is touched.
    None,
    /// NodeLifecycle startup barrier for a joined worker, before the
    /// scheduler (or NodeLifecycle) starts: only a fresh heartbeat AND a
    /// current `Ready=True` leave the worker untainted. An expired heartbeat
    /// or `Ready=Unknown` adds `unreachable:NoSchedule`; `Ready=False` or no
    /// `Ready` condition adds `not-ready:NoSchedule` (`reachable`: the
    /// worker's newest heartbeat is fresh).
    Barrier { reachable: bool },
    /// `--no-controllers`: the server owns node health (`reachable`: the
    /// worker's Lease is fresh).
    Server { reachable: bool },
}

/// `initial`: the worker is still behind its startup health barrier
/// ([`TaintPass::Barrier`]).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn reconcile_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node_name: &str,
    local_node_name: &str,
    ipam: &SharedIpam,
    lease_grace: LeaseGrace,
    health: NodeHealthOwner,
    initial: bool,
) -> bool {
    Box::pin(reconcile_node_outcome(
        client,
        ctx,
        tracker,
        node_name,
        local_node_name,
        ipam,
        lease_grace,
        health,
        initial,
        &mut Vec::new(),
    ))
    .await
    .0 != Reconciled::Retry
}

/// What one reconcile of a Node left to do ([`NodeQueue`] keys on it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reconciled {
    /// Nothing for now.
    Done,
    /// It needs a block and none is free: requeued when one may be.
    Waiting,
    /// Failed: retried after the Node's own backoff.
    Retry,
    /// The Node is gone: its retry state is dropped (a pin is untouched).
    Gone,
}

/// F-326 D26: what one pass established about a joined worker's health
/// barrier, judged on the Node version it read or its write returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Safety {
    /// No health pass ran (NodeLifecycle owns the worker's taints).
    Unchecked,
    /// Neither tainted nor proven live (a failed or reverted write).
    Unsafe,
    /// It carries an `unreachable` or `not-ready` `NoSchedule` taint.
    Tainted,
    /// A fresh heartbeat and `Ready=True`: a live kubelet.
    Live,
}

/// [`Safety`] of `node` after a pass of `pass`.
fn barrier_safety(node: &Node, pass: TaintPass) -> Safety {
    let (TaintPass::Barrier { reachable } | TaintPass::Server { reachable }) = pass else {
        return Safety::Unchecked;
    };
    if has_no_schedule(node, TAINT_UNREACHABLE) || has_no_schedule(node, TAINT_NOT_READY) {
        Safety::Tainted
    } else if barrier_taint(node, reachable).is_none() {
        Safety::Live
    } else {
        Safety::Unsafe
    }
}

/// [`reconcile_node`] reporting what is left to do, and what the pass
/// established about the worker's health barrier.
#[allow(clippy::too_many_arguments)]
async fn reconcile_node_outcome<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node_name: &str,
    local_node_name: &str,
    ipam: &SharedIpam,
    lease_grace: LeaseGrace,
    health: NodeHealthOwner,
    barrier: bool,
    wrote: &mut Vec<String>,
) -> (Reconciled, Safety) {
    // A joined worker whose newest valid Lease AND Ready heartbeat expired
    // (powered off, partitioned) is `unreachable`. With NodeLifecycle owning
    // node health only the startup barrier checks it here (D26: on every
    // pass until the worker is safe): a worker that died while the control
    // plane was down must not be schedulable for a fresh grace period after
    // a restart.
    let check_grace = if health == NodeHealthOwner::Server || barrier {
        lease_grace.filter(|_| node_name != local_node_name)
    } else {
        None
    };

    let status_ok = match check_grace {
        Some(grace) => !matches!(
            Box::pin(mark_node_status_unknown_if_stale(
                client, ctx, tracker, node_name, grace,
            ))
            .await,
            StaleStatusResult::Failed
        ),
        None => true,
    };

    // The spec pass re-reads the Node and re-evaluates BOTH heartbeat
    // freshness and the CURRENT `Ready` condition (the startup barrier never
    // trusts a fresh heartbeat alone: a Lease renewed after this pass marked
    // the worker `Ready=Unknown` keeps it tainted until `Ready=True`).
    let (spec, safety) = Box::pin(reconcile_node_spec_outcome(
        client,
        ctx,
        tracker,
        node_name,
        local_node_name,
        ipam,
        lease_grace.is_some(),
        health,
        check_grace,
        wrote,
    ))
    .await;
    let outcome = match spec {
        Reconciled::Gone => Reconciled::Gone,
        _ if !status_ok => Reconciled::Retry,
        other => other,
    };
    (outcome, safety)
}

/// Upstream `NodeLifecycleController.tryUpdateNodeHealth`: once a worker's
/// newest valid Lease or `Ready` heartbeat exceeds `grace`, marks ONLY the
/// kubelet-owned conditions (`Ready`, `MemoryPressure`, `DiskPressure`,
/// `PIDPressure`) `Unknown` via [`mark_conditions_unknown`], leaving
/// externally owned conditions (e.g. `NetworkUnavailable`) untouched.
/// Rechecks heartbeat freshness on every `409 Conflict` retry before writing.
async fn mark_node_status_unknown_if_stale<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node_name: &str,
    grace: Duration,
) -> StaleStatusResult {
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
            return StaleStatusResult::Failed;
        };
        match heartbeat_fresh(client, ctx, tracker, &node.0, grace).await {
            Some(true) => return StaleStatusResult::Fresh,
            Some(false) => {}
            None => return StaleStatusResult::Failed,
        }
        let now = rk_api_meta::Time::from_unix_seconds(unix_now());
        if !mark_conditions_unknown(&mut node.0, now) {
            return StaleStatusResult::MarkedUnknown;
        }
        match client
            .update_status(ctx, &Typed(node.0), &UpdateOptions::default())
            .await
        {
            Err(e) if e.is_conflict() => {}
            Ok(written) => {
                tracker.record_own_write(&written.0);
                return StaleStatusResult::MarkedUnknown;
            }
            Err(_) => return StaleStatusResult::Failed,
        }
    }
    StaleStatusResult::Failed
}

/// Applies one spec reconciliation pass (`podCIDR` / `podCIDRs` = `assign`
/// when BOTH are unset, abandoned-node cordon, and condition taints for
/// `pass`) to `node`; returns `true` on change. F-326 D2: an existing
/// `spec.podCIDRs` list (immutable once set) is never rewritten.
fn apply_node_spec_pass(
    node: &mut Node,
    assign: Option<&str>,
    is_member: bool,
    pass: TaintPass,
) -> bool {
    let mut changed = false;
    if let Some(cidr) =
        assign.filter(|_| node.spec.pod_cidr.is_empty() && node.spec.pod_cidrs.is_empty())
    {
        node.spec.pod_cidr = cidr.to_owned();
        node.spec.pod_cidrs = vec![cidr.to_owned()];
        changed = true;
    }
    let annotations = node.metadata.annotations.get_or_insert_with(BTreeMap::new);
    if !is_member && !node.spec.unschedulable {
        // Cordon abandoned former Nodes so API consumers observe
        // `NotReady,SchedulingDisabled` (the single-node scheduler itself
        // never admits any Node other than `local_node_name` as a binding
        // candidate via `SchedulerOptions::allowed_node`), recording that the
        // cordon is controller-owned so a rename back can lift it.
        node.spec.unschedulable = true;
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
        node.spec.unschedulable = false;
        changed = true;
    }
    if node
        .metadata
        .annotations
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        node.metadata.annotations = None;
    }
    match pass {
        // The NodeLifecycle controller owns every condition taint.
        TaintPass::None => {}
        // Startup barrier: a joined worker leaves it untainted ONLY with a
        // fresh heartbeat AND a current `Ready=True`; otherwise it is tainted
        // before the scheduler starts, preserving every other condition taint
        // (e.g. `network-unavailable:NoSchedule`). Never removes a taint
        // (NodeLifecycle lifts them once `Ready=True`).
        TaintPass::Barrier { reachable } => {
            if let Some(key) = barrier_taint(node, reachable) {
                changed |= add_no_schedule(node, key);
            }
        }
        // `--no-controllers`: reconcile all NodeLifecycle-managed condition
        // taints while strictly preserving unrelated user/admin taints.
        TaintPass::Server { reachable } => {
            changed |= sync_server_condition_taints(node, is_member, reachable);
        }
    }
    changed
}

/// The `NoSchedule` taint the startup barrier requires on a joined worker
/// ([`TaintPass::Barrier`]): `None` only for a fresh heartbeat with a
/// current `Ready=True`.
fn barrier_taint(node: &Node, reachable: bool) -> Option<&'static str> {
    if !reachable {
        return Some(TAINT_UNREACHABLE);
    }
    match node_condition(node, "Ready").map(|c| c.status.as_str()) {
        Some("True") => None,
        Some("Unknown") => Some(TAINT_UNREACHABLE),
        // `False`, absent, or anything else (as NodeLifecycle).
        _ => Some(TAINT_NOT_READY),
    }
}

/// Reconciles one Node's `spec` (`podCIDR` from `ipam` for a member Node
/// without one, abandoned-node cordon, and the
/// condition taints owned by this pass), rechecking heartbeat freshness and
/// the current `Ready` condition on every `409 Conflict` retry whenever
/// `check_grace` is `Some` (with [`NodeHealthOwner::NodeLifecycle`]: the
/// startup barrier, [`TaintPass::Barrier`]).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn reconcile_node_spec<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node_name: &str,
    local_node_name: &str,
    ipam: &SharedIpam,
    agent_join: bool,
    health: NodeHealthOwner,
    check_grace: Option<Duration>,
) -> bool {
    Box::pin(reconcile_node_spec_outcome(
        client,
        ctx,
        tracker,
        node_name,
        local_node_name,
        ipam,
        agent_join,
        health,
        check_grace,
        &mut Vec::new(),
    ))
    .await
    .0 != Reconciled::Retry
}

/// [`reconcile_node_spec`] reporting what is left to do, and the
/// [`Safety`] of the Node version its health pass read or wrote (D26: the
/// returned taint state, not the write's success). D32: the
/// `resourceVersion` each of its successful Node writes (fence, assignment,
/// spec pass) returned is pushed to `wrote`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn reconcile_node_spec_outcome<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    tracker: &HeartbeatTracker,
    node_name: &str,
    local_node_name: &str,
    ipam: &SharedIpam,
    agent_join: bool,
    health: NodeHealthOwner,
    check_grace: Option<Duration>,
    wrote: &mut Vec<String>,
) -> (Reconciled, Safety) {
    let is_local = node_name == local_node_name;
    // Agent-join mode: every Node is a live cluster member (a joined
    // `rustkube agent` reports its own Ready condition and podCIDR).
    let is_member = is_local || agent_join;
    for _ in 0..5 {
        let mut node = match client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(node) => node,
            // D23: a confirmed deletion ends this key (a pin is untouched).
            Err(e) if e.is_not_found() => return (Reconciled::Gone, Safety::Unsafe),
            Err(_) => return (Reconciled::Retry, Safety::Unsafe),
        };
        // F-326 D3/D4/D8: a member Node naming no range gets a block
        // computed, under the allocator's exclusive turn, from ONE fresh
        // snapshot of every Node (plus the outstanding writes and the
        // pinned block of the server's own kubelet), and is written from
        // that same snapshot under its resourceVersion; the turn is held
        // until the write's outcome is recorded. A conflict frees the block
        // and recomputes from a new snapshot. D9/D13/D14: an ambiguous
        // outcome keeps the block and the Node is never written again
        // until the old write is settled: by a snapshot, or by a fence
        // (an update naming no range, preconditioned on the old write's
        // resourceVersion), after which it is recomputed afresh.
        let needs_block =
            |n: &Node| is_member && n.spec.pod_cidr.is_empty() && n.spec.pod_cidrs.is_empty();
        let mut turn = None;
        if needs_block(&node.0) {
            let mut guard = ipam.begin_allocation().await;
            let Ok(snapshot) = guard.refresh(client, ctx).await else {
                return (Reconciled::Retry, Safety::Unsafe);
            };
            let Some(current) = snapshot.into_iter().find(|n| n.metadata.name == node_name) else {
                // Deleted since the GET.
                return (Reconciled::Gone, Safety::Unsafe);
            };
            node.0 = current;
            turn = Some(guard);
        }

        let reachable = match check_grace {
            Some(grace) => match heartbeat_fresh(client, ctx, tracker, &node.0, grace).await {
                Some(fresh) => fresh,
                None => return (Reconciled::Retry, Safety::Unsafe),
            },
            None => true,
        };
        let pass = match (health, check_grace) {
            (NodeHealthOwner::Server, _) => TaintPass::Server { reachable },
            (NodeHealthOwner::NodeLifecycle, Some(_)) => TaintPass::Barrier { reachable },
            (NodeHealthOwner::NodeLifecycle, None) => TaintPass::None,
        };

        // A Node that names any range keeps it (never rewritten, even when
        // its fields disagree: the snapshot reports that); its other spec
        // passes still apply.
        let target_rv = node.0.metadata.resource_version.clone();
        let decision = match turn.as_mut() {
            Some(guard) if needs_block(&node.0) => Some(guard.allocate(node_name, &target_rv)),
            _ => None,
        };
        if let (Some(Assignment::Fence(fenced_rv)), Some(guard)) = (&decision, turn.as_mut()) {
            let current = node
                .0
                .metadata
                .annotations
                .as_ref()
                .and_then(|m| m.get(crate::node_ipam::FENCE_ANNOTATION))
                .map(String::as_str);
            let value = guard.fence_value(fenced_rv, current);
            let fence = crate::node_ipam::fence_node(node.0.clone(), fenced_rv, value);
            let fenced = client
                .update_typed(ctx, &Typed(fence), &UpdateOptions::default())
                .await;
            match fenced {
                // D19: settled only on evidence (a newer resourceVersion);
                // an elided or reverted update keeps the write pending (a
                // snapshot settles it) and the Node backs off.
                Ok(n) => {
                    wrote.push(n.0.metadata.resource_version.clone());
                    if guard.fenced(node_name, fenced_rv, &n.0.metadata.resource_version) {
                        continue;
                    }
                    return (Reconciled::Retry, Safety::Unsafe);
                }
                // Changed since: the old write committed (the Node names a
                // range) or never will; the next snapshot settles it.
                Err(e) if e.is_conflict() => continue,
                // Refused or ambiguous: the block stays held for this Node.
                Err(_) => return (Reconciled::Retry, Safety::Unsafe),
            }
        }
        let assign = match &decision {
            Some(Assignment::Write(cidr)) => Some(cidr.as_str()),
            _ => None,
        };
        // D23: a Node with no free block waits for one (requeued when a
        // block may have been freed); its other spec passes still apply.
        let done = if matches!(decision, Some(Assignment::Unavailable)) {
            Reconciled::Waiting
        } else {
            Reconciled::Done
        };
        if !apply_node_spec_pass(&mut node.0, assign, is_member, pass) {
            return (done, barrier_safety(&node.0, pass));
        }
        let written = client
            .update_typed(ctx, &Typed(node.0), &UpdateOptions::default())
            .await;
        // D27: an assignment settles only on evidence (a newer Node naming
        // the block); an elided one applied nothing and is retried with
        // backoff, one that committed something else is recomputed from a
        // fresh snapshot. Either way its block is freed now.
        let outcome = assign.map(|cidr| {
            crate::node_ipam::WriteOutcome::of_assignment(
                written.as_ref().map(|n| &n.0),
                &target_rv,
                cidr,
            )
        });
        if let (Some(guard), Some(outcome)) = (turn.as_mut(), outcome) {
            guard.record_outcome(node_name, outcome);
        }
        let unapplied = outcome == Some(crate::node_ipam::WriteOutcome::Rejected);
        drop(turn);
        if let Ok(n) = &written {
            wrote.push(n.0.metadata.resource_version.clone());
        }
        match written {
            Err(e) if e.is_conflict() => {}
            Ok(n) if unapplied => {
                // D27: an elided assignment applied nothing; D32: one that
                // advanced but left the Node naming no range is a failure
                // too (backoff). One that committed something else is
                // recomputed from a fresh snapshot.
                let empty = n.0.spec.pod_cidr.is_empty() && n.0.spec.pod_cidrs.is_empty();
                if empty
                    || !crate::node_ipam::fence_committed(
                        &target_rv,
                        &n.0.metadata.resource_version,
                    )
                {
                    return (Reconciled::Retry, barrier_safety(&n.0, pass));
                }
            }
            Ok(n) => return (done, barrier_safety(&n.0, pass)),
            Err(e) if e.is_not_found() => return (Reconciled::Gone, Safety::Unsafe),
            Err(_) => return (Reconciled::Retry, Safety::Unsafe),
        }
    }
    (Reconciled::Retry, Safety::Unsafe)
}

/// The node controller's periodic pass: every Node naming no range is
/// queued again ([`NodeQueue::wake_waiters`]; one in backoff keeps its
/// deadline), and so is every Node whose retry deadline passed untaken
/// ([`NodeQueue::requeue_overdue`]).
const NODE_RESYNC_PERIOD: Duration = Duration::from_secs(30);

/// Node names one Node informer event queues for reconciliation. A deletion
/// queues nothing and forgets ONLY the deleted incarnation's
/// [`HeartbeatTracker`] entry (matched by `metadata.uid`): a stale queued
/// deletion of a replaced Node never erases its replacement's state.
fn node_event_names(tracker: &HeartbeatTracker, ev: &InformerEvent<NodeObj>) -> Vec<String> {
    match ev {
        InformerEvent::Added(n) | InformerEvent::Resync(n) => vec![n.0.metadata.name.clone()],
        InformerEvent::Modified { new, .. } => vec![new.0.metadata.name.clone()],
        InformerEvent::Deleted(n) => {
            tracker.forget(&n.0.metadata.name, &n.0.metadata.uid);
            Vec::new()
        }
    }
}

impl SelfWrites {
    /// D32: `true` when `ev` carries a revision this controller wrote
    /// ([`SelfWrites::is_own`]); a deletion forgets the Node's revisions.
    fn is_own_event(&mut self, ev: &InformerEvent<NodeObj>) -> bool {
        match ev {
            InformerEvent::Added(n)
            | InformerEvent::Resync(n)
            | InformerEvent::Modified { new: n, .. } => {
                self.is_own(&n.0.metadata.name, &n.0.metadata.resource_version)
            }
            InformerEvent::Deleted(n) => {
                self.forget(&n.0.metadata.name);
                false
            }
        }
    }
}

/// One spec reconcile of `node_name` as the node controller runs it (agent
/// join on, no local Node): for the HA fencing tests in
/// `lease_fence`.
#[cfg(test)]
pub(crate) async fn reconcile_spec_for_test<C: RkClient>(
    client: &C,
    node_name: &str,
    ipam: &SharedIpam,
) -> bool {
    let ctx = RequestContext::new(node_controller_identity());
    Box::pin(reconcile_node_spec(
        client,
        &ctx,
        &HeartbeatTracker::default(),
        node_name,
        "",
        ipam,
        true,
        NodeHealthOwner::NodeLifecycle,
        None,
    ))
    .await
}

/// F-326 (d) + D8 + B2: REPORTS the overlap and inconsistency problems of
/// the synced informer store after a batch, so a range a third party wrote
/// after an allocation's snapshot is reported on the Nodes involved.
/// Informer delivery never changes the allocator (no occupancy, no
/// release): every allocation LISTs afresh under its exclusive turn
/// ([`crate::node_ipam::AllocationGuard::refresh`]).
fn report_ipam(ipam: &SharedIpam, nodes: &[Arc<NodeObj>]) {
    let nodes: Vec<&Node> = nodes.iter().map(|n| &n.0).collect();
    ipam.with(|a| a.report_snapshot(&nodes));
}

/// Logs and posts (best effort) the queued Node IPAM problems as Warning
/// Events on their Nodes.
///
/// F-223: a report carrying a legacy holder's re-registration steps is
/// re-rendered naming the DaemonSets on that holder that tolerate the
/// migration taint ([`crate::pod_cidr_migration::scan_tolerating_daemonsets`]).
/// The lookup is read-only (a Node get, pod and DaemonSet lists) and runs
/// under the in-process controller-manager identity, which already reads
/// pods and DaemonSets: the node controller's own role stays nodes and
/// events only (no RBAC change, no migration row). It runs once per new
/// report (reports are de-duplicated by message), never per loop.
pub(crate) async fn post_ipam_reports<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ipam: &SharedIpam,
) {
    let reports = ipam.with(crate::node_ipam::NodeCidrAllocator::take_reports);
    let policy = ipam.with(|a| a.policy());
    for mut r in reports {
        if let Some(h) = r.migration.as_ref() {
            let read = RequestContext::new(crate::authz::controller_manager_identity())
                .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
            let scan = Box::pin(crate::pod_cidr_migration::scan_tolerating_daemonsets(
                client, &read, &h.holder,
            ))
            .await;
            r.message = crate::node_ipam::no_free_block_legacy_message(policy, h, Some(&scan));
        }
        log::warn(
            "node-ipam",
            r.reason,
            format!(
                "node={} message={}",
                log::quote_value(&r.node),
                log::quote_value(&r.message)
            ),
        );
        Box::pin(crate::node_ipam::post_node_event(
            client,
            ctx,
            &r.node,
            "node-controller",
            r.reason,
            r.message,
        ))
        .await;
    }
}

/// Runs the in-process node-lifecycle controller (`system:controller:node-controller`)
/// bidirectionally reconciling `not-ready` taints and `spec.podCIDR` (Node
/// IPAM, [`crate::node_ipam`]) until `shutdown`.
pub async fn run_node_controller<C>(
    client: C,
    local_node_name: String,
    ipam: SharedIpam,
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_node_controller_with_ready(client, local_node_name, ipam, None, shutdown).await;
}

/// [`run_node_controller_with_join`] for a single-node server whose node
/// health is owned by this reconciler ([`NodeHealthOwner::Server`]).
pub async fn run_node_controller_with_ready<C>(
    client: C,
    local_node_name: String,
    ipam: SharedIpam,
    initial_reconcile_tx: Option<oneshot::Sender<bool>>,
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_node_controller_with_join(
        client,
        local_node_name,
        ipam,
        None,
        NodeHealthOwner::Server,
        initial_reconcile_tx,
        shutdown,
    )
    .await;
}

/// Same as [`run_node_controller`], signaling `initial_reconcile_tx` with `true`
/// once the initial pass over all persisted Nodes has completed cleanly
/// (every abandoned Node with `name != local_node_name` cordoned and, with
/// [`NodeHealthOwner::Server`], tainted `not-ready:NoSchedule`).
///
/// With `lease_grace` (agent-join mode), Nodes other than `local_node_name`
/// are joined agents: never cordoned as abandoned, the `not-ready` taint
/// follows their Ready condition, and every node-monitor period
/// (`min(5s, grace / 2)`) a worker whose `kube-node-lease` Lease is older
/// than `grace` is tainted `node.kubernetes.io/unreachable:NoSchedule` until
/// it renews again, so a powered-off worker stops receiving new Pods.
///
/// With [`NodeHealthOwner::NodeLifecycle`] the taint / Lease handling above
/// is the NodeLifecycle controller's (with `lease_grace` as its
/// `node-monitor-grace-period`); this reconciler assigns `spec.podCIDR`,
/// cordons abandoned Nodes (NodeLifecycle taints them once it judges their
/// stale heartbeat), and — in the INITIAL pass only, before the scheduler
/// and NodeLifecycle start — marks a joined worker whose persisted Lease
/// already expired `Unknown` + `unreachable:NoSchedule`, and taints every
/// joined worker that is not currently `Ready=True` (`TaintPass::Barrier`).
///
/// With [`NodeHealthOwner::Server`] a worker's heartbeat age advances on the
/// monotonic clock while its heartbeat is unchanged (`HeartbeatTracker`),
/// so a future-dated heartbeat cannot keep a dead worker schedulable.
///
/// F-326 D26: with `lease_grace` (agent join), every worker found at
/// startup (every Node but `local_node_name`) stays behind its health
/// barrier until a pass establishes it is safe on the version it read or
/// wrote back ([`Safety`]): tainted `unreachable` / `not-ready`
/// `NoSchedule`, or a fresh heartbeat with `Ready=True`, or gone. Until then
/// each pass applies [`TaintPass::Barrier`] (or the server's own taint
/// pass) and an unsafe outcome is retried through the work queue, whatever
/// the IPAM outcome; other Nodes and the allocation queue proceed. This
/// gates no scheduling: each scheduler run holds the Nodes it listed until
/// it observes their Lease renewals itself (F-326 r11,
/// `rk_scheduler::RenewalGateOptions`).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub async fn run_node_controller_with_join<C>(
    client: C,
    local_node_name: String,
    ipam: SharedIpam,
    lease_grace: LeaseGrace,
    health: NodeHealthOwner,
    mut initial_reconcile_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(node_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let node_inf = match factory.informer::<NodeObj>() {
        Ok(inf) => inf,
        Err(e) => {
            log::error(
                "node-controller",
                "start_failed",
                format!("error={}", log::quote_value(&format!("node informer: {e}"))),
            );
            if let Some(tx) = initial_reconcile_tx.take() {
                let _sent = tx.send(false);
            }
            return;
        }
    };
    let mut node_sub = match node_inf.subscribe(sub) {
        Ok(s) => s,
        Err(e) => {
            log::error(
                "node-controller",
                "start_failed",
                format!(
                    "error={}",
                    log::quote_value(&format!("subscribe nodes: {e}"))
                ),
            );
            if let Some(tx) = initial_reconcile_tx.take() {
                let _sent = tx.send(false);
            }
            return;
        }
    };
    let handle = match factory.start() {
        Ok(h) => h,
        Err(e) => {
            log::error(
                "node-controller",
                "start_failed",
                format!(
                    "error={}",
                    log::quote_value(&format!("start informer: {e}"))
                ),
            );
            if let Some(tx) = initial_reconcile_tx.take() {
                let _sent = tx.send(false);
            }
            return;
        }
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        log::error(
            "node-controller",
            "start_failed",
            "error=\"cache sync failed or cancelled\"",
        );
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(false);
        }
        handle.shutdown_and_join().await;
        return;
    }

    let tracker = HeartbeatTracker::default();
    // F-326 D3/D4: the first pass starts from ONE fresh snapshot of every
    // Node (members or not: every named range is occupied).
    let listed = {
        let mut turn = ipam.begin_allocation().await;
        turn.refresh(&client, &ctx).await
    };
    let names: Vec<String> = match listed {
        Ok(nodes) => nodes.into_iter().map(|n| n.metadata.name).collect(),
        Err(e) => {
            log::error(
                "node-controller",
                "start_failed",
                format!("error={}", log::quote_value(&format!("list nodes: {e}"))),
            );
            if let Some(tx) = initial_reconcile_tx.take() {
                let _sent = tx.send(false);
            }
            handle.shutdown_and_join().await;
            return;
        }
    };
    // F-326 D21-D24: every Node is reconciled through ONE per-Node queue
    // ([`NodeQueue`]), the first pass included: a failure is retried after
    // that Node's own backoff and never stops the controller. The startup
    // signal (`initial_reconcile_tx`) is sent once the first pass processed
    // every listed Node (done, waiting for a block, or queued for a
    // retry). D26: a worker whose barrier is not yet safe is retried until
    // it is safe or gone.
    let mut held: BTreeSet<String> = match lease_grace {
        Some(_) => names
            .iter()
            .filter(|n| **n != local_node_name)
            .cloned()
            .collect(),
        None => BTreeSet::new(),
    };
    let mut queue = NodeQueue::new();
    // D32: this controller's own Node writes coming back as events.
    let mut own_writes = SelfWrites::default();
    let mut first_pass: BTreeSet<String> = names.iter().cloned().collect();
    queue.enqueue_all(names);
    if first_pass.is_empty() {
        if let Some(tx) = initial_reconcile_tx.take() {
            let _sent = tx.send(true);
        }
    }
    log::info(
        "node-controller",
        "started",
        format!("node={}", log::quote_value(&local_node_name)),
    );

    let monitor_period = lease_grace.map_or(Duration::from_secs(3600), |g| {
        (g / 2).clamp(Duration::from_millis(100), Duration::from_secs(5))
    });
    let mut monitor = tokio::time::interval(monitor_period);
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut resync = tokio::time::interval(NODE_RESYNC_PERIOD);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let lacking = |inf: &rk_informer::SharedIndexInformer<NodeObj>| -> Vec<String> {
        inf.lister()
            .snapshot()
            .list_all()
            .into_iter()
            .filter(|n| n.0.spec.pod_cidr.is_empty() && n.0.spec.pod_cidrs.is_empty())
            .map(|n| n.0.metadata.name.clone())
            .collect()
    };
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            Some(ev) = node_sub.recv() => {
                let deleted = matches!(ev, InformerEvent::Deleted(_));
                // D32: an event carrying exactly a revision this controller
                // wrote neither runs the Node now nor clears its backoff;
                // every other event queues it (upstream `Add`).
                {
                    let _own = own_writes.is_own_event(&ev);
                    queue.enqueue_all(node_event_names(&tracker, &ev));
                }
                if deleted {
                    // D23: a deletion may free a block.
                    queue.wake_waiters(lacking(&node_inf));
                }
                continue;
            }
            _ = monitor.tick(), if lease_grace.is_some() && health == NodeHealthOwner::Server => {
                queue.enqueue_all(
                    node_inf
                        .lister()
                        .snapshot()
                        .list_all()
                        .into_iter()
                        .map(|n| n.0.metadata.name.clone())
                        .filter(|n| *n != local_node_name),
                );
                continue;
            }
            _ = resync.tick() => {
                queue.wake_waiters(lacking(&node_inf));
                queue.requeue_overdue();
                continue;
            }
            // A block freed outside a Node event (a refused or fenced
            // write, a released pin, a settled snapshot).
            () = ipam.released() => {
                queue.wake_waiters(lacking(&node_inf));
                continue;
            }
            Some(item) = queue.next() => {
                let name: String = item.clone();
                let first = first_pass.remove(&name);
                let behind = held.contains(&name);
                let mut wrote = Vec::new();
                let (outcome, safety) = Box::pin(reconcile_node_outcome(
                    &client,
                    &ctx,
                    &tracker,
                    &name,
                    &local_node_name,
                    &ipam,
                    lease_grace,
                    health,
                    behind,
                    &mut wrote,
                ))
                .await;
                own_writes.record(&name, wrote);
                // D26: a held worker leaves the barrier only once safe or
                // gone; until then it is retried, whatever the IPAM outcome.
                let outcome = match (behind, outcome, safety) {
                    (false, o, _) => o,
                    (true, Reconciled::Gone, _) => {
                        held.remove(&name);
                        Reconciled::Gone
                    }
                    (true, o, Safety::Tainted | Safety::Live) => {
                        held.remove(&name);
                        o
                    }
                    (true, _, Safety::Unsafe | Safety::Unchecked) => Reconciled::Retry,
                };
                match outcome {
                    Reconciled::Done | Reconciled::Gone => queue.forget(&name),
                    Reconciled::Waiting => queue.wait_for_block(&name),
                    Reconciled::Retry => {
                        log::warn(
                            "node-controller",
                            "reconcile_failed",
                            format!(
                                "node={} first_pass={first}",
                                log::quote_value(&name)
                            ),
                        );
                        queue.add_rate_limited(name);
                    }
                }
                drop(item);
                if first && first_pass.is_empty() {
                    if let Some(tx) = initial_reconcile_tx.take() {
                        let _sent = tx.send(true);
                    }
                }
            }
            else => break,
        }
        report_ipam(&ipam, &node_inf.lister().snapshot().list_all());
        post_ipam_reports(&client, &ctx, &ipam).await;
    }
    queue.shut_down();
    handle.shutdown_and_join().await;
    log::info("node-controller", "stopped", "");
}

/// Runs the in-process default-ServiceAccount controller
/// (`system:controller:serviceaccount-controller`) watching BOTH `Namespaces`
/// and `ServiceAccounts` with bounded exponential backoff retries until `shutdown`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub async fn run_default_sa_controller<C>(client: C, automount: bool, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(serviceaccount_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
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
        log::error(
            "default-sa-controller",
            "start_failed",
            "error=\"failed to register namespace/serviceaccount informers\"",
        );
        return;
    };
    let (Ok(mut ns_sub), Ok(mut sa_sub)) = (ns_inf.subscribe(sub), sa_inf.subscribe(sub)) else {
        log::error(
            "default-sa-controller",
            "start_failed",
            "error=\"failed to subscribe namespace/serviceaccount informers\"",
        );
        return;
    };
    let Ok(handle) = factory.start() else {
        log::error(
            "default-sa-controller",
            "start_failed",
            "error=\"failed to start informer factory\"",
        );
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        log::error(
            "default-sa-controller",
            "start_failed",
            "error=\"cache sync failed or cancelled\"",
        );
        handle.shutdown_and_join().await;
        return;
    }
    log::info("default-sa-controller", "started", "");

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
    log::info("default-sa-controller", "stopped", "");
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
        Err(e) => {
            if !retries.contains_key(namespace) {
                log::warn(
                    "default-sa-controller",
                    "reconcile_failed",
                    format!(
                        "namespace={} error={}",
                        log::quote_value(namespace),
                        log::quote_value(&e.to_string())
                    ),
                );
            }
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

/// Runs the in-process DRA `ResourceClaim` lifecycle controller
/// (`system:controller:resource-claim-controller`) watching `Pods`,
/// `ResourceClaims`, and `ResourceClaimTemplates` until `shutdown`.
pub async fn run_resourceclaim_controller<C>(client: C, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(resourceclaim_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let (Ok(pods), Ok(claims), Ok(templates)) = (
        factory.informer::<Kube<Pod>>(),
        factory.informer::<Kube<ResourceClaim>>(),
        factory.informer::<Kube<ResourceClaimTemplate>>(),
    ) else {
        return;
    };
    let inf = ResourceClaimInformers {
        pods,
        claims,
        templates,
    };
    let cctx = ControllerContext::new(
        client.clone(),
        LiveWriteSink::new(client),
        ctx,
        RuntimeClock::System,
    );
    let Ok(ctrl) = ResourceClaimController::new(cctx, &inf).into_controller(
        ControllerConfig::new("resourceclaim-controller").with_max_concurrent_reconciles(2),
        &inf,
    ) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if synced {
        let _stats = ctrl.run(shutdown).await;
    }
    handle.shutdown_and_join().await;
}

/// Runs the in-process DRA device taint eviction controller
/// (`system:controller:device-taint-eviction-controller`, KEP-5055) watching
/// `Pods`, `ResourceClaims`, `ResourceSlices` and `DeviceTaintRules` until
/// `shutdown`.
///
/// Upstream v1.37.3 enables it by default (`DRADeviceTaints` and
/// `DRADeviceTaintRules` are GA and default-on), so the server always runs
/// it: pods whose allocated devices carry an untolerated `NoExecute` taint
/// get `DisruptionTarget=True` and are deleted, and every `DeviceTaintRule`
/// gets its `EvictionInProgress` status condition (see
/// [`rk_controller_manager::devicetainteviction`]).
pub async fn run_device_taint_eviction_controller<C>(client: C, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(device_taint_eviction_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let (Ok(pods), Ok(claims), Ok(slices), Ok(rules)) = (
        factory.informer::<Kube<Pod>>(),
        factory.informer::<Kube<ResourceClaim>>(),
        factory.informer::<Kube<ResourceSlice>>(),
        factory.informer::<Kube<DeviceTaintRule>>(),
    ) else {
        return;
    };
    let inf = DeviceTaintEvictionInformers {
        pods,
        claims,
        slices,
        rules,
    };
    let cctx = ControllerContext::new(
        client.clone(),
        LiveWriteSink::new(client),
        ctx,
        RuntimeClock::System,
    );
    let Ok(ctrl) = DeviceTaintEvictionController::new(cctx, &inf).into_controller(
        ControllerConfig::new(rk_controller_manager::devicetainteviction::CONTROLLER_NAME)
            .with_max_concurrent_reconciles(2),
        &inf,
    ) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if synced {
        let _stats = ctrl.run(shutdown).await;
    }
    handle.shutdown_and_join().await;
}

#[cfg(test)]
mod tests {
    use rk_api_coordination::Lease;
    use rk_api_core::NodeCondition;
    use rk_api_core::core_v1::{Container, Pod, ResourceRequirements};
    use rk_api_meta::Quantity;
    use rk_api_meta::Time;
    use rk_client_api::{
        ClientError, CollectionRef, DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions,
        DeleteResult, EncodedBody, ListOptions, ListResult, MappedWatchStream, ObjectRef,
        PatchBody, PatchOptions, RawObject, ResourceObject, Subresource, WatchOptions,
    };
    use rk_controller_manager::workloads::common::{
        TAINT_DISK_PRESSURE, TAINT_MEMORY_PRESSURE, TAINT_NETWORK_UNAVAILABLE, TAINT_PID_PRESSURE,
    };
    use rk_kubelet::clock::SystemClock;
    use rk_kubelet::fake::{FakeApiServer, FakeWatch};
    use rk_scheduler::{
        CycleOutcome, FakeClock, NodeObject, PodObject, SchedulerCore, SchedulerOptions,
    };

    use super::*;

    /// A one-block (`10.244.0.0/24`) Node IPAM whose block is already the
    /// local node `cp`'s, as after the server's own claim.
    fn test_ipam() -> SharedIpam {
        let policy =
            crate::node_ipam::NodeCidrPolicy::new("10.244.0.0/24".parse().unwrap(), 24).unwrap();
        let ipam = SharedIpam::new(policy);
        assert_eq!(ipam.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        ipam
    }

    fn cond(ty: &str, status: &str, hb_unix: i64) -> NodeCondition {
        NodeCondition {
            type_: ty.to_owned(),
            status: status.to_owned(),
            last_heartbeat_time: Time::from_unix_seconds(hb_unix),
            last_transition_time: Time::from_unix_seconds(hb_unix),
            reason: format!("{ty}Reason"),
            message: format!("{ty} message"),
        }
    }

    fn taint(key: &str, value: &str, effect: &str) -> Taint {
        Taint {
            key: key.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            time_added: None,
        }
    }

    #[test]
    fn heartbeat_is_fresh_uses_newest_valid_lease_or_ready_condition() {
        let grace = Duration::from_secs(40);
        let now = 10_000;
        let mut node = Node::default();
        node.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        node.status.conditions = vec![cond("Ready", "True", now - 5)];

        // Astra R2 P1-1: fresh Ready=True (5s old) beats expired Lease (45s old).
        assert!(heartbeat_is_fresh(
            &node,
            Some(MicroTime::from_unix(now - 45, 0)),
            now,
            grace,
        ));
        // Fresh Lease (5s old) beats expired Ready heartbeat (600s old).
        node.status.conditions = vec![cond("Ready", "True", now - 600)];
        assert!(heartbeat_is_fresh(
            &node,
            Some(MicroTime::from_unix(now - 5, 0)),
            now,
            grace,
        ));
        // Both expired (>= grace): stale.
        assert!(!heartbeat_is_fresh(
            &node,
            Some(MicroTime::from_unix(now - 40, 0)),
            now,
            grace,
        ));
        assert!(!heartbeat_is_fresh(
            &node,
            Some(MicroTime::from_unix(now - 45, 0)),
            now,
            grace,
        ));
        // Zero/pre-epoch Lease renewTime falls back to valid Ready heartbeat.
        node.status.conditions = vec![cond("Ready", "True", now - 10)];
        assert!(heartbeat_is_fresh(
            &node,
            Some(MicroTime::from_unix(0, 0)),
            now,
            grace,
        ));
        // Neither valid: falls back to creationTimestamp.
        node.status.conditions.clear();
        node.metadata.creation_timestamp = Time::from_unix_seconds(now - 10);
        assert!(heartbeat_is_fresh(&node, None, now, grace));
        node.metadata.creation_timestamp = Time::from_unix_seconds(now - 40);
        assert!(!heartbeat_is_fresh(&node, None, now, grace));
        // Future clock skew is fresh.
        node.status.conditions = vec![cond("Ready", "True", now + 60)];
        assert!(heartbeat_is_fresh(&node, None, now, grace));
    }

    #[test]
    fn sync_server_condition_taints_reconciles_managed_and_preserves_custom() {
        let mut node = Node::default();
        node.status.conditions = vec![
            cond("Ready", "True", 100),
            cond("DiskPressure", "False", 100),
            cond("MemoryPressure", "False", 100),
            cond("PIDPressure", "False", 100),
            cond("NetworkUnavailable", "False", 100),
        ];
        let custom_ns = taint("example.com/team", "red", NO_SCHEDULE);
        let custom_ne = taint("example.com/dedicated", "gpu", NO_EXECUTE);
        let custom_pref = taint("example.com/spot", "true", "PreferNoSchedule");
        node.spec.taints = vec![
            taint(TAINT_NOT_READY, "", NO_SCHEDULE),
            taint(TAINT_UNREACHABLE, "", NO_SCHEDULE),
            taint(TAINT_DISK_PRESSURE, "", NO_SCHEDULE),
            taint(TAINT_MEMORY_PRESSURE, "", NO_SCHEDULE),
            taint(TAINT_PID_PRESSURE, "", NO_SCHEDULE),
            taint(TAINT_NETWORK_UNAVAILABLE, "", NO_SCHEDULE),
            taint(TAINT_UNSCHEDULABLE, "", NO_SCHEDULE),
            taint(TAINT_NOT_READY, "", NO_EXECUTE),
            taint(TAINT_UNREACHABLE, "", NO_EXECUTE),
            custom_ns.clone(),
            custom_ne.clone(),
            custom_pref.clone(),
        ];

        assert!(sync_server_condition_taints(&mut node, true, true));
        assert_eq!(
            node.spec.taints,
            vec![custom_ns.clone(), custom_ne.clone(), custom_pref.clone()]
        );
        assert!(!sync_server_condition_taints(&mut node, true, true));

        // Active conditions add their corresponding managed NoSchedule taints.
        node.status.conditions = vec![
            cond("Ready", "True", 100),
            cond("DiskPressure", "True", 100),
            cond("NetworkUnavailable", "True", 100),
        ];
        assert!(sync_server_condition_taints(&mut node, true, true));
        assert!(has_no_schedule(&node, TAINT_DISK_PRESSURE));
        assert!(has_no_schedule(&node, TAINT_NETWORK_UNAVAILABLE));
        assert!(node.spec.taints.contains(&custom_ns));

        // Clearing DiskPressure removes only disk-pressure while preserving network-unavailable and custom taints.
        node.status.conditions = vec![
            cond("Ready", "True", 100),
            cond("DiskPressure", "False", 100),
            cond("NetworkUnavailable", "True", 100),
        ];
        assert!(sync_server_condition_taints(&mut node, true, true));
        assert!(!has_no_schedule(&node, TAINT_DISK_PRESSURE));
        assert!(has_no_schedule(&node, TAINT_NETWORK_UNAVAILABLE));
        assert!(node.spec.taints.contains(&custom_ns));

        // Abandoned former node keeps not-ready:NoSchedule even when Ready=True.
        assert!(sync_server_condition_taints(&mut node, false, true));
        assert!(has_no_schedule(&node, TAINT_NOT_READY));

        // Unreachable joined worker gets unreachable:NoSchedule.
        assert!(sync_server_condition_taints(&mut node, true, false));
        assert!(has_no_schedule(&node, TAINT_UNREACHABLE));
    }

    type Hook = Arc<dyn Fn(&FakeApiServer) + Send + Sync>;

    /// Wraps [`FakeApiServer`] and fires an optional one-shot hook right before
    /// `update` or `update_subresource` so tests can deterministically inject a
    /// concurrent kubelet heartbeat + `409 Conflict` race.
    #[derive(Clone)]
    struct RaceClient {
        inner: FakeApiServer,
        on_update: Option<Hook>,
        on_update_status: Option<Hook>,
        fired_update: Arc<AtomicBool>,
        fired_status: Arc<AtomicBool>,
    }

    impl RaceClient {
        fn new(
            inner: FakeApiServer,
            on_update: Option<Hook>,
            on_update_status: Option<Hook>,
        ) -> Self {
            Self {
                inner,
                on_update,
                on_update_status,
                fired_update: Arc::new(AtomicBool::new(false)),
                fired_status: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl RkClient for RaceClient {
        type Watch = FakeWatch;
        type TypedWatch<T: ResourceObject> = MappedWatchStream<FakeWatch, T>;

        fn get(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            opts: &GetOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            <FakeApiServer as RkClient>::get(&self.inner, ctx, target, opts)
        }

        fn list(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &ListOptions,
        ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
            <FakeApiServer as RkClient>::list(&self.inner, ctx, collection, opts)
        }

        fn create(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            body: EncodedBody,
            opts: &CreateOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            <FakeApiServer as RkClient>::create(&self.inner, ctx, collection, body, opts)
        }

        fn update(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            body: EncodedBody,
            opts: &UpdateOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            if target.gvr.resource == "nodes" {
                if let Some(hook) = self
                    .on_update
                    .as_ref()
                    .filter(|_| !self.fired_update.swap(true, Ordering::SeqCst))
                {
                    hook(&self.inner);
                }
            }
            self.inner.update(ctx, target, body, opts)
        }

        fn patch(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            patch: PatchBody,
            opts: &PatchOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.patch(ctx, target, patch, opts)
        }

        fn delete(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            opts: &DeleteOptions,
        ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
            <FakeApiServer as RkClient>::delete(&self.inner, ctx, target, opts)
        }

        fn delete_collection(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &DeleteCollectionOptions,
        ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
            self.inner.delete_collection(ctx, collection, opts)
        }

        fn watch(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &WatchOptions,
        ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
            self.inner.watch(ctx, collection, opts)
        }

        fn watch_typed<T: ResourceObject>(
            &self,
            ctx: &RequestContext,
            namespace: NamespaceScope,
            opts: &WatchOptions,
        ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
            <FakeApiServer as RkClient>::watch_typed(&self.inner, ctx, namespace, opts)
        }

        fn get_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            subresource: &Subresource,
            opts: &GetOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.get_subresource(ctx, target, subresource, opts)
        }

        fn update_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            subresource: &Subresource,
            body: EncodedBody,
            opts: &UpdateOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            if target.gvr.resource == "nodes" && *subresource == Subresource::Status {
                if let Some(hook) = self
                    .on_update_status
                    .as_ref()
                    .filter(|_| !self.fired_status.swap(true, Ordering::SeqCst))
                {
                    hook(&self.inner);
                }
            }
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
        }

        fn patch_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            subresource: &Subresource,
            patch: PatchBody,
            opts: &PatchOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner
                .patch_subresource(ctx, target, subresource, patch, opts)
        }

        fn create_subresource(
            &self,
            ctx: &RequestContext,
            target: &ObjectRef,
            subresource: &Subresource,
            body: EncodedBody,
            opts: &CreateOptions,
        ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner
                .create_subresource(ctx, target, subresource, body, opts)
        }
    }

    /// A joined worker Node `name` created at `created_unix`.
    fn worker_node(name: &str, created_unix: i64, conds: Vec<NodeCondition>) -> Node {
        let mut node = Node::default();
        node.metadata.name = name.to_owned();
        node.metadata.creation_timestamp = Time::from_unix_seconds(created_unix);
        node.metadata.labels = Some(BTreeMap::from([(
            "kubernetes.io/hostname".to_owned(),
            name.to_owned(),
        )]));
        node.status.conditions = conds;
        node.status.allocatable = Some(BTreeMap::from([
            ("cpu".to_owned(), Quantity::parse("4").unwrap()),
            ("memory".to_owned(), Quantity::parse("8Gi").unwrap()),
            ("pods".to_owned(), Quantity::parse("110").unwrap()),
        ]));
        node
    }

    async fn seed_stale_worker(api: &FakeApiServer, name: &str, conds: Vec<NodeCondition>) {
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let node = worker_node(name, old, conds);
        api.create_typed(&ctx, &Typed(node), &CreateOptions::default())
            .await
            .unwrap();
        let mut lease = Lease::default();
        lease.metadata.name = name.to_owned();
        lease.metadata.namespace = rk_authz::NODE_LEASE_NAMESPACE.to_owned();
        lease.spec.renew_time = Some(MicroTime::from_unix(old, 0));
        api.create_typed(&ctx, &Typed(lease), &CreateOptions::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn conflict_retry_rechecks_freshness_on_status_update() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;

        // Kubelet posts fresh Ready=True right before update_status -> 409 Conflict;
        // retry sees fresh heartbeat and aborts BOTH Unknown marking AND unreachable taint.
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-status-race", vec![cond("Ready", "True", old)]).await;
        let race = RaceClient::new(
            api.clone(),
            None,
            Some(Arc::new(|srv| {
                let ctx = RequestContext::new(node_controller_identity());
                let fut = async {
                    let mut n = srv
                        .get_typed::<NodeObj>(
                            &ctx,
                            NamespaceScope::Cluster,
                            "w-status-race",
                            &GetOptions::default(),
                        )
                        .await
                        .unwrap();
                    n.0.status.conditions = vec![cond("Ready", "True", unix_now())];
                    srv.update_status(&ctx, &n, &UpdateOptions::default())
                        .await
                        .unwrap();
                };
                futures_poll_ready(fut);
            })),
        );
        assert!(
            reconcile_node(
                &race,
                &ctx,
                &HeartbeatTracker::default(),
                "w-status-race",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        let after = api
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "w-status-race",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert!(
            node_is_ready(&after),
            "fresh Ready=True must not be overwritten on 409 retry"
        );
        assert!(
            !has_no_schedule(&after, TAINT_UNREACHABLE),
            "recovered worker must not be tainted unreachable:NoSchedule"
        );
    }

    /// Renews `kube-node-lease/<name>` to now (a Lease-only heartbeat).
    fn renew_lease_now(srv: &FakeApiServer, name: &str) {
        set_lease_renew(srv, name, unix_now());
    }

    /// Writes `kube-node-lease/<name>` `spec.renewTime = unix` (a kubelet
    /// renewal stamped by the worker's possibly skewed clock).
    fn set_lease_renew(srv: &FakeApiServer, name: &str, unix: i64) {
        let ctx = RequestContext::new(node_controller_identity());
        futures_poll_ready(async {
            let mut l = srv
                .get_typed::<LeaseObj>(
                    &ctx,
                    NamespaceScope::Namespaced(rk_authz::NODE_LEASE_NAMESPACE.to_owned()),
                    name,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            l.0.spec.renew_time = Some(MicroTime::from_unix(unix, 0));
            srv.update_typed(&ctx, &l, &UpdateOptions::default())
                .await
                .unwrap();
        });
    }

    /// Kubelet posts a fresh `Ready=True` status for `name`.
    fn post_ready_true(srv: &FakeApiServer, name: &str) {
        let ctx = RequestContext::new(node_controller_identity());
        futures_poll_ready(async {
            let mut n = srv
                .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap();
            n.0.status.conditions = vec![cond("Ready", "True", unix_now())];
            srv.update_status(&ctx, &n, &UpdateOptions::default())
                .await
                .unwrap();
        });
    }

    /// Bumps the Node's `resourceVersion` via an unrelated label update.
    fn bump_node_rv(srv: &FakeApiServer, name: &str) {
        let ctx = RequestContext::new(node_controller_identity());
        futures_poll_ready(async {
            let mut n = srv
                .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap();
            n.0.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert("race".to_owned(), "1".to_owned());
            srv.update_typed(&ctx, &n, &UpdateOptions::default())
                .await
                .unwrap();
        });
    }

    async fn get_node(api: &FakeApiServer, name: &str) -> Node {
        let ctx = RequestContext::new(node_controller_identity());
        api.get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
            .unwrap()
            .0
    }

    fn ready_status(node: &Node) -> Option<&str> {
        node_condition(node, "Ready").map(|c| c.status.as_str())
    }

    /// F-326 (c): a third-party Node that claims the block this controller
    /// computed, written between the snapshot and the assignment, plus a
    /// concurrent write to the target, makes the RV-preconditioned update
    /// conflict; the retry recomputes from a new snapshot and never hands
    /// out the claimed block.
    #[tokio::test]
    async fn a_conflict_recomputes_occupancy_from_a_new_snapshot() {
        let ctx = RequestContext::new(node_controller_identity());
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let mut fresh = Node::default();
        fresh.metadata.name = "a-new".to_owned();
        api.create(&fresh).unwrap();
        let race = RaceClient::new(
            api.clone(),
            Some(Arc::new(|srv| {
                let mut z = Node::default();
                z.metadata.name = "z-explicit".to_owned();
                z.spec.pod_cidrs = vec!["10.244.0.0/24".to_owned()];
                srv.create(&z).unwrap();
                let mut a = srv.get::<Node>("", "a-new").unwrap();
                a.metadata
                    .labels
                    .get_or_insert_with(Default::default)
                    .insert("race".to_owned(), "1".to_owned());
                srv.force_update(&a).unwrap();
            })),
            None,
        );
        let ipam = SharedIpam::new(
            crate::node_ipam::NodeCidrPolicy::new("10.244.0.0/16".parse().unwrap(), 24).unwrap(),
        );
        assert!(
            Box::pin(reconcile_node_spec(
                &race,
                &ctx,
                &HeartbeatTracker::default(),
                "a-new",
                "cp",
                &ipam,
                true,
                NodeHealthOwner::NodeLifecycle,
                None,
            ))
            .await
        );
        assert!(race.fired_update.load(Ordering::SeqCst), "race injected");
        let a = api.get::<Node>("", "a-new").unwrap();
        assert_eq!(a.spec.pod_cidrs, vec!["10.244.1.0/24".to_owned()]);
        assert_eq!(a.spec.pod_cidr, "10.244.1.0/24");
        let z = api.get::<Node>("", "z-explicit").unwrap();
        assert_eq!(z.spec.pod_cidrs, vec!["10.244.0.0/24".to_owned()]);
        assert_eq!(
            ipam.with(|al| al.assigned("a-new").map(str::to_owned)),
            Some("10.244.1.0/24".to_owned())
        );
    }

    #[tokio::test]
    async fn conflict_retry_rechecks_lease_freshness_on_spec_update() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let unknown = || {
            vec![
                cond("Ready", "Unknown", old),
                cond("MemoryPressure", "Unknown", old),
                cond("DiskPressure", "Unknown", old),
                cond("PIDPressure", "Unknown", old),
            ]
        };

        // Astra R3 P1-1: the kubelet renews ONLY its Lease right before the
        // spec update (409 Conflict via an unrelated Node write). The retry
        // sees a fresh Lease but `Ready` is still `Unknown`: a renewed Lease
        // alone never lets the worker leave the startup barrier untainted.
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-spec-race", unknown()).await;
        let race = RaceClient::new(
            api.clone(),
            Some(Arc::new(|srv| {
                renew_lease_now(srv, "w-spec-race");
                bump_node_rv(srv, "w-spec-race");
            })),
            None,
        );
        assert!(
            reconcile_node(
                &race,
                &ctx,
                &HeartbeatTracker::default(),
                "w-spec-race",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        assert!(
            race.fired_update.load(Ordering::SeqCst),
            "409 race injected"
        );
        let after = get_node(&api, "w-spec-race").await;
        assert_eq!(ready_status(&after), Some("Unknown"));
        assert!(
            has_no_schedule(&after, TAINT_UNREACHABLE),
            "a Lease-only renewal must not clear the barrier while Ready=Unknown"
        );

        // The kubelet renews its Lease AND posts `Ready=True` before the spec
        // update: the 409 retry rechecks BOTH and leaves the worker untainted.
        // A new store gets its own allocator (F-326 D8: snapshot RVs only
        // move forward within one store).
        let cidr = &test_ipam();
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-spec-ready", unknown()).await;
        let race = RaceClient::new(
            api.clone(),
            Some(Arc::new(|srv| {
                renew_lease_now(srv, "w-spec-ready");
                post_ready_true(srv, "w-spec-ready");
            })),
            None,
        );
        assert!(
            reconcile_node(
                &race,
                &ctx,
                &HeartbeatTracker::default(),
                "w-spec-ready",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        assert!(
            race.fired_update.load(Ordering::SeqCst),
            "409 race injected"
        );
        let after = get_node(&api, "w-spec-ready").await;
        assert!(node_is_ready(&after));
        assert!(
            !has_no_schedule(&after, TAINT_UNREACHABLE),
            "409 retry must recheck Lease + Ready before applying unreachable:NoSchedule"
        );
    }

    #[test]
    fn barrier_taint_requires_fresh_heartbeat_and_ready_true() {
        let mut node = Node::default();
        node.status.conditions = vec![cond("Ready", "True", 100)];
        assert_eq!(barrier_taint(&node, true), None);
        assert_eq!(barrier_taint(&node, false), Some(TAINT_UNREACHABLE));
        node.status.conditions = vec![cond("Ready", "Unknown", 100)];
        assert_eq!(barrier_taint(&node, true), Some(TAINT_UNREACHABLE));
        node.status.conditions = vec![cond("Ready", "False", 100)];
        assert_eq!(barrier_taint(&node, true), Some(TAINT_NOT_READY));
        node.status.conditions.clear();
        assert_eq!(barrier_taint(&node, true), Some(TAINT_NOT_READY));

        // Additive only: NodeLifecycle (not the barrier) lifts taints.
        let mut node = Node::default();
        node.status.conditions = vec![cond("Ready", "True", 100)];
        node.spec.taints = vec![taint(TAINT_UNREACHABLE, "", NO_SCHEDULE)];
        assert!(!apply_node_spec_pass(
            &mut node,
            None,
            true,
            TaintPass::Barrier { reachable: true },
        ));
        assert!(has_no_schedule(&node, TAINT_UNREACHABLE));
    }

    /// One scheduling cycle of the real `rk-scheduler` core (agent-join
    /// options: no `allowed_node` pin); `Some(node)` when it would bind.
    fn try_schedule(core: &mut SchedulerCore<Arc<FakeClock>>, clock: &FakeClock) -> Option<String> {
        clock.advance(Duration::from_secs(600));
        match core.schedule_one() {
            Some(CycleOutcome::Bind(req)) => Some(req.node),
            Some(CycleOutcome::Unschedulable(_)) | None => None,
            Some(other) => panic!("unexpected scheduling outcome {other:?}"),
        }
    }

    fn pending_pod() -> Pod {
        let mut p = Pod::default();
        p.metadata.namespace = "default".to_owned();
        p.metadata.name = "pending".to_owned();
        p.metadata.uid = "uid-pending".to_owned();
        p.metadata.resource_version = "1".to_owned();
        p.spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            image: "img".to_owned(),
            resources: ResourceRequirements {
                requests: Some(BTreeMap::from([
                    ("cpu".to_owned(), Quantity::parse("100m").unwrap()),
                    ("memory".to_owned(), Quantity::parse("64Mi").unwrap()),
                ])),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        }]);
        p.status.phase = "Pending".to_owned();
        p
    }

    /// Astra R3 P1-1 regression: the startup pass marks a previously
    /// untainted, expired worker `Ready=Unknown`, then its kubelet renews ONLY
    /// the Lease before the spec pass. The worker must stay tainted
    /// `unreachable:NoSchedule` and a pending Pod must not bind to it (the
    /// scheduler starts before NodeLifecycle) until `Ready=True` is restored.
    #[tokio::test]
    async fn lease_only_renewal_between_status_and_spec_keeps_pending_pod_off_worker() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;

        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-pod", vec![cond("Ready", "True", old)]).await;
        assert!(get_node(&api, "w-pod").await.spec.taints.is_empty());
        // The Lease renews right AFTER the status pass decided the worker is
        // stale (its `Ready=Unknown` write follows) and BEFORE the spec pass.
        let race = RaceClient::new(
            api.clone(),
            None,
            Some(Arc::new(|srv| renew_lease_now(srv, "w-pod"))),
        );
        assert!(
            reconcile_node(
                &race,
                &ctx,
                &HeartbeatTracker::default(),
                "w-pod",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        assert!(
            race.fired_status.load(Ordering::SeqCst),
            "Lease race injected"
        );
        let barrier = get_node(&api, "w-pod").await;
        assert_eq!(ready_status(&barrier), Some("Unknown"));
        assert!(
            has_no_schedule(&barrier, TAINT_UNREACHABLE),
            "Ready=Unknown worker must exit the startup barrier tainted"
        );

        // The scheduler (started next, before NodeLifecycle) cannot bind the
        // pending Pod to the barrier-tainted worker.
        let opts = SchedulerOptions::default();
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts, Arc::clone(&clock));
        core.on_node_event(&InformerEvent::Added(Arc::new(NodeObject(barrier.clone()))));
        core.on_pod_event(&InformerEvent::Added(Arc::new(PodObject(pending_pod()))));
        assert_eq!(try_schedule(&mut core, &clock), None);

        // Control: the same `Ready=Unknown` worker WITHOUT the taint (the
        // pre-fix barrier outcome) would receive the Pod.
        let mut untainted = barrier.clone();
        untainted.spec.taints.clear();
        let control_clock = FakeClock::new();
        let mut control = SchedulerCore::new(&opts, Arc::clone(&control_clock));
        control.on_node_event(&InformerEvent::Added(Arc::new(NodeObject(untainted))));
        control.on_pod_event(&InformerEvent::Added(Arc::new(PodObject(pending_pod()))));
        assert_eq!(
            try_schedule(&mut control, &control_clock).as_deref(),
            Some("w-pod")
        );

        // Lease keeps renewing, `Ready` still `Unknown`: still not schedulable.
        renew_lease_now(&api, "w-pod");
        let still = get_node(&api, "w-pod").await;
        assert!(has_no_schedule(&still, TAINT_UNREACHABLE));
        core.on_node_event(&InformerEvent::Modified {
            old: Arc::new(NodeObject(barrier)),
            new: Arc::new(NodeObject(still.clone())),
        });
        assert_eq!(try_schedule(&mut core, &clock), None);

        // `Ready=True` restored: NodeLifecycle lifts its managed taints (the
        // same reconciliation `sync_server_condition_taints` mirrors) and only
        // now does the Pod bind to the worker.
        post_ready_true(&api, "w-pod");
        let mut ready = get_node(&api, "w-pod").await;
        assert!(sync_server_condition_taints(&mut ready, true, true));
        let ready = api
            .update_typed(&ctx, &Typed(ready), &UpdateOptions::default())
            .await
            .unwrap()
            .0;
        assert!(node_is_ready(&ready) && ready.spec.taints.is_empty());
        core.on_node_event(&InformerEvent::Modified {
            old: Arc::new(NodeObject(still)),
            new: Arc::new(NodeObject(ready)),
        });
        assert_eq!(try_schedule(&mut core, &clock).as_deref(), Some("w-pod"));
    }

    /// Astra R3 P1-2 unit: with an expired Lease and a `Ready=True` heartbeat
    /// one hour in the FUTURE, the monotonic tracker expires the worker
    /// `grace` after first observing it — not `1h + grace` later.
    #[test]
    fn heartbeat_tracker_ages_future_dated_heartbeat_monotonically() {
        let grace = Duration::from_secs(40);
        let now_unix = 10_000;
        let mut node = Node::default();
        node.metadata.name = "w-future".to_owned();
        node.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        node.status.conditions = vec![cond("Ready", "True", now_unix + 3_600)];
        let renew = Some(MicroTime::from_unix(now_unix - 600, 0));
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);

        let tracker = HeartbeatTracker::default();
        // Seeded with the clamped (future => 0) persisted age.
        assert_eq!(tracker.observe(&node, renew, now_unix, t0), Duration::ZERO);
        assert!(tracker.observe(&node, renew, now_unix + 39, at(39)) < grace);
        assert!(tracker.observe(&node, renew, now_unix + 40, at(40)) >= grace);
        // The wall-clock check alone would keep it fresh for ~1h.
        assert!(heartbeat_is_fresh(&node, renew, now_unix + 40, grace));

        // Our own `Unknown` write is not a heartbeat: the age keeps advancing.
        let mut marked = node.clone();
        assert!(mark_conditions_unknown(
            &mut marked,
            Time::from_unix_seconds(now_unix + 41)
        ));
        tracker.record_own_write(&marked);
        assert!(tracker.observe(&marked, renew, now_unix + 45, at(45)) >= grace);

        // An OLDER Lease renewTime is not a heartbeat either.
        let older = Some(MicroTime::from_unix(now_unix - 900, 0));
        assert!(tracker.observe(&marked, older, now_unix + 46, at(46)) >= grace);

        // A NEWER Lease renewal resets the age to zero.
        let renewed = Some(MicroTime::from_unix(now_unix + 50, 0));
        assert_eq!(
            tracker.observe(&marked, renewed, now_unix + 50, at(50)),
            Duration::ZERO
        );
        assert!(tracker.observe(&marked, renewed, now_unix + 90, at(90)) >= grace);

        // A changed `Ready` heartbeat resets it too.
        let mut posted = marked.clone();
        posted.status.conditions = vec![cond("Ready", "True", now_unix + 91)];
        assert_eq!(
            tracker.observe(&posted, renewed, now_unix + 91, at(91)),
            Duration::ZERO
        );

        // A Node seen for the first time with an expired heartbeat is seeded
        // with its persisted age; a forgotten Node is re-seeded.
        let mut stale = Node::default();
        stale.metadata.name = "w-stale".to_owned();
        stale.status.conditions = vec![cond("Ready", "True", now_unix - 100)];
        assert_eq!(
            tracker.observe(&stale, None, now_unix, t0),
            Duration::from_secs(100)
        );
        tracker.forget("w-future", "");
        assert_eq!(
            tracker.observe(&node, renew, now_unix + 200, at(200)),
            Duration::ZERO
        );
    }

    /// Astra R3 P1-2 regression through the `--no-controllers` monitor pass
    /// ([`NodeHealthOwner::Server`]): an expired Lease plus a final
    /// `Ready=True` heartbeat one hour in the future keeps the worker
    /// schedulable only until `grace` elapses on the monotonic clock.
    #[tokio::test]
    async fn no_controllers_monitor_expires_future_dated_ready_heartbeat_after_grace() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(
            &api,
            "w-future",
            vec![cond("Ready", "True", unix_now() + 3_600)],
        )
        .await;
        let tracker = HeartbeatTracker::default();
        let pass = || {
            reconcile_node(
                &api,
                &ctx,
                &tracker,
                "w-future",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::Server,
                false,
            )
        };

        assert!(pass().await);
        let first = get_node(&api, "w-future").await;
        assert!(node_is_ready(&first));
        assert!(!has_no_schedule(&first, TAINT_UNREACHABLE));

        // `grace` (+1s) elapses on the monotonic clock with no new heartbeat
        // (the wall clock is not consulted again: the persisted heartbeat is
        // still ~1h in the future).
        {
            let mut seen = tracker.0.lock().unwrap();
            let entry = seen.get_mut("w-future").unwrap();
            entry.probe = entry
                .probe
                .checked_sub(grace + Duration::from_secs(1))
                .unwrap();
        }
        assert!(pass().await);
        let expired = get_node(&api, "w-future").await;
        assert_eq!(ready_status(&expired), Some("Unknown"));
        assert!(has_no_schedule(&expired, TAINT_UNREACHABLE));

        // Further passes keep it tainted (our own write is not a heartbeat).
        assert!(pass().await);
        let again = get_node(&api, "w-future").await;
        assert_eq!(ready_status(&again), Some("Unknown"));
        assert!(has_no_schedule(&again, TAINT_UNREACHABLE));

        // A real heartbeat (Lease renewal + kubelet `Ready=True`) resets the
        // age and lifts the taint.
        renew_lease_now(&api, "w-future");
        post_ready_true(&api, "w-future");
        assert!(pass().await);
        let back = get_node(&api, "w-future").await;
        assert!(node_is_ready(&back));
        assert!(!has_no_schedule(&back, TAINT_UNREACHABLE));
    }

    /// Replaces Node `name` under the same name (delete + recreate: a NEW
    /// UID) with a `Ready=True` heartbeat stamped `hb_unix` and NO Lease.
    fn replace_worker_without_lease(srv: &FakeApiServer, name: &str, hb_unix: i64) {
        srv.delete::<Lease>(rk_authz::NODE_LEASE_NAMESPACE, name, None)
            .unwrap();
        replace_worker_keeping_lease(srv, name, hb_unix);
    }

    /// Replaces Node `name` under the same name (delete + recreate: a NEW
    /// UID) with a `Ready=True` heartbeat stamped `hb_unix`, KEEPING its
    /// Lease (whose owner references still name the previous UID).
    fn replace_worker_keeping_lease(srv: &FakeApiServer, name: &str, hb_unix: i64) {
        let ctx = RequestContext::new(node_controller_identity());
        srv.delete::<Node>("", name, None).unwrap();
        let node = worker_node(name, hb_unix, vec![cond("Ready", "True", hb_unix)]);
        futures_poll_ready(srv.create_typed(&ctx, &Typed(node), &CreateOptions::default()))
            .unwrap();
    }

    /// The live Node `name`'s kubelet stamps `kube-node-lease/<name>` with
    /// that Node's CURRENT UID as its `v1/Node` owner (kubelet
    /// `setNodeOwnerFunc` on an empty owner list) and renews it at
    /// `renew_unix`.
    fn own_lease(srv: &FakeApiServer, name: &str, renew_unix: i64) {
        let ctx = RequestContext::new(node_controller_identity());
        futures_poll_ready(async {
            let node = srv
                .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap();
            let mut l = srv
                .get_typed::<LeaseObj>(
                    &ctx,
                    NamespaceScope::Namespaced(rk_authz::NODE_LEASE_NAMESPACE.to_owned()),
                    name,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            l.0.metadata.owner_references = vec![rk_api_meta::OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Node".to_owned(),
                name: name.to_owned(),
                uid: node.0.metadata.uid,
                controller: None,
                block_owner_deletion: None,
            }];
            l.0.spec.renew_time = Some(MicroTime::from_unix(renew_unix, 0));
            srv.update_typed(&ctx, &l, &UpdateOptions::default())
                .await
                .unwrap();
        });
    }

    async fn get_lease(api: &FakeApiServer, name: &str) -> Lease {
        let ctx = RequestContext::new(node_controller_identity());
        api.get_typed::<LeaseObj>(
            &ctx,
            NamespaceScope::Namespaced(rk_authz::NODE_LEASE_NAMESPACE.to_owned()),
            name,
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
    }

    /// Monotonic time `by` passes for `name`'s tracked heartbeat.
    fn age_tracker(tracker: &HeartbeatTracker, name: &str, by: Duration) {
        let mut seen = tracker.0.lock().unwrap();
        let entry = seen.get_mut(name).unwrap();
        entry.probe = entry.probe.checked_sub(by).unwrap();
    }

    /// The Node UID `tracker` currently tracks under `name`.
    fn tracked_uid(tracker: &HeartbeatTracker, name: &str) -> Option<String> {
        tracker.0.lock().unwrap().get(name).map(|e| e.uid.clone())
    }

    /// `true` when the real `rk-scheduler` core would bind a pending Pod to
    /// `node` (agent-join options: no `allowed_node` pin).
    fn would_bind_pending_pod(node: &Node) -> bool {
        let opts = SchedulerOptions::default();
        let clock = FakeClock::new();
        let mut core = SchedulerCore::new(&opts, Arc::clone(&clock));
        core.on_node_event(&InformerEvent::Added(Arc::new(NodeObject(node.clone()))));
        core.on_pod_event(&InformerEvent::Added(Arc::new(PodObject(pending_pod()))));
        try_schedule(&mut core, &clock).as_deref() == Some(node.metadata.name.as_str())
    }

    /// Astra R4 P1-1: the startup barrier's status pass marks Node A
    /// `Ready=Unknown`, then Node B replaces it under the same name (new UID)
    /// with a ten-minute-old `Ready=True` heartbeat and no Lease BEFORE the
    /// spec read. B is re-seeded from ITS persisted heartbeat age (its
    /// `Ready=True` is not a fresh transition from A's `Unknown`) and leaves
    /// the barrier tainted `unreachable:NoSchedule`.
    #[tokio::test]
    async fn replacement_node_before_spec_read_is_reseeded_and_stays_tainted() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-repl", vec![cond("Ready", "True", old)]).await;
        let tracker = HeartbeatTracker::default();

        assert_eq!(
            mark_node_status_unknown_if_stale(&api, &ctx, &tracker, "w-repl", grace).await,
            StaleStatusResult::MarkedUnknown
        );
        let a = get_node(&api, "w-repl").await;
        assert_eq!(ready_status(&a), Some("Unknown"));
        assert_eq!(
            tracked_uid(&tracker, "w-repl"),
            Some(a.metadata.uid.clone())
        );

        replace_worker_without_lease(&api, "w-repl", unix_now() - 600);
        let b = get_node(&api, "w-repl").await;
        assert_ne!(a.metadata.uid, b.metadata.uid, "replacement has a new UID");
        assert!(node_is_ready(&b));

        assert!(
            reconcile_node_spec(
                &api,
                &ctx,
                &tracker,
                "w-repl",
                "cp",
                cidr,
                true,
                NodeHealthOwner::NodeLifecycle,
                Some(grace),
            )
            .await
        );
        let after = get_node(&api, "w-repl").await;
        assert_eq!(after.metadata.uid, b.metadata.uid);
        assert!(
            has_no_schedule(&after, TAINT_UNREACHABLE),
            "replacement with a 10-minute-old Ready=True heartbeat must exit the barrier tainted"
        );
        assert_eq!(
            tracked_uid(&tracker, "w-repl"),
            Some(b.metadata.uid.clone())
        );
        assert!(!would_bind_pending_pod(&after));
    }

    /// Astra R4 P1-1 regression through the full startup barrier: Node A is
    /// marked `Ready=Unknown`; on the spec update Node B replaces it (new
    /// UID, ten-minute-old `Ready=True`, no Lease) -> `409 Conflict`. The
    /// retry re-seeds B from its persisted age, B stays tainted and does NOT
    /// receive a pending Pod, and A's queued deletion (processed after the
    /// initial pass) never erases B's tracking state.
    #[tokio::test]
    async fn replacement_node_on_spec_conflict_retry_never_receives_pending_pod() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-swap", vec![cond("Ready", "True", old)]).await;
        let a = get_node(&api, "w-swap").await;
        let tracker = HeartbeatTracker::default();
        let race = RaceClient::new(
            api.clone(),
            Some(Arc::new(|srv| {
                replace_worker_without_lease(srv, "w-swap", unix_now() - 600);
            })),
            None,
        );
        assert!(
            reconcile_node(
                &race,
                &ctx,
                &tracker,
                "w-swap",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        assert!(
            race.fired_update.load(Ordering::SeqCst),
            "replacement race injected"
        );
        let b = get_node(&api, "w-swap").await;
        assert_ne!(a.metadata.uid, b.metadata.uid, "replacement has a new UID");
        assert!(node_is_ready(&b), "B's own Ready=True is untouched");
        assert!(
            has_no_schedule(&b, TAINT_UNREACHABLE),
            "replacement with an expired heartbeat must exit the barrier tainted"
        );
        assert!(!would_bind_pending_pod(&b));
        // Control: the pre-fix (untainted) outcome would receive the Pod.
        let mut untainted = b.clone();
        untainted.spec.taints.clear();
        assert!(would_bind_pending_pod(&untainted));

        // A's deletion, queued during the initial pass, arrives now: it must
        // not erase B's state (re-seeding is UID-conditional, never by name).
        assert_eq!(
            tracked_uid(&tracker, "w-swap"),
            Some(b.metadata.uid.clone())
        );
        let names = node_event_names(&tracker, &InformerEvent::Deleted(Arc::new(Typed(a))));
        assert!(names.is_empty());
        assert_eq!(
            tracked_uid(&tracker, "w-swap"),
            Some(b.metadata.uid.clone())
        );
        // B's own deletion forgets it.
        let names = node_event_names(&tracker, &InformerEvent::Deleted(Arc::new(Typed(b))));
        assert!(names.is_empty());
        assert_eq!(tracked_uid(&tracker, "w-swap"), None);
    }

    /// Astra R4 P1-1 unit: UID-keyed re-seeding and UID-conditional
    /// forgetting. A stale deletion of A never wipes B's advancing age (a
    /// re-seed of B's future-dated heartbeat would reset it to zero).
    #[test]
    fn heartbeat_tracker_reseeds_replacement_uid_and_forgets_only_same_uid() {
        let grace = Duration::from_secs(40);
        let now_unix = 10_000;
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let mut a = Node::default();
        a.metadata.name = "w-uid".to_owned();
        a.metadata.uid = "uid-a".to_owned();
        a.status.conditions = vec![cond("Ready", "Unknown", now_unix - 600)];
        let tracker = HeartbeatTracker::default();
        assert_eq!(
            tracker.observe(&a, None, now_unix, t0),
            Duration::from_secs(600)
        );

        // B: ten-minute-old `Ready=True`, no Lease -> re-seeded at 600s, not 0.
        let mut b = a.clone();
        b.metadata.uid = "uid-b".to_owned();
        b.status.conditions = vec![cond("Ready", "True", now_unix - 600)];
        assert_eq!(
            tracker.observe(&b, None, now_unix + 1, at(1)),
            Duration::from_secs(601)
        );
        assert_eq!(tracked_uid(&tracker, "w-uid").as_deref(), Some("uid-b"));
        // Recording A's own write (stale UID) never touches B's entry.
        tracker.record_own_write(&a);
        assert_eq!(
            tracker.observe(&b, None, now_unix + 2, at(2)),
            Duration::from_secs(602)
        );

        // C: future-dated `Ready=True` -> seeded at 0, then ages past grace.
        let mut c = b.clone();
        c.metadata.uid = "uid-c".to_owned();
        c.status.conditions = vec![cond("Ready", "True", now_unix + 3_600)];
        assert_eq!(
            tracker.observe(&c, None, now_unix + 3, at(3)),
            Duration::ZERO
        );
        assert!(tracker.observe(&c, None, now_unix + 43, at(43)) >= grace);
        // Stale deletions of A and B leave C's advancing age intact.
        tracker.forget("w-uid", "uid-a");
        tracker.forget("w-uid", "uid-b");
        assert!(tracker.observe(&c, None, now_unix + 44, at(44)) >= grace);
        // C's own deletion forgets it (re-seeded on next sight).
        tracker.forget("w-uid", "uid-c");
        assert_eq!(tracked_uid(&tracker, "w-uid"), None);
        assert_eq!(
            tracker.observe(&c, None, now_unix + 45, at(45)),
            Duration::ZERO
        );
    }

    /// A Lease stamped with a previous Node incarnation's UID is flagged
    /// inherited (its `renewTime` is still reported, as the baseline).
    #[test]
    fn lease_renew_for_flags_previous_incarnation_lease() {
        let owner = |uid: &str| rk_api_meta::OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: "w".to_owned(),
            uid: uid.to_owned(),
            controller: None,
            block_owner_deletion: None,
        };
        let mut node = Node::default();
        node.metadata.uid = "uid-b".to_owned();
        let mut lease = Lease::default();
        lease.spec.renew_time = Some(MicroTime::from_unix(100, 0));
        let renew = lease.spec.renew_time;
        // No Node owner reference: not inherited.
        assert_eq!(lease_renew_for(&lease, &node), (renew, false));
        // Previous incarnation's Lease: inherited.
        lease.metadata.owner_references = vec![owner("uid-a")];
        assert_eq!(lease_renew_for(&lease, &node), (renew, true));
        // Also stamped with the live UID: not inherited.
        lease.metadata.owner_references.push(owner("uid-b"));
        assert_eq!(lease_renew_for(&lease, &node), (renew, false));
        // A Node without a UID never inherits.
        lease.metadata.owner_references = vec![owner("uid-a")];
        node.metadata.uid.clear();
        assert_eq!(lease_renew_for(&lease, &node), (renew, false));
    }

    /// Astra R4 P1-2 unit: Lease renewal history across a backward clock
    /// step on the monotonic tracker (`Ready` heartbeat unchanged throughout,
    /// as during the kubelet's 300s unchanged-status reporting interval).
    #[test]
    fn heartbeat_tracker_recognizes_renewals_after_backward_clock_step() {
        let grace = Duration::from_secs(40);
        let now_unix = 10_000;
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let lease = |unix| Some(MicroTime::from_unix(unix, 0));
        let future = lease(now_unix + 3_600);
        let mut node = Node::default();
        node.metadata.name = "w-clock".to_owned();
        node.metadata.uid = "uid-a".to_owned();
        node.status.conditions = vec![cond("Ready", "True", now_unix - 600)];

        // 1. Unchanged future Lease (worker died after writing +1h): every
        //    re-read of the same Lease is no renewal; it expires after grace.
        let tr = HeartbeatTracker::default();
        assert_eq!(tr.observe(&node, future, now_unix, t0), Duration::ZERO);
        assert!(tr.observe(&node, future, now_unix + 39, at(39)) < grace);
        assert!(tr.observe(&node, future, now_unix + 40, at(40)) >= grace);

        // 2. Future Lease, then ONE backward value and no further renewal:
        //    the candidate is not a heartbeat; it still expires after grace.
        let tr = HeartbeatTracker::default();
        let t1 = now_unix + 5;
        assert_eq!(tr.observe(&node, future, now_unix, t0), Duration::ZERO);
        assert_eq!(
            tr.observe(&node, lease(t1), now_unix + 5, at(5)),
            Duration::from_secs(5)
        );
        assert!(tr.observe(&node, lease(t1), now_unix + 39, at(39)) < grace);
        assert!(tr.observe(&node, lease(t1), now_unix + 40, at(40)) >= grace);
        // An even older value only replaces the candidate.
        assert!(tr.observe(&node, lease(t1 - 5), now_unix + 45, at(45)) >= grace);

        // 3. Future Lease, then corrected renewals every 10s: the second
        //    advancing renewal after the step is promoted and the worker stays
        //    fresh well past grace; once it stops renewing it expires.
        let tr = HeartbeatTracker::default();
        let t1 = now_unix + 10;
        assert_eq!(tr.observe(&node, future, now_unix, t0), Duration::ZERO);
        assert_eq!(
            tr.observe(&node, lease(t1), now_unix + 10, at(10)),
            Duration::from_secs(10)
        );
        for k in 1..=8 {
            assert_eq!(
                tr.observe(
                    &node,
                    lease(t1 + 10 * k),
                    t1 + 10 * k,
                    at(10 + 10 * k.unsigned_abs())
                ),
                Duration::ZERO,
                "corrected renewal {k} is a heartbeat"
            );
        }
        // Re-reading the same Lease is no renewal.
        assert_eq!(
            tr.observe(&node, lease(t1 + 80), t1 + 109, at(119)),
            Duration::from_secs(29)
        );
        assert!(tr.observe(&node, lease(t1 + 80), t1 + 120, at(130)) >= grace);

        // 4. A normal forward renewal clears a pending backward candidate,
        //    and a Node UID change resets the candidate state.
        let tr = HeartbeatTracker::default();
        assert_eq!(
            tr.observe(&node, lease(now_unix), now_unix, t0),
            Duration::ZERO
        );
        // Backward value: candidate only (no refresh).
        assert_eq!(
            tr.observe(&node, lease(now_unix - 30), now_unix + 10, at(10)),
            Duration::from_secs(10)
        );
        // Forward renewal: refresh + candidate cleared.
        assert_eq!(
            tr.observe(&node, lease(now_unix + 20), now_unix + 20, at(20)),
            Duration::ZERO
        );
        // Newer than the CLEARED candidate (-30) but older than the active
        // renewal: a fresh candidate, not a promotion.
        assert_eq!(
            tr.observe(&node, lease(now_unix - 20), now_unix + 30, at(30)),
            Duration::from_secs(10)
        );
        // Replacement Node (new UID): re-seeded from its persisted age; the
        // previous incarnation's candidate (-20) does not promote -10.
        let mut b = node.clone();
        b.metadata.uid = "uid-b".to_owned();
        assert_eq!(
            tr.observe(&b, lease(now_unix - 10), now_unix + 40, at(40)),
            Duration::from_secs(50)
        );
        assert_eq!(
            tr.observe(&b, lease(now_unix - 10), now_unix + 41, at(41)),
            Duration::from_secs(51)
        );
        // B's own forward renewal is a heartbeat.
        assert_eq!(
            tr.observe(&b, lease(now_unix + 41), now_unix + 42, at(42)),
            Duration::ZERO
        );
    }

    /// Astra R4 P1-2 regression through the `--no-controllers` monitor pass
    /// ([`NodeHealthOwner::Server`]), `Ready` heartbeat unchanged: an
    /// unchanged `+1h` Lease, and a `+1h` Lease followed by a single backward
    /// value, both expire after `grace`; a `+1h` Lease followed by corrected
    /// renewals every 10s keeps the live worker `Ready=True` past `grace`.
    #[tokio::test]
    async fn no_controllers_monitor_keeps_worker_ready_after_backward_lease_clock_step() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        for name in ["w-dead", "w-step", "w-fixed"] {
            seed_stale_worker(&api, name, vec![cond("Ready", "True", old)]).await;
            set_lease_renew(&api, name, unix_now() + 3_600);
        }
        let tracker = HeartbeatTracker::default();
        let pass = |name: &'static str| {
            reconcile_node(
                &api,
                &ctx,
                &tracker,
                name,
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::Server,
                false,
            )
        };
        let live = |n: &Node| node_is_ready(n) && !has_no_schedule(n, TAINT_UNREACHABLE);
        let expired =
            |n: &Node| ready_status(n) == Some("Unknown") && has_no_schedule(n, TAINT_UNREACHABLE);
        for name in ["w-dead", "w-step", "w-fixed"] {
            assert!(pass(name).await);
            assert!(
                live(&get_node(&api, name).await),
                "{name} fresh at first sight"
            );
        }

        // 1. Unchanged +1h Lease.
        age_tracker(&tracker, "w-dead", grace + Duration::from_secs(1));
        assert!(pass("w-dead").await);
        assert!(expired(&get_node(&api, "w-dead").await));

        // 2. +1h Lease, ONE backward (corrected) value, then nothing.
        age_tracker(&tracker, "w-step", Duration::from_secs(10));
        set_lease_renew(&api, "w-step", unix_now());
        assert!(pass("w-step").await);
        assert!(live(&get_node(&api, "w-step").await));
        age_tracker(&tracker, "w-step", Duration::from_secs(31));
        assert!(pass("w-step").await);
        assert!(expired(&get_node(&api, "w-step").await));

        // 3. +1h Lease, then corrected renewals every 10s for 60s (> grace).
        let t1 = unix_now();
        for k in 0..6 {
            age_tracker(&tracker, "w-fixed", Duration::from_secs(10));
            set_lease_renew(&api, "w-fixed", t1 + 10 * k);
            assert!(pass("w-fixed").await);
            assert!(
                live(&get_node(&api, "w-fixed").await),
                "corrected renewal {k} keeps the live worker Ready=True"
            );
        }
    }

    /// Astra R5 P1 unit: a same-name replacement Node (`uid-b`) whose
    /// kubelet keeps renewing the Lease still owned by its predecessor
    /// (`uid-a`; the kubelet sets the owner only on an EMPTY owner list).
    #[test]
    fn heartbeat_tracker_baselines_inherited_lease_and_credits_its_advances() {
        let grace = Duration::from_secs(40);
        let now_unix = 10_000;
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let lease = |unix| Some(MicroTime::from_unix(unix, 0));
        let secs = Duration::from_secs;
        let mut b = Node::default();
        b.metadata.name = "w-inh".to_owned();
        b.metadata.uid = "uid-b".to_owned();
        b.status.conditions = vec![cond("Ready", "True", now_unix - 600)];
        let from_a = lease(now_unix - 5);

        // 1. The inherited `renewTime` (5s old: the dead predecessor's last
        //    renewal) is NOT credited on first sight: seeded from B's own
        //    600s-old heartbeat; re-reading it unchanged is no renewal.
        let tr = HeartbeatTracker::default();
        assert_eq!(tr.observe_lease(&b, from_a, true, now_unix, t0), secs(600));
        assert_eq!(
            tr.observe_lease(&b, from_a, true, now_unix + 10, at(10)),
            secs(610)
        );
        // Control: the same Lease owned by B is credited.
        let owned = HeartbeatTracker::default();
        assert_eq!(
            owned.observe_lease(&b, from_a, false, now_unix, t0),
            secs(5)
        );

        // 2. B's kubelet advances the inherited Lease every 10s (owner list
        //    untouched): every advance is a heartbeat, well past grace; once
        //    the renewals stop it expires after grace.
        let tr = HeartbeatTracker::default();
        assert_eq!(tr.observe_lease(&b, from_a, true, now_unix, t0), secs(600));
        for k in 1..=6_i64 {
            let r = now_unix + 10 * k;
            assert_eq!(
                tr.observe_lease(&b, lease(r), true, r, at(10 * k.unsigned_abs())),
                Duration::ZERO,
                "inherited-Lease renewal {k} is a heartbeat"
            );
        }
        let last = lease(now_unix + 60);
        assert!(tr.observe_lease(&b, last, true, now_unix + 99, at(99)) < grace);
        assert!(tr.observe_lease(&b, last, true, now_unix + 100, at(100)) >= grace);

        // 3. Inherited `+1h` Lease, B freshly `Ready=True`: B's first
        //    (stepped-back) renewal t1 is only a candidate; t2 = t1 + 10s is
        //    promoted and later renewals stay heartbeats.
        let mut fresh = b.clone();
        fresh.status.conditions = vec![cond("Ready", "True", now_unix)];
        let tr = HeartbeatTracker::default();
        let future = lease(now_unix + 3_600);
        assert_eq!(
            tr.observe_lease(&fresh, future, true, now_unix, t0),
            Duration::ZERO
        );
        let t1 = now_unix + 10;
        assert_eq!(
            tr.observe_lease(&fresh, lease(t1), true, t1, at(10)),
            secs(10)
        );
        for k in 1..=5_i64 {
            let r = t1 + 10 * k;
            assert_eq!(
                tr.observe_lease(&fresh, lease(r), true, r, at(10 + 10 * k.unsigned_abs())),
                Duration::ZERO,
                "post-step renewal {k} is a heartbeat"
            );
        }

        // 4. Seeded with no Lease, an inherited Lease appearing later is a
        //    baseline only; its next advance is a heartbeat.
        let tr = HeartbeatTracker::default();
        assert_eq!(tr.observe_lease(&b, None, false, now_unix, t0), secs(600));
        assert_eq!(
            tr.observe_lease(&b, from_a, true, now_unix + 1, at(1)),
            secs(601)
        );
        assert_eq!(
            tr.observe_lease(&b, lease(now_unix + 2), true, now_unix + 2, at(2)),
            Duration::ZERO
        );
    }

    /// Astra R5 P1 (edge 1) through the startup barrier: replacement Node B
    /// (new UID, ten-minute-old `Ready=True`) inherits Node A's Lease (owned
    /// by A, last renewed 5s ago) and never renews it. The inherited
    /// `renewTime` is not credited on first sight: B is marked `Unknown`,
    /// tainted `unreachable:NoSchedule`, and receives no pending Pod.
    #[tokio::test]
    async fn startup_barrier_never_credits_unrenewed_inherited_lease() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        seed_stale_worker(&api, "w-inh", vec![cond("Ready", "True", old)]).await;
        own_lease(&api, "w-inh", unix_now() - 5);
        let a = get_node(&api, "w-inh").await;
        replace_worker_keeping_lease(&api, "w-inh", old);
        let b = get_node(&api, "w-inh").await;
        assert_ne!(a.metadata.uid, b.metadata.uid, "replacement has a new UID");
        let lease = get_lease(&api, "w-inh").await;
        assert_eq!(lease_renew_for(&lease, &b), (lease.spec.renew_time, true));
        // Control: crediting the inherited `renewTime` would keep B fresh.
        assert!(heartbeat_is_fresh(
            &b,
            lease.spec.renew_time,
            unix_now(),
            grace
        ));

        let tracker = HeartbeatTracker::default();
        assert!(
            reconcile_node(
                &api,
                &ctx,
                &tracker,
                "w-inh",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        let after = get_node(&api, "w-inh").await;
        assert_eq!(after.metadata.uid, b.metadata.uid);
        assert_eq!(ready_status(&after), Some("Unknown"));
        assert!(
            has_no_schedule(&after, TAINT_UNREACHABLE),
            "an unrenewed inherited Lease must not rescue an expired replacement"
        );
        assert!(!would_bind_pending_pod(&after));
    }

    /// Astra R5 P1 (edges 2 and 3) through the `--no-controllers` monitor
    /// pass ([`NodeHealthOwner::Server`]): a healthy replacement Node
    /// (fresh `Ready=True`, never re-posted) whose kubelet renews the
    /// inherited Lease (still naming the predecessor's UID) every 10s stays
    /// `Ready=True` and untainted for 60s (> grace) — also when the
    /// inherited Lease was `+1h` and the first renewal steps back — and
    /// expires once the renewals stop.
    #[tokio::test]
    async fn no_controllers_monitor_keeps_replacement_renewing_inherited_lease_ready() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let now = unix_now();
        let names = ["w-inh-live", "w-inh-step"];
        for (name, renew) in names.into_iter().zip([now - 5, now + 3_600]) {
            seed_stale_worker(&api, name, vec![cond("Ready", "True", now - 600)]).await;
            own_lease(&api, name, renew);
            replace_worker_keeping_lease(&api, name, now);
        }
        let tracker = HeartbeatTracker::default();
        let pass = |name: &'static str| {
            reconcile_node(
                &api,
                &ctx,
                &tracker,
                name,
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::Server,
                false,
            )
        };
        let live = |n: &Node| node_is_ready(n) && !has_no_schedule(n, TAINT_UNREACHABLE);
        for name in names {
            assert!(pass(name).await);
            assert!(
                live(&get_node(&api, name).await),
                "{name} fresh at first sight"
            );
        }

        let t1 = unix_now();
        for k in 0..6 {
            for name in names {
                age_tracker(&tracker, name, Duration::from_secs(10));
                set_lease_renew(&api, name, t1 + 10 * k);
                assert!(pass(name).await);
                let node = get_node(&api, name).await;
                assert!(
                    live(&node),
                    "{name}: inherited-Lease renewal {k} keeps the replacement Ready=True"
                );
                let lease = get_lease(&api, name).await;
                assert!(
                    lease_renew_for(&lease, &node).1,
                    "{name}: owner list untouched"
                );
            }
        }

        // The renewals stop: expired after grace.
        for name in names {
            age_tracker(&tracker, name, grace + Duration::from_secs(1));
            assert!(pass(name).await);
            let node = get_node(&api, name).await;
            assert_eq!(ready_status(&node), Some("Unknown"));
            assert!(has_no_schedule(&node, TAINT_UNREACHABLE));
        }
    }

    #[tokio::test]
    async fn stale_startup_pass_preserves_network_unavailable_condition() {
        let cidr = &test_ipam();
        let grace = Duration::from_secs(40);
        let ctx = RequestContext::new(node_controller_identity());
        let old = unix_now() - 600;

        let api = FakeApiServer::new(Arc::new(SystemClock));
        let mut net_cond = cond("NetworkUnavailable", "True", old);
        net_cond.reason = "NoRouteCreated".to_owned();
        net_cond.message = "route controller pending".to_owned();
        seed_stale_worker(&api, "w-net", vec![cond("Ready", "True", old), net_cond]).await;
        assert!(
            reconcile_node(
                &api,
                &ctx,
                &HeartbeatTracker::default(),
                "w-net",
                "cp",
                cidr,
                Some(grace),
                NodeHealthOwner::NodeLifecycle,
                true,
            )
            .await
        );
        let after = api
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "w-net",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0;
        assert_eq!(
            node_condition(&after, "Ready").map(|c| c.status.as_str()),
            Some("Unknown")
        );
        assert!(has_no_schedule(&after, TAINT_UNREACHABLE));
        let got_net =
            node_condition(&after, "NetworkUnavailable").expect("NetworkUnavailable preserved");
        assert_eq!(got_net.status, "True");
        assert_eq!(got_net.reason, "NoRouteCreated");
        assert_eq!(got_net.message, "route controller pending");
    }

    /// Drives an immediately-ready `FakeApiServer` future synchronously inside
    /// a test hook (avoids spawning nested runtimes).
    fn futures_poll_ready<F: Future>(fut: F) -> F::Output {
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(out) => out,
            core::task::Poll::Pending => panic!("FakeApiServer operation unexpectedly pending"),
        }
    }
}

#[cfg(test)]
mod pressure_taint_tests {
    use super::*;
    use rk_api_core::core_v1::NodeCondition;

    fn keys(node: &Node) -> Vec<&str> {
        node.spec.taints.iter().map(|t| t.key.as_str()).collect()
    }

    /// Upstream `TaintNodesByCondition`: taints follow the conditions both
    /// ways and never touch unrelated taints.
    #[test]
    fn pressure_conditions_are_mirrored_as_no_schedule_taints() {
        let mut node = Node::default();
        node.spec.taints.push(Taint {
            key: "example.com/dedicated".to_owned(),
            value: String::new(),
            effect: NO_SCHEDULE.to_owned(),
            time_added: None,
        });
        let set = |node: &mut Node, ty: &str, status: &str| {
            node.status.conditions.retain(|c| c.type_ != ty);
            node.status.conditions.push(NodeCondition {
                type_: ty.to_owned(),
                status: status.to_owned(),
                ..NodeCondition::default()
            });
        };
        set(&mut node, "MemoryPressure", "False");
        assert!(!reconcile_pressure_taints(&mut node));
        set(&mut node, "MemoryPressure", "True");
        set(&mut node, "PIDPressure", "True");
        assert!(reconcile_pressure_taints(&mut node));
        assert_eq!(
            keys(&node),
            [
                "example.com/dedicated",
                "node.kubernetes.io/memory-pressure",
                "node.kubernetes.io/pid-pressure"
            ]
        );
        assert!(node.spec.taints.iter().all(|t| t.effect == NO_SCHEDULE));
        // Idempotent while the condition holds.
        assert!(!reconcile_pressure_taints(&mut node));
        // Lifted when the condition clears (or turns Unknown).
        set(&mut node, "MemoryPressure", "False");
        set(&mut node, "PIDPressure", "Unknown");
        assert!(reconcile_pressure_taints(&mut node));
        assert_eq!(keys(&node), ["example.com/dedicated"]);
    }
}

#[cfg(test)]
mod publisher_certify_tests {
    //! [`RbacSnapshotPublisher::certify_current`] (Astra R3 of `three-node-ha`).
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn publisher_at(rev: Option<u64>) -> RbacSnapshotPublisher {
        let p = RbacSnapshotPublisher::new(Arc::new(SnapshotStore::new(
            RbacObjectCache::new().compile(),
        )));
        if let Some(r) = rev {
            assert!(p.publish(&RbacObjectCache::new(), Revision(r)));
        }
        p
    }

    #[test]
    fn certifies_only_the_exact_basis_snapshot() {
        // Exactly the proven basis: advanced, and older loads are stale afterwards.
        let p = publisher_at(Some(10));
        assert!(p.certify_current(Revision(10), Revision(20)));
        assert_eq!(p.published_revision(), Some(Revision(20)));
        assert!(!p.publish(&RbacObjectCache::new(), Revision(15)));
        assert_eq!(p.published_revision(), Some(Revision(20)));
        // Already current through `through`: nothing changes.
        assert!(p.certify_current(Revision(10), Revision(18)));
        assert_eq!(p.published_revision(), Some(Revision(20)));
        // Nothing published: never certified.
        let empty = publisher_at(None);
        assert!(!empty.certify_current(Revision(0), Revision(5)));
        assert_eq!(empty.published_revision(), None);
    }

    /// The race: while the digest proving `(10, 20]` unchanged ran, the syncer
    /// published a snapshot loaded at 15. The proof says nothing about that
    /// snapshot, so it is never certified current through 20.
    #[test]
    fn never_certifies_an_intermediate_concurrent_snapshot() {
        let p = publisher_at(Some(10));
        assert!(p.publish(&RbacObjectCache::new(), Revision(15)));
        assert!(!p.certify_current(Revision(10), Revision(20)));
        assert_eq!(p.published_revision(), Some(Revision(15)));
        // A snapshot that is newer than the basis but older than the proof: refused.
        assert!(!p.certify_current(Revision(12), Revision(20)));
        assert_eq!(p.published_revision(), Some(Revision(15)));
    }
}

#[cfg(test)]
#[path = "node_queue_tests.rs"]
mod node_queue_tests;

#[cfg(test)]
mod imported_pod_cidr_tests {
    //! F-326: every allocation computes occupancy from one fresh snapshot of
    //! ALL Nodes (every named IPv4 range, masked), never rewrites a list,
    //! and refuses disagreeing fields for that Node alone.
    use rk_api_meta::Status;
    use rk_api_meta::status::reason;
    use rk_client_api::ClientError;
    use rk_informer::ShutdownController;
    use rk_kubelet::clock::SystemClock;
    use rk_kubelet::fake::{FakeApiServer, FakeVerb};

    use super::*;
    use crate::node_ipam::{NodeCidrPolicy, REASON_POD_CIDR_INCONSISTENT};

    pub(super) fn node(name: &str, created: i64, scalar: &str, list: &[&str]) -> Node {
        let mut n = Node::default();
        n.metadata.name = name.to_owned();
        n.metadata.creation_timestamp = rk_api_meta::Time::from_unix_seconds(created);
        n.spec.pod_cidr = scalar.to_owned();
        n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
        n
    }

    pub(super) fn policy() -> NodeCidrPolicy {
        NodeCidrPolicy::new("10.244.0.0/16".parse().unwrap(), 24).unwrap()
    }

    pub(super) fn spec_of(api: &FakeApiServer, name: &str) -> (String, Vec<String>) {
        let n = api.get::<Node>("", name).unwrap();
        (n.spec.pod_cidr.clone(), n.spec.pod_cidrs.clone())
    }

    pub(super) fn block(c: &str) -> (String, Vec<String>) {
        (c.to_owned(), vec![c.to_owned()])
    }

    /// The informer's report pass over the fake's current Nodes.
    pub(super) fn report(
        api: &FakeApiServer,
        ipam: &SharedIpam,
    ) -> Vec<crate::node_ipam::IpamReport> {
        let nodes = api.list::<Node>();
        ipam.with(|a| {
            a.report_snapshot(&nodes.iter().collect::<Vec<_>>());
            a.take_reports()
        })
    }

    pub(super) async fn reconcile<C: RkClient>(
        api: &C,
        ipam: &SharedIpam,
        name: &str,
        join: bool,
    ) -> bool {
        let ctx = RequestContext::new(node_controller_identity());
        Box::pin(reconcile_node_spec(
            api,
            &ctx,
            &HeartbeatTracker::default(),
            name,
            "cp",
            ipam,
            join,
            NodeHealthOwner::NodeLifecycle,
            None,
        ))
        .await
    }

    #[tokio::test]
    async fn list_only_nodes_keep_their_lists_and_new_nodes_never_overlap() {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let imported = [
            node("a-single", 1, "", &["10.244.0.0/24"]),
            node("b-dual", 2, "", &["10.244.1.0/24", "fd00:1::/64"]),
            node("c-k3s", 3, "10.244.2.0/24", &["10.244.2.0/24"]),
            node("d-v6first", 4, "", &["fd00:3::/64", "10.244.3.0/24"]),
            node("e-bad", 5, "10.244.4.0/24", &["10.244.5.0/24"]),
        ];
        for n in imported
            .iter()
            .chain(&[node("f-new", 6, "", &[]), node("g-new", 7, "", &[])])
        {
            api.create(n).unwrap();
        }
        // A fresh allocator: nothing is seeded; each allocation LISTs.
        let ipam = SharedIpam::new(policy());
        for name in [
            "g-new",
            "e-bad",
            "a-single",
            "f-new",
            "b-dual",
            "d-v6first",
            "c-k3s",
        ] {
            assert!(reconcile(&api, &ipam, name, true).await, "{name}");
        }
        for n in &imported {
            let want = (n.spec.pod_cidr.clone(), n.spec.pod_cidrs.clone());
            assert_eq!(spec_of(&api, &n.metadata.name), want, "{}", n.metadata.name);
        }
        assert_eq!(spec_of(&api, "g-new"), block("10.244.6.0/24"));
        assert_eq!(spec_of(&api, "f-new"), block("10.244.7.0/24"));
        let reports = report(&api, &ipam);
        let bad: Vec<_> = reports
            .iter()
            .filter(|r| r.reason == REASON_POD_CIDR_INCONSISTENT)
            .collect();
        assert_eq!(bad.len(), 1, "{reports:?}");
        assert_eq!(bad[0].node, "e-bad");
        assert!(
            bad[0].message.contains("10.244.4.0/24") && bad[0].message.contains("10.244.5.0/24"),
            "{}",
            bad[0].message
        );
        // A re-run is stable: nothing new is assigned or reported.
        for name in ["e-bad", "f-new", "b-dual", "h-new"] {
            if name == "h-new" {
                api.create(&node(name, 8, "", &[])).unwrap();
            }
            assert!(reconcile(&api, &ipam, name, true).await);
        }
        assert_eq!(spec_of(&api, "f-new"), block("10.244.7.0/24"));
        assert_eq!(spec_of(&api, "h-new"), block("10.244.8.0/24"));
        assert!(report(&api, &ipam).is_empty());
    }

    /// F-326 D4: without agent join only the local Node is a member, but
    /// every persisted Node's ranges are occupied (a renamed or imported
    /// one included), so the local Node gets a disjoint block.
    #[tokio::test]
    async fn non_member_nodes_still_occupy_their_ranges() {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        api.create(&node("old-cp", 1, "10.244.0.0/24", &["10.244.0.0/24"]))
            .unwrap();
        api.create(&node("imported", 2, "", &["10.244.1.3/24"]))
            .unwrap();
        api.create(&node("cp", 3, "", &[])).unwrap();
        let ipam = SharedIpam::new(policy());
        for name in ["imported", "old-cp", "cp"] {
            assert!(reconcile(&api, &ipam, name, false).await, "{name}");
        }
        assert_eq!(spec_of(&api, "cp"), block("10.244.2.0/24"));
        assert_eq!(
            spec_of(&api, "imported").1,
            vec!["10.244.1.3/24".to_owned()]
        );
        assert_eq!(ipam.with(|a| a.claim_problem("cp")), None);
    }

    pub(super) fn start(
        api: &FakeApiServer,
    ) -> (
        ShutdownController,
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<bool>,
    ) {
        let ctl = ShutdownController::new();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(run_node_controller_with_join(
            api.clone(),
            String::new(),
            SharedIpam::new(policy()),
            Some(Duration::from_secs(40)),
            NodeHealthOwner::NodeLifecycle,
            Some(tx),
            ctl.signal(),
        ));
        (ctl, task, rx)
    }

    pub(super) async fn within<F: core::future::Future>(what: &str, fut: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(30), fut)
            .await
            .unwrap_or_else(|_elapsed| panic!("{what}: timed out after 30 s"))
    }

    pub(super) async fn assigned(api: &FakeApiServer, name: &str) -> (String, Vec<String>) {
        for _ in 0..1000 {
            let got = spec_of(api, name);
            if !got.0.is_empty() {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{name}: no pod CIDR assigned");
    }

    /// F-326 D3: a watch-expiry relist that delivers `a-new` BEFORE the
    /// Node already holding the lowest block (`z-imported`, created first)
    /// never hands that block out again; both lists survive a controller
    /// restart, and the next allocation is disjoint too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relist_delivering_a_new_node_before_its_holder_never_reuses_the_block() {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        // An unrelated object first: an empty fake lists at resourceVersion
        // "0", which no informer accepts as a sync point.
        let mut cm = rk_api_core::ConfigMap::default();
        cm.metadata.name = "rv-seed".to_owned();
        cm.metadata.namespace = "default".to_owned();
        api.create(&cm).unwrap();
        let (ctl, task, rx) = start(&api);
        assert_eq!(within("initial pass", rx).await.ok(), Some(true));
        for _ in 0..1000 {
            if api.open_watches() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(api.open_watches() > 0, "the node informer watches");
        // The re-watch fails `410 Gone` -> a relist that finds BOTH Nodes
        // and dispatches them in key order (a-new first). The old stream
        // ends before either create, and the informer backs off (>= 80 ms)
        // before it relists, so the controller cannot observe z-imported
        // first.
        api.inject_fault(
            FakeVerb::Watch,
            "nodes",
            ClientError::from(Status::failure(
                410,
                reason::EXPIRED,
                "too old resource version",
            )),
        );
        api.close_watches();
        api.create(&node("z-imported", 1, "", &["10.244.0.0/24"]))
            .unwrap();
        api.create(&node("a-new", 2, "", &[])).unwrap();
        assert_eq!(assigned(&api, "a-new").await, block("10.244.1.0/24"));
        assert_eq!(
            spec_of(&api, "z-imported"),
            (String::new(), vec!["10.244.0.0/24".to_owned()])
        );
        ctl.shutdown();
        within("controller stop", task).await.unwrap();

        let (ctl, task, rx) = start(&api);
        assert_eq!(
            within("initial pass after restart", rx).await.ok(),
            Some(true)
        );
        api.create(&node("b-new", 3, "", &[])).unwrap();
        assert_eq!(assigned(&api, "b-new").await, block("10.244.2.0/24"));
        assert_eq!(spec_of(&api, "a-new"), block("10.244.1.0/24"));
        assert_eq!(
            spec_of(&api, "z-imported"),
            (String::new(), vec!["10.244.0.0/24".to_owned()])
        );
        ctl.shutdown();
        within("controller stop after restart", task).await.unwrap();
    }

    /// F-326 D9: a write answered `504` may still commit, so its block
    /// stays held through a snapshot that does not show it yet; when it
    /// commits late (same Lease, same allocator) no other Node holds that
    /// block. A definite refusal frees capacity at once.
    #[tokio::test]
    async fn an_ambiguous_write_keeps_its_block_until_it_is_settled() {
        use crate::node_ipam::gate_client::GateClient;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        api.create(&node("a", 1, "", &[])).unwrap();
        api.create(&node("b", 2, "", &[])).unwrap();
        let client = GateClient::new(api.clone());
        let ipam = SharedIpam::new(policy());
        client.lose_next_update();
        assert!(!reconcile(&client, &ipam, "a", true).await, "504");
        assert_eq!(
            spec_of(&api, "a"),
            (String::new(), Vec::new()),
            "not applied yet"
        );
        // b's allocation LISTs a without a range: a's block stays held.
        assert!(reconcile(&client, &ipam, "b", true).await);
        assert_eq!(spec_of(&api, "b"), block("10.244.1.0/24"));
        // a's write commits late (its resourceVersion is unchanged).
        let late = client.apply_lost().await;
        assert!(late.iter().all(Result::is_ok), "{late:?}");
        assert_eq!(spec_of(&api, "a"), block("10.244.0.0/24"));
        assert!(report(&api, &ipam).is_empty(), "disjoint");
        // A retry of a after the late commit changes nothing.
        assert!(reconcile(&client, &ipam, "a", true).await);
        assert_eq!(spec_of(&api, "a"), block("10.244.0.0/24"));

        // A definite refusal (422) on a one-block pool frees it for b.
        let api = FakeApiServer::new(Arc::new(SystemClock));
        api.create(&node("a", 1, "", &[])).unwrap();
        api.create(&node("b", 2, "", &[])).unwrap();
        let one =
            SharedIpam::new(NodeCidrPolicy::new("10.244.0.0/24".parse().unwrap(), 24).unwrap());
        api.inject_fault(
            FakeVerb::Update,
            "nodes",
            ClientError::from(Status::failure(422, reason::INVALID, "refused")),
        );
        assert!(!reconcile(&api, &one, "a", true).await, "422");
        assert!(reconcile(&api, &one, "b", true).await);
        assert_eq!(spec_of(&api, "b"), block("10.244.0.0/24"));
        assert_eq!(spec_of(&api, "a"), (String::new(), Vec::new()));
    }

    /// F-326 D13: once a's write was answered `504` (it may still
    /// commit), a later definite refusal on a retry of a frees nothing: a
    /// is never written again while the old write is unsettled, b gets a
    /// disjoint block, and the late commit leaves both lists disjoint.
    #[tokio::test]
    async fn d13_a_refused_retry_never_frees_an_earlier_ambiguous_write() {
        use crate::node_ipam::gate_client::GateClient;
        let api = FakeApiServer::new(Arc::new(SystemClock));
        api.create(&node("a", 1, "", &[])).unwrap();
        api.create(&node("b", 2, "", &[])).unwrap();
        let client = GateClient::new(api.clone());
        let ipam = SharedIpam::new(policy());
        client.lose_next_update();
        assert!(!reconcile(&client, &ipam, "a", true).await, "504");
        api.inject_fault(
            FakeVerb::Update,
            "nodes",
            ClientError::from(Status::failure(422, reason::INVALID, "refused")),
        );
        assert!(!reconcile(&client, &ipam, "a", true).await, "422");
        assert!(reconcile(&client, &ipam, "b", true).await);
        let late = client.apply_lost().await;
        assert!(late.iter().all(Result::is_ok), "{late:?}");
        assert_eq!(spec_of(&api, "a"), block("10.244.0.0/24"));
        assert_eq!(spec_of(&api, "b"), block("10.244.1.0/24"));
        assert!(report(&api, &ipam).is_empty(), "disjoint");
    }

    /// F-326 D14: a write answered `503` that never applied is not
    /// retried with its old block once a fresh LIST shows that block held
    /// by another Node: a is fenced (an update preconditioned on the old
    /// write's resourceVersion), then recomputed afresh to a disjoint
    /// block. A's spec never names b's block.
    #[tokio::test]
    async fn d14_a_retry_never_writes_a_block_a_fresh_list_shows_held_elsewhere() {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        api.create(&node("a", 1, "", &[])).unwrap();
        let ipam = SharedIpam::new(policy());
        api.inject_fault(
            FakeVerb::Update,
            "nodes",
            ClientError::from(Status::failure(503, "ServiceUnavailable", "unavailable")),
        );
        assert!(!reconcile(&api, &ipam, "a", true).await, "503");
        let rv = api.get::<Node>("", "a").unwrap().metadata.resource_version;
        assert_eq!(spec_of(&api, "a"), (String::new(), Vec::new()));
        api.create(&node("b", 2, "", &["10.244.0.0/24"])).unwrap();
        assert!(reconcile(&api, &ipam, "a", true).await);
        assert_eq!(spec_of(&api, "a"), block("10.244.1.0/24"));
        let a = api.get::<Node>("", "a").unwrap();
        assert_ne!(a.metadata.resource_version, rv, "fenced");
        assert_eq!(
            a.metadata
                .annotations
                .as_ref()
                .and_then(|m| m.get(crate::node_ipam::FENCE_ANNOTATION))
                .map(String::as_str),
            Some(format!("{rv}:1").as_str()),
            "the fence names the write it settles, uniquely (D19)"
        );
        assert_eq!(
            spec_of(&api, "b"),
            (String::new(), vec!["10.244.0.0/24".to_owned()])
        );
        assert!(report(&api, &ipam).is_empty(), "disjoint");
    }

    /// F-326 D10: a withheld local kubelet leaves its Node as upstream
    /// leaves a non-reporting kubelet's: `Ready=Unknown` (`KubeletWithheld`)
    /// plus `unreachable:NoSchedule`; an admin cordon and other taints are
    /// kept; a repeat writes nothing; both health owners agree with it, and
    /// the kubelet's `Ready=True` clears it.
    #[tokio::test]
    async fn a_withheld_kubelet_marks_its_node_like_a_non_reporting_one() {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let mut cp = node("cp", 1, "10.244.0.0/24", &["10.244.0.0/24"]);
        cp.spec.unschedulable = true;
        cp.spec.taints = vec![Taint {
            key: "example.com/team".to_owned(),
            value: "red".to_owned(),
            effect: NO_SCHEDULE.to_owned(),
            time_added: None,
        }];
        cp.status.conditions = vec![rk_api_core::NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            ..rk_api_core::NodeCondition::default()
        }];
        api.create(&cp).unwrap();
        let ctx = RequestContext::new(node_controller_identity());
        assert!(
            mark_node_kubelet_withheld(&api, &ctx, "cp", "inconsistent pod CIDRs")
                .await
                .unwrap()
        );
        let got = api.get::<Node>("", "cp").unwrap();
        let ready = got
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == "Ready")
            .unwrap();
        assert_eq!(
            (
                ready.status.as_str(),
                ready.reason.as_str(),
                ready.message.as_str()
            ),
            ("Unknown", REASON_KUBELET_WITHHELD, "inconsistent pod CIDRs")
        );
        assert!(got.spec.unschedulable, "the admin cordon is kept");
        let taints: Vec<(&str, &str)> = got
            .spec
            .taints
            .iter()
            .map(|t| (t.key.as_str(), t.effect.as_str()))
            .collect();
        assert_eq!(
            taints,
            [
                ("example.com/team", NO_SCHEDULE),
                (TAINT_UNREACHABLE, NO_SCHEDULE)
            ]
        );
        let writes = |api: &FakeApiServer| {
            api.count(FakeVerb::Update, "nodes") + api.count(FakeVerb::UpdateStatus, "nodes")
        };
        let before = writes(&api);
        assert!(
            mark_node_kubelet_withheld(&api, &ctx, "cp", "inconsistent pod CIDRs")
                .await
                .unwrap()
        );
        assert_eq!(writes(&api), before, "idempotent");
        assert!(
            !mark_node_kubelet_withheld(&api, &ctx, "absent", "x")
                .await
                .unwrap()
        );
        // Both health owners keep the unreachable taints of Ready=Unknown.
        let mut server_view = got.clone();
        let _changed = sync_server_condition_taints(&mut server_view, true, true);
        assert!(has_no_schedule(&server_view, TAINT_UNREACHABLE));
        assert_eq!(
            desired_no_schedule(&got),
            vec![TAINT_UNREACHABLE, TAINT_UNSCHEDULABLE]
        );
        assert_eq!(desired_no_execute(&got), Some(TAINT_UNREACHABLE));
        // The kubelet runs again and reports Ready=True: the owners clear it.
        let mut back = got;
        if let Some(c) = back
            .status
            .conditions
            .iter_mut()
            .find(|c| c.type_ == "Ready")
        {
            c.status = "True".to_owned();
            c.reason = "KubeletReady".to_owned();
        }
        assert!(sync_server_condition_taints(&mut back, true, true));
        assert!(!has_no_schedule(&back, TAINT_UNREACHABLE));
        assert!(back.spec.unschedulable, "the cordon outlives the repair");
    }

    #[test]
    fn assignment_never_rewrites_an_existing_list() {
        for list in [vec!["10.244.1.0/24"], vec!["10.244.1.0/24", "fd00:1::/64"]] {
            let mut n = node("w", 1, "", &list);
            let before = n.clone();
            assert!(!apply_node_spec_pass(
                &mut n,
                Some("10.244.9.0/24"),
                true,
                TaintPass::None
            ));
            assert_eq!(n, before);
        }
        let mut fresh = node("w", 1, "", &[]);
        assert!(apply_node_spec_pass(
            &mut fresh,
            Some("10.244.9.0/24"),
            true,
            TaintPass::None
        ));
        assert_eq!(fresh.spec.pod_cidr, "10.244.9.0/24");
        assert_eq!(fresh.spec.pod_cidrs, vec!["10.244.9.0/24".to_owned()]);
    }
}
