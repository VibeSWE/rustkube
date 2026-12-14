//! F-321 r6: the level-triggered executor of [`super`]: one reconcile pass
//! at a time converges this node's `Node` and `CSINode` to the desired
//! state the [`CsiPluginRegistry`] implies ([`super::plan_node`],
//! [`super::plan_csi_drivers`], [`super::csi_node_owner`]); the registry is
//! the only source of truth. Every write is a compare-and-swap on what the
//! same pass read; a conflict re-reads and recomputes. Nothing about
//! earlier attempts is remembered: whatever a delayed, failed or cancelled
//! write leaves behind is drift, repaired by the next pass. See
//! [`CsiNodeSync`] for the convergence contract.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::Node;
use rk_api_storage::CSINode;
use rk_client_api::{
    ClientError, ClientWatchEvent, CreateOptions, DeleteOptions, GetOptions, Identity,
    NamespaceScope, PatchBody, PatchOptions, Preconditions, RequestContext, RkClient,
    UpdateOptions, WatchOptions, WatchStream,
};
use rk_controller_manager::Kube;
use rk_csi_node::{CsiPluginRegistry, HookFuture, RegisteredCsiDriver, RegistrationHook};
use rk_store_api::KvStore;
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use super::fence::{EPOCH_ANNOTATION, Epoch, WriteFence};
use super::{
    BuiltinDriverState, CsiNodeOwner, Desired, SyncError, api_err, csi_node_owner,
    ensure_node_owner, is_builtin_driver, new_csi_node, plan_csi_drivers, plan_node, published,
    sync_err, topology_plan, validate_candidate,
};
use crate::audit::AuditingLoopback;
use crate::log;

/// Periodic reconcile pass: any drift (a deleted or edited `CSINode`, a
/// late write) is repaired within one resync.
pub const RESYNC: Duration = Duration::from_secs(10);

/// Deadline of every API call a pass makes; a call that does not answer in
/// time ends that object's part of the pass (re-read on the next pass), so
/// a hung request never stalls other drivers or the built-in entry.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A registration's own budget, inside the watcher's hook deadline; once
/// it passed, the registration issues no further write.
pub const REGISTRATION_BUDGET: Duration = Duration::from_secs(20);

/// Error key of a failed `Node` part of a pass ([`CsiNodeSync::pass`]).
pub const NODE_KEY: &str = "*node*";

/// Error key of a failed `CSINode` part of a pass ([`CsiNodeSync::pass`]).
pub const CSI_NODE_KEY: &str = "*csinode*";

/// Writes per object in one pass (conflicts re-read; an immutable change
/// takes two).
const STEPS: usize = 6;
/// How long a candidate a registration published counts as registered
/// while the registry has not changed since (the watcher commits it right
/// after the hook returns).
const PENDING_TTL: Duration = Duration::from_secs(10);
/// Backoff of the loop after a failed pass (capped by [`RESYNC`]).
const PASS_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Passes one call to [`CsiNodeSync::pass`] may run when the registry
/// changed (R6-6) or the `Node` was recreated (R6-3) during one.
const REPLANS: usize = 3;
/// The `Node` watch reconnects after this many resyncs without an event
/// (a stuck or silently dead stream), and in any case after
/// [`WATCH_LIFETIME`].
const WATCH_IDLE_RESYNCS: u32 = 3;
/// Longest lifetime of one `Node` watch.
const WATCH_LIFETIME: Duration = Duration::from_secs(300);
/// What an exhausted conflict loop reports ([`CsiNodeSync::run`] throttles
/// on it).
const NOT_CONVERGED: &str = "did not converge within";
/// Longest wait of the loop after a pass whose writes kept conflicting
/// (R6-BACKOFF: doubling from [`PASS_RETRY_INITIAL`], independent of the
/// resync and of wake permits; against a writer changing the `Node` before
/// every patch, at most [`STEPS`] patches per wait).
const CONFLICT_THROTTLE_MAX: Duration = Duration::from_secs(60);

const _: () = assert!(RESYNC.as_secs() <= 10);
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < RESYNC.as_millis());
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < CONFLICT_THROTTLE_MAX.as_millis());
const _: () = assert!(CALL_TIMEOUT.as_millis() < REGISTRATION_BUDGET.as_millis());
const _: () =
    assert!(REGISTRATION_BUDGET.as_millis() < rk_csi_node::DEFAULT_HOOK_TIMEOUT.as_millis());

// ------------------------------------------------------------------ executor

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn not_registered(node: &str) -> SyncError {
    sync_err(true, format!("Node {node} is not registered yet"))
}

/// The fence write on the `Node` ([`super::fence`]): [`EPOCH_ANNOTATION`]
/// set to `value`, guarded by `rv`.
fn epoch_patch(rv: &str, value: &str) -> Vec<u8> {
    serde_json::json!({"metadata": {
        "resourceVersion": rv,
        "annotations": {EPOCH_ANNOTATION: value},
    }})
    .to_string()
    .into_bytes()
}

/// Aborts a task when dropped (the loop's `Node` watch ends with it).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The deadlines a sync works with (tests shorten them).
#[derive(Clone, Copy, Debug)]
struct Timing {
    call: Duration,
    resync: Duration,
    budget: Duration,
}

/// A candidate a registration published, counted as registered until the
/// registry changes (the watcher commits it right after the hook returns:
/// a pass in between must not take it for a stale entry).
struct Pending {
    driver: Arc<RegisteredCsiDriver>,
    generation: u64,
    since: Instant,
}

/// The outcome of one `CSINode` write step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Converged.
    Done,
    /// Written: plan again from the answer.
    Wrote,
    /// Conflict (or a stale `CSINode` deleted): re-read both objects.
    Reread,
}

/// What one pass saw last and failed at.
struct PassOutcome {
    /// Failures by [`NODE_KEY`], [`CSI_NODE_KEY`] or driver name.
    errors: BTreeMap<String, SyncError>,
    /// The `Node` as last read or written.
    node: Option<Node>,
    /// The `CSINode` as last read or written.
    csi: Option<CSINode>,
    /// The UID of the `Node` the pass first read (R6-3).
    first_uid: Option<String>,
    /// The registry generation the pass planned from (R6-6).
    generation: u64,
    /// Whether an object's writes kept conflicting ([`NOT_CONVERGED`]).
    exhausted: bool,
}

impl PassOutcome {
    /// Whether the last observed `Node` is the incarnation the pass first
    /// read (R6-3).
    fn same_node(&self) -> bool {
        self.node
            .as_ref()
            .is_some_and(|n| Some(&n.metadata.uid) == self.first_uid.as_ref())
    }
}

/// Marks a candidate whose registration did not succeed as positively
/// absent (R6-1), however it ended: refused, failed partway, or dropped
/// at the watcher's deadline; the loop then prunes it before the start-up
/// fence too.
struct AbsentUnlessPublished<C> {
    inner: Arc<SyncInner<C>>,
    name: String,
    published: bool,
}

impl<C> Drop for AbsentUnlessPublished<C> {
    fn drop(&mut self) {
        if !self.published && !is_builtin_driver(&self.name) {
            lock(&self.inner.absent).insert(std::mem::take(&mut self.name));
            self.inner.wake.notify_one();
        }
    }
}

struct SyncInner<C> {
    client: C,
    ctx: RequestContext,
    node: String,
    registry: CsiPluginRegistry,
    builtin: AtomicU8,
    /// One pass at a time (the loop's, or a registration's).
    pass: AsyncMutex<()>,
    pending: Mutex<BTreeMap<String, Pending>>,
    /// R6-1: names known absent ([`Desired::absent`]).
    absent: Mutex<BTreeSet<String>>,
    /// R6-4 / R6-5: settlement of the `Node`'s and the `CSINode`'s writes.
    node_fence: Mutex<WriteFence>,
    csi_fence: Mutex<WriteFence>,
    epoch: Epoch,
    wake: tokio::sync::Notify,
    timing: Timing,
}

/// Synchronizes a [`CsiPluginRegistry`] into this node's `Node` and
/// `CSINode` (see the module docs). Cheap to clone.
///
/// # Convergence contract
///
/// The desired state is a function of the registry (plus the candidate of
/// a registration in progress), the current `Node` and its UID, nothing
/// else. Every pass re-reads both objects and converges them with
/// `resourceVersion`-guarded writes; [`Self::run`] passes on every registry
/// event, every event of the `Node`, the end of the watcher's initial scan
/// and at least every [`RESYNC`]. Hence any state that differs from the
/// registry, whatever caused it, is repaired within one resync of that
/// cause: a write of an earlier pass, registration or process that lands
/// late (it carries the `resourceVersion` it read, so it only lands over
/// an unchanged object, and is then undone like any drift), a stale
/// removal, a failed or timed-out pass, a rolled-back registration, an
/// admin edit or deletion. Exceptions, as upstream: topology labels are
/// written by a driver's registration only, never re-added nor removed by
/// a pass (F-321-A2-2), and before the initial scan completed no name the
/// registry does not list is pruned, unless this process knows it is
/// absent (R6-1, [`Desired::prune`]). A late write cannot undo an
/// acknowledged registration: before acknowledging, the pass settles
/// every earlier write on both objects, a previous process's included
/// (R6-4 / R6-5: the `fence` module). Every API call has a deadline
/// ([`CALL_TIMEOUT`]); a hung call ends only its object's part of one
/// pass.
pub struct CsiNodeSync<C> {
    inner: Arc<SyncInner<C>>,
}

impl<C> Clone for CsiNodeSync<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C> core::fmt::Debug for CsiNodeSync<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CsiNodeSync")
            .field("node", &self.inner.node)
            .finish_non_exhaustive()
    }
}

impl<S> CsiNodeSync<AuditingLoopback<S>>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    /// Sync of `registry` into this node's objects through the server's
    /// in-process loopback as `system:node:<node>`. Only the loopback is
    /// accepted: it authorizes and admits each request as the identity in
    /// its request context, whereas a remote client would authenticate with
    /// its own (possibly cluster-admin) credentials and escape the
    /// node-scoped Node authorizer / `NodeRestriction` checks.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub fn for_loopback(
        client: AuditingLoopback<S>,
        node: &str,
        registry: CsiPluginRegistry,
    ) -> Result<Self, String> {
        Self::new(client, node, registry)
    }
}

impl<C> CsiNodeSync<C>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    /// RC16FA-09 / RC16FC-01: sync for a joined worker (`rustkube agent`)
    /// through its OWN API client, which authenticates as
    /// `system:node:<node>` (the agent's kubelet credential): the Node
    /// authorizer and `NodeRestriction` confine every write to this node's
    /// objects, exactly as for the loopback's request-context identity.
    /// Never pass a client holding broader credentials.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub fn for_node_client(
        client: C,
        node: &str,
        registry: CsiPluginRegistry,
    ) -> Result<Self, String> {
        Self::new(client, node, registry)
    }

    /// Sync through `client`, which must take the caller identity from the
    /// request context (see [`CsiNodeSync::for_loopback`]); crate-internal
    /// so tests can wrap the loopback.
    pub(crate) fn new(client: C, node: &str, registry: CsiPluginRegistry) -> Result<Self, String> {
        let identity = Identity::node(node).map_err(|e| format!("CSINode sync identity: {e}"))?;
        Ok(Self {
            inner: Arc::new(SyncInner {
                client,
                ctx: RequestContext::new(identity),
                node: node.to_owned(),
                registry,
                builtin: AtomicU8::new(BuiltinDriverState::Unmanaged.to_u8()),
                pass: AsyncMutex::new(()),
                pending: Mutex::new(BTreeMap::new()),
                absent: Mutex::new(BTreeSet::new()),
                node_fence: Mutex::new(WriteFence::default()),
                csi_fence: Mutex::new(WriteFence::default()),
                epoch: Epoch::new(),
                wake: tokio::sync::Notify::new(),
                timing: Timing {
                    call: CALL_TIMEOUT,
                    resync: RESYNC,
                    budget: REGISTRATION_BUDGET,
                },
            }),
        })
    }

    /// Overrides [`CALL_TIMEOUT`], [`RESYNC`] and [`REGISTRATION_BUDGET`]
    /// (tests). Call before cloning.
    #[cfg(test)]
    pub(crate) fn with_timing(
        mut self,
        call: Duration,
        resync: Duration,
        budget: Duration,
    ) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.timing = Timing {
                call,
                resync,
                budget,
            };
        }
        self
    }

    /// RC16FC-01-B: every pass also reconciles the built-in driver's
    /// `CSINode` entry to `state`, whether or not a provisioner runs for
    /// this node (on a joined worker of a `--disable-agent` control plane
    /// none does). [`BuiltinDriverState::Ready`]: the canonical entry
    /// ([`builtin_driver_entry`]: created with the `CSINode`, healed after
    /// a deletion, drift cleared), exactly what the server's provisioner
    /// writes for its own node, so both may run.
    /// [`BuiltinDriverState::Unavailable`]: the entry is removed once the
    /// start-up fence opened (a ready earlier boot's advertisement does not
    /// survive a restart with the driver disabled or failed); an absent
    /// `CSINode` is never created for it. Every write is
    /// `resourceVersion`-guarded and keeps the external entries.
    #[must_use]
    pub fn with_builtin_driver(self, state: BuiltinDriverState) -> Self {
        self.inner.builtin.store(state.to_u8(), Ordering::SeqCst);
        self
    }

    /// The node name.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.inner.node
    }

    /// The registration hook to install on the plugin watcher.
    #[must_use]
    pub fn hook(&self) -> Arc<dyn RegistrationHook> {
        Arc::new(self.clone())
    }

    fn builtin_state(&self) -> BuiltinDriverState {
        BuiltinDriverState::from_u8(self.inner.builtin.load(Ordering::SeqCst))
    }

    /// `fut` bounded by [`CALL_TIMEOUT`] and `deadline`: the outer error is
    /// a call that did not answer in time (or was not issued: the deadline
    /// passed), the inner one the API's answer.
    async fn call<T>(
        &self,
        deadline: Instant,
        what: &str,
        fut: impl Future<Output = Result<T, ClientError>>,
    ) -> Result<Result<T, ClientError>, SyncError> {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .min(self.inner.timing.call);
        if left.is_zero() {
            return Err(sync_err(
                true,
                format!("{what}: deadline passed, not issued"),
            ));
        }
        match tokio::time::timeout(left, fut).await {
            Ok(answer) => Ok(answer),
            Err(elapsed) => Err(sync_err(
                true,
                format!("{what}: no answer within {left:?} ({elapsed})"),
            )),
        }
    }

    /// This node's `Node` (`None` when not registered); feeds the `Node`'s
    /// write fence.
    async fn get_node(&self, deadline: Instant) -> Result<Option<Node>, SyncError> {
        let opts = GetOptions::default();
        let get = self.inner.client.get_typed::<Kube<Node>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        let node = match self.call(deadline, "get Node", Box::pin(get)).await? {
            Ok(n) => Some(n.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(api_err("get Node", &e)),
        };
        lock(&self.inner.node_fence)
            .observe(node.as_ref().map(|n| n.metadata.resource_version.as_str()));
        Ok(node)
    }

    /// This node's `CSINode`; feeds the `CSINode`'s write fence.
    async fn get_csi_node(&self, deadline: Instant) -> Result<Option<CSINode>, SyncError> {
        let opts = GetOptions::default();
        let get = self.inner.client.get_typed::<Kube<CSINode>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        let csi = match self.call(deadline, "get CSINode", Box::pin(get)).await? {
            Ok(c) => Some(c.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(api_err("get CSINode", &e)),
        };
        lock(&self.inner.csi_fence)
            .observe(csi.as_ref().map(|c| c.metadata.resource_version.as_str()));
        Ok(csi)
    }

    async fn require_node(&self, deadline: Instant) -> Result<Node, SyncError> {
        match self.get_node(deadline).await? {
            Some(n) => Ok(n),
            None => Err(not_registered(&self.inner.node)),
        }
    }

    /// R6-6: refuses to continue work planned from an older registry
    /// generation (the pass is planned again, or the next one repairs).
    fn check_generation(&self, want: &Desired) -> Result<(), SyncError> {
        if self.inner.registry.generation() == want.generation {
            Ok(())
        } else {
            Err(sync_err(
                true,
                "the registry changed during the pass: its remaining writes are dropped",
            ))
        }
    }

    /// The desired state: the registry (plus registrations still being
    /// committed, plus `candidate`) without built-in names; invalid drivers
    /// are kept as published and reported in `errors`; names known absent
    /// (R6-1) that it does not list.
    fn desired(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        errors: &mut BTreeMap<String, SyncError>,
    ) -> Desired {
        let registry = &self.inner.registry;
        let generation = registry.generation();
        let mut drivers: BTreeMap<String, Arc<RegisteredCsiDriver>> = registry
            .names()
            .into_iter()
            .filter_map(|n| registry.get(&n).map(|d| (n, d)))
            .collect();
        {
            let mut pending = lock(&self.inner.pending);
            pending.retain(|_, p| p.generation == generation && p.since.elapsed() < PENDING_TTL);
            for (name, p) in pending.iter() {
                drivers.insert(name.clone(), Arc::clone(&p.driver));
            }
        }
        if let Some(c) = candidate {
            drivers.insert(c.name.clone(), Arc::clone(c));
        }
        let mut keep = BTreeSet::new();
        drivers.retain(|name, d| {
            if is_builtin_driver(name) {
                return false;
            }
            match validate_candidate(&self.inner.node, d) {
                Ok(()) => true,
                Err(e) => {
                    keep.insert(name.clone());
                    errors.insert(name.clone(), e);
                    false
                }
            }
        });
        let absent = {
            let mut absent = lock(&self.inner.absent);
            absent.retain(|n| !drivers.contains_key(n) && !keep.contains(n));
            absent.clone()
        };
        Desired {
            labels_for: candidate
                .filter(|c| drivers.contains_key(&c.name))
                .map(|c| c.name.clone()),
            drivers,
            keep,
            prune: registry.initial_scan_complete(),
            builtin: self.builtin_state(),
            absent,
            generation,
        }
    }

    /// Converges the `Node`'s metadata ([`plan_node`]): each write a merge
    /// patch guarded by the `resourceVersion` of the `Node` it was planned
    /// from (the last `GET` or write answer); a conflict re-reads (R6-6:
    /// unless the registry changed meanwhile). Converged, an unsettled
    /// write ([`super::fence`]) is fenced with [`EPOCH_ANNOTATION`].
    /// Returns the converged `Node`.
    async fn converge_node(
        &self,
        want: &Desired,
        removals: bool,
        deadline: Instant,
    ) -> Result<Node, SyncError> {
        let mut node = self.require_node(deadline).await?;
        let opts = PatchOptions::default();
        for step in 0..STEPS {
            if step > 0 {
                self.check_generation(want)?;
            }
            let plan = plan_node(&node.metadata, want, removals).map_err(|e| sync_err(false, e))?;
            let rv = node.metadata.resource_version.clone();
            let body = if !plan.change.is_empty() {
                plan.change.merge_patch(&rv)
            } else if lock(&self.inner.node_fence).needs_write() {
                epoch_patch(&rv, &self.inner.epoch.next_value())
            } else {
                return Ok(node);
            };
            let patch = self.inner.client.patch_status::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &self.inner.node,
                PatchBody::merge_patch(body),
                &opts,
            );
            lock(&self.inner.node_fence).issue(&rv);
            let answer = self.call(deadline, "patch Node", Box::pin(patch)).await?;
            lock(&self.inner.node_fence).answered(&rv, &answer);
            match answer {
                Ok(n) => node = n.0,
                Err(e) if e.is_conflict() || e.is_not_found() => {
                    node = self.require_node(deadline).await?;
                }
                Err(e) => return Err(api_err("patch Node", &e)),
            }
        }
        Err(sync_err(
            true,
            format!("Node {NOT_CONVERGED} {STEPS} writes"),
        ))
    }

    /// Converges the `CSINode` ([`plan_csi_drivers`], [`csi_node_owner`]),
    /// starting from `node` as read in this pass (both re-read after a
    /// conflict): each write a `PUT` carrying the `resourceVersion` it was
    /// planned from, a `POST`, or a `DELETE` preconditioned on UID and
    /// `resourceVersion` (a `CSINode` confirmed to belong to an earlier
    /// `Node`, recreated by the next step). `extra_blocked`: drivers not to
    /// add (besides topology collisions). Every step after the first
    /// (conflict re-reads, an immutable change's addition) first checks
    /// the registry generation (R6-6). Returns the converged `CSINode`.
    async fn converge_csi_node(
        &self,
        want: &Desired,
        node: Option<Node>,
        extra_blocked: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> Result<Option<CSINode>, SyncError> {
        let mut node = match node {
            Some(n) => n,
            None => self.require_node(deadline).await?,
        };
        let mut csi = self.get_csi_node(deadline).await?;
        for step in 0..STEPS {
            if step > 0 {
                self.check_generation(want)?;
            }
            let (_labels, mut blocked) = topology_plan(&node.metadata, want);
            blocked.extend(extra_blocked.iter().map(|(k, v)| (k.clone(), v.clone())));
            let step = self.csi_node_step(want, &node, &mut csi, &blocked, deadline);
            match Box::pin(step).await? {
                Step::Done => return Ok(csi),
                Step::Wrote => {}
                Step::Reread => {
                    node = self.require_node(deadline).await?;
                    csi = self.get_csi_node(deadline).await?;
                }
            }
        }
        Err(sync_err(
            true,
            format!("CSINode {NOT_CONVERGED} {STEPS} writes"),
        ))
    }

    /// One step of [`Self::converge_csi_node`] from `csi` (left holding the
    /// converged or written object).
    async fn csi_node_step(
        &self,
        want: &Desired,
        node: &Node,
        csi: &mut Option<CSINode>,
        blocked: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> Result<Step, SyncError> {
        let Some(mut c) = csi.take() else {
            let Some(drivers) = plan_csi_drivers(&[], want, blocked, &self.inner.node) else {
                return Ok(Step::Done);
            };
            let obj = Kube::new(new_csi_node(node, drivers));
            let opts = CreateOptions::default();
            let create = self.inner.client.create_typed(&self.inner.ctx, &obj, &opts);
            return match self
                .call(deadline, "create CSINode", Box::pin(create))
                .await?
            {
                Ok(c) => {
                    lock(&self.inner.csi_fence).observe(None);
                    *csi = Some(c.0);
                    Ok(Step::Wrote)
                }
                Err(e) if e.is_already_exists() || e.is_conflict() => Ok(Step::Reread),
                Err(e) => Err(api_err("create CSINode", &e)),
            };
        };
        if csi_node_owner(&c.metadata, node) == CsiNodeOwner::Stale {
            return Box::pin(self.delete_stale(node, &c, deadline)).await;
        }
        let next = plan_csi_drivers(
            c.spec.drivers.as_deref().unwrap_or_default(),
            want,
            blocked,
            &self.inner.node,
        );
        let owner_fixed = ensure_node_owner(&mut c.metadata, node);
        if next.is_none() && !owner_fixed {
            if !lock(&self.inner.csi_fence).needs_write() {
                *csi = Some(c);
                return Ok(Step::Done);
            }
            c.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(EPOCH_ANNOTATION.to_owned(), self.inner.epoch.next_value());
        }
        if let Some(next) = next {
            c.spec.drivers = Some(next);
        }
        let rv = c.metadata.resource_version.clone();
        let obj = Kube::new(c);
        let opts = UpdateOptions::default();
        let update = self.inner.client.update_typed(&self.inner.ctx, &obj, &opts);
        lock(&self.inner.csi_fence).issue(&rv);
        let answer = self
            .call(deadline, "update CSINode", Box::pin(update))
            .await?;
        lock(&self.inner.csi_fence).answered(&rv, &answer);
        match answer {
            Ok(c) => {
                *csi = Some(c.0);
                Ok(Step::Wrote)
            }
            Err(e) if e.is_conflict() || e.is_not_found() => Ok(Step::Reread),
            Err(e) => Err(api_err("update CSINode", &e)),
        }
    }

    /// `c` is owned by another `Node` UID than `node`'s. R6-2, as upstream
    /// (`nodeinfomanager.go` re-fetches the `Node` before deleting): the
    /// `Node` is read again; recreated meanwhile, the pass re-reads both
    /// objects; otherwise `c`, a confirmed predecessor, is deleted with
    /// UID + `resourceVersion` preconditions and recreated by the next
    /// step.
    async fn delete_stale(
        &self,
        node: &Node,
        c: &CSINode,
        deadline: Instant,
    ) -> Result<Step, SyncError> {
        let current = self.require_node(deadline).await?;
        if current.metadata.uid != node.metadata.uid
            || csi_node_owner(&c.metadata, &current) != CsiNodeOwner::Stale
        {
            return Ok(Step::Reread);
        }
        let rv = c.metadata.resource_version.clone();
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: Some(c.metadata.uid.clone()),
                resource_version: Some(rv.clone()),
            })),
            ..DeleteOptions::default()
        };
        let delete = self.inner.client.delete_typed::<Kube<CSINode>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        lock(&self.inner.csi_fence).issue(&rv);
        let answer = self
            .call(deadline, "delete CSINode", Box::pin(delete))
            .await?;
        lock(&self.inner.csi_fence).answered(&rv, &answer);
        // Conflict / gone: someone else changed or removed it; re-read.
        if let Some(e) = answer
            .err()
            .filter(|e| !e.is_conflict() && !e.is_not_found())
        {
            return Err(api_err("delete CSINode", &e));
        }
        Ok(Step::Reread)
    }

    /// One reconcile pass (see [`Self::pass_once`]), planned again (up to
    /// [`REPLANS`] times, within `deadline`) when the registry changed
    /// during it (R6-6) or, for a registration, the `Node` was recreated
    /// (R6-3).
    async fn pass_locked(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        deadline: Instant,
    ) -> PassOutcome {
        let mut attempt = 1;
        loop {
            let out = Box::pin(self.pass_once(candidate, deadline)).await;
            let stale = out.generation != self.inner.registry.generation();
            let recreated = candidate.is_some() && out.node.is_some() && !out.same_node();
            if !(stale || recreated) || attempt >= REPLANS || Instant::now() >= deadline {
                return out;
            }
            attempt += 1;
        }
    }

    /// One reconcile pass (upstream order): the `Node` gains the desired
    /// drivers' `nodeID`s (and the candidate's labels), then the `CSINode`
    /// converges (adds; removals past the start-up fence, or of names
    /// known absent), then, once the `CSINode` converged, unregistered
    /// `nodeID`s leave the `Node`; a registration ends with a fresh read of
    /// the `Node` (R6-3). `candidate`: a registration in progress, desired
    /// as if registered (not added to the `CSINode` when the `Node` part
    /// failed).
    async fn pass_once(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        deadline: Instant,
    ) -> PassOutcome {
        let mut errors = BTreeMap::new();
        let want = self.desired(candidate, &mut errors);
        let mut extra = BTreeMap::new();
        let first = match Box::pin(self.converge_node(&want, false, deadline)).await {
            Ok(n) => Some(n),
            Err(e) => {
                if let Some(c) = candidate {
                    extra.insert(c.name.clone(), e.message().to_owned());
                }
                errors.insert(NODE_KEY.to_owned(), e);
                None
            }
        };
        let first_uid = first.as_ref().map(|n| n.metadata.uid.clone());
        if let Some(n) = &first {
            for (name, e) in topology_plan(&n.metadata, &want).1 {
                errors.insert(name, sync_err(false, e));
            }
        }
        let converge = self.converge_csi_node(&want, first.clone(), &extra, deadline);
        let csi = match Box::pin(converge).await {
            Ok(c) => c,
            Err(e) => {
                errors.insert(CSI_NODE_KEY.to_owned(), e);
                None
            }
        };
        let mut node = None;
        if !errors.contains_key(NODE_KEY) && !errors.contains_key(CSI_NODE_KEY) {
            let last = match self.check_generation(&want) {
                Err(e) => Err(e),
                Ok(()) if want.prune || !want.absent.is_empty() => {
                    Box::pin(self.converge_node(&want, true, deadline)).await
                }
                Ok(()) if candidate.is_some() => self.require_node(deadline).await,
                Ok(()) => first.ok_or_else(|| not_registered(&self.inner.node)),
            };
            match last {
                Ok(n) => node = Some(n),
                Err(e) => {
                    errors.insert(NODE_KEY.to_owned(), e);
                }
            }
        }
        let exhausted = errors.values().any(|e| e.message().contains(NOT_CONVERGED));
        PassOutcome {
            errors,
            node,
            csi,
            first_uid,
            generation: want.generation,
            exhausted,
        }
    }

    /// One reconcile pass (see [`Self::pass_locked`]) after any pass in
    /// progress; returns its failures by [`NODE_KEY`], [`CSI_NODE_KEY`] or
    /// driver name (invalid, or blocked by a topology collision).
    pub async fn pass(&self) -> BTreeMap<String, SyncError> {
        Box::pin(self.pass_outcome()).await.errors
    }

    async fn pass_outcome(&self) -> PassOutcome {
        let _pass = self.inner.pass.lock().await;
        let deadline = Instant::now() + self.inner.timing.budget;
        Box::pin(self.pass_locked(None, deadline)).await
    }

    /// The registration of `candidate` (see the module docs): one pass with
    /// it desired, `Ok` only once that pass observed its desired state in
    /// a `CSINode` owned by the same `Node` incarnation it first read, and
    /// every earlier write on both objects settled (R6-3, R6-4 / R6-5).
    /// Nothing is written past `deadline`, including while waiting for a
    /// pass in progress.
    async fn register(
        &self,
        candidate: &Arc<RegisteredCsiDriver>,
        deadline: Instant,
    ) -> Result<(), SyncError> {
        validate_candidate(&self.inner.node, candidate)?;
        let wait = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.inner.pass.lock(),
        );
        let Ok(_pass) = wait.await else {
            return Err(sync_err(
                true,
                format!(
                    "CSI driver {}: registration deadline passed waiting for a reconcile pass \
                     (nothing written)",
                    candidate.name
                ),
            ));
        };
        let mut out = Box::pin(self.pass_locked(Some(candidate), deadline)).await;
        let settled = !lock(&self.inner.node_fence).needs_write()
            && !lock(&self.inner.csi_fence).needs_write();
        if out.same_node() && settled && published(candidate, out.node.as_ref(), out.csi.as_ref()) {
            lock(&self.inner.pending).insert(
                candidate.name.clone(),
                Pending {
                    driver: Arc::clone(candidate),
                    generation: self.inner.registry.generation(),
                    since: Instant::now(),
                },
            );
            return Ok(());
        }
        let cause = out
            .errors
            .remove(&candidate.name)
            .or_else(|| out.errors.remove(NODE_KEY))
            .or_else(|| out.errors.remove(CSI_NODE_KEY));
        Err(match cause {
            Some(e) => sync_err(
                e.is_transient(),
                format!("CSI driver {} not published: {e}", candidate.name),
            ),
            None => sync_err(
                true,
                format!(
                    "CSI driver {} not published: not observed in one Node incarnation and its \
                     CSINode with every earlier write settled",
                    candidate.name
                ),
            ),
        })
    }

    fn warn_failed(&self, driver: &str, e: &SyncError) {
        log::warn(
            "csi-node-sync",
            "sync_failed",
            format!(
                "node={} driver={} transient={} error={}",
                log::quote_value(&self.inner.node),
                log::quote_value(driver),
                e.is_transient(),
                log::quote_value(e.message())
            ),
        );
    }

    /// Wakes the loop on every change of this node's `Node`, reconnecting
    /// with backoff (the resync covers a watch that cannot be opened).
    /// R6-WATCH: opening is bounded by the call deadline, and a stream is
    /// dropped after [`WATCH_IDLE_RESYNCS`] resyncs without an event or
    /// after [`WATCH_LIFETIME`], so a stuck open or a silently dead stream
    /// only delays event-driven repairs; periodic passes run regardless.
    async fn watch_node(self) {
        let opts = WatchOptions::default()
            .with_field_selector(format!("metadata.name={}", self.inner.node));
        let idle = self.inner.timing.resync * WATCH_IDLE_RESYNCS;
        let mut retry = PASS_RETRY_INITIAL;
        loop {
            let open = self.inner.client.watch_typed::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &opts,
            );
            let opened = tokio::time::timeout(self.inner.timing.call, Box::pin(open)).await;
            if let Ok(Ok(mut stream)) = opened {
                retry = PASS_RETRY_INITIAL;
                let end = tokio::time::Instant::now() + WATCH_LIFETIME;
                loop {
                    let until = end.min(tokio::time::Instant::now() + idle);
                    match tokio::time::timeout_at(until, stream.next_event()).await {
                        Ok(Some(Ok(ClientWatchEvent::Bookmark { .. }))) => {}
                        Ok(Some(Ok(ClientWatchEvent::Error(_)) | Err(_)) | None) | Err(_) => {
                            break;
                        }
                        Ok(Some(Ok(_))) => self.inner.wake.notify_one(),
                    }
                }
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(self.inner.timing.resync);
        }
    }

    /// Convergence loop (see the [contract](Self)): runs until aborted.
    pub async fn run(self) {
        let mut events = self.inner.registry.subscribe();
        let _watch = AbortOnDrop(tokio::spawn(self.clone().watch_node()));
        let mut reported: BTreeMap<String, String> = BTreeMap::new();
        let resync = self.inner.timing.resync;
        let mut backoff = PASS_RETRY_INITIAL.min(resync);
        let mut throttle = Duration::ZERO;
        loop {
            let out = Box::pin(self.pass_outcome()).await;
            let errors = out.errors;
            self.report(&errors, &mut reported);
            if out.exhausted {
                // R6-BACKOFF: writes kept conflicting. The next pass waits
                // regardless of wake permits (a competing writer's own
                // events must not drive the retries); what arrived meanwhile
                // is coalesced into that one pass.
                throttle = (throttle * 2).clamp(PASS_RETRY_INITIAL, CONFLICT_THROTTLE_MAX);
                tokio::time::sleep(throttle).await;
                let _coalesced =
                    tokio::time::timeout(Duration::ZERO, self.inner.wake.notified()).await;
                while events.try_recv().is_ok() {}
                continue;
            }
            throttle = Duration::ZERO;
            let wait = if errors.is_empty() {
                backoff = PASS_RETRY_INITIAL.min(resync);
                resync
            } else {
                let w = backoff;
                backoff = (backoff * 2).min(resync);
                w
            };
            let fenced = self.inner.registry.initial_scan_complete();
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.inner.wake.notified() => {}
                () = self.inner.registry.wait_initial_scan(), if !fenced => {}
                ev = events.recv() => {
                    if matches!(ev, Err(broadcast::error::RecvError::Closed)) {
                        return;
                    }
                }
            }
            // Coalesce a burst of registry changes into the next pass.
            while events.try_recv().is_ok() {}
        }
    }

    /// Logs each distinct failure once (and its recovery).
    fn report(
        &self,
        errors: &BTreeMap<String, SyncError>,
        reported: &mut BTreeMap<String, String>,
    ) {
        for (driver, e) in errors {
            if reported.get(driver).map(String::as_str) != Some(e.message()) {
                self.warn_failed(driver, e);
                reported.insert(driver.clone(), e.message().to_owned());
            }
        }
        reported.retain(|driver, _| {
            let still = errors.contains_key(driver);
            if !still {
                log::info(
                    "csi-node-sync",
                    "sync_recovered",
                    format!(
                        "node={} driver={}",
                        log::quote_value(&self.inner.node),
                        log::quote_value(driver)
                    ),
                );
            }
            still
        });
    }
}

impl<C> RegistrationHook for CsiNodeSync<C>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    fn before_commit(&self, candidate: Arc<RegisteredCsiDriver>) -> HookFuture {
        let sync = self.clone();
        // Inline (not spawned): when the watcher drops this future at its
        // deadline nothing further is issued; whatever an interrupted
        // write leaves behind is reconciled by the loop.
        Box::pin(async move {
            let deadline = Instant::now() + sync.inner.timing.budget;
            let mut outcome = AbsentUnlessPublished {
                inner: Arc::clone(&sync.inner),
                name: candidate.name.clone(),
                published: false,
            };
            match Box::pin(sync.register(&candidate, deadline)).await {
                Ok(()) => {
                    outcome.published = true;
                    log::info(
                        "csi-node-sync",
                        "driver_published",
                        format!(
                            "node={} driver={}",
                            log::quote_value(&sync.inner.node),
                            log::quote_value(&candidate.name)
                        ),
                    );
                    Ok(())
                }
                Err(e) => {
                    sync.warn_failed(&candidate.name, &e);
                    Err(e.to_status())
                }
            }
        })
    }
}
