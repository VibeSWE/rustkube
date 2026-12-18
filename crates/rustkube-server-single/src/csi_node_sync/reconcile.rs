//! F-321 r6/r8: the level-triggered executor of [`super`]: one reconcile pass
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

use super::allocatable::{self, AllocatableRefresh};
use super::{
    BuiltinDriverState, CsiNodeOwner, Desired, NodeInfoChange, SyncError, api_err, csi_node_owner,
    ensure_node_owner, is_builtin_driver, new_csi_node, node_id_map, plan_csi_drivers,
    plan_csi_removals, plan_label_restores, plan_node, plan_node_removals, published, sync_err,
    topology_plan, validate_candidate,
};
use crate::audit::AuditingLoopback;
use crate::log;

/// Periodic reconcile pass: any drift (a deleted or edited `CSINode`, a
/// late write) is repaired within one resync. `CSINode` drift is found
/// this way only: the node identity may not watch `CSINode`s (upstream's
/// Node authorizer allows get / create / update / patch / delete), so a
/// late `CSINode` write, from this process or an earlier one, is repaired
/// at most 10 s after it lands in production (F-321 r8); `Node` drift at
/// its watch event.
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
/// [`WATCH_LIFETIME`]. At the default 10 s [`RESYNC`] this is 120 s (2× the
/// server's 60 s `BOOKMARK_INTERVAL`), so quiet nodes stay connected on
/// bookmarks instead of reconnecting every 30 s.
const WATCH_IDLE_RESYNCS: u32 = 12;
/// Longest lifetime of one `Node` watch.
const WATCH_LIFETIME: Duration = Duration::from_secs(300);
/// What an exhausted conflict loop reports ([`CsiNodeSync::run`] throttles
/// on it: R6-BACKOFF, doubling from [`PASS_RETRY_INITIAL`] regardless of
/// wake permits, capped at the resync, R8-4: 1, 2, 4, 8, then 10 s in
/// production; under sustained contention at most [`STEPS`] patches per
/// wait and one pass per resync, and drift is repaired within one resync
/// once the contention stops).
const NOT_CONVERGED: &str = "did not converge within";
/// What a write refused for a registry change during its pass reports
/// (D3: the pass is discarded and planned again).
const STALE_PASS: &str = "the registry changed during the pass: nothing more of it is written";

const _: () = assert!(RESYNC.as_secs() <= 10);
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < RESYNC.as_millis());
const _: () = assert!(CALL_TIMEOUT.as_millis() < REGISTRATION_BUDGET.as_millis());
const _: () =
    assert!(REGISTRATION_BUDGET.as_millis() < rk_csi_node::DEFAULT_HOOK_TIMEOUT.as_millis());

// ------------------------------------------------------------------ executor

#[cfg(test)]
use test_clock::sleep;
#[cfg(not(test))]
use tokio::time::sleep;

/// F-321 r9 (R8-4, R9-EVIDENCE): a controlled clock for the loop's own
/// sleeps (the conflict throttle, the wait between passes). Inside
/// [`test_clock::scope`] each sleep is announced with its duration and
/// lasts until the test releases it; elsewhere it is a plain sleep.
#[cfg(test)]
pub(crate) mod test_clock {
    use std::future::Future;
    use std::time::Duration;

    use tokio::sync::{mpsc, oneshot};

    /// One sleep of the loop, lasting until `release` fires (or is dropped).
    pub(crate) struct Nap {
        pub(crate) dur: Duration,
        pub(crate) release: oneshot::Sender<()>,
    }

    tokio::task_local! {
        static CLOCK: mpsc::Sender<Nap>;
    }

    /// Runs `f` (the loop) with its sleeps announced on `clock`.
    pub(crate) async fn scope<F: Future>(clock: mpsc::Sender<Nap>, f: F) -> F::Output {
        CLOCK.scope(clock, f).await
    }

    pub(super) async fn sleep(dur: Duration) {
        if let Ok(clock) = CLOCK.try_with(Clone::clone) {
            let (release, released) = oneshot::channel();
            if clock.send(Nap { dur, release }).await.is_ok() {
                let _released = released.await;
                return;
            }
        }
        tokio::time::sleep(dur).await;
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn not_registered(node: &str) -> SyncError {
    sync_err(true, format!("Node {node} is not registered yet"))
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
    /// Test-only replacement for `nodeAllocatableUpdatePeriodSeconds` (the
    /// production loop always honors the `CSIDriver` period, >= 10 s).
    allocatable_tick: Option<Duration>,
}

/// A candidate a registration published, counted as registered until the
/// registry changes (the watcher commits it right after the hook returns:
/// a pass in between must not take it for a stale entry).
struct Pending {
    driver: Arc<RegisteredCsiDriver>,
    generation: u64,
    since: Instant,
}

/// F-321 r10 (R9-BACKOFF): when a driver's label restore may run again,
/// and the wait that led there (doubled by each further conflict).
#[derive(Clone, Copy, Debug)]
struct RestoreBackoff {
    wait: Duration,
    until: Instant,
}

/// Which half of a pass a write belongs to (D2: removals first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Entries the desired state drops leave; nothing is added.
    Remove,
    /// Desired entries are added or updated.
    Add,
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
#[derive(Default)]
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

struct SyncInner<C> {
    client: C,
    ctx: RequestContext,
    node: String,
    registry: CsiPluginRegistry,
    builtin: AtomicU8,
    /// One pass at a time (the loop's, or a registration's).
    pass: AsyncMutex<()>,
    pending: Mutex<BTreeMap<String, Pending>>,
    /// R9-B / R9-BACKOFF: drivers whose label restore failed (retried
    /// after a resync) or kept conflicting (retried after a wait doubling
    /// from [`PASS_RETRY_INITIAL`] to the resync), until it succeeds.
    restore_backoff: Mutex<BTreeMap<String, RestoreBackoff>>,
    wake: tokio::sync::Notify,
    timing: Timing,
    allocatable: AllocatableRefresh,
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
/// cause, a `Node` change at its watch event (the built-in entry also when
/// the `Node` part of a pass fails, R9-C): a write of an earlier pass,
/// registration or process that lands late (it carries the
/// `resourceVersion` it read, so it only lands over an unchanged object,
/// and is then undone like any drift; F-321 r8: no write is prevented,
/// every stale one is repaired once observed), a stale removal, a failed
/// or timed-out pass, a failed or deregistered registration, an admin
/// edit or deletion. Exceptions, as upstream: topology labels are written
/// by a driver's registration only, never re-added nor removed by a pass
/// (F-321-A2-2; a changed value of a registered driver's key is restored
/// best effort, one patch per driver planned from the revision it patches,
/// conflicts backed off per driver, R9-B, R9-2, R9-BACKOFF), and before the initial scan completed no name this
/// process never resolved is pruned (D4, [`Desired::prune`]). Every write
/// is planned from one registry generation and refused once it changed
/// (D3). Every API call has a deadline ([`CALL_TIMEOUT`]); a hung call
/// ends only one pass.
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
                restore_backoff: Mutex::new(BTreeMap::new()),
                wake: tokio::sync::Notify::new(),
                allocatable: AllocatableRefresh::new(),
                timing: Timing {
                    call: CALL_TIMEOUT,
                    resync: RESYNC,
                    budget: REGISTRATION_BUDGET,
                    allocatable_tick: None,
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
            let tick = inner.timing.allocatable_tick;
            inner.timing = Timing {
                call,
                resync,
                budget,
                allocatable_tick: tick,
            };
        }
        self
    }

    /// Test-only override for the allocatable update period (so tests do
    /// not wait the API-enforced 10 s minimum). Call before cloning.
    #[cfg(test)]
    pub(crate) fn with_allocatable_tick(mut self, tick: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.timing.allocatable_tick = Some(tick);
        }
        self
    }

    /// Handle for requesting an immediate `NodeGetInfo` allocatable refresh
    /// (wired to the kubelet's `VolumeAttachmentLimitExceeded` path).
    #[must_use]
    pub fn allocatable_refresh(&self) -> AllocatableRefresh {
        self.inner.allocatable.clone()
    }

    /// Requests an immediate `NodeGetInfo` refresh of `driver` (or every
    /// driver with a configured update period when `None`).
    pub fn request_allocatable_refresh(&self, driver: Option<&str>) {
        self.inner.allocatable.request(driver);
    }

    /// RC16FC-01-B: every pass also reconciles the built-in driver's
    /// `CSINode` entry to `state`, whether or not a provisioner runs for
    /// this node (on a joined worker of a `--disable-agent` control plane
    /// none does). [`BuiltinDriverState::Ready`]: the canonical entry
    /// ([`builtin_driver_entry`]: created with the `CSINode`, healed after
    /// a deletion, drift cleared), exactly what the server's provisioner
    /// writes for its own node, so both may run.
    /// [`BuiltinDriverState::Unavailable`]: the entry is removed, before
    /// the start-up fence too (a ready earlier boot's advertisement does not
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

    /// This node's `Node` (`None` when not registered).
    async fn get_node(&self, deadline: Instant) -> Result<Option<Node>, SyncError> {
        let opts = GetOptions::default();
        let get = self.inner.client.get_typed::<Kube<Node>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        match self.call(deadline, "get Node", Box::pin(get)).await? {
            Ok(n) => Ok(Some(n.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(api_err("get Node", &e)),
        }
    }

    /// This node's `CSINode`.
    async fn get_csi_node(&self, deadline: Instant) -> Result<Option<CSINode>, SyncError> {
        let opts = GetOptions::default();
        let get = self.inner.client.get_typed::<Kube<CSINode>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        match self.call(deadline, "get CSINode", Box::pin(get)).await? {
            Ok(c) => Ok(Some(c.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(api_err("get CSINode", &e)),
        }
    }

    async fn require_node(&self, deadline: Instant) -> Result<Node, SyncError> {
        match self.get_node(deadline).await? {
            Some(n) => Ok(n),
            None => Err(not_registered(&self.inner.node)),
        }
    }

    /// D3 (F-321 r8): checked right before every write. Work planned from
    /// an older registry generation is never committed: the whole pass is
    /// discarded and planned again ([`Self::pass_locked`]).
    fn check_generation(&self, want: &Desired) -> Result<(), SyncError> {
        if self.inner.registry.generation() == want.generation {
            Ok(())
        } else {
            Err(sync_err(true, STALE_PASS))
        }
    }

    /// The desired state: one coherent registry snapshot (plus
    /// registrations still being committed, plus `candidate`) without
    /// built-in names; invalid drivers are kept as published and reported
    /// in `errors`. Before the start-up fence, [`Desired::absent`]: the
    /// names the registry resolved that it does not list (D4, F-321 r9:
    /// recorded by the registry itself, a failed registration after the
    /// plugin was identified included; empty once the fence opened).
    fn desired(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        errors: &mut BTreeMap<String, SyncError>,
    ) -> Desired {
        let registry = &self.inner.registry;
        let prune = registry.initial_scan_complete();
        let snap = registry.snapshot();
        let (generation, mut drivers) = (snap.generation, snap.drivers);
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
        drivers.retain(|name, _| !is_builtin_driver(name));
        let mut keep = BTreeSet::new();
        drivers.retain(|name, d| match validate_candidate(&self.inner.node, d) {
            Ok(()) => true,
            Err(e) => {
                keep.insert(name.clone());
                errors.insert(name.clone(), e);
                false
            }
        });
        let absent = if prune {
            BTreeSet::new()
        } else {
            snap.resolved
                .into_iter()
                .filter(|n| !is_builtin_driver(n) && !drivers.contains_key(n) && !keep.contains(n))
                .collect()
        };
        Desired {
            labels_for: candidate
                .filter(|c| drivers.contains_key(&c.name))
                .map(|c| c.name.clone()),
            drivers,
            keep,
            prune,
            builtin: self.builtin_state(),
            absent,
            generation,
        }
    }

    /// Converges the `Node`'s metadata for `phase` alone
    /// ([`plan_node_removals`], or [`plan_node`] without removals) from
    /// `node` as last read or written in this pass: each write a merge
    /// patch guarded by the `resourceVersion` it was planned from, after
    /// the generation check (D3); a conflict re-reads. Returns the
    /// converged `Node`.
    async fn converge_node(
        &self,
        want: &Desired,
        phase: Phase,
        mut node: Node,
        deadline: Instant,
    ) -> Result<Node, SyncError> {
        let opts = PatchOptions::default();
        for _ in 0..STEPS {
            let plan = match phase {
                Phase::Remove => plan_node_removals(&node.metadata, want),
                Phase::Add => plan_node(&node.metadata, want, false),
            }
            .map_err(|e| sync_err(false, e))?;
            if plan.change.is_empty() {
                return Ok(node);
            }
            self.check_generation(want)?;
            let body = plan.change.merge_patch(&node.metadata.resource_version);
            let patch = self.inner.client.patch_status::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &self.inner.node,
                PatchBody::merge_patch(body),
                &opts,
            );
            match self.call(deadline, "patch Node", Box::pin(patch)).await? {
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

    /// R9-B: restores changed values of registered drivers' topology labels
    /// ([`plan_label_restores`]), one `resourceVersion`-guarded patch per
    /// driver after the generation check (D3). R9-2: each patch is planned
    /// from the very revision it is guarded by: after every answer or
    /// re-read the remaining restores are planned again from the latest
    /// `Node` (a label removed meanwhile is never re-added). Best effort: a
    /// refused or failed restore is logged against that driver and retried
    /// after a resync; a driver whose restore conflicts twice in one pass
    /// waits (R9-BACKOFF: doubling from [`PASS_RETRY_INITIAL`], capped at
    /// the resync, regardless of wakes); neither fails the pass nor blocks
    /// another driver. Returns the `Node` as last seen (a stale generation
    /// ends the pass).
    async fn restore_labels(
        &self,
        want: &Desired,
        mut node: Node,
        deadline: Instant,
    ) -> Result<Node, SyncError> {
        let resync = self.inner.timing.resync;
        let opts = PatchOptions::default();
        lock(&self.inner.restore_backoff).retain(|name, _| want.drivers.contains_key(name));
        let (mut conflicted, mut done) = (BTreeSet::new(), BTreeSet::new());
        for _ in 0..STEPS + want.drivers.len() {
            let now = Instant::now();
            let next = {
                let backoff = lock(&self.inner.restore_backoff);
                plan_label_restores(&node.metadata, want)
                    .into_iter()
                    .find(|(name, _)| {
                        !done.contains(name) && backoff.get(name).is_none_or(|b| b.until <= now)
                    })
            };
            let Some((name, labels)) = next else {
                break;
            };
            self.check_generation(want)?;
            let change = NodeInfoChange {
                labels,
                node_id_annotation: None,
            };
            let body = change.merge_patch(&node.metadata.resource_version);
            let patch = self.inner.client.patch_status::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &self.inner.node,
                PatchBody::merge_patch(body),
                &opts,
            );
            let wait = match self
                .call(deadline, "patch Node labels", Box::pin(patch))
                .await
            {
                Ok(Ok(n)) => {
                    node = n.0;
                    lock(&self.inner.restore_backoff).remove(&name);
                    continue;
                }
                // Changed meanwhile: planned again from a fresh read; a
                // second conflict in this pass backs this driver off.
                Ok(Err(e)) if e.is_conflict() => {
                    node = self.require_node(deadline).await?;
                    if conflicted.insert(name.clone()) {
                        continue;
                    }
                    let last = lock(&self.inner.restore_backoff)
                        .get(&name)
                        .map_or(Duration::ZERO, |b| b.wait);
                    (last * 2).max(PASS_RETRY_INITIAL).min(resync)
                }
                Ok(Err(e)) => {
                    self.warn_failed(&name, &api_err("restore topology labels", &e));
                    resync
                }
                Err(e) => {
                    self.warn_failed(&name, &e);
                    resync
                }
            };
            let until = Instant::now() + wait;
            lock(&self.inner.restore_backoff).insert(name.clone(), RestoreBackoff { wait, until });
            done.insert(name);
        }
        Ok(node)
    }

    /// Converges the `CSINode` for `phase` alone ([`plan_csi_removals`] or
    /// [`plan_csi_drivers`], [`csi_node_owner`]) from `node` and `csi` as
    /// read in this pass (both re-read after a conflict): each write a
    /// `PUT` carrying the `resourceVersion` it was planned from, a `POST`,
    /// or a `DELETE` preconditioned on UID and `resourceVersion` (a
    /// `CSINode` confirmed to belong to an earlier `Node`), each after the
    /// generation check (D3). Returns both objects as last seen.
    async fn converge_csi_node(
        &self,
        want: &Desired,
        phase: Phase,
        mut node: Node,
        mut csi: Option<CSINode>,
        deadline: Instant,
    ) -> Result<(Node, Option<CSINode>), SyncError> {
        for _ in 0..STEPS {
            let (_labels, blocked) = topology_plan(&node.metadata, want);
            let step = self.csi_node_step(want, phase, &node, &mut csi, &blocked, deadline);
            match Box::pin(step).await? {
                Step::Done => return Ok((node, csi)),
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
        phase: Phase,
        node: &Node,
        csi: &mut Option<CSINode>,
        blocked: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> Result<Step, SyncError> {
        let Some(mut c) = csi.take() else {
            if phase == Phase::Remove {
                return Ok(Step::Done);
            }
            let Some(drivers) = plan_csi_drivers(&[], want, blocked, &self.inner.node) else {
                return Ok(Step::Done);
            };
            let obj = Kube::new(new_csi_node(node, drivers));
            self.check_generation(want)?;
            let opts = CreateOptions::default();
            let create = self.inner.client.create_typed(&self.inner.ctx, &obj, &opts);
            return match self
                .call(deadline, "create CSINode", Box::pin(create))
                .await?
            {
                Ok(c) => {
                    *csi = Some(c.0);
                    Ok(Step::Wrote)
                }
                Err(e) if e.is_already_exists() || e.is_conflict() => Ok(Step::Reread),
                Err(e) => Err(api_err("create CSINode", &e)),
            };
        };
        if csi_node_owner(&c.metadata, node) == CsiNodeOwner::Stale {
            return Box::pin(self.delete_stale(want, node, &c, deadline)).await;
        }
        let existing = c.spec.drivers.as_deref().unwrap_or_default();
        let next = match phase {
            Phase::Remove => plan_csi_removals(existing, want, blocked, &self.inner.node),
            Phase::Add => plan_csi_drivers(existing, want, blocked, &self.inner.node),
        };
        let owner_fixed = phase == Phase::Add && ensure_node_owner(&mut c.metadata, node);
        if next.is_none() && !owner_fixed {
            *csi = Some(c);
            return Ok(Step::Done);
        }
        if let Some(next) = next {
            c.spec.drivers = Some(next);
        }
        self.check_generation(want)?;
        let obj = Kube::new(c);
        let opts = UpdateOptions::default();
        let update = self.inner.client.update_typed(&self.inner.ctx, &obj, &opts);
        match self
            .call(deadline, "update CSINode", Box::pin(update))
            .await?
        {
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
    /// objects; otherwise (and the registry unchanged, D3) `c`, a confirmed
    /// predecessor, is deleted with UID + `resourceVersion` preconditions
    /// and recreated by the addition phase.
    async fn delete_stale(
        &self,
        want: &Desired,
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
        self.check_generation(want)?;
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: Some(c.metadata.uid.clone()),
                resource_version: Some(c.metadata.resource_version.clone()),
            })),
            ..DeleteOptions::default()
        };
        let delete = self.inner.client.delete_typed::<Kube<CSINode>>(
            &self.inner.ctx,
            NamespaceScope::Cluster,
            &self.inner.node,
            &opts,
        );
        let answer = self
            .call(deadline, "delete CSINode", Box::pin(delete))
            .await?;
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
    /// during it (D3) or, for a registration, the `Node` was recreated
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

    /// One reconcile pass over fresh reads of both objects: removals first
    /// (`CSINode` withdrawals, then `nodeID`s: upstream's uninstall order),
    /// then additions (`nodeID`s and the candidate's labels, then `CSINode`
    /// entries, an immutable replacement included: its install order, the
    /// `Node` first, F-321 r10, R9-4); a registration ends with a fresh read
    /// of the `Node` (R6-3). The first failing phase ends the pass (the
    /// next one repairs; a generation change discards it, D3), except that
    /// the `CSINode` withdrawals do not depend on a readable nodeid
    /// annotation and the built-in entry not on the `Node` part (R9-1,
    /// R9-C).
    /// `candidate`: a registration in progress, desired as if registered.
    async fn pass_once(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        deadline: Instant,
    ) -> PassOutcome {
        let mut out = PassOutcome::default();
        let want = self.desired(candidate, &mut out.errors);
        out.generation = want.generation;
        if let Err((key, e)) = Box::pin(self.phases(candidate, &want, &mut out, deadline)).await {
            out.exhausted = e.message().contains(NOT_CONVERGED);
            out.errors.insert(key.to_owned(), e);
        }
        out
    }

    /// The phases of [`Self::pass_once`], recording into `out` what they
    /// saw; the error names the object whose phase failed.
    async fn phases(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        want: &Desired,
        out: &mut PassOutcome,
        deadline: Instant,
    ) -> Result<(), (&'static str, SyncError)> {
        let at = |key: &'static str| move |e: SyncError| (key, e);
        let node = self.require_node(deadline).await.map_err(at(NODE_KEY))?;
        out.first_uid = Some(node.metadata.uid.clone());
        let csi = self
            .get_csi_node(deadline)
            .await
            .map_err(at(CSI_NODE_KEY))?;
        // Genuine withdrawals only (R9-4): a replacement is the addition
        // phase's, after the `Node` write.
        let removed = self.converge_csi_node(want, Phase::Remove, node, csi, deadline);
        let (node, csi) = Box::pin(removed).await.map_err(at(CSI_NODE_KEY))?;
        if let Err(e) = node_id_map(&node.metadata) {
            // R9-C / R9-1: an unparsable nodeid annotation (upstream refuses
            // to rewrite it) is left as it is and reported; the `CSINode`
            // withdrawals above ran regardless (upstream uninstalls from the
            // `CSINode` before the annotation is parsed), and the built-in
            // entry is still converged.
            Box::pin(self.builtin_only(want, node, csi, out, deadline)).await;
            return Err((NODE_KEY, sync_err(false, e)));
        }
        let node = match Box::pin(self.node_phases(candidate, want, node.clone(), deadline)).await {
            Ok(node) => node,
            Err(e) => {
                Box::pin(self.builtin_only(want, node, csi, out, deadline)).await;
                return Err((NODE_KEY, e));
            }
        };
        // Collisions as the converged `Node` shows them (a conflicting label
        // may have appeared during the phase).
        for (name, e) in topology_plan(&node.metadata, want).1 {
            out.errors.insert(name, sync_err(false, e));
        }
        let added = self.converge_csi_node(want, Phase::Add, node, csi, deadline);
        let (node, csi) = Box::pin(added).await.map_err(at(CSI_NODE_KEY))?;
        out.csi = csi;
        out.node = Some(if candidate.is_some() {
            self.require_node(deadline).await.map_err(at(NODE_KEY))?
        } else {
            node
        });
        Ok(())
    }

    /// RC16FC-01-B-R8-3 (R9-C): the `Node` part of the pass cannot
    /// converge; the built-in entry, planned from local state only, still
    /// is ([`Desired::builtin_only`]: its removal and re-addition as two
    /// consecutive writes, external entries untouched, the same generation
    /// check). A `CSINode` failure is recorded in `out`.
    async fn builtin_only(
        &self,
        want: &Desired,
        node: Node,
        csi: Option<CSINode>,
        out: &mut PassOutcome,
        deadline: Instant,
    ) {
        let only = want.builtin_only();
        let step = async {
            let removed = self.converge_csi_node(&only, Phase::Remove, node, csi, deadline);
            let (node, csi) = Box::pin(removed).await?;
            let added = self.converge_csi_node(&only, Phase::Add, node, csi, deadline);
            Box::pin(added).await
        };
        if let Err(e) = Box::pin(step).await {
            out.errors.insert(CSI_NODE_KEY.to_owned(), e);
        }
    }

    /// The `Node` part of a pass: removals, additions, then (a background
    /// pass only) the label restores.
    async fn node_phases(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        want: &Desired,
        node: Node,
        deadline: Instant,
    ) -> Result<Node, SyncError> {
        let node = Box::pin(self.converge_node(want, Phase::Remove, node, deadline)).await?;
        let node = Box::pin(self.converge_node(want, Phase::Add, node, deadline)).await?;
        if candidate.is_some() {
            return Ok(node);
        }
        Box::pin(self.restore_labels(want, node, deadline)).await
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
    /// a fresh read of the `Node` incarnation it first read and in a
    /// `CSINode` owned by it (R6-3). Nothing is written past `deadline`,
    /// including while waiting for a pass in progress.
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
        if out.same_node() && published(candidate, out.node.as_ref(), out.csi.as_ref()) {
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
                     CSINode",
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
        let selector = format!("metadata.name={}", self.inner.node);
        let idle = self.inner.timing.resync * WATCH_IDLE_RESYNCS;
        let mut retry = PASS_RETRY_INITIAL;
        let mut rv = String::new();
        loop {
            let mut opts = WatchOptions::new().with_field_selector(selector.clone());
            if !rv.is_empty() {
                opts = opts.with_resource_version(rv.clone());
            }
            let open = self.inner.client.watch_typed::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &opts,
            );
            match tokio::time::timeout(self.inner.timing.call, Box::pin(open)).await {
                Ok(Ok(mut stream)) => {
                    retry = PASS_RETRY_INITIAL;
                    let end = tokio::time::Instant::now() + WATCH_LIFETIME;
                    loop {
                        let until = end.min(tokio::time::Instant::now() + idle);
                        match tokio::time::timeout_at(until, stream.next_event()).await {
                            Ok(Some(Ok(ClientWatchEvent::Bookmark {
                                resource_version, ..
                            }))) => {
                                if !resource_version.is_empty() {
                                    rv = resource_version;
                                }
                            }
                            Ok(Some(Ok(ClientWatchEvent::Error(_)))) => {
                                rv.clear();
                                break;
                            }
                            Ok(Some(Ok(event))) => {
                                if let Some(obj) = event.object() {
                                    if !obj.0.metadata.resource_version.is_empty() {
                                        rv.clone_from(&obj.0.metadata.resource_version);
                                    }
                                }
                                self.inner.wake.notify_one();
                            }
                            Ok(Some(Err(e))) => {
                                if e.is_gone() {
                                    rv.clear();
                                }
                                break;
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
                Ok(Err(e)) if e.is_gone() => rv.clear(),
                Ok(Err(_)) | Err(_) => {}
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(self.inner.timing.resync);
        }
    }

    /// Convergence loop (see the [contract](Self)): runs until aborted.
    pub async fn run(self) {
        let mut events = self.inner.registry.subscribe();
        let _watch = AbortOnDrop(tokio::spawn(self.clone().watch_node()));
        let _drivers = AbortOnDrop(tokio::spawn(allocatable::watch_csi_drivers(
            self.inner.client.clone(),
            self.inner.ctx.clone(),
            self.inner.allocatable.clone(),
            self.inner.timing.call,
            self.inner.timing.resync,
        )));
        let _refresh = AbortOnDrop(tokio::spawn(allocatable::refresh_loop(
            self.inner.registry.clone(),
            self.inner.allocatable.clone(),
            self.inner.timing.call,
            self.inner.timing.allocatable_tick,
        )));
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
                throttle = (throttle * 2).max(PASS_RETRY_INITIAL).min(resync);
                sleep(throttle).await;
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
                () = sleep(wait) => {}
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
            match Box::pin(sync.register(&candidate, deadline)).await {
                Ok(()) => {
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
