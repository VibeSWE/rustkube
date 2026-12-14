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

const _: () = assert!(RESYNC.as_secs() <= 10);
const _: () = assert!(PASS_RETRY_INITIAL.as_millis() < RESYNC.as_millis());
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
/// a pass (F-321-A2-2), and before the initial scan completed nothing is
/// removed. Every API call has a deadline ([`CALL_TIMEOUT`]); a hung call
/// ends only its object's part of one pass.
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

    /// The desired state: the registry (plus registrations still being
    /// committed, plus `candidate`) without built-in names; invalid drivers
    /// are kept as published and reported in `errors`.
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
        Desired {
            labels_for: candidate
                .filter(|c| drivers.contains_key(&c.name))
                .map(|c| c.name.clone()),
            drivers,
            keep,
            prune: registry.initial_scan_complete(),
            builtin: self.builtin_state(),
        }
    }

    /// Converges the `Node`'s metadata ([`plan_node`]): each write a merge
    /// patch guarded by the `resourceVersion` of the `Node` it was planned
    /// from (the last `GET` or write answer); a conflict re-reads. Returns
    /// the converged `Node`.
    async fn converge_node(
        &self,
        want: &Desired,
        removals: bool,
        deadline: Instant,
    ) -> Result<Node, SyncError> {
        let mut node = self.require_node(deadline).await?;
        let opts = PatchOptions::default();
        for _ in 0..STEPS {
            let plan = plan_node(&node.metadata, want, removals).map_err(|e| sync_err(false, e))?;
            if plan.change.is_empty() {
                return Ok(node);
            }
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
            format!("Node did not converge within {STEPS} writes"),
        ))
    }

    /// Converges the `CSINode` ([`plan_csi_drivers`], [`csi_node_owner`]),
    /// starting from `node` as read in this pass (both re-read after a
    /// conflict): each write a `PUT` carrying the `resourceVersion` it was
    /// planned from, a `POST`, or a `DELETE` preconditioned on UID and
    /// `resourceVersion` (a `CSINode` of an earlier `Node`, recreated by the
    /// next step). `extra_blocked`: drivers not to add (besides topology
    /// collisions). Returns the converged `CSINode`.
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
        for _ in 0..STEPS {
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
            format!("CSINode did not converge within {STEPS} writes"),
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
                    *csi = Some(c.0);
                    Ok(Step::Wrote)
                }
                Err(e) if e.is_already_exists() || e.is_conflict() => Ok(Step::Reread),
                Err(e) => Err(api_err("create CSINode", &e)),
            };
        };
        if csi_node_owner(&c.metadata, node) == CsiNodeOwner::Stale {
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
            return Ok(Step::Reread);
        }
        let next = plan_csi_drivers(
            c.spec.drivers.as_deref().unwrap_or_default(),
            want,
            blocked,
            &self.inner.node,
        );
        let owner_fixed = ensure_node_owner(&mut c.metadata, node);
        if next.is_none() && !owner_fixed {
            *csi = Some(c);
            return Ok(Step::Done);
        }
        if let Some(next) = next {
            c.spec.drivers = Some(next);
        }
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

    /// One reconcile pass (upstream order): the `Node` gains the desired
    /// drivers' `nodeID`s (and the candidate's labels), then the `CSINode` converges (adds,
    /// and past the start-up fence removals), then, past the fence and once
    /// the `CSINode` converged, unregistered `nodeID`s leave the `Node`.
    /// `candidate`: a registration in progress, desired as if registered
    /// (not added to the `CSINode` when the `Node` part failed).
    async fn pass_locked(
        &self,
        candidate: Option<&Arc<RegisteredCsiDriver>>,
        deadline: Instant,
    ) -> PassOutcome {
        let mut errors = BTreeMap::new();
        let want = self.desired(candidate, &mut errors);
        let mut extra = BTreeMap::new();
        let mut node = match Box::pin(self.converge_node(&want, false, deadline)).await {
            Ok(n) => Some(n),
            Err(e) => {
                if let Some(c) = candidate {
                    extra.insert(c.name.clone(), e.message().to_owned());
                }
                errors.insert(NODE_KEY.to_owned(), e);
                None
            }
        };
        if let Some(n) = &node {
            for (name, e) in topology_plan(&n.metadata, &want).1 {
                errors.insert(name, sync_err(false, e));
            }
        }
        let csi =
            match Box::pin(self.converge_csi_node(&want, node.clone(), &extra, deadline)).await {
                Ok(c) => c,
                Err(e) => {
                    errors.insert(CSI_NODE_KEY.to_owned(), e);
                    None
                }
            };
        if want.prune && !errors.contains_key(NODE_KEY) && !errors.contains_key(CSI_NODE_KEY) {
            match Box::pin(self.converge_node(&want, true, deadline)).await {
                Ok(n) => node = Some(n),
                Err(e) => {
                    errors.insert(NODE_KEY.to_owned(), e);
                }
            }
        }
        PassOutcome { errors, node, csi }
    }

    /// One reconcile pass (see [`Self::pass_locked`]) after any pass in
    /// progress; returns its failures by [`NODE_KEY`], [`CSI_NODE_KEY`] or
    /// driver name (invalid, or blocked by a topology collision).
    pub async fn pass(&self) -> BTreeMap<String, SyncError> {
        let _pass = self.inner.pass.lock().await;
        let deadline = Instant::now() + self.inner.timing.budget;
        Box::pin(self.pass_locked(None, deadline)).await.errors
    }

    /// The registration of `candidate` (see the module docs): one pass with
    /// it desired, `Ok` only once that pass observed its desired state in
    /// both objects. Nothing is written past `deadline`, including while
    /// waiting for a pass in progress.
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
        if published(candidate, out.node.as_ref(), out.csi.as_ref()) {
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
                    "CSI driver {} not published: not observed in Node and CSINode",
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

    /// Wakes the loop on every change of this node's `Node` (reconnecting
    /// with backoff; the resync covers a watch that cannot be opened).
    async fn watch_node(self) {
        let opts = WatchOptions::default()
            .with_field_selector(format!("metadata.name={}", self.inner.node));
        let mut retry = PASS_RETRY_INITIAL;
        loop {
            let open = self.inner.client.watch_typed::<Kube<Node>>(
                &self.inner.ctx,
                NamespaceScope::Cluster,
                &opts,
            );
            if let Ok(mut stream) = Box::pin(open).await {
                retry = PASS_RETRY_INITIAL;
                while let Some(Ok(ev)) = stream.next_event().await {
                    match ev {
                        ClientWatchEvent::Bookmark { .. } => {}
                        ClientWatchEvent::Error(_) => break,
                        _ => self.inner.wake.notify_one(),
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
        loop {
            let errors = Box::pin(self.pass()).await;
            self.report(&errors, &mut reported);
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
