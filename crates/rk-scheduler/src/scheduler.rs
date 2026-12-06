//! Scheduler driver: [`SchedulerCore`] (synchronous, deterministic event
//! handling + scheduling cycle over the hot kernel) and [`Scheduler`] (the
//! async run loop wiring `rk-informer` informers, bounded `pods/binding`
//! tasks, status patches and Events).
//!
//! Lifecycle invariants:
//!
//! * **Seeded before the first cycle**: after cache sync the core is seeded
//!   from each informer's lister snapshot (namespaces, nodes, selector
//!   sources, then pods) — never from a possibly-partial subscription drain.
//!   Live events are then applied idempotently: per key, an
//!   `Added`/`Modified` whose numeric `resourceVersion` is not newer than the
//!   last applied one (or, for unknown keys, not newer than the seed list's
//!   `resourceVersion`) is dropped, and a `Deleted` only applies to the UID
//!   it names.
//! * **Bind tickets**: every assumption carries `(uid, attempt)`; a bind
//!   completion that does not match the live ticket (late result for a
//!   deleted-and-recreated pod, superseded attempt) is ignored.
//! * **Ambiguous binds** (transport / timeout / cancellation, response
//!   decode errors, `429` and every `5xx` — see
//!   [`crate::report::bind_error_is_ambiguous`]) are reconciled with a `GET`
//!   of the pod, itself bounded by [`SchedulerOptions::assume_ttl`]; if that
//!   fails or stalls the assumption is kept until `assume_ttl` after the
//!   reconciliation *started* and then forgotten and retried unless the
//!   informer confirmed the binding first.
//! * **Watch-confirmed binds**: a Pod watch event carrying
//!   `spec.nodeName == ticket node` for the ticket's UID before the
//!   `pods/binding` completion arrives counts as the successful bind (one
//!   `Bound` notification + `Scheduled` Event); the later completion is
//!   deduplicated ([`BindCompletion::AlreadyConfirmed`]).
//! * **Incarnations**: an upsert presenting a new UID at a known
//!   `namespace/name` (without a delivered Delete) first releases everything
//!   the previous UID held — queue entry (even `Binding`), ticket,
//!   assumption, nomination — so the new pod enters `activeQ` immediately.
//! * **Nominations** (`status.nominatedNodeName`) are tracked by UID; a
//!   cleared / moved / deleted nomination wakes unschedulable pods
//!   ([`ClusterEvent::NOMINATED_POD_REMOVED`]); a failed bind of a nominated
//!   pod restores its nomination on rollback.
//! * **Admitted selectors**: pod (anti-)affinity `labelSelector`s are
//!   consumed verbatim — the apiserver merged `matchLabelKeys` /
//!   `mismatchLabelKeys` once at creation, and the scheduler never re-merges
//!   them from mutable live labels.
//! * **Report tasks** (Events / status patches) never exceed
//!   [`SchedulerOptions::max_in_flight_reports`]: excess reports wait in a
//!   FIFO until a slot frees.
//! * Unassigned pods with a `deletionTimestamp` leave the queue and release
//!   any assumption immediately.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1::Pod;
use rk_api_meta::Status;
use rk_client_api::{
    ClientError, CreateOptions, GetOptions, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RequestContext, ResourceObject, RkClient, Subresource, USER_AGENT_KUBE_SCHEDULER,
};
use rk_informer::{
    EventSubscription, InformerConfig, InformerError, InformerEvent, Lister, OverflowPolicy,
    SharedIndexInformer, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};
use rk_scheduler_core::{
    ClusterSnapshot, GenericScheduler, NodeInput, Plugin, PluginSet, PodInfo, PodInput,
    ScheduleOutcome, ScheduleResult, ScheduleScratch, SchedulerConfig,
};
use rk_volume_binding::{AssumeOwner, BindPlan, NodeView, PodVolumes};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::defaults::{DefaultSpreadSources, SpreadSourceEvent, SpreadSourceKind};
use crate::objects::{
    CsiDriverObject, CsiNodeObject, CsiStorageCapacityObject, NamespaceObject, NodeObject,
    PodObject, PvObject, PvcObject, ReplicaSetObject, ReplicationControllerObject, ServiceObject,
    StatefulSetObject, StorageClassObject, VolumeAttachmentObject,
};
use crate::queue::{BackoffPolicy, Clock, ClusterEvent, SchedulingQueue, TokioClock};
use crate::report::{
    BindVerdict, EventType, REASON_FAILED_SCHEDULING, REASON_SCHEDULED, REASON_SCHEDULER_ERROR,
    REASON_UNSCHEDULABLE, bind_error_is_ambiguous, bind_verdict, binding_for,
    has_pod_scheduled_false, pod_event, pod_scheduled_false_patch, report_is_current,
};
use crate::rv::RvTracker;
use crate::shadow::{
    ShadowComparison, ShadowDecision, ShadowOptions, ShadowState, ShadowStats, ShadowVerdict,
};
use crate::translate::{
    DEFAULT_SCHEDULER_NAME, is_assigned, is_gated, is_terminal, namespace_labels, node_to_input,
    pod_key, pod_to_input, responsible_for,
};
use crate::volume::{
    VolumeBindingOptions, VolumeEvent, VolumeFilter, VolumeKind, VolumeState, bind_pod_volumes,
};

/// Scheduler configuration.
#[derive(Clone, Debug)]
pub struct SchedulerOptions {
    /// Profile name pods select via `spec.schedulerName`; also the Event
    /// `source.component`.
    pub scheduler_name: String,
    /// Kernel configuration (score weights, `percentageOfNodesToScore`,
    /// `NodeResourcesFit` scoring strategy, ...).
    pub kernel: SchedulerConfig,
    /// Pod backoff policy.
    pub backoff: BackoffPolicy,
    /// Informer subscription capacity (lossless `Wait` overflow policy).
    pub subscription_capacity: usize,
    /// Maximum concurrent `pods/binding` tasks; cycles pause at the limit.
    pub max_in_flight_binds: usize,
    /// Maximum concurrent report tasks (Events / status patches); cycles
    /// pause at the limit.
    pub max_in_flight_reports: usize,
    /// How long an ambiguous bind (error + unobservable pod) keeps its
    /// assumption — measured from the start of the reconciliation `GET`,
    /// which is itself bounded by this timeout — before it is forgotten and
    /// the pod retried.
    pub assume_ttl: Duration,
    /// Attempts for a `PodScheduled=False` status patch on transient errors.
    pub status_patch_attempts: u32,
    /// Apply the system-default topology-spread constraints (watches
    /// Services, ReplicationControllers, ReplicaSets and StatefulSets).
    pub default_spread: bool,
    /// When `Some(name)`, ONLY the Node named `name` is ever admitted into the
    /// scheduling snapshot as a binding candidate: every other Node is treated
    /// as absent regardless of the Pod's tolerations, `nodeSelector`, or
    /// affinity (used by `rustkube-server-single` so an abandoned former Node
    /// can never receive a binding after a `--node-name` rename). `None` (the
    /// default) leaves multi-node scheduling completely unchanged.
    pub allowed_node: Option<String>,
    /// Track 09 `VolumeBinding` + `NodeVolumeLimits` plugins (PVC-aware
    /// Filter / Score / Reserve / PreBind, `WaitForFirstConsumer`). Requires
    /// the API server to serve `persistentvolumeclaims`, `persistentvolumes`
    /// and `storage.k8s.io/v1` `storageclasses` / `csinodes` / `csidrivers` /
    /// `csistoragecapacities` (the scheduler watches all six). `None` (the
    /// default until the single-node server serves `storage.k8s.io`) keeps
    /// pods with claims schedulable on the kernel plugins alone, unless
    /// [`Self::decline_volume_claims`] refuses them.
    pub volume_binding: Option<VolumeBindingOptions>,
    /// With [`Self::volume_binding`] `None`: reject (`VolumeBinding`
    /// PreFilter, never placed) every pod that references a
    /// PersistentVolumeClaim or a generic ephemeral volume, instead of
    /// scheduling it on the kernel plugins alone — whose pick could violate
    /// a bound PV's node affinity (e.g. a local PV pinned to another node).
    /// Shadow decisions for such pods are [`ShadowVerdict::Declined`].
    /// Ignored while `volume_binding` is `Some`. `false` (the default) keeps
    /// the historical behavior of `rustkube-server-single`.
    pub decline_volume_claims: bool,
    /// Read-only shadow mode ([`crate::shadow`]): pending pods of the listed
    /// profiles (default `default-scheduler`) are evaluated against the
    /// snapshot and checked by the independent feasibility oracle, never
    /// queued, assumed, bound, patched or reported. `None` (the default)
    /// disables it.
    pub shadow: Option<ShadowOptions>,
}

impl Default for SchedulerOptions {
    fn default() -> Self {
        Self {
            scheduler_name: DEFAULT_SCHEDULER_NAME.to_owned(),
            kernel: SchedulerConfig::default(),
            backoff: BackoffPolicy::default(),
            subscription_capacity: 4096,
            max_in_flight_binds: 64,
            max_in_flight_reports: 256,
            assume_ttl: Duration::from_secs(30),
            status_patch_attempts: 3,
            default_spread: true,
            allowed_node: None,
            volume_binding: None,
            decline_volume_claims: false,
            shadow: None,
        }
    }
}

/// Upper bound on [`SchedulerOptions::assume_ttl`] accepted by
/// [`SchedulerOptions::validate`] (keeps `now + assume_ttl` representable).
pub const MAX_ASSUME_TTL: Duration = Duration::from_secs(24 * 3600);

impl SchedulerOptions {
    /// Rejects configurations whose limits cannot hold:
    /// `max_in_flight_reports == 0` would either deadlock reporting or
    /// silently run one report task, breaking
    /// `RunStats::peak_in_flight_reports <= max_in_flight_reports`.
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`] naming the offending field.
    ///
    /// `assume_ttl` above [`MAX_ASSUME_TTL`] (e.g. `Duration::MAX`) is
    /// rejected: deadlines are computed as `now + assume_ttl`, which must
    /// stay representable.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if self.max_in_flight_reports == 0 {
            return Err(InvalidConfig::new(
                "max_in_flight_reports",
                "must be at least 1",
            ));
        }
        if self.assume_ttl > MAX_ASSUME_TTL {
            return Err(InvalidConfig::new(
                "assume_ttl",
                "must be at most 24h (MAX_ASSUME_TTL)",
            ));
        }
        if let Some(sh) = &self.shadow {
            if sh.scheduler_names.is_empty() {
                return Err(InvalidConfig::new(
                    "shadow.scheduler_names",
                    "must name at least one profile",
                ));
            }
            if !sh.shadow_only && sh.scheduler_names.contains(&self.scheduler_name) {
                return Err(InvalidConfig::new(
                    "shadow.scheduler_names",
                    "must not contain the scheduler's own profile (scheduler_name) unless shadow_only",
                ));
            }
        }
        Ok(())
    }
}

/// `true` when `pod` references a PersistentVolumeClaim or a generic
/// ephemeral volume (upstream `VolumeBinding` PreFilter scope).
fn has_volume_claims(pod: &Pod) -> bool {
    pod.spec.volumes.iter().any(|v| {
        v.volume_source.persistent_volume_claim.is_some() || v.volume_source.ephemeral.is_some()
    })
}

/// The `FitError` of a pod declined by
/// [`SchedulerOptions::decline_volume_claims`].
#[cold]
#[inline(never)]
fn declined_message(nodes: usize) -> String {
    format!(
        "0/{nodes} nodes are available: pod has PersistentVolumeClaim volumes but the \
         VolumeBinding plugin is disabled (storage.k8s.io not served); refusing to place it."
    )
}

/// The first claim of `pod` bound to a PV (`spec.volumeName`) whose node
/// affinity does not admit `node` (`None`: every bound claim admits it;
/// unbound / unknown claims are the kernel's `VolumeBinding` Filter's).
fn bound_volume_conflict(v: &VolumeState, pod: &Pod, node: &str) -> Option<String> {
    let labels = v.node_labels(node);
    for c in rk_volume_binding::pod_claim_names(pod) {
        let Some(pvc) = v.binder().pvc(&pod.metadata.namespace, &c.claim) else {
            continue;
        };
        let pv_name = pvc.spec.volume_name.as_str();
        if pv_name.is_empty() {
            continue;
        }
        let Some(pv) = v.binder().pv(pv_name) else {
            return Some(format!(
                "VolumeBinding: claim {}/{} is bound to unknown PV {pv_name:?}",
                pod.metadata.namespace, c.claim
            ));
        };
        if !rk_volume_binding::pv_node_affinity_matches(pv, &labels, node) {
            return Some(format!(
                "VolumeBinding: PV {pv_name:?} (claim {}/{}) node affinity conflict with node {node:?}",
                pod.metadata.namespace, c.claim
            ));
        }
    }
    None
}

/// An invalid [`SchedulerOptions`] value (see [`SchedulerOptions::validate`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidConfig {
    /// Offending field.
    pub field: &'static str,
    /// Why it is invalid.
    pub reason: &'static str,
}

impl InvalidConfig {
    #[cold]
    #[inline(never)]
    fn new(field: &'static str, reason: &'static str) -> Self {
        Self { field, reason }
    }
}

impl std::fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid scheduler config: {} {}",
            self.field, self.reason
        )
    }
}

impl std::error::Error for InvalidConfig {}

/// A pod assumed on `node`; the caller must issue the `pods/binding` call
/// and report back through [`SchedulerCore::on_bind_result`] with the same
/// `(uid, attempt)` ticket.
#[derive(Clone, Debug)]
pub struct BindRequest {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// UID of the assumed incarnation.
    pub uid: Arc<str>,
    /// Monotonic bind attempt id.
    pub attempt: u64,
    /// Pod as last observed.
    pub pod: Arc<PodObject>,
    /// Selected node.
    pub node: String,
    /// Weighted total score of `node`.
    pub score: i64,
    /// Nodes evaluated by Filter.
    pub evaluated_nodes: u32,
    /// Feasible nodes found.
    pub feasible_nodes: u32,
    /// Reserved volume bindings to persist in PreBind (`VolumeBinding`)
    /// before `pods/binding`; `None` when every claim is already bound.
    pub volumes: Option<Arc<BindPlan>>,
    /// Closed when the pod's bind ticket is retired (pod deleted, replaced
    /// or no longer ours): an in-flight PreBind is cancelled at once.
    /// `None` when there is no PreBind work.
    pub retired: Option<watch::Receiver<()>>,
}

/// A pod with no feasible node.
#[derive(Clone, Debug)]
pub struct UnschedulableReport {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// Pod as last observed.
    pub pod: Arc<PodObject>,
    /// Upstream `FitError` message (`0/N nodes are available: ...`).
    pub message: String,
    /// Plugins that rejected at least one node.
    pub plugins: PluginSet,
}

/// A scheduling cycle that failed with an error (invalid pod resources, a
/// PreScore error): the pod is retried with backoff and reported with
/// reason `SchedulerError`.
#[derive(Clone, Debug)]
pub struct ErrorReport {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// Pod as last observed.
    pub pod: Arc<PodObject>,
    /// Error message.
    pub message: String,
}

/// Result of one [`SchedulerCore::schedule_one`] cycle.
#[derive(Clone, Debug)]
pub enum CycleOutcome {
    /// Assumed; bind next.
    Bind(BindRequest),
    /// No feasible node; parked in `unschedulableQ` (or `backoffQ`).
    Unschedulable(UnschedulableReport),
    /// Scheduling error; requeued with backoff.
    Error(ErrorReport),
    /// The popped pod vanished from the cache.
    Skipped(Arc<str>),
}

/// Completion of a `pods/binding` call, as reported to
/// [`SchedulerCore::on_bind_result`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BindOutcome {
    /// The binding is persisted.
    Bound,
    /// The binding definitely failed: forget the assumption and retry.
    Failed,
    /// Unknown (ambiguous error, pod unobservable): keep the assumption until
    /// [`SchedulerOptions::assume_ttl`] or informer confirmation.
    Unknown,
}

/// Result of [`SchedulerCore::on_bind_completion`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BindCompletion {
    /// Applied to the live `(uid, attempt)` ticket.
    Applied,
    /// The Pod watch already confirmed this exact bind (reported through
    /// [`SchedulerCore::take_watch_confirmed`]); the completion is
    /// deduplicated and changes nothing.
    AlreadyConfirmed,
    /// No live ticket (deleted / recreated pod, superseded attempt).
    Stale,
}

/// A bind the Pod watch confirmed (`spec.nodeName == ticket node` for the
/// ticket's UID) before its `pods/binding` completion arrived.
#[derive(Clone, Debug)]
pub struct WatchConfirmedBind {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// Pod as observed when the bind started.
    pub pod: Arc<PodObject>,
    /// Bound node.
    pub node: String,
}

#[derive(Debug)]
struct BindTicket {
    uid: Arc<str>,
    attempt: u64,
    /// Node the pod was assumed on.
    node: String,
    /// Pod as observed when the bind started (for the `Scheduled` Event).
    pod: Arc<PodObject>,
    /// Assumption deadline (armed once the outcome is ambiguous).
    deadline: Option<Duration>,
    /// The `pods/binding` completion already arrived (`Unknown`).
    completed: bool,
    /// The Pod watch confirmed the binding.
    confirmed: bool,
    /// Reserved volume bindings (reverted on Unreserve).
    volumes: Option<Arc<BindPlan>>,
    /// Dropped with the ticket: cancels the bind task's in-flight PreBind.
    _retire: Option<watch::Sender<()>>,
}

#[derive(Debug)]
struct CompiledPod {
    uid: String,
    resource_version: String,
    generation: u64,
    info: Arc<PodInfo>,
}

/// Synchronous scheduler state machine (no I/O, no timers): informer event
/// handlers keep the [`ClusterSnapshot`] and [`SchedulingQueue`] in sync and
/// [`Self::schedule_one`] runs one upstream scheduling cycle.
#[derive(Debug)]
pub struct SchedulerCore<K: Clock> {
    scheduler_name: String,
    snapshot: ClusterSnapshot,
    queue: SchedulingQueue<K>,
    algorithm: GenericScheduler,
    scratch: ScheduleScratch,
    pending: HashMap<Arc<str>, Arc<PodObject>>,
    nodes: HashMap<String, NodeInput>,
    tickets: HashMap<Arc<str>, BindTicket>,
    next_attempt: u64,
    assume_ttl: Duration,
    pod_rv: RvTracker,
    node_rv: RvTracker,
    ns_rv: RvTracker,
    compiled: HashMap<Arc<str>, CompiledPod>,
    watch_confirmed: Vec<WatchConfirmedBind>,
    defaults: DefaultSpreadSources,
    default_spread: bool,
    allowed_node: Option<String>,
    invalid_objects: u64,
    last_invalid: Option<(String, String)>,
    /// `(attempt, uid)` of binds the Pod watch confirmed whose
    /// `pods/binding` completion has not arrived yet. Outlives the ticket
    /// (a Pod deleted before `BindDone` keeps its entry), so the completion
    /// is still deduplicated rather than counted stale. Small: bounded by
    /// the in-flight binds.
    confirmed_binds: Vec<(u64, Arc<str>)>,
    /// `VolumeBinding` / `NodeVolumeLimits` state (`None` when disabled).
    volumes: Option<VolumeState>,
    /// [`SchedulerOptions::decline_volume_claims`] (only with `volumes`
    /// `None`).
    decline_claims: bool,
    /// `false` in [`ShadowOptions::shadow_only`] mode: no pod is ours.
    owns_pods: bool,
    /// Read-only shadow evaluation state (`None` when disabled).
    shadow: Option<Box<ShadowState>>,
}

impl<K: Clock> SchedulerCore<K> {
    /// Empty core.
    pub fn new(options: &SchedulerOptions, clock: K) -> Self {
        Self {
            scheduler_name: options.scheduler_name.clone(),
            snapshot: ClusterSnapshot::new(),
            queue: SchedulingQueue::new(clock, options.backoff),
            algorithm: GenericScheduler::new(options.kernel),
            scratch: ScheduleScratch::new(),
            pending: HashMap::new(),
            nodes: HashMap::new(),
            tickets: HashMap::new(),
            next_attempt: 0,
            assume_ttl: options.assume_ttl,
            pod_rv: RvTracker::default(),
            node_rv: RvTracker::default(),
            ns_rv: RvTracker::default(),
            compiled: HashMap::new(),
            watch_confirmed: Vec::new(),
            defaults: DefaultSpreadSources::default(),
            default_spread: options.default_spread,
            allowed_node: options.allowed_node.clone(),
            invalid_objects: 0,
            last_invalid: None,
            confirmed_binds: Vec::new(),
            volumes: options.volume_binding.map(VolumeState::new),
            decline_claims: options.decline_volume_claims && options.volume_binding.is_none(),
            owns_pods: !options.shadow.as_ref().is_some_and(|s| s.shadow_only),
            shadow: options
                .shadow
                .clone()
                .map(|o| Box::new(ShadowState::new(o))),
        }
    }

    /// Shadow-mode counters (all zero when shadow mode is disabled).
    pub fn shadow_stats(&self) -> ShadowStats {
        self.shadow.as_ref().map(|s| s.stats).unwrap_or_default()
    }

    /// Drains the shadow decisions recorded since the last call.
    pub fn take_shadow_decisions(&mut self) -> Vec<ShadowDecision> {
        self.shadow
            .as_mut()
            .map(|s| s.take_decisions())
            .unwrap_or_default()
    }

    /// Drains the shadow-vs-actual binding comparisons recorded since the
    /// last call.
    pub fn take_shadow_comparisons(&mut self) -> Vec<ShadowComparison> {
        self.shadow
            .as_mut()
            .map(|s| s.take_comparisons())
            .unwrap_or_default()
    }

    /// `VolumeBinding` state (`None` when the plugin is disabled).
    pub fn volume_state(&self) -> Option<&VolumeState> {
        self.volumes.as_ref()
    }

    /// Applies a storage informer event (no-op when `VolumeBinding` is
    /// disabled); wakes pods whose failing plugins registered for it.
    /// Returns `false` when disabled or the event was dropped as stale (per
    /// kind `(uid, resourceVersion)`, floored at the seed list).
    pub fn on_volume_event(&mut self, event: &VolumeEvent) -> bool {
        let Some(v) = self.volumes.as_mut() else {
            return false;
        };
        let Some(ce) = v.apply(event) else {
            return false;
        };
        if !ce.is_empty() {
            self.queue.on_event(ce);
        }
        true
    }

    /// Seeds one storage kind from a lister snapshot listed at `list_rv`
    /// (raising that kind's `resourceVersion` floor, so a buffered stale
    /// replay can never regress the seeded state).
    pub fn seed_volumes(
        &mut self,
        kind: VolumeKind,
        events: impl IntoIterator<Item = VolumeEvent>,
        list_rv: &str,
    ) {
        for e in events {
            self.on_volume_event(&e);
        }
        if let Some(v) = self.volumes.as_mut() {
            v.seal(kind, list_rv);
        }
    }

    /// Releases `plan`'s own assumptions; wakes pods parked on PV / PVC
    /// changes when any was released (rollback may precede any API write,
    /// so no informer event would wake them).
    fn release_volumes(&mut self, plan: &BindPlan) {
        let released = self
            .volumes
            .as_mut()
            .is_some_and(|v| v.binder_mut().revert(plan));
        if released {
            self.queue
                .on_event(ClusterEvent::PV_CHANGE.union(ClusterEvent::PVC_CHANGE));
        }
    }

    /// Unreserve: reverts a dropped (never confirmed) ticket's volume
    /// assumptions. Dropping the ticket also cancels its in-flight PreBind.
    fn unreserve(&mut self, ticket: Option<BindTicket>) {
        let Some(t) = ticket else {
            return;
        };
        if t.confirmed {
            return;
        }
        if let Some(plan) = t.volumes.as_deref() {
            self.release_volumes(plan);
        }
    }

    /// Forgets `uid`'s node volume usage (CSI limits).
    fn forget_pod_volumes(&mut self, uid: &str) {
        if let Some(v) = self.volumes.as_mut() {
            v.binder_mut().remove_pod(uid);
        }
    }

    /// Cluster snapshot.
    pub fn snapshot(&self) -> &ClusterSnapshot {
        &self.snapshot
    }

    /// Scheduling queue.
    pub fn queue(&self) -> &SchedulingQueue<K> {
        &self.queue
    }

    /// Mutable scheduling queue.
    pub fn queue_mut(&mut self) -> &mut SchedulingQueue<K> {
        &mut self.queue
    }

    /// Pending (unbound) pods this scheduler is responsible for.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Objects the kernel rejected (e.g. negative resource amounts).
    pub fn invalid_objects(&self) -> u64 {
        self.invalid_objects
    }

    /// `(namespace/name, error)` of the last pod the kernel rejected.
    pub fn last_invalid_pod(&self) -> Option<(&str, &str)> {
        self.last_invalid
            .as_ref()
            .map(|(k, e)| (k.as_str(), e.as_str()))
    }

    #[cold]
    #[inline(never)]
    fn record_invalid(&mut self, key: &str, error: &str) {
        self.invalid_objects += 1;
        self.last_invalid = Some((key.to_owned(), error.to_owned()));
    }

    /// Cached compiled pod for `key` (reused while `(uid, resourceVersion,
    /// default-selector generation)` is unchanged).
    pub fn cached_pod_info(&self, key: &str) -> Option<&Arc<PodInfo>> {
        self.compiled.get(key).map(|c| &c.info)
    }

    /// Bind ticket `(uid, attempt)` currently in flight for `key`.
    pub fn bind_ticket(&self, key: &str) -> Option<(&str, u64)> {
        self.tickets.get(key).map(|t| (&*t.uid, t.attempt))
    }

    /// Drains binds the Pod watch confirmed before their `pods/binding`
    /// completion arrived (each reported exactly once; the run loop counts
    /// them as bound and emits the `Bound` notification + `Scheduled` Event).
    pub fn take_watch_confirmed(&mut self) -> Vec<WatchConfirmedBind> {
        std::mem::take(&mut self.watch_confirmed)
    }

    // ---------------------------------------------------------------------
    // Seeding (lister snapshots after cache sync)
    // ---------------------------------------------------------------------

    /// Seeds namespaces from a lister snapshot listed at `list_rv`.
    pub fn seed_namespaces(&mut self, objs: &[Arc<NamespaceObject>], list_rv: &str) {
        for o in objs {
            self.on_namespace_event(&InformerEvent::Added(Arc::clone(o)));
        }
        self.ns_rv.seal(list_rv);
    }

    /// Seeds nodes from a lister snapshot listed at `list_rv`.
    pub fn seed_nodes(&mut self, objs: &[Arc<NodeObject>], list_rv: &str) {
        for o in objs {
            self.on_node_event(&InformerEvent::Added(Arc::clone(o)));
        }
        self.node_rv.seal(list_rv);
    }

    /// Seeds one default-spread selector source kind from a lister snapshot
    /// listed at `list_rv` (raising that kind's `resourceVersion` floor, so a
    /// buffered stale `Added` can never overwrite a newer seeded selector).
    pub fn seed_spread_sources(
        &mut self,
        kind: SpreadSourceKind,
        events: impl IntoIterator<Item = SpreadSourceEvent>,
        list_rv: &str,
    ) {
        for e in events {
            self.on_spread_source_event(&e);
        }
        self.defaults.seal(kind, list_rv);
    }

    /// Seeds pods from a lister snapshot listed at `list_rv`: every bound pod
    /// is accounted before any pending pod can be scheduled.
    pub fn seed_pods(&mut self, objs: &[Arc<PodObject>], list_rv: &str) {
        // Bound pods first so nominee / assumption bookkeeping sees them.
        for o in objs.iter().filter(|o| is_assigned(&o.0)) {
            self.on_pod_event(&InformerEvent::Added(Arc::clone(o)));
        }
        for o in objs.iter().filter(|o| !is_assigned(&o.0)) {
            self.on_pod_event(&InformerEvent::Added(Arc::clone(o)));
        }
        self.pod_rv.seal(list_rv);
    }

    // ---------------------------------------------------------------------
    // Pods
    // ---------------------------------------------------------------------

    /// Applies a Pod informer event; returns `false` when it was dropped as
    /// stale (older `resourceVersion`, or a delete of another incarnation).
    pub fn on_pod_event(&mut self, event: &InformerEvent<PodObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let pod = &obj.0;
                let key = pod_key(pod);
                if !self.pod_rv.admit_delete(
                    &key,
                    &pod.metadata.uid,
                    &pod.metadata.resource_version,
                ) {
                    return false;
                }
                // A delete of an incarnation the Pod watch shows assigned to
                // its ticket's node (terminal or not, possibly before
                // `BindDone`) proves the bind succeeded: confirm it before
                // the cleanup drops the ticket.
                if is_assigned(pod) {
                    self.confirm_or_drop_ticket(&key, &pod.metadata.uid, &pod.spec.node_name);
                }
                if let Some(sh) = self.shadow.as_mut() {
                    sh.forget_pod(&key);
                }
                self.delete_pod(&key, &pod.metadata.uid);
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                let key = pod_key(&obj.0);
                if !self.pod_rv.admit_upsert(&key, &m.uid, &m.resource_version) {
                    return false;
                }
                self.upsert_pod(key, obj);
                true
            }
        }
    }

    /// Kernel input for `pod`. Pod (anti-)affinity `labelSelector`s are
    /// consumed **verbatim**: the kube-apiserver merged `matchLabelKeys` /
    /// `mismatchLabelKeys` into them once at creation
    /// (`pkg/registry/core/pod/strategy.go`), so the scheduler never
    /// re-merges them from mutable live labels — neither on first enqueue nor
    /// after a restart (a relabel can neither weaken nor contradict the
    /// admitted selector). Pending pods without constraints get the
    /// system-default spread selector.
    fn pod_input(&self, pod: &Pod) -> PodInput {
        let mut input = pod_to_input(pod);
        if self.default_spread
            && !is_assigned(pod)
            && pod.spec.topology_spread_constraints.is_empty()
        {
            input.default_spread_selector = self.defaults.selector_for(pod);
        }
        input
    }

    /// Compiles (or reuses) the pending pod `key`.
    fn compiled(&mut self, key: &Arc<str>, obj: &Arc<PodObject>) -> Result<Arc<PodInfo>, String> {
        let m = &obj.0.metadata;
        let generation = self.defaults.generation();
        if !m.resource_version.is_empty() {
            let hit = self.compiled.get(key).filter(|c| {
                c.uid == m.uid
                    && c.resource_version == m.resource_version
                    && c.generation == generation
            });
            if let Some(c) = hit {
                return Ok(Arc::clone(&c.info));
            }
        }
        let input = self.pod_input(&obj.0);
        let info = self
            .snapshot
            .compile_pod(&input)
            .map_err(|e| e.to_string())?;
        if m.resource_version.is_empty() {
            self.compiled.remove(key);
        } else {
            self.compiled.insert(
                Arc::clone(key),
                CompiledPod {
                    uid: m.uid.clone(),
                    resource_version: m.resource_version.clone(),
                    generation,
                    info: Arc::clone(&info),
                },
            );
        }
        Ok(info)
    }

    fn upsert_pod(&mut self, key: String, obj: &Arc<PodObject>) {
        let pod = &obj.0;
        let uid = pod.metadata.uid.as_str();
        self.release_previous_incarnation(&key, uid);
        if let Some(sh) = self.shadow.as_mut() {
            sh.observe_pod(&Arc::from(key.as_str()), obj);
        }
        if is_terminal(pod) {
            // A terminal pod first observed already assigned to its ticket's
            // node is a successful bind: confirm it before the cleanup.
            if is_assigned(pod) {
                self.confirm_or_drop_ticket(&key, uid, &pod.spec.node_name);
            }
            self.delete_pod(&key, uid);
            return;
        }
        if is_assigned(pod) {
            self.confirm_or_drop_ticket(&key, uid, &pod.spec.node_name);
            if let Some(v) = self.volumes.as_mut() {
                v.binder_mut().set_pod_node(pod, &pod.spec.node_name);
            }
            self.drop_nomination(uid);
            self.pending.remove(key.as_str());
            self.compiled.remove(key.as_str());
            self.queue.delete(&key);
            let existed = self.snapshot.pod_info(&key).is_some();
            let input = self.pod_input(pod);
            match self.snapshot.upsert_pod(&input) {
                Ok(()) => {
                    self.queue.on_event(if existed {
                        ClusterEvent::POD_UPDATE
                    } else {
                        ClusterEvent::POD_ADD
                    });
                }
                // Keep the previously accounted incarnation (CPU, memory, pod
                // slot, host ports) until a valid update or the delete
                // arrives: dropping it would let other pods over-commit the
                // node while this pod still runs there.
                Err(e) => self.record_invalid(&key, &e.to_string()),
            }
            return;
        }
        let terminating = pod.metadata.deletion_timestamp.is_some();
        if terminating
            || !self.owns_pods
            || !responsible_for(pod, &self.scheduler_name)
            || is_gated(pod)
        {
            self.drop_unassigned(&key, uid);
            if !terminating && !is_gated(pod) {
                self.shadow_evaluate(key, obj);
            }
            return;
        }
        let same_assumed = self.snapshot.is_assumed(&key)
            && self
                .snapshot
                .pod_info(&key)
                .is_some_and(|info| &*info.uid == uid);
        if same_assumed {
            // Bind in flight for this incarnation: keep the freshest object
            // only (no requeue; a nomination change is applied on rollback).
            self.pending
                .insert(Arc::from(key.as_str()), Arc::clone(obj));
            return;
        }
        let key: Arc<str> = Arc::from(key);
        self.update_nomination(&key, obj);
        let prev = self.pending.insert(Arc::clone(&key), Arc::clone(obj));
        let unchanged = prev.is_some_and(|p| scheduling_equal(&p.0, pod));
        if unchanged && self.queue.location(&key).is_some() {
            // Status-only update (e.g. the scheduler's own PodScheduled
            // patch): nothing a plugin reads changed — don't requeue.
            return;
        }
        self.queue
            .add_or_update(&key, pod.spec.priority.unwrap_or(0));
    }

    /// Read-only shadow evaluation of a pending pod of a shadowed profile
    /// (once per incarnation): compiles it, runs the kernel cycle against
    /// the current snapshot WITHOUT assuming, and records the verdict (a
    /// pick is re-checked by the independent oracle). Never queues, assumes,
    /// nominates or reports the pod.
    fn shadow_evaluate(&mut self, key: String, obj: &Arc<PodObject>) {
        if !self
            .shadow
            .as_ref()
            .is_some_and(|sh| sh.wants(&key, &obj.0))
        {
            return;
        }
        let key: Arc<str> = Arc::from(key);
        let input = self.pod_input(&obj.0);
        let pick = match self.snapshot.compile_pod(&input) {
            Err(e) => Err(ShadowVerdict::Error(e.to_string())),
            Ok(_) if self.decline_claims && has_volume_claims(&obj.0) => Err(
                ShadowVerdict::Declined(declined_message(self.snapshot.num_nodes())),
            ),
            Ok(info) => match self.run_kernel(obj, &info) {
                Err(message) => Err(ShadowVerdict::Unschedulable(message)),
                Ok((ScheduleOutcome::Scheduled(res), _)) => {
                    let node = self
                        .snapshot
                        .node_name(res.node)
                        .unwrap_or_default()
                        .to_owned();
                    Ok((node, res.evaluated_nodes, res.feasible_nodes))
                }
                Ok((ScheduleOutcome::Unschedulable, _)) => {
                    let diagnosis = self.scratch.diagnosis();
                    Err(ShadowVerdict::Unschedulable(
                        diagnosis.message(self.snapshot.interner()),
                    ))
                }
                Ok((ScheduleOutcome::Error(e), _)) => {
                    Err(ShadowVerdict::Error(e.message().to_owned()))
                }
            },
        };
        // Independent `VolumeBinding` re-check of the pick: every claim
        // already bound to a PV must admit the picked node (PV node affinity,
        // e.g. a local PV pinned to one node).
        let volume_conflict = match (&pick, self.volumes.as_ref()) {
            (Ok((node, _, _)), Some(v)) => bound_volume_conflict(v, &obj.0, node),
            _ => None,
        };
        if let Some(sh) = self.shadow.as_mut() {
            sh.record(&key, &obj.0, pick, volume_conflict);
        }
    }

    /// A new UID at `key` without a delivered Delete of the previous one:
    /// release everything the previous incarnation held — its queue entry
    /// (even `Binding`, which `add_or_update` would otherwise leave
    /// stranded), bind ticket, accounted / assumed pod, nomination and
    /// compiled cache — so the new incarnation enters `activeQ` fresh.
    fn release_previous_incarnation(&mut self, key: &str, uid: &str) {
        let mut replaced = false;
        let old_pending = self
            .pending
            .get(key)
            .filter(|p| p.0.metadata.uid != uid)
            .map(|p| p.0.metadata.uid.clone());
        if let Some(old_uid) = old_pending {
            self.pending.remove(key);
            self.drop_nomination(&old_uid);
            replaced = true;
        }
        if self.tickets.get(key).is_some_and(|t| &*t.uid != uid) {
            let t = self.tickets.remove(key);
            self.unreserve(t);
            replaced = true;
        }
        let old_accounted = self
            .snapshot
            .pod_info(key)
            .filter(|info| &*info.uid != uid)
            .map(|info| info.uid.to_string());
        if let Some(old_uid) = old_accounted {
            self.forget_pod_volumes(&old_uid);
            if self.snapshot.remove_pod_key(key).is_some() {
                self.queue.on_event(ClusterEvent::POD_DELETE);
            }
            replaced = true;
        }
        if replaced {
            self.queue.delete(key);
            self.compiled.remove(key);
        }
    }

    /// The Pod watch reports `key` (incarnation `uid`) assigned to `node`:
    /// a matching live ticket is a confirmed successful bind (reported once
    /// via [`Self::take_watch_confirmed`]); its `(uid, attempt)` is retained
    /// until its `pods/binding` completion arrives — even across a Pod
    /// delete — so that completion is deduplicated. Any other ticket for
    /// `key` is dropped.
    fn confirm_or_drop_ticket(&mut self, key: &str, uid: &str, node: &str) {
        let Some((k, t)) = self.tickets.get_key_value(key) else {
            return;
        };
        let matches = &*t.uid == uid && t.node == node;
        if matches && !t.confirmed {
            let confirmed = WatchConfirmedBind {
                key: Arc::clone(k),
                pod: Arc::clone(&t.pod),
                node: t.node.clone(),
            };
            self.watch_confirmed.push(confirmed);
        }
        let keep = match self.tickets.get_mut(key) {
            Some(t) if matches => {
                t.confirmed = true;
                t.deadline = None;
                let attempt = t.attempt;
                if !t.completed && !self.confirmed_binds.iter().any(|(a, _)| *a == attempt) {
                    // Survives the ticket (e.g. a Pod delete before
                    // `BindDone`) so the completion is still deduplicated.
                    self.confirmed_binds.push((attempt, Arc::clone(&t.uid)));
                }
                !t.completed
            }
            _ => false,
        };
        if !keep {
            let t = self.tickets.remove(key);
            if matches {
                // Bound: the assumptions are superseded by informer updates.
                return;
            }
            self.unreserve(t);
        }
    }

    /// Tracks `status.nominatedNodeName` of a pending pod (by UID). A
    /// cleared or moved nomination wakes unschedulable pods
    /// ([`ClusterEvent::NOMINATED_POD_REMOVED`]).
    fn update_nomination(&mut self, key: &Arc<str>, obj: &Arc<PodObject>) {
        let pod = &obj.0;
        let uid = pod.metadata.uid.as_str();
        let want = pod.status.nominated_node_name.as_str();
        if want.is_empty() {
            self.drop_nomination(uid);
            return;
        }
        let moved = self.snapshot.nominated_node(uid).is_some_and(|n| n != want);
        match self.compiled(key, obj) {
            Ok(info) => {
                self.snapshot.upsert_nominated(info);
                if moved {
                    self.queue.on_event(ClusterEvent::NOMINATED_POD_REMOVED);
                }
            }
            Err(_) => self.drop_nomination(uid),
        }
    }

    /// Drops the nomination of `uid`, waking pods it was blocking.
    fn drop_nomination(&mut self, uid: &str) {
        if self.snapshot.remove_nominated(uid) {
            self.queue.on_event(ClusterEvent::NOMINATED_POD_REMOVED);
        }
    }

    /// An unassigned pod left our responsibility (terminating, gated, other
    /// profile): dequeue it, drop its nomination and release any assumption
    /// of the same incarnation immediately.
    fn drop_unassigned(&mut self, key: &str, uid: &str) {
        self.pending.remove(key);
        self.queue.delete(key);
        self.compiled.remove(key);
        self.drop_nomination(uid);
        let same = self.tickets.get(key).is_some_and(|t| &*t.uid == uid);
        if same {
            let t = self.tickets.remove(key);
            self.unreserve(t);
        }
        self.forget_pod_volumes(uid);
        if self.snapshot.is_assumed(key) && self.snapshot.forget_assumed(key, uid).is_ok() {
            self.queue.on_event(ClusterEvent::POD_DELETE);
        }
    }

    fn delete_pod(&mut self, key: &str, uid: &str) {
        self.pending.remove(key);
        self.queue.delete(key);
        let t = self.tickets.remove(key);
        self.unreserve(t);
        self.forget_pod_volumes(uid);
        self.compiled.remove(key);
        self.drop_nomination(uid);
        if self.snapshot.remove_pod_key(key).is_some() {
            self.queue.on_event(ClusterEvent::POD_DELETE);
        }
    }

    // ---------------------------------------------------------------------
    // Nodes / namespaces / selector sources
    // ---------------------------------------------------------------------

    /// Applies a Node informer event; `false` when dropped as stale.
    pub fn on_node_event(&mut self, event: &InformerEvent<NodeObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let m = &obj.0.metadata;
                if !self
                    .node_rv
                    .admit_delete(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                self.nodes.remove(&m.name);
                if let Some(sh) = self.shadow.as_mut() {
                    sh.remove_node(&m.name);
                }
                if let Some(v) = self.volumes.as_mut() {
                    v.set_node_labels(&m.name, None);
                }
                if self.snapshot.remove_node(&m.name) {
                    self.queue.on_event(ClusterEvent::NODE_DELETE);
                }
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                if !self
                    .node_rv
                    .admit_upsert(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                if let Some(sh) = self.shadow.as_mut() {
                    sh.upsert_node(obj);
                }
                if self
                    .allowed_node
                    .as_deref()
                    .is_some_and(|allowed| allowed != m.name)
                {
                    // Not the single allowed binding candidate: never admit it
                    // (and evict it if it was somehow admitted before).
                    let had = self.nodes.remove(&m.name).is_some();
                    if self.snapshot.remove_node(&m.name) || had {
                        self.queue.on_event(ClusterEvent::NODE_DELETE);
                    }
                    return true;
                }
                let input = node_to_input(&obj.0);
                if self.snapshot.upsert_node(&input).is_err() {
                    // Invalid (negative) allocatable: never schedule onto it.
                    self.invalid_objects += 1;
                    self.nodes.remove(&m.name);
                    self.snapshot.remove_node(&m.name);
                    return true;
                }
                if let Some(v) = self.volumes.as_mut() {
                    let labels = obj.0.metadata.labels.clone().unwrap_or_default();
                    v.set_node_labels(&m.name, Some(labels));
                }
                let event = match self.nodes.insert(input.name.clone(), input) {
                    None => ClusterEvent::NODE_ADD,
                    Some(old) => node_update_event(&old, self.nodes.get(&m.name)),
                };
                self.queue.on_event(event);
                true
            }
        }
    }

    /// Applies a Namespace informer event; `false` when dropped as stale.
    pub fn on_namespace_event(&mut self, event: &InformerEvent<NamespaceObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let m = &obj.0.metadata;
                if !self
                    .ns_rv
                    .admit_delete(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                self.snapshot.remove_namespace(&m.name);
                // A namespace selector may stop matching the blocking pods.
                self.queue.on_event(ClusterEvent::NAMESPACE);
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                if !self
                    .ns_rv
                    .admit_upsert(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                self.snapshot
                    .upsert_namespace(&m.name, &namespace_labels(&obj.0));
                self.queue.on_event(ClusterEvent::NAMESPACE);
                true
            }
        }
    }

    /// Applies a default-spread selector source event (Service, RC, RS,
    /// StatefulSet); `false` when dropped as stale (by `(uid,
    /// resourceVersion)`, like Nodes / Namespaces / Pods) or unchanged.
    pub fn on_spread_source_event(&mut self, event: &SpreadSourceEvent) -> bool {
        self.defaults.apply(event)
    }

    // ---------------------------------------------------------------------
    // Scheduling cycle + bind completion
    // ---------------------------------------------------------------------

    /// Runs one scheduling cycle: moves expired backoff pods, pops the best
    /// `activeQ` pod, filters/scores it and either assumes it
    /// ([`CycleOutcome::Bind`]) or parks it ([`CycleOutcome::Unschedulable`]).
    ///
    /// With `VolumeBinding` enabled, a pod referencing claims first runs the
    /// plugin's PreFilter (missing / terminating claims and unbound
    /// `Immediate` claims reject the pod outright), then the kernel cycle with
    /// the [`VolumeFilter`] extension, then Reserve (assume PV `claimRef` /
    /// PVC `selected-node`) before the pod itself is assumed.
    pub fn schedule_one(&mut self) -> Option<CycleOutcome> {
        self.queue.flush_backoff_completed();
        let popped = self.queue.pop()?;
        let Some(obj) = self.pending.get(&popped.key).cloned() else {
            self.queue.delete(&popped.key);
            return Some(CycleOutcome::Skipped(popped.key));
        };
        let info = match self.compiled(&popped.key, &obj) {
            Ok(info) => info,
            Err(message) => {
                self.invalid_objects += 1;
                self.queue.requeue_backoff(&popped.key);
                return Some(CycleOutcome::Error(ErrorReport {
                    key: popped.key,
                    pod: obj,
                    message,
                }));
            }
        };
        let (outcome, vols) = match self.run_kernel(&obj, &info) {
            Ok(r) => r,
            Err(message) => {
                let plugins = PluginSet::of(&[Plugin::VolumeBinding]);
                self.queue.done_unschedulable(&popped.key, plugins);
                return Some(CycleOutcome::Unschedulable(UnschedulableReport {
                    key: popped.key,
                    pod: obj,
                    message,
                    plugins,
                }));
            }
        };
        match outcome {
            ScheduleOutcome::Scheduled(res) => {
                Some(self.reserve_and_assume(popped.key, obj, info, res, vols))
            }
            ScheduleOutcome::Unschedulable => {
                let diagnosis = self.scratch.diagnosis();
                let message = diagnosis.message(self.snapshot.interner());
                let plugins = diagnosis.failed_plugins();
                self.queue.done_unschedulable(&popped.key, plugins);
                Some(CycleOutcome::Unschedulable(UnschedulableReport {
                    key: popped.key,
                    pod: obj,
                    message,
                    plugins,
                }))
            }
            ScheduleOutcome::Error(e) => {
                self.queue.requeue_backoff(&popped.key);
                Some(CycleOutcome::Error(ErrorReport {
                    key: popped.key,
                    pod: obj,
                    message: e.message().to_owned(),
                }))
            }
        }
    }

    /// `VolumeBinding` PreFilter + the kernel cycle (with the volume
    /// extension when the pod references claims). `Err` carries the
    /// upstream `FitError` message of a PreFilter rejection.
    fn run_kernel(
        &mut self,
        obj: &Arc<PodObject>,
        info: &Arc<PodInfo>,
    ) -> Result<(ScheduleOutcome, Option<PodVolumes>), String> {
        if self.decline_claims && has_volume_claims(&obj.0) {
            return Err(declined_message(self.snapshot.num_nodes()));
        }
        let claims = match self.volumes.as_ref() {
            // With no nodes the kernel reports `no nodes available` first.
            Some(v) if self.snapshot.num_nodes() > 0 => match v.binder().pod_claims(&obj.0) {
                Ok(c) => c,
                Err(e) => {
                    return Err(format!(
                        "0/{} nodes are available: {}.",
                        self.snapshot.num_nodes(),
                        e.message()
                    ));
                }
            },
            _ => None,
        };
        let (Some(claims), Some(state)) = (claims, self.volumes.as_ref()) else {
            let o = self
                .algorithm
                .schedule_pod(&self.snapshot, info, &mut self.scratch);
            return Ok((o, None));
        };
        let mut ext = VolumeFilter::new(state, &obj.0, &claims);
        let o = self
            .algorithm
            .schedule_pod_with(&self.snapshot, info, &mut self.scratch, &mut ext);
        let vols = match &o {
            ScheduleOutcome::Scheduled(res) => Some(ext.take_volumes(res.node)),
            _ => None,
        };
        Ok((o, vols))
    }

    /// Reserve (`VolumeBinding`) + `assume_pod` + bind ticket.
    fn reserve_and_assume(
        &mut self,
        key: Arc<str>,
        obj: Arc<PodObject>,
        info: Arc<PodInfo>,
        res: ScheduleResult,
        vols: Option<PodVolumes>,
    ) -> CycleOutcome {
        let node = self
            .snapshot
            .node_name(res.node)
            .unwrap_or_default()
            .to_owned();
        // The attempt is this cycle's reservation generation: every volume
        // assumption below is owned by `(pod uid, attempt)`.
        self.next_attempt += 1;
        let attempt = self.next_attempt;
        let owner = AssumeOwner::new(&*info.uid, attempt);
        let plan = match self.reserve_volumes(&obj.0, &node, vols, &owner) {
            Ok(p) => p,
            Err(message) => {
                self.queue.requeue_backoff(&key);
                return CycleOutcome::Error(ErrorReport {
                    key,
                    pod: obj,
                    message: format!("running Reserve plugin \"VolumeBinding\": {message}"),
                });
            }
        };
        let uid: Arc<str> = Arc::from(&*info.uid);
        // `assume_pod` drops the pod's nomination (upstream
        // `DeleteNominatedPodIfExists`); a failed bind restores it
        // from the latest observed `status.nominatedNodeName`.
        let was_nominated = self.snapshot.nominated_node(&uid).is_some();
        if self.snapshot.assume_pod(info, res.node).is_err() {
            if let Some(p) = plan.as_deref() {
                self.release_volumes(p);
            }
            self.forget_pod_volumes(&uid);
            self.queue.requeue_backoff(&key);
            return CycleOutcome::Skipped(key);
        }
        self.queue.binding(&key);
        if was_nominated && self.snapshot.nominated_node(&uid).is_none() {
            // The released nomination may have been what blocked
            // equal / lower-priority pods on its nominated node
            // (host port, resources): wake them now.
            self.queue.on_event(ClusterEvent::NOMINATED_POD_REMOVED);
        }
        let (retire, retired) = match plan {
            Some(_) => {
                let (tx, rx) = watch::channel(());
                (Some(tx), Some(rx))
            }
            None => (None, None),
        };
        self.tickets.insert(
            Arc::clone(&key),
            BindTicket {
                uid: Arc::clone(&uid),
                attempt,
                node: node.clone(),
                pod: Arc::clone(&obj),
                deadline: None,
                completed: false,
                confirmed: false,
                volumes: plan.clone(),
                _retire: retire,
            },
        );
        CycleOutcome::Bind(BindRequest {
            key,
            uid,
            attempt,
            pod: obj,
            node,
            score: res.score,
            evaluated_nodes: res.evaluated_nodes,
            feasible_nodes: res.feasible_nodes,
            volumes: plan,
            retired,
        })
    }

    /// `VolumeBinding` Reserve: assumes (owned by `owner`) the node's static
    /// bindings / provisions and accounts the pod's volumes — including the
    /// planned CSI volumes of its not-yet-bound claims — on the node.
    fn reserve_volumes(
        &mut self,
        pod: &Pod,
        node: &str,
        vols: Option<PodVolumes>,
        owner: &AssumeOwner,
    ) -> Result<Option<Arc<BindPlan>>, String> {
        let Some(v) = self.volumes.as_mut() else {
            return Ok(None);
        };
        let Some(vols) = vols else {
            v.binder_mut().set_pod_node(pod, node);
            return Ok(None);
        };
        let labels = v.node_labels(node);
        let view = NodeView {
            name: node,
            labels: &labels,
        };
        // A pod with ANY claim gets a plan -- even when every claim is
        // already `Bound` (nothing to write): PreBind then re-verifies the
        // bound claims against live state and the node's current labels
        // before `pods/binding`, never skipping straight to the bind.
        let plan = v.binder_mut().assume_pod_volumes(pod, view, &vols, owner)?;
        v.binder_mut().reserve_pod_node(pod, node, &vols);
        Ok(plan.map(Arc::new))
    }

    /// Completes an async bind for ticket `(key, uid, attempt)`. Returns
    /// `false` (and changes nothing) when the ticket is no longer live — a
    /// late result for a deleted / recreated pod or a superseded attempt.
    /// See [`Self::on_bind_completion`].
    pub fn on_bind_result(
        &mut self,
        key: &str,
        uid: &str,
        attempt: u64,
        outcome: BindOutcome,
    ) -> bool {
        self.on_bind_completion(key, uid, attempt, outcome, None) != BindCompletion::Stale
    }

    /// Completes an async bind for ticket `(key, uid, attempt)`:
    ///
    /// * [`BindOutcome::Bound`]: drops queue tracking (the informer confirms
    ///   the assumed pod).
    /// * [`BindOutcome::Failed`]: `forget_pod` (same UID only), re-activates
    ///   pods waiting on freed resources, restores the pod's nomination and
    ///   requeues it with backoff.
    /// * [`BindOutcome::Unknown`]: keeps the assumption until
    ///   `assume_deadline` — the absolute [`Clock`] time `get_started_at +
    ///   `[`SchedulerOptions::assume_ttl`] fixed when the reconciliation
    ///   `GET` began, so a delayed delivery of this completion can never
    ///   extend it — or `now + assume_ttl` when no reconciliation ran (`None`;
    ///   see [`Self::expire_assumed`]). The deadline never exceeds
    ///   `now + assume_ttl`.
    ///
    /// Returns [`BindCompletion::AlreadyConfirmed`] (changing nothing) when
    /// the Pod watch already confirmed this bind — even if the Pod was
    /// deleted since — and [`BindCompletion::Stale`] when the ticket is no
    /// longer live.
    pub fn on_bind_completion(
        &mut self,
        key: &str,
        uid: &str,
        attempt: u64,
        outcome: BindOutcome,
        assume_deadline: Option<Duration>,
    ) -> BindCompletion {
        let confirmed = self
            .confirmed_binds
            .iter()
            .position(|(a, u)| *a == attempt && &**u == uid);
        if let Some(i) = confirmed {
            self.confirmed_binds.swap_remove(i);
            if self
                .tickets
                .get(key)
                .is_some_and(|t| &*t.uid == uid && t.attempt == attempt)
            {
                self.tickets.remove(key);
            }
            return BindCompletion::AlreadyConfirmed;
        }
        let Some(ticket) = self.tickets.get_mut(key) else {
            return BindCompletion::Stale;
        };
        if &*ticket.uid != uid || ticket.attempt != attempt {
            return BindCompletion::Stale;
        }
        if ticket.confirmed {
            self.tickets.remove(key);
            return BindCompletion::AlreadyConfirmed;
        }
        match outcome {
            BindOutcome::Bound => {
                self.tickets.remove(key);
                self.queue.delete(key);
                if !self.snapshot.is_assumed(key) {
                    self.pending.remove(key);
                }
            }
            BindOutcome::Unknown => {
                let latest = self.queue.clock().now().saturating_add(self.assume_ttl);
                ticket.deadline = Some(assume_deadline.map_or(latest, |d| d.min(latest)));
                ticket.completed = true;
            }
            BindOutcome::Failed => {
                let t = self.tickets.remove(key);
                self.unreserve(t);
                self.rollback(key, uid);
            }
        }
        BindCompletion::Applied
    }

    fn rollback(&mut self, key: &str, uid: &str) {
        self.forget_pod_volumes(uid);
        if self.snapshot.forget_assumed(key, uid).is_ok() {
            self.queue.on_event(ClusterEvent::POD_DELETE);
        }
        let still_pending = self
            .pending
            .get_key_value(key)
            .filter(|(_, p)| p.0.metadata.uid == uid)
            .map(|(k, p)| (Arc::clone(k), Arc::clone(p)));
        if let Some((k, obj)) = still_pending {
            // `assume_pod` dropped the nomination: restore it while the pod
            // is still nominated (latest observed object), so a lower-priority
            // pod cannot take its nominated capacity during backoff.
            if !obj.0.status.nominated_node_name.is_empty() {
                self.update_nomination(&k, &obj);
            }
            self.queue.requeue_backoff(key);
        } else {
            self.queue.delete(key);
        }
    }

    /// Earliest ambiguous-bind assumption deadline.
    pub fn next_assume_deadline(&self) -> Option<Duration> {
        self.tickets.values().filter_map(|t| t.deadline).min()
    }

    /// Forgets (and requeues) every ambiguous-bind assumption whose TTL
    /// expired without informer confirmation. Returns how many expired.
    pub fn expire_assumed(&mut self) -> usize {
        let now = self.queue.clock().now();
        let expired: Vec<(Arc<str>, Arc<str>)> = self
            .tickets
            .iter()
            .filter(|(_, t)| t.deadline.is_some_and(|d| d <= now))
            .map(|(k, t)| (Arc::clone(k), Arc::clone(&t.uid)))
            .collect();
        for (key, uid) in &expired {
            let t = self.tickets.remove(key);
            self.unreserve(t);
            self.rollback(key, uid);
        }
        expired.len()
    }
}

/// `true` when nothing the scheduling plugins read changed between `a` and
/// `b` (only status / `resourceVersion` / managed fields differ).
fn scheduling_equal(a: &Pod, b: &Pod) -> bool {
    a.metadata.uid == b.metadata.uid
        && a.metadata.labels == b.metadata.labels
        && a.metadata.annotations == b.metadata.annotations
        && a.metadata.deletion_timestamp == b.metadata.deletion_timestamp
        && a.metadata.owner_references == b.metadata.owner_references
        && a.spec == b.spec
}

/// Classifies a node update (`nodeSchedulingPropertiesChange`).
fn node_update_event(old: &NodeInput, new: Option<&NodeInput>) -> ClusterEvent {
    let Some(new) = new else {
        return ClusterEvent::NONE;
    };
    let mut e = ClusterEvent::NONE;
    if old.labels != new.labels {
        e = e.union(ClusterEvent::NODE_LABEL);
    }
    if old.taints != new.taints || old.unschedulable != new.unschedulable {
        e = e.union(ClusterEvent::NODE_TAINT);
    }
    if old.allocatable != new.allocatable {
        e = e.union(ClusterEvent::NODE_ALLOCATABLE);
    }
    e
}

/// Notable scheduling outcomes published to an optional observer channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulerEvent {
    /// `pods/binding` succeeded.
    Bound {
        /// `namespace/name`.
        pod: String,
        /// Node.
        node: String,
    },
    /// `pods/binding` failed; the pod was forgotten and requeued with backoff
    /// (a `PodScheduled=False/SchedulerError` report follows).
    BindFailed {
        /// `namespace/name`.
        pod: String,
        /// Error message.
        message: String,
    },
    /// The bind outcome is unknown; the assumption is held until the TTL or
    /// informer confirmation.
    BindUnknown {
        /// `namespace/name`.
        pod: String,
        /// Error message.
        message: String,
    },
    /// No feasible node; emitted once the `FailedScheduling` Event and the
    /// `PodScheduled=False` patch (when needed) completed.
    Unschedulable {
        /// `namespace/name`.
        pod: String,
        /// `0/N nodes are available: ...`.
        message: String,
    },
    /// The scheduling cycle errored; requeued with backoff.
    SchedulingError {
        /// `namespace/name`.
        pod: String,
        /// Error message.
        message: String,
    },
    /// A status report was dropped: the pod changed (UID / resourceVersion /
    /// assignment) since the cycle that produced it.
    ReportObsolete {
        /// `namespace/name`.
        pod: String,
    },
    /// The `PodScheduled=False` status patch failed after all retries.
    ReportFailed {
        /// `namespace/name`.
        pod: String,
        /// Last error message.
        message: String,
    },
    /// Shadow mode evaluated a pod of a shadowed profile (read-only).
    ShadowEvaluated(ShadowDecision),
    /// The shadowed scheduler bound a shadow-evaluated pod.
    ShadowCompared(ShadowComparison),
}

/// Counters returned by [`Scheduler::run`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RunStats {
    /// Scheduling cycles run.
    pub cycles: u64,
    /// Successful binds.
    pub bound: u64,
    /// Failed binds.
    pub bind_failures: u64,
    /// Binds whose outcome was ambiguous and unobservable.
    pub bind_unknown: u64,
    /// Ambiguous-bind assumptions forgotten at their TTL.
    pub assume_expirations: u64,
    /// Bind completions ignored because their `(uid, attempt)` ticket was no
    /// longer live.
    pub stale_bind_results: u64,
    /// Unschedulable outcomes.
    pub unschedulable: u64,
    /// Scheduling-cycle errors.
    pub scheduling_errors: u64,
    /// `PodScheduled=False` status patches applied.
    pub status_patches: u64,
    /// Status patches that failed after all retries.
    pub status_patch_failures: u64,
    /// Events that could not be created.
    pub event_failures: u64,
    /// Status reports dropped as obsolete.
    pub obsolete_reports: u64,
    /// Times the run loop's timer (backoff / assume TTL) fired.
    pub backoff_timer_fires: u64,
    /// Informer events applied.
    pub informer_events: u64,
    /// High-water mark of concurrently running report tasks (never above
    /// [`SchedulerOptions::max_in_flight_reports`]).
    pub peak_in_flight_reports: u64,
    /// Event-loop wakeups: every completed `select!` (informer event, task
    /// completion, timer, scheduling cycle). An idle scheduler with no
    /// pending work and no informer traffic does not wake (no polling).
    pub wakeups: u64,
    /// Shadow-mode counters ([`SchedulerOptions::shadow`]).
    pub shadow: ShadowStats,
}

#[derive(Debug)]
enum BindResult {
    Bound,
    Failed(String),
    Unknown(String),
}

#[derive(Debug)]
struct BindDone {
    req: BindRequest,
    result: BindResult,
    /// Absolute assumption deadline `get_started_at + assume_ttl`, fixed
    /// when the reconciliation `GET` began (`None` when none ran). Carried
    /// as an instant so a delayed `BindDone` delivery cannot extend it.
    assume_deadline: Option<tokio::time::Instant>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ReportKind {
    Scheduled,
    Unschedulable,
    SchedulerError,
}

#[derive(Debug)]
enum PatchResult {
    NotNeeded,
    Patched,
    Obsolete,
    Failed(String),
}

/// A report waiting for a free report-task slot.
#[derive(Debug)]
enum ReportJob {
    Scheduled {
        key: Arc<str>,
        pod: Arc<PodObject>,
        node: String,
    },
    Failure {
        key: Arc<str>,
        pod: Arc<PodObject>,
        kind: ReportKind,
        message: String,
    },
}

/// Report tasks bounded by `max_in_flight_reports`: jobs beyond the limit
/// wait in a FIFO and are spawned as running tasks complete.
struct Reports {
    tasks: JoinSet<ReportDone>,
    waiting: VecDeque<ReportJob>,
    max: usize,
}

impl Reports {
    fn new(max: usize) -> Self {
        Self {
            tasks: JoinSet::new(),
            waiting: VecDeque::new(),
            max: max.max(1),
        }
    }

    /// Room for a new scheduling cycle's report.
    fn has_capacity(&self) -> bool {
        self.waiting.is_empty() && self.tasks.len() < self.max
    }

    fn submit<C: RkClient + Clone + Send + Sync + 'static>(
        &mut self,
        io: &Io<C>,
        stats: &mut RunStats,
        job: ReportJob,
    ) {
        self.waiting.push_back(job);
        self.pump(io, stats);
    }

    /// Spawns waiting jobs while below the limit.
    fn pump<C: RkClient + Clone + Send + Sync + 'static>(
        &mut self,
        io: &Io<C>,
        stats: &mut RunStats,
    ) {
        while self.tasks.len() < self.max {
            let Some(job) = self.waiting.pop_front() else {
                break;
            };
            match job {
                ReportJob::Scheduled { key, pod, node } => {
                    self.tasks.spawn(io.scheduled_event(key, pod, node));
                }
                ReportJob::Failure {
                    key,
                    pod,
                    kind,
                    message,
                } => {
                    self.tasks.spawn(io.failure_report(key, pod, kind, message));
                }
            }
            stats.peak_in_flight_reports =
                stats.peak_in_flight_reports.max(self.tasks.len() as u64);
        }
    }
}

#[derive(Debug)]
struct ReportDone {
    key: Arc<str>,
    kind: ReportKind,
    message: String,
    event_ok: bool,
    patch: PatchResult,
}

/// Selector-source subscriptions (system-default spread).
struct SpreadSubs {
    services: EventSubscription<ServiceObject>,
    rcs: EventSubscription<ReplicationControllerObject>,
    rss: EventSubscription<ReplicaSetObject>,
    sss: EventSubscription<StatefulSetObject>,
}

struct SpreadInformers {
    services: SharedIndexInformer<ServiceObject>,
    rcs: SharedIndexInformer<ReplicationControllerObject>,
    rss: SharedIndexInformer<ReplicaSetObject>,
    sss: SharedIndexInformer<StatefulSetObject>,
}

impl SpreadInformers {
    fn subscribe<C: RkClient + Clone + Send + Sync + 'static>(
        factory: &SharedInformerFactory<C>,
        sub: SubscriptionConfig,
    ) -> Result<(Self, SpreadSubs), InformerError> {
        let i = Self {
            services: factory.informer::<ServiceObject>()?,
            rcs: factory.informer::<ReplicationControllerObject>()?,
            rss: factory.informer::<ReplicaSetObject>()?,
            sss: factory.informer::<StatefulSetObject>()?,
        };
        let subs = SpreadSubs {
            services: i.services.subscribe(sub)?,
            rcs: i.rcs.subscribe(sub)?,
            rss: i.rss.subscribe(sub)?,
            sss: i.sss.subscribe(sub)?,
        };
        Ok((i, subs))
    }
}

impl SpreadSubs {
    async fn recv(&mut self) -> Option<SpreadSourceEvent> {
        tokio::select! {
            Some(e) = self.services.recv() => Some(SpreadSourceEvent::Service(e)),
            Some(e) = self.rcs.recv() => Some(SpreadSourceEvent::ReplicationController(e)),
            Some(e) = self.rss.recv() => Some(SpreadSourceEvent::ReplicaSet(e)),
            Some(e) = self.sss.recv() => Some(SpreadSourceEvent::StatefulSet(e)),
            else => None,
        }
    }
}

/// Storage informers (`VolumeBinding` / `NodeVolumeLimits`).
struct VolumeInformers {
    pvcs: SharedIndexInformer<PvcObject>,
    pvs: SharedIndexInformer<PvObject>,
    classes: SharedIndexInformer<StorageClassObject>,
    csi_nodes: SharedIndexInformer<CsiNodeObject>,
    csi_drivers: SharedIndexInformer<CsiDriverObject>,
    capacities: SharedIndexInformer<CsiStorageCapacityObject>,
    attachments: SharedIndexInformer<VolumeAttachmentObject>,
}

/// Storage subscriptions.
struct VolumeSubs {
    pvcs: EventSubscription<PvcObject>,
    pvs: EventSubscription<PvObject>,
    classes: EventSubscription<StorageClassObject>,
    csi_nodes: EventSubscription<CsiNodeObject>,
    csi_drivers: EventSubscription<CsiDriverObject>,
    capacities: EventSubscription<CsiStorageCapacityObject>,
    attachments: EventSubscription<VolumeAttachmentObject>,
}

impl VolumeInformers {
    fn subscribe<C: RkClient + Clone + Send + Sync + 'static>(
        factory: &SharedInformerFactory<C>,
        sub: SubscriptionConfig,
    ) -> Result<(Self, VolumeSubs), InformerError> {
        let i = Self {
            pvcs: factory.informer::<PvcObject>()?,
            pvs: factory.informer::<PvObject>()?,
            classes: factory.informer::<StorageClassObject>()?,
            csi_nodes: factory.informer::<CsiNodeObject>()?,
            csi_drivers: factory.informer::<CsiDriverObject>()?,
            capacities: factory.informer::<CsiStorageCapacityObject>()?,
            attachments: factory.informer::<VolumeAttachmentObject>()?,
        };
        let subs = VolumeSubs {
            pvcs: i.pvcs.subscribe(sub)?,
            pvs: i.pvs.subscribe(sub)?,
            classes: i.classes.subscribe(sub)?,
            csi_nodes: i.csi_nodes.subscribe(sub)?,
            csi_drivers: i.csi_drivers.subscribe(sub)?,
            capacities: i.capacities.subscribe(sub)?,
            attachments: i.attachments.subscribe(sub)?,
        };
        Ok((i, subs))
    }

    /// Seeds the binder from the lister snapshots (before any pod), sealing
    /// each kind's `resourceVersion` floor at its snapshot's list RV.
    fn seed<K: Clock>(&self, core: &mut SchedulerCore<K>) {
        fn seed_kind<T, K: Clock>(
            core: &mut SchedulerCore<K>,
            kind: VolumeKind,
            l: &Lister<T>,
            f: fn(InformerEvent<T>) -> VolumeEvent,
        ) where
            T: ResourceObject,
        {
            let snap = l.snapshot();
            let events = snap
                .list_all()
                .into_iter()
                .map(|o| f(InformerEvent::Added(o)));
            core.seed_volumes(kind, events, snap.last_resource_version());
        }
        seed_kind(
            core,
            VolumeKind::StorageClass,
            &self.classes.lister(),
            VolumeEvent::StorageClass,
        );
        seed_kind(
            core,
            VolumeKind::CsiDriver,
            &self.csi_drivers.lister(),
            VolumeEvent::CsiDriver,
        );
        seed_kind(
            core,
            VolumeKind::CsiNode,
            &self.csi_nodes.lister(),
            VolumeEvent::CsiNode,
        );
        seed_kind(
            core,
            VolumeKind::Capacity,
            &self.capacities.lister(),
            VolumeEvent::Capacity,
        );
        seed_kind(core, VolumeKind::Pv, &self.pvs.lister(), VolumeEvent::Pv);
        seed_kind(core, VolumeKind::Pvc, &self.pvcs.lister(), VolumeEvent::Pvc);
        seed_kind(
            core,
            VolumeKind::Attachment,
            &self.attachments.lister(),
            VolumeEvent::Attachment,
        );
    }
}

impl VolumeSubs {
    async fn recv(&mut self) -> Option<VolumeEvent> {
        tokio::select! {
            Some(e) = self.pvcs.recv() => Some(VolumeEvent::Pvc(e)),
            Some(e) = self.pvs.recv() => Some(VolumeEvent::Pv(e)),
            Some(e) = self.classes.recv() => Some(VolumeEvent::StorageClass(e)),
            Some(e) = self.csi_nodes.recv() => Some(VolumeEvent::CsiNode(e)),
            Some(e) = self.csi_drivers.recv() => Some(VolumeEvent::CsiDriver(e)),
            Some(e) = self.capacities.recv() => Some(VolumeEvent::Capacity(e)),
            Some(e) = self.attachments.recv() => Some(VolumeEvent::Attachment(e)),
            else => None,
        }
    }
}

async fn recv_volume(subs: &mut Option<Box<VolumeSubs>>) -> Option<VolumeEvent> {
    match subs {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_spread(subs: &mut Option<SpreadSubs>) -> Option<SpreadSourceEvent> {
    match subs {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

/// Seeds every selector source kind from its lister snapshot, sealing each
/// kind's `resourceVersion` floor at the snapshot's list RV.
fn seed_spread<K: Clock>(core: &mut SchedulerCore<K>, inf: &SpreadInformers) {
    let snap = inf.services.lister().snapshot();
    core.seed_spread_sources(
        SpreadSourceKind::Service,
        snap.list_all()
            .into_iter()
            .map(|o| SpreadSourceEvent::Service(InformerEvent::Added(o))),
        snap.last_resource_version(),
    );
    let snap = inf.rcs.lister().snapshot();
    core.seed_spread_sources(
        SpreadSourceKind::ReplicationController,
        snap.list_all()
            .into_iter()
            .map(|o| SpreadSourceEvent::ReplicationController(InformerEvent::Added(o))),
        snap.last_resource_version(),
    );
    let snap = inf.rss.lister().snapshot();
    core.seed_spread_sources(
        SpreadSourceKind::ReplicaSet,
        snap.list_all()
            .into_iter()
            .map(|o| SpreadSourceEvent::ReplicaSet(InformerEvent::Added(o))),
        snap.last_resource_version(),
    );
    let snap = inf.sss.lister().snapshot();
    core.seed_spread_sources(
        SpreadSourceKind::StatefulSet,
        snap.list_all()
            .into_iter()
            .map(|o| SpreadSourceEvent::StatefulSet(InformerEvent::Added(o))),
        snap.last_resource_version(),
    );
}

/// Async scheduler over any [`RkClient`].
#[derive(Debug)]
pub struct Scheduler<C> {
    client: C,
    ctx: RequestContext,
    options: SchedulerOptions,
    observer: Option<mpsc::Sender<SchedulerEvent>>,
    live: Option<watch::Sender<RunStats>>,
}

impl<C: RkClient + Clone + Send + Sync + 'static> Scheduler<C> {
    /// Scheduler acting as `system:kube-scheduler` (for every request,
    /// including the informers' List / Watch).
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`] when `options` fail [`SchedulerOptions::validate`].
    pub fn new(client: C, options: SchedulerOptions) -> Result<Self, InvalidConfig> {
        options.validate()?;
        Ok(Self {
            client,
            ctx: RequestContext::new(rk_client_api::Identity::kube_scheduler())
                .with_user_agent(USER_AGENT_KUBE_SCHEDULER),
            options,
            observer: None,
            live: None,
        })
    }

    /// Overrides the request context (identity, timeouts) for every request,
    /// including the informers' List / Watch.
    #[must_use]
    pub fn with_context(mut self, ctx: RequestContext) -> Self {
        self.ctx = ctx;
        self
    }

    /// Publishes [`SchedulerEvent`]s to `tx` (best effort: dropped when full).
    #[must_use]
    pub fn with_observer(mut self, tx: mpsc::Sender<SchedulerEvent>) -> Self {
        self.observer = Some(tx);
        self
    }

    /// Publishes a live copy of the [`RunStats`] to `tx`: once when the
    /// caches are synced and the core is seeded (the first value a receiver
    /// sees change), then after every event-loop wakeup. Lossless for the
    /// latest value (a `watch` channel); never blocks the loop.
    #[must_use]
    pub fn with_live_stats(mut self, tx: watch::Sender<RunStats>) -> Self {
        self.live = Some(tx);
        self
    }

    /// Runs until `shutdown` fires: starts the informers, waits for cache
    /// sync, seeds the core from the listers, then multiplexes informer
    /// events, bounded bind / report task completions, the timer (armed only
    /// while `backoffQ` or an ambiguous-bind TTL is pending) and scheduling
    /// cycles. On shutdown every in-flight task is cancelled and joined.
    pub async fn run(self, shutdown: ShutdownSignal) -> Result<RunStats, InformerError> {
        // Boxed: the informer / subscription set lives on the heap, so every
        // caller's future stays small.
        Box::pin(self.run_inner(shutdown)).await
    }

    async fn run_inner(self, mut shutdown: ShutdownSignal) -> Result<RunStats, InformerError> {
        let Self {
            client,
            ctx,
            options,
            observer,
            live,
        } = self;
        let clock = TokioClock::new();
        // Boxed: keeps the `run` future small (snapshot + scratch live on the heap).
        let mut core = Box::new(SchedulerCore::new(&options, clock.clone()));
        let factory = SharedInformerFactory::with_default_config(
            client.clone(),
            InformerConfig::new().with_request_context(ctx.clone()),
        );
        // Live deltas only: the initial state is seeded from the listers.
        let sub = SubscriptionConfig::new(options.subscription_capacity)
            .with_overflow_policy(OverflowPolicy::Wait)
            .with_initial_snapshot(false);
        let node_inf = factory.informer::<NodeObject>()?;
        let ns_inf = factory.informer::<NamespaceObject>()?;
        let pod_inf = factory.informer::<PodObject>()?;
        let nodes = node_inf.subscribe(sub)?;
        let namespaces = ns_inf.subscribe(sub)?;
        let pods = pod_inf.subscribe(sub)?;
        let (spread_inf, spread) = if options.default_spread {
            let (i, subs) = SpreadInformers::subscribe(&factory, sub)?;
            (Some(i), Some(subs))
        } else {
            (None, None)
        };
        let (volume_inf, volume) = if options.volume_binding.is_some() {
            // Boxed: keeps the `run` future under the `large_futures` bound.
            let (i, subs) = VolumeInformers::subscribe(&factory, sub)?;
            (Some(Box::new(i)), Some(Box::new(subs)))
        } else {
            (None, None)
        };
        // Everything `options` feeds is extracted before the first await, so
        // the (large) options never live in the `run` future.
        let io = Io {
            client,
            ctx,
            component: options.scheduler_name.clone(),
            observer,
            pods: pod_inf.lister(),
            patch_attempts: options.status_patch_attempts.max(1),
            reconcile_timeout: options.assume_ttl,
            volume_opts: options.volume_binding,
            live,
        };
        let limits = (
            options.max_in_flight_binds.max(1),
            options.max_in_flight_reports,
        );
        drop(options);
        let handle = factory.start()?;
        let synced = tokio::select! {
            () = shutdown.cancelled() => None,
            r = handle.wait_for_cache_sync() => Some(r),
        };
        match synced {
            None => {
                handle.shutdown_and_join().await;
                return Ok(RunStats::default());
            }
            Some(Err(e)) => {
                handle.shutdown_and_join().await;
                return Err(e);
            }
            Some(Ok(())) => {}
        }
        // Seed the full listed state before the first cycle: every bound pod
        // is accounted before any pending pod is considered.
        if let Some(v) = &volume_inf {
            v.seed(&mut core);
        }
        seed_core(&mut core, &ns_inf, &node_inf, spread_inf.as_ref(), &io.pods);

        let mut subs = LiveSubs {
            nodes,
            namespaces,
            pods,
            spread,
            volume,
        };
        // Boxed: keeps the `run` future (and every caller's) small.
        let stats = Box::pin(event_loop(
            &mut core,
            &io,
            &clock,
            &mut subs,
            &mut shutdown,
            limits,
        ))
        .await;
        handle.shutdown_and_join().await;
        Ok(stats)
    }
}

/// Live informer subscriptions multiplexed by [`event_loop`].
struct LiveSubs {
    nodes: EventSubscription<NodeObject>,
    namespaces: EventSubscription<NamespaceObject>,
    pods: EventSubscription<PodObject>,
    spread: Option<SpreadSubs>,
    volume: Option<Box<VolumeSubs>>,
}

/// The run loop proper: multiplexes informer events, bounded bind / report
/// task completions, the timer and scheduling cycles until `shutdown`, then
/// cancels and joins every in-flight task. `limits` is
/// `(max_in_flight_binds, max_in_flight_reports)`.
async fn event_loop<C: RkClient + Clone + Send + Sync + 'static>(
    core: &mut SchedulerCore<TokioClock>,
    io: &Io<C>,
    clock: &TokioClock,
    subs: &mut LiveSubs,
    shutdown: &mut ShutdownSignal,
    limits: (usize, usize),
) -> RunStats {
    let mut stats = RunStats::default();
    let (max_binds, max_reports) = limits;
    let mut binds: JoinSet<BindDone> = JoinSet::new();
    let mut reports = Reports::new(max_reports);
    // Seeding may already have shadow-evaluated listed pending pods.
    publish_shadow(core, io, &mut stats);
    loop {
        let wake = next_wake(core);
        let wake_at = clock.instant_at(wake.unwrap_or_default());
        let can_schedule =
            binds.len() < max_binds && reports.has_capacity() && core.queue_mut().has_active();
        tokio::select! {
            () = shutdown.cancelled() => break,
            Some(e) = subs.nodes.recv() => {
                stats.informer_events += 1;
                core.on_node_event(&e);
            }
            Some(e) = subs.namespaces.recv() => {
                stats.informer_events += 1;
                core.on_namespace_event(&e);
            }
            Some(e) = subs.pods.recv() => {
                on_pod_informer_event(core, io, &mut reports, &mut stats, &e);
            }
            Some(e) = recv_spread(&mut subs.spread) => {
                stats.informer_events += 1;
                core.on_spread_source_event(&e);
            }
            Some(e) = recv_volume(&mut subs.volume) => {
                stats.informer_events += 1;
                core.on_volume_event(&e);
            }
            Some(done) = binds.join_next(), if !binds.is_empty() => {
                if let Ok(done) = done {
                    let deadline = done.assume_deadline.map(|d| clock.reading_at(d));
                    on_bind_done(core, io, &mut reports, &mut stats, done, deadline);
                }
            }
            Some(done) = reports.tasks.join_next(), if !reports.tasks.is_empty() => {
                if let Ok(done) = done {
                    on_report_done(io, &mut stats, done);
                }
                reports.pump(io, &mut stats);
            }
            () = tokio::time::sleep_until(wake_at), if wake.is_some() => {
                stats.backoff_timer_fires += 1;
                core.queue_mut().flush_backoff_completed();
                stats.assume_expirations += core.expire_assumed() as u64;
            }
            () = std::future::ready(()), if can_schedule => {
                run_cycle(core, io, &mut binds, &mut reports, &mut stats);
            }
        }
        stats.wakeups += 1;
        publish_shadow(core, io, &mut stats);
    }
    // Clean shutdown: cancel and join every in-flight task before the
    // informers stop.
    binds.shutdown().await;
    reports.waiting.clear();
    reports.tasks.shutdown().await;
    stats
}

/// Forwards drained shadow decisions / comparisons to the observer, copies
/// the shadow counters into `stats` and publishes the live stats.
fn publish_shadow<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    stats: &mut RunStats,
) {
    if core.shadow.is_some() {
        for d in core.take_shadow_decisions() {
            io.notify(SchedulerEvent::ShadowEvaluated(d));
        }
        for c in core.take_shadow_comparisons() {
            io.notify(SchedulerEvent::ShadowCompared(c));
        }
        stats.shadow = core.shadow_stats();
    }
    if let Some(tx) = &io.live {
        tx.send_replace(*stats);
    }
}

/// Message of a PreBind cancelled by its ticket's retirement.
pub const PREBIND_CANCELLED: &str =
    "binding volumes: cancelled (the pod's scheduling ticket was retired)";

/// Resolves once the bind ticket owning `rx`'s sender is retired (never
/// without a receiver).
async fn ticket_retired(rx: Option<watch::Receiver<()>>) {
    let Some(mut rx) = rx else {
        return std::future::pending().await;
    };
    while rx.changed().await.is_ok() {}
}

/// `true` once the bind ticket owning `rx`'s sender was retired (a
/// synchronous check; `None`: no cancellation channel).
fn ticket_is_retired(rx: Option<&watch::Receiver<()>>) -> bool {
    rx.is_some_and(|r| r.has_changed().is_err())
}

/// The bind task's API work for `req`: `VolumeBinding` PreBind (when `req`
/// carries a plan and `volume_opts` enables the plugin), then
/// `POST pods/<name>/binding`.
///
/// A retired ticket ([`BindRequest::retired`] closed) never issues a PV /
/// PVC write, a completion read or a binding: retirement is checked
/// synchronously before PreBind starts and again before `pods/binding`,
/// and while PreBind runs a ready retirement always wins (`biased`
/// select), however the task is first polled.
///
/// # Errors
///
/// `Err(message)`: PreBind failed or the ticket was retired
/// ([`PREBIND_CANCELLED`]); no binding was issued. `Ok(result)` carries
/// the `pods/binding` outcome.
pub async fn prebind_and_bind<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &BindRequest,
    volume_opts: Option<VolumeBindingOptions>,
) -> Result<Result<Status, ClientError>, String> {
    if ticket_is_retired(req.retired.as_ref()) {
        return Err(PREBIND_CANCELLED.to_owned());
    }
    if let (Some(plan), Some(opts)) = (req.volumes.as_deref(), volume_opts) {
        let work = Box::pin(bind_pod_volumes(client, ctx, plan, opts));
        tokio::select! {
            biased;
            () = ticket_retired(req.retired.clone()) => {
                return Err(PREBIND_CANCELLED.to_owned());
            }
            r = work => r?,
        }
    }
    if ticket_is_retired(req.retired.as_ref()) {
        return Err(PREBIND_CANCELLED.to_owned());
    }
    let pod = &req.pod.0;
    let binding = binding_for(pod, &req.node);
    Ok(client
        .bind_pod(
            ctx,
            &pod.metadata.namespace,
            &pod.metadata.name,
            &binding,
            &CreateOptions::default(),
        )
        .await)
}

/// Earliest of the next `backoffQ` expiry and ambiguous-bind deadline
/// (`None`: no timer needs to be armed).
fn next_wake<K: Clock>(core: &mut SchedulerCore<K>) -> Option<Duration> {
    let next_backoff = core.queue_mut().next_backoff_expiry();
    match (next_backoff, core.next_assume_deadline()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Applies a Pod informer event, then reports binds the watch confirmed
/// before their `pods/binding` completion.
fn on_pod_informer_event<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    reports: &mut Reports,
    stats: &mut RunStats,
    event: &InformerEvent<PodObject>,
) {
    stats.informer_events += 1;
    core.on_pod_event(event);
    for c in core.take_watch_confirmed() {
        on_watch_confirmed(io, reports, stats, c);
    }
}

/// Seeds `core` from lister snapshots: namespaces, nodes, selector sources,
/// then pods.
fn seed_core<K: Clock>(
    core: &mut SchedulerCore<K>,
    ns_inf: &SharedIndexInformer<NamespaceObject>,
    node_inf: &SharedIndexInformer<NodeObject>,
    spread_inf: Option<&SpreadInformers>,
    pods: &Lister<PodObject>,
) {
    let ns_snap = ns_inf.lister().snapshot();
    core.seed_namespaces(&ns_snap.list_all(), ns_snap.last_resource_version());
    let node_snap = node_inf.lister().snapshot();
    core.seed_nodes(&node_snap.list_all(), node_snap.last_resource_version());
    if let Some(i) = spread_inf {
        seed_spread(core, i);
    }
    let pod_snap = pods.snapshot();
    core.seed_pods(&pod_snap.list_all(), pod_snap.last_resource_version());
}

/// One scheduling cycle plus its follow-up task.
fn run_cycle<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    binds: &mut JoinSet<BindDone>,
    reports: &mut Reports,
    stats: &mut RunStats,
) {
    stats.cycles += 1;
    match core.schedule_one() {
        Some(CycleOutcome::Bind(req)) => {
            binds.spawn(io.bind(req));
        }
        Some(CycleOutcome::Unschedulable(rep)) => {
            stats.unschedulable += 1;
            let job = ReportJob::Failure {
                key: rep.key,
                pod: rep.pod,
                kind: ReportKind::Unschedulable,
                message: rep.message,
            };
            reports.submit(io, stats, job);
        }
        Some(CycleOutcome::Error(rep)) => {
            stats.scheduling_errors += 1;
            io.notify(SchedulerEvent::SchedulingError {
                pod: rep.key.to_string(),
                message: rep.message.clone(),
            });
            let job = ReportJob::Failure {
                key: rep.key,
                pod: rep.pod,
                kind: ReportKind::SchedulerError,
                message: rep.message,
            };
            reports.submit(io, stats, job);
        }
        Some(CycleOutcome::Skipped(_)) | None => {}
    }
}

/// The Pod watch confirmed a bind before its `pods/binding` completion:
/// count it once and emit the `Bound` notification + `Scheduled` Event.
fn on_watch_confirmed<C: RkClient + Clone + Send + Sync + 'static>(
    io: &Io<C>,
    reports: &mut Reports,
    stats: &mut RunStats,
    c: WatchConfirmedBind,
) {
    stats.bound += 1;
    io.notify(SchedulerEvent::Bound {
        pod: c.key.to_string(),
        node: c.node.clone(),
    });
    let job = ReportJob::Scheduled {
        key: c.key,
        pod: c.pod,
        node: c.node,
    };
    reports.submit(io, stats, job);
}

fn on_bind_done<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    reports: &mut Reports,
    stats: &mut RunStats,
    done: BindDone,
    assume_deadline: Option<Duration>,
) {
    let BindDone { req, result, .. } = done;
    let (outcome, message) = match result {
        BindResult::Bound => (BindOutcome::Bound, None),
        BindResult::Failed(m) => (BindOutcome::Failed, Some(m)),
        BindResult::Unknown(m) => (BindOutcome::Unknown, Some(m)),
    };
    match core.on_bind_completion(&req.key, &req.uid, req.attempt, outcome, assume_deadline) {
        BindCompletion::Applied => {}
        // Counted (and notified) when the watch confirmed it.
        BindCompletion::AlreadyConfirmed => return,
        BindCompletion::Stale => {
            stats.stale_bind_results += 1;
            return;
        }
    }
    let pod = req.key.to_string();
    match (outcome, message) {
        (BindOutcome::Bound, _) => {
            stats.bound += 1;
            io.notify(SchedulerEvent::Bound {
                pod,
                node: req.node.clone(),
            });
            // The Event is best effort and never delays BindDone handling.
            let job = ReportJob::Scheduled {
                key: req.key,
                pod: req.pod,
                node: req.node,
            };
            reports.submit(io, stats, job);
        }
        (BindOutcome::Failed, message) => {
            stats.bind_failures += 1;
            let message = message.unwrap_or_default();
            io.notify(SchedulerEvent::BindFailed {
                pod,
                message: message.clone(),
            });
            let job = ReportJob::Failure {
                key: req.key,
                pod: req.pod,
                kind: ReportKind::SchedulerError,
                message: format!("binding rejected: {message}"),
            };
            reports.submit(io, stats, job);
        }
        (BindOutcome::Unknown, message) => {
            stats.bind_unknown += 1;
            io.notify(SchedulerEvent::BindUnknown {
                pod,
                message: message.unwrap_or_default(),
            });
        }
    }
}

fn on_report_done<C: RkClient + Clone + Send + Sync + 'static>(
    io: &Io<C>,
    stats: &mut RunStats,
    done: ReportDone,
) {
    if !done.event_ok {
        stats.event_failures += 1;
    }
    let pod = done.key.to_string();
    let event = match done.patch {
        PatchResult::Obsolete => {
            stats.obsolete_reports += 1;
            Some(SchedulerEvent::ReportObsolete { pod })
        }
        PatchResult::Failed(message) => {
            stats.status_patch_failures += 1;
            Some(SchedulerEvent::ReportFailed { pod, message })
        }
        PatchResult::Patched | PatchResult::NotNeeded => {
            if matches!(done.patch, PatchResult::Patched) {
                stats.status_patches += 1;
            }
            (done.kind == ReportKind::Unschedulable).then_some(SchedulerEvent::Unschedulable {
                pod,
                message: done.message,
            })
        }
    };
    if let Some(e) = event {
        io.notify(e);
    }
}

/// Unique Event-name suffix (wall-clock nanos, bumped per call).
fn event_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    nanos.wrapping_add(SEQ.fetch_add(1, Ordering::Relaxed))
}

/// Delay before status-patch retry `attempt` (1-based).
fn patch_retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(100u64.saturating_mul(1 << attempt.min(6)))
}

/// API writes run as bounded `JoinSet` tasks.
struct Io<C> {
    client: C,
    ctx: RequestContext,
    component: String,
    observer: Option<mpsc::Sender<SchedulerEvent>>,
    pods: Lister<PodObject>,
    patch_attempts: u32,
    /// Bound on the ambiguous-bind reconciliation `GET`.
    reconcile_timeout: Duration,
    /// `VolumeBinding` PreBind options (`None`: plugin disabled).
    volume_opts: Option<VolumeBindingOptions>,
    /// Live [`RunStats`] publisher.
    live: Option<watch::Sender<RunStats>>,
}

impl<C: RkClient + Clone + Send + Sync + 'static> Io<C> {
    fn notify(&self, event: SchedulerEvent) {
        if let Some(tx) = &self.observer {
            // Best effort: a slow observer must never stall scheduling.
            drop(tx.try_send(event));
        }
    }

    /// `POST pods/<name>/binding`; ambiguous errors
    /// ([`bind_error_is_ambiguous`]: transport, timeout, response decode,
    /// `5xx`, ...) are reconciled with a `GET` of the pod bounded by
    /// `reconcile_timeout` (a stalled `GET` yields `Unknown` so the
    /// assumption TTL always fires). Returns as soon as the outcome is known
    /// (Events are separate report tasks).
    fn bind(&self, req: BindRequest) -> impl Future<Output = BindDone> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let reconcile_timeout = self.reconcile_timeout;
        let volume_opts = self.volume_opts;
        async move {
            // `VolumeBinding` PreBind: persist the reserved bindings and wait
            // for the PV controller / provisioner before `pods/binding`.
            // The whole PreBind is bounded by `bind_timeout`; a retired
            // ticket never runs it nor binds.
            let res = match Box::pin(prebind_and_bind(&client, &ctx, &req, volume_opts)).await {
                Ok(res) => res,
                Err(m) => {
                    return BindDone {
                        req,
                        result: BindResult::Failed(format!(
                            "running PreBind plugin \"VolumeBinding\": {m}"
                        )),
                        assume_deadline: None,
                    };
                }
            };
            let pod = &req.pod.0;
            let mut assume_deadline = None;
            let result = match res {
                Ok(status) if status.status != "Failure" => BindResult::Bound,
                Ok(status) => BindResult::Failed(status.message),
                Err(e) if bind_error_is_ambiguous(&e) => {
                    // The assumption may outlive the bind by at most
                    // `assume_ttl` measured from here, however late the
                    // resulting `BindDone` is processed.
                    // Checked: an unrepresentable deadline (rejected by
                    // `SchedulerOptions::validate`) can never panic the
                    // bind task; it clamps to `MAX_ASSUME_TTL`.
                    let now = tokio::time::Instant::now();
                    let deadline = now
                        .checked_add(reconcile_timeout)
                        .or_else(|| now.checked_add(MAX_ASSUME_TTL))
                        .unwrap_or(now);
                    assume_deadline = Some(deadline);
                    let get_opts = GetOptions::default();
                    let get = client.get_typed::<PodObject>(
                        &ctx,
                        NamespaceScope::namespaced(&pod.metadata.namespace),
                        &pod.metadata.name,
                        &get_opts,
                    );
                    let observed = tokio::time::timeout_at(deadline, get).await;
                    let verdict = match &observed {
                        Ok(Ok(p)) => bind_verdict(Some(&p.0), &req.uid, &req.node),
                        Ok(Err(g)) if g.is_not_found() => bind_verdict(None, &req.uid, &req.node),
                        // GET failed or stalled past the TTL.
                        Ok(Err(_)) | Err(_) => BindVerdict::Unknown,
                    };
                    match verdict {
                        BindVerdict::Bound => BindResult::Bound,
                        BindVerdict::NotBound => BindResult::Failed(e.message().to_owned()),
                        BindVerdict::Unknown => BindResult::Unknown(e.message().to_owned()),
                    }
                }
                Err(e) => BindResult::Failed(e.message().to_owned()),
            };
            BindDone {
                req,
                result,
                assume_deadline,
            }
        }
    }

    /// Best-effort `Scheduled` Event.
    fn scheduled_event(
        &self,
        key: Arc<str>,
        pod: Arc<PodObject>,
        node: String,
    ) -> impl Future<Output = ReportDone> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let component = self.component.clone();
        async move {
            let event = pod_event(
                &pod.0,
                &component,
                EventType::Normal,
                REASON_SCHEDULED,
                "Binding",
                &format!("Successfully assigned {key} to {node}"),
                event_suffix(),
            );
            let event_ok = client
                .create_typed(&ctx, &event, &CreateOptions::default())
                .await
                .is_ok();
            ReportDone {
                key,
                kind: ReportKind::Scheduled,
                message: String::new(),
                event_ok,
                patch: PatchResult::NotNeeded,
            }
        }
    }

    /// `FailedScheduling` Event, then (when the pod is unchanged since the
    /// cycle and the condition differs) a `PodScheduled=False` status patch
    /// with UID + resourceVersion preconditions, retried on transient errors.
    fn failure_report(
        &self,
        key: Arc<str>,
        pod: Arc<PodObject>,
        kind: ReportKind,
        message: String,
    ) -> impl Future<Output = ReportDone> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let component = self.component.clone();
        let lister = self.pods.clone();
        let attempts = self.patch_attempts;
        async move {
            let p = &pod.0;
            let reason = if kind == ReportKind::Unschedulable {
                REASON_UNSCHEDULABLE
            } else {
                REASON_SCHEDULER_ERROR
            };
            let event = pod_event(
                p,
                &component,
                EventType::Warning,
                REASON_FAILED_SCHEDULING,
                "Scheduling",
                &message,
                event_suffix(),
            );
            let event_ok = client
                .create_typed(&ctx, &event, &CreateOptions::default())
                .await
                .is_ok();
            let current = lister.get(&p.metadata.namespace, &p.metadata.name);
            let patch = if !report_is_current(current.as_deref().map(|c| &c.0), p) {
                PatchResult::Obsolete
            } else if has_pod_scheduled_false(p, reason, &message) {
                PatchResult::NotNeeded
            } else {
                let target = ObjectRef::namespaced(
                    PodObject::gvr(),
                    &p.metadata.namespace,
                    &p.metadata.name,
                );
                let body = pod_scheduled_false_patch(
                    &p.metadata.uid,
                    &p.metadata.resource_version,
                    reason,
                    &message,
                    SystemTime::now(),
                );
                let mut attempt = 0;
                loop {
                    attempt += 1;
                    let res = client
                        .patch_subresource(
                            &ctx,
                            &target,
                            &Subresource::Status,
                            PatchBody::strategic_merge_patch(body.clone()),
                            &PatchOptions::default(),
                        )
                        .await;
                    match res {
                        Ok(_) => break PatchResult::Patched,
                        // Precondition failed / pod gone: the report is stale.
                        Err(e) if e.is_conflict() || e.is_not_found() => {
                            break PatchResult::Obsolete;
                        }
                        Err(e) if e.is_retryable() && attempt < attempts => {
                            tokio::time::sleep(patch_retry_delay(attempt)).await;
                        }
                        Err(e) => break PatchResult::Failed(e.message().to_owned()),
                    }
                }
            };
            ReportDone {
                key,
                kind,
                message,
                event_ok,
                patch,
            }
        }
    }
}
