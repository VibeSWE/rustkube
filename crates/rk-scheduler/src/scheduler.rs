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

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use rk_api_coordination::heartbeat::{RenewProgress, is_valid_heartbeat};
use rk_api_core::core_v1::Pod;
use rk_api_meta::{MicroTime, Preconditions, Status};
use rk_client_api::{
    ClientError, CreateOptions, DeleteOptions, GetOptions, NamespaceScope, ObjectRef, PatchBody,
    PatchOptions, RequestContext, ResourceObject, RkClient, Subresource, USER_AGENT_KUBE_SCHEDULER,
};
use rk_informer::{
    DEFAULT_FEED_WARN_AFTER, EventSubscription, FactoryHandle, FeedHealthHook, InformerConfig,
    InformerError, InformerEvent, Lister, OverflowPolicy, SharedIndexInformer,
    SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};
use rk_scheduler_core::{
    ClusterSnapshot, DraPodAllocationPlan, DraPodPreFilter, ExtVerdict, FailReason,
    GenericScheduler, NodeExtension, NodeHold, NodeId, NodeInput, Plugin, PluginSet, PodInfo,
    PodInput, PreemptionOutcome, PreemptionPolicy, ScheduleOutcome, ScheduleResult,
    ScheduleScratch, SchedulerConfig, VictimPod, select_preemption_candidate_with,
};
use rk_volume_binding::{AssumeOwner, BindPlan, NodeView, PodVolumes};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::defaults::{DefaultSpreadSources, SpreadSourceEvent, SpreadSourceKind};
use crate::dra::{
    DraControllerState, DraCycleResources, DraEvent, DraFilter, DraKind, DraOptions,
    DraPreBindPlan, DraRecoveryJob, DraRecoveryOutcome, ObservedPodFence, bind_pod_dra,
    end_expected_node, fence_observed_pod_unbound, nominate_expected_node, recover_claim,
    rollback_dra_claims,
};
use crate::objects::{
    CsiDriverObject, CsiNodeObject, CsiStorageCapacityObject, DeviceClassObject,
    DeviceTaintRuleObject, LeaseObject, NamespaceObject, NodeObject, PdbObject, PodObject,
    PriorityClassObject, PvObject, PvcObject, ReplicaSetObject, ReplicationControllerObject,
    ResourceClaimObject, ResourceSliceObject, ServiceObject, StatefulSetObject, StorageClassObject,
    VolumeAttachmentObject,
};
use crate::queue::{BackoffPolicy, Clock, ClusterEvent, SchedulingQueue, TokioClock};
use crate::report::{
    BindVerdict, EventType, REASON_FAILED_SCHEDULING, REASON_PREEMPTED, REASON_SCHEDULED,
    REASON_SCHEDULER_ERROR, REASON_UNSCHEDULABLE, bind_error_is_ambiguous, bind_verdict,
    binding_for, clear_nominated_node_patch, disruption_target_patch, has_pod_scheduled_false,
    pod_event, pod_scheduled_false_patch, pod_status_patch_with_nomination, report_is_current,
};
use crate::rv::RvTracker;
use crate::shadow::{
    ShadowComparison, ShadowDecision, ShadowOptions, ShadowState, ShadowStats, ShadowVerdict,
};
use crate::translate::{
    DEFAULT_SCHEDULER_NAME, is_assigned, is_gated, is_terminal, namespace_labels, node_to_input,
    pdb_to_input, pod_to_input, responsible_for,
};
use crate::volume::{
    VolumeBindingOptions, VolumeEvent, VolumeFilter, VolumeKind, VolumeState, bind_pod_volumes,
};

/// `DefaultPreemption` PostFilter configuration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PreemptionOptions {
    /// Watch `policy/v1` `PodDisruptionBudget`s so victim selection minimizes
    /// PDB violations.
    pub watch_pdbs: bool,
    /// Watch `scheduling.k8s.io/v1` `PriorityClass`es to resolve priority and
    /// `preemptionPolicy` for pods whose spec fields were not populated by
    /// admission.
    pub watch_priority_classes: bool,
}

impl Default for PreemptionOptions {
    fn default() -> Self {
        Self {
            watch_pdbs: true,
            watch_priority_classes: true,
        }
    }
}

/// A Node held from scheduling until its gate opens
/// ([`SchedulerOptions::held_node`]).
///
/// `rustkube-server-single` closes it on its own Node while the embedded
/// kubelet's outcome is not yet definitive (pod CIDR claim, default CNI
/// setup, registration), and opens it only once that kubelet registered:
/// a Node whose kubelet is withheld is no candidate of this scheduler for
/// the whole boot (its Pods still count for every cluster-wide plugin),
/// whatever its stored `Ready` condition or taints say and whether or not
/// marking it through the API succeeded. The gate is local
/// to this scheduler: it never writes the API, and worker scheduling,
/// admin cordons and taints are unchanged.
#[derive(Debug)]
pub struct NodeGate {
    node: String,
    open: watch::Sender<bool>,
}

impl NodeGate {
    /// A closed gate on Node `node`.
    #[must_use]
    pub fn closed(node: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            node: node.into(),
            open: watch::Sender::new(false),
        })
    }

    /// The gated Node's name.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.node
    }

    /// Opens the gate (for good): the scheduler admits the Node as last
    /// seen.
    pub fn open(&self) {
        self.open.send_replace(true);
    }

    /// `true` once [`Self::open`] ran.
    #[must_use]
    pub fn is_open(&self) -> bool {
        *self.open.borrow()
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.open.subscribe()
    }
}

/// The namespace of the node Leases ([`SchedulerOptions::renewal_gate`]).
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

/// F-326 r11-r13 (D29-D37): the scheduler-local renewal gate
/// ([`SchedulerOptions::renewal_gate`]).
///
/// Each scheduler run (a standalone boot, every HA term) builds its own
/// gate from its OWN initial LISTs: every Node of its initial Node LIST
/// (keyed by `metadata.uid`) is held from its first cycle on, and the
/// `renewTime` of the same-name node Lease (`kube-node-lease`) in its own
/// Lease LIST is the Node's baseline, whatever the Lease's UID or owner.
/// The node Leases sync on their own (D38): the first cycle never waits for
/// them, so a Node no renewal gate holds (the local Node, once its
/// [`NodeGate`] opens) schedules at once, while every listed Node stays
/// held, unverified, until the Lease LIST lands. The Lease LIST's
/// `resourceVersion` seals a per-name revision filter: an event the LIST
/// already covers (a buffered initial `Added`, a superseded value) is
/// dropped before anything else, also for names absent from it (D33).
///
/// A held Node is released only when this scheduler observes heartbeat
/// PROGRESS of its Lease, by the one rule NodeLifecycle and the server's
/// fallback monitor also apply ([`RenewProgress`], D37): a valid
/// `renewTime` of a Lease owned by that Node's UID (or by no Node) strictly
/// beyond every value seen so far. Without a baseline (no Lease in the
/// LIST) or after a backward jump, a value is only a candidate, and the
/// next advancing sample releases. An epoch or cleared time, an older or
/// restored value, a re-created Lease with a seen time, any sample of a
/// Lease owned by another Node (even if replayed under eligible ownership) and a
/// resourceVersion-only edit never qualify (D34). Times are never compared
/// with the clock: an imported or future timestamp releases nothing. A Node
/// status heartbeat releases nothing, and nothing outside this scheduler
/// does.
///
/// A held Node stays in the scheduling snapshot (its labels and Pods count
/// for every cluster-wide plugin: inter-Pod affinity, topology spread) but
/// is no candidate: an unconditional Filter rejection no toleration
/// bypasses, unresolvable by preemption (D35). Its release wakes the Pods
/// that rejection parked, even when the Node object is unchanged. A Node
/// first seen after the LISTs (a new UID) is never held; a deleted UID
/// leaves the gate. The Node of [`SchedulerOptions::held_node`] is not held
/// here: its [`NodeGate`] opens only once the in-process kubelet
/// registered. Once released, a Node is scheduled as usual (taints,
/// cordon, Ready).
///
/// A Lease watch that fails [`LEASE_WATCH_FAILURES_BEFORE_RELIST`] times in
/// a row without progress falls back to the informer's own relist, with a
/// bounded backoff, until a watch makes progress (D38); the revision filter
/// and the baselines carry over, so a relisted newer value is an ordinary
/// sample. A prolonged Lease feed failure, and the recovery after it, are
/// reported once each ([`Self::on_lease_feed_health`]).
#[derive(Clone, Debug, Default)]
pub struct RenewalGateOptions {
    /// The identity this scheduler watches node Leases as (`None`: its own
    /// request context).
    pub lease_identity: Option<rk_client_api::Identity>,
    /// Receives the node Lease feed's health changes (`None`: unreported).
    pub on_lease_feed_health: Option<FeedHealthHook>,
}

/// Consecutive node Lease watch failures without progress after which the
/// renewal gate's informer relists ([`RenewalGateOptions`]).
pub const LEASE_WATCH_FAILURES_BEFORE_RELIST: u32 = 3;

/// One Node the renewal gate holds.
#[derive(Debug)]
struct RenewalHeld {
    name: String,
    /// Its latest ACCEPTED object, re-admitted on release.
    last: Option<Arc<NodeObject>>,
    /// D37: eligible heartbeat progress since the LIST.
    progress: RenewProgress,
    /// D40: exact foreign times seen during this hold. They survive Lease
    /// replacement and relists, and leave with the held Node UID. A foreign
    /// clock ahead of the worker must not raise its eligible baseline.
    foreign_times: BTreeSet<MicroTime>,
}

/// The renewal gate of one scheduler run ([`RenewalGateOptions`]).
#[derive(Debug, Default)]
struct RenewalGate {
    /// Held Nodes by `metadata.uid`.
    held: BTreeMap<String, RenewalHeld>,
    /// The held UID of each held Node name.
    uid_of: BTreeMap<String, String>,
    /// D33: node Lease revisions, sealed at the Lease LIST.
    revs: RvTracker,
    /// D38: the Lease LIST landed ([`SchedulerCore::seed_renewal_leases`]);
    /// until then every Lease event is dropped (the LIST covers it).
    seeded: bool,
}

/// `true` when `lease` is the node Lease of the Node with UID `node_uid`:
/// owned by that UID, or by no Node at all.
fn lease_of_node(lease: &LeaseObject, node_uid: &str) -> bool {
    let mut node_owners = lease
        .0
        .metadata
        .owner_references
        .iter()
        .filter(|o| o.kind == "Node")
        .peekable();
    node_owners.peek().is_none() || node_owners.any(|o| o.uid == node_uid)
}

impl RenewalGate {
    /// Stops holding UID `uid`; its last accepted object, if any.
    fn release(&mut self, uid: &str) -> Option<Arc<NodeObject>> {
        let held = self.held.remove(uid)?;
        if self.uid_of.get(&held.name).is_some_and(|u| u == uid) {
            self.uid_of.remove(&held.name);
        }
        held.last
    }

    /// The UID this (revision-admitted) Lease version shows heartbeat
    /// progress of ([`RenewProgress`]), if any.
    fn renewed(&mut self, lease: &LeaseObject, deleted: bool) -> Option<String> {
        let uid = self.uid_of.get(&lease.0.metadata.name)?;
        let held = self.held.get_mut(uid)?;
        let time = lease.0.spec.renew_time.filter(is_valid_heartbeat)?;
        if !lease_of_node(lease, uid) {
            // A tombstone can be the first sighting of a foreign time.
            held.foreign_times.insert(time);
            return None;
        }
        let eligible = !deleted && !held.foreign_times.contains(&time);
        held.progress
            .observe(Some(time), eligible)
            .then(|| uid.clone())
    }
}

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
    /// F-326 D16/D17/D36: a Node held from the first cycle on until its
    /// [`NodeGate`] opens: in the snapshot for every cluster-wide plugin
    /// but no candidate ([`NodeHold::LocalKubeletPending`]); it is then
    /// re-admitted as last seen, waking the Pods it rejected. `None` (the
    /// default) gates nothing.
    pub held_node: Option<Arc<NodeGate>>,
    /// F-326 r11: every Node existing at this scheduler's initial LIST is
    /// held out of scheduling until this scheduler observes a renewal of
    /// its node Lease ([`RenewalGateOptions`]). `None` (the default) holds
    /// nothing and watches no Lease.
    pub renewal_gate: Option<RenewalGateOptions>,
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
    /// PDB-aware `DefaultPreemption` PostFilter plugin (`Some` enables
    /// victim selection, `status.nominatedNodeName` patching/clearing, victim
    /// deletion and `Preempted` Events; `None` disables preemption).
    pub preemption: Option<PreemptionOptions>,
    /// Dynamic Resource Allocation (`resource.k8s.io/v1` `DeviceClass`,
    /// `ResourceSlice`, `ResourceClaim`) structured parameters plugin
    /// (`Some` enables the three DRA informers and Filter / PostFilter /
    /// Reserve / Unreserve / PreBind; `None` disables DRA).
    pub dra: Option<DraOptions>,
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
            held_node: None,
            renewal_gate: None,
            volume_binding: None,
            decline_volume_claims: false,
            shadow: None,
            preemption: None,
            dra: None,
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
    /// Reserved DRA `ResourceClaim` status updates (`status.allocation` +
    /// `status.reservedFor`) to persist in PreBind before `pods/binding`.
    pub dra: Option<Arc<DraPreBindPlan>>,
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
    /// `true` when the pod carried a stale `status.nominatedNodeName` that
    /// must be cleared (`nominatedNodeName: ""`).
    pub clear_nominated_node: bool,
}

/// A running preemption: `(preemptor uid, attempt id, cancellation token
/// (dropping it cancels), basis the victims were computed for)`.
type PreemptToken = (Arc<str>, u64, watch::Sender<()>, Arc<PreemptBasis>);

/// A preemption decision produced by `DefaultPreemption` PostFilter: nominate
/// `pod` onto `nominated_node` and gracefully delete `victims`.
#[derive(Clone, Debug)]
pub struct PreemptRequest {
    /// `namespace/name` of the preemptor pod.
    pub key: Arc<str>,
    /// UID of the preemptor pod.
    pub uid: Arc<str>,
    /// Unique monotonic preemption attempt id (distinguishes retries on the
    /// same `(uid, node)` so a late `Cancelled` completion from an older
    /// attempt never tears down a newer attempt's token or nomination).
    pub attempt_id: u64,
    /// Preemptor pod as last observed.
    pub pod: Arc<PodObject>,
    /// Chosen nominated node name.
    pub nominated_node: String,
    /// Lower-priority victim pods to delete on `nominated_node` (may be empty
    /// if waiting on already-terminating lower-priority pods suffices).
    pub victims: Vec<VictimPod>,
    /// Number of victims violating at least one matching PDB.
    pub num_pdb_violations: u32,
    /// Underlying `FitError` diagnosis message.
    pub message: String,
    /// Plugins that rejected at least one node in the Filter phase.
    pub plugins: PluginSet,
    /// Closed when this preemption is superseded or the preemptor was
    /// deleted / replaced / bound: the task then stops before its next
    /// victim write or nomination patch. `None`: never cancelled.
    pub cancel: Option<watch::Receiver<()>>,
    /// Lower-priority pods nominated on `nominated_node` whose nomination
    /// this preemption clears (upstream `prepareCandidate`).
    pub clear_nominees: Vec<NomineeRef>,
    /// The preemptor state the victims were selected for; revalidated
    /// against the live pod before every victim write.
    pub basis: Arc<PreemptBasis>,
}

/// What `DefaultPreemption` computed a victim set **for**: the preemptor's
/// nomination and its kernel input (effective resource requests — spec and
/// in-place-resize status —, priority, constraints).
///
/// Invariant: no victim is written to (status patch or `DELETE`) and no
/// nomination is published unless the live preemptor still
/// [holds](Self::still_holds) this basis. [`scheduling_equal`] alone is not
/// enough: it deliberately ignores `status`, where both
/// `nominatedNodeName` and the resize requests live.
///
/// A nomination onto the preemption's own target node is **not** part of
/// the basis while victims are still being written: the run publishes its
/// nomination only after its last victim write, so an earlier one comes
/// from another writer and changes the decision (upstream
/// `PodEligibleToPreemptOthers` depends on the nominated node). The target
/// is accepted only once the run [started publishing](Self::begin_publish).
#[derive(Clone, Debug)]
pub struct PreemptBasis {
    /// Nomination the victims were computed with: the in-memory one when it
    /// overlaid a lagging watch, else the observed
    /// `status.nominatedNodeName`.
    nomination: String,
    /// `status.nominatedNodeName` of the object the cycle saw.
    observed: String,
    /// Set when `nomination` overlaid `observed`: the resourceVersion at
    /// which the watch has caught up with the overlaid nomination (`None`:
    /// its patch is not acknowledged yet). From there on `observed` is no
    /// longer "the watch lagging" but a real change.
    overlay_ack_rv: Option<u64>,
    /// Node this preemption nominates (its own final patch).
    target: String,
    /// Set by the preemption task once every victim write is done, right
    /// before it publishes `target`: from then on (and only then) an
    /// observed nomination equal to `target` is this run's own patch.
    publishing: Arc<AtomicBool>,
    /// Kernel input of the preemptor, nomination blanked.
    input: PodInput,
}

impl PreemptBasis {
    fn new(pod: &Pod, nomination: String, overlay_ack_rv: Option<u64>, target: &str) -> Self {
        let mut input = pod_to_input(pod);
        input.nominated_node_name.clear();
        Self {
            nomination,
            observed: pod.status.nominated_node_name.clone(),
            overlay_ack_rv,
            target: target.to_owned(),
            publishing: Arc::new(AtomicBool::new(false)),
            input,
        }
    }

    /// Marks every victim write of this preemption as done: the run is
    /// about to publish its own nomination, which [`Self::still_holds`]
    /// accepts from here on. Never called before the last victim write.
    fn begin_publish(&self) {
        self.publishing.store(true, Ordering::SeqCst);
    }

    /// `true` while `pod` (a later observation of the preemptor) still has
    /// the nomination and the effective requests / constraints the victims
    /// were selected for.
    #[must_use]
    pub fn still_holds(&self, pod: &Pod) -> bool {
        let seen = pod.status.nominated_node_name.as_str();
        let lagging = || {
            let rv: u64 = pod.metadata.resource_version.parse().unwrap_or(0);
            seen == self.observed && self.overlay_ack_rv.is_none_or(|ack| rv < ack)
        };
        let own_patch = || seen == self.target && self.publishing.load(Ordering::SeqCst);
        if seen != self.nomination && !own_patch() && !lagging() {
            return false;
        }
        let mut input = pod_to_input(pod);
        input.nominated_node_name.clear();
        input == self.input
    }
}

/// A pod whose `status.nominatedNodeName` a preemption clears (patched with
/// UID + resourceVersion preconditions).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NomineeRef {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// UID precondition.
    pub uid: String,
    /// resourceVersion precondition.
    pub resource_version: String,
}

/// Outcome of an executed preemption ([`SchedulerCore::on_preemption_done`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreemptionResult {
    /// Every victim is gone or deleting and the nomination patch was
    /// acknowledged at `resourceVersion` `ack_rv` (`None`: unknown).
    Nominated {
        /// resourceVersion of the acknowledged nomination.
        ack_rv: Option<u64>,
    },
    /// A victim write or the nomination patch failed (nothing nominated).
    Failed(String),
    /// Cancelled: the preemptor is gone, bound, replaced or re-preempted.
    Cancelled,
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
    /// Unschedulable, but `DefaultPreemption` found a nominated node and
    /// victim set to evict.
    Preempt(PreemptRequest),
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
    /// A competing binder assigned the same pod UID to another node: drop this
    /// attempt's node assumption while preserving the running pod's DRA claims.
    BoundElsewhere,
    /// The binding definitely failed: forget the assumption and retry.
    Failed,
    /// Unknown (ambiguous error, pod unobservable): keep the assumption until
    /// [`SchedulerOptions::assume_ttl`] or informer confirmation.
    Unknown,
}

/// What a bind attempt reports to [`SchedulerCore::on_bind_completion`]:
/// the outcome **together with** the Pod `resourceVersion` the
/// `pods/binding` request was actually sent with ([`run_bind`] fills both).
///
/// The ticket starts with the scheduling-time Pod version, but the
/// expected-node nomination or PreBind revalidation can advance it before
/// `pods/binding`; recording the sent version atomically with the outcome
/// is what lets [`establish_bind`] fence (or find) a delayed ambiguous
/// binding at the version it can actually commit at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindReport {
    /// The outcome.
    pub outcome: BindOutcome,
    /// `metadata.resourceVersion` sent on `pods/binding` (`None`: no binding
    /// was sent, or the caller does not know it — the ticket keeps the
    /// version it has).
    pub bind_rv: Option<String>,
}

impl From<BindOutcome> for BindReport {
    fn from(outcome: BindOutcome) -> Self {
        Self {
            outcome,
            bind_rv: None,
        }
    }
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

/// An ambiguous bind ([`BindOutcome::Unknown`]) of a pod with persisted DRA
/// claim writes whose assumption TTL expired without confirmation: whether
/// the binding landed must now be **established** with a fresh read of the
/// pod ([`establish_bind`]) and reported to
/// [`SchedulerCore::on_bind_established`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindCheck {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// UID of the assumed incarnation.
    pub uid: Arc<str>,
    /// The ambiguous bind attempt.
    pub attempt: u64,
    /// Node the pod was assumed on.
    pub node: String,
    /// Pod `metadata.resourceVersion` sent on the ambiguous `pods/binding` POST.
    pub resource_version: String,
}

/// What a fresh read (and, when still pending at the bound version, conditional
/// RV fence) of the pod established about an ambiguous bind once its assumption
/// TTL expired.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BindEstablished {
    /// The same pod UID is assigned to this node: a binding landed. Carries
    /// the node and the names of the `ResourceClaim`s the bound Pod
    /// references, so adoption releases the attempt's writes on any claim
    /// the running Pod does not use (a losing attempt's allocation).
    BoundOn(String, Vec<String>),
    /// The pod is gone, was replaced, or its `resourceVersion` has moved past
    /// the version sent on `pods/binding`: the binding cannot commit.
    NotBound,
}

/// Establishes whether `check`'s ambiguous `pods/binding` landed, bounded by
/// `limit`. When the same pod UID is still observed pending at exactly
/// `check.resource_version`, conditionally advances the pod's `resourceVersion`
/// via `pods/status` (guarded by `metadata.uid` + `metadata.resourceVersion`)
/// BEFORE returning [`BindEstablished::NotBound`], so a late `pods/binding`
/// request can never commit after claims are released.
///
/// `None`: no definitive outcome yet (read/patch failed, stalled, or could not
/// fence) — claims stay reserved and the caller asks again.
pub async fn establish_bind<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    check: &BindCheck,
    limit: Duration,
) -> Option<BindEstablished> {
    Box::pin(establish_bind_inner(client, ctx, check, limit)).await
}

/// [`BindEstablished::BoundOn`] for the observed bound `pod`.
fn bound_on(pod: Pod) -> BindEstablished {
    let claims = crate::dra::pod_claim_names(&pod);
    BindEstablished::BoundOn(pod.spec.node_name, claims)
}

async fn establish_bind_inner<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    check: &BindCheck,
    limit: Duration,
) -> Option<BindEstablished> {
    let (ns, name) = check.key.split_once('/')?;
    let deadline = tokio::time::Instant::now()
        .checked_add(limit)
        .unwrap_or_else(tokio::time::Instant::now);
    let opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(ctx, NamespaceScope::namespaced(ns), name, &opts);
    let pod = match tokio::time::timeout_at(deadline, get).await {
        Ok(Ok(p)) => p.0,
        Ok(Err(e)) if e.is_not_found() => return Some(BindEstablished::NotBound),
        Ok(Err(_)) | Err(_) => return None,
    };
    if pod.metadata.uid != *check.uid {
        return Some(BindEstablished::NotBound);
    }
    if !pod.spec.node_name.is_empty() {
        return Some(bound_on(pod));
    }
    if pod.metadata.deletion_timestamp.is_some() {
        return Some(BindEstablished::NotBound);
    }
    if check.resource_version.is_empty() {
        return None;
    }
    if pod.metadata.resource_version != check.resource_version {
        return Some(BindEstablished::NotBound);
    }
    let base_msg = format!("binding to {} timed out", check.node);
    let msg = if has_pod_scheduled_false(&pod, REASON_SCHEDULER_ERROR, &base_msg) {
        let alt = format!(
            "binding to {} timed out (attempt {})",
            check.node, check.attempt
        );
        if has_pod_scheduled_false(&pod, REASON_SCHEDULER_ERROR, &alt) {
            format!("{alt} [fenced]")
        } else {
            alt
        }
    } else {
        base_msg
    };
    let body = pod_scheduled_false_patch(
        &check.uid,
        &check.resource_version,
        REASON_SCHEDULER_ERROR,
        &msg,
        SystemTime::now(),
    );
    let target = ObjectRef::namespaced(PodObject::gvr(), ns, name);
    let patch_opts = PatchOptions::default();
    let patch = client.patch_subresource(
        ctx,
        &target,
        &Subresource::Status,
        PatchBody::strategic_merge_patch(body),
        &patch_opts,
    );
    match tokio::time::timeout_at(deadline, patch).await {
        Ok(Ok(raw)) => {
            let patched = PodObject::decode(&raw.body).ok()?.0;
            if patched.metadata.uid != *check.uid {
                Some(BindEstablished::NotBound)
            } else if !patched.spec.node_name.is_empty() {
                Some(bound_on(patched))
            } else if patched.metadata.resource_version != check.resource_version {
                Some(BindEstablished::NotBound)
            } else {
                None
            }
        }
        Ok(Err(e)) if e.is_not_found() => Some(BindEstablished::NotBound),
        Ok(Err(e)) if e.is_conflict() => {
            let reread =
                client.get_typed::<PodObject>(ctx, NamespaceScope::namespaced(ns), name, &opts);
            match tokio::time::timeout_at(deadline, reread).await {
                Ok(Ok(p)) => {
                    let p = p.0;
                    if p.metadata.uid != *check.uid {
                        Some(BindEstablished::NotBound)
                    } else if !p.spec.node_name.is_empty() {
                        Some(bound_on(p))
                    } else if p.metadata.deletion_timestamp.is_some()
                        || matches!(p.status.phase.as_str(), "Succeeded" | "Failed")
                        || p.metadata.resource_version != check.resource_version
                    {
                        Some(BindEstablished::NotBound)
                    } else {
                        None
                    }
                }
                Ok(Err(g)) if g.is_not_found() => Some(BindEstablished::NotBound),
                Ok(Err(_)) | Err(_) => None,
            }
        }
        Ok(Err(_)) | Err(_) => None,
    }
}

#[derive(Debug)]
struct BindTicket {
    uid: Arc<str>,
    attempt: u64,
    /// Node the pod was assumed on.
    node: String,
    /// Pod as observed when the bind started (for the `Scheduled` Event).
    pod: Arc<PodObject>,
    /// Pod `metadata.resourceVersion` sent on `pods/binding`.
    bind_rv: String,
    /// Assumption deadline (armed once the outcome is ambiguous).
    deadline: Option<Duration>,
    /// The `pods/binding` completion already arrived (`Unknown`).
    completed: bool,
    /// A [`BindCheck`] was already queued for this ambiguous ticket.
    check_queued: bool,
    /// The Pod watch confirmed the binding.
    confirmed: bool,
    /// Reserved volume bindings (reverted on Unreserve).
    volumes: Option<Arc<BindPlan>>,
    /// Dropped with the ticket: cancels the bind task's in-flight PreBind.
    _retire: Option<watch::Sender<()>>,
}

/// Statically dispatched combined [`NodeExtension`] running `VolumeBinding` /
/// `NodeVolumeLimits` (before `PodTopologySpread`) and `DynamicResources`
/// (after `PodTopologySpread` and `InterPodAffinity`, matching upstream
/// `pkg/scheduler/apis/config/v1/default_plugins.go:90`).
struct CombinedExtension<'a> {
    volume: Option<VolumeFilter<'a>>,
    dra: Option<DraFilter<'a>>,
}

impl NodeExtension for CombinedExtension<'_> {
    fn active(&self) -> bool {
        self.volume.is_some() || self.dra.is_some()
    }

    fn filter(&mut self, node: NodeId, name: &str) -> ExtVerdict {
        if let Some(v) = self.volume.as_mut() {
            let verdict = v.filter(node, name);
            if !verdict.is_pass() {
                return verdict;
            }
        }
        ExtVerdict::PASS
    }

    fn filter_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        if let Some(v) = self.volume.as_mut() {
            let verdict = v.filter_without_pods(node, name, removed_pod_uids);
            if !verdict.is_pass() {
                return verdict;
            }
        }
        ExtVerdict::PASS
    }

    fn filter_late(&mut self, node: NodeId, name: &str) -> ExtVerdict {
        if let Some(d) = self.dra.as_mut() {
            let verdict = d.filter_late(node, name);
            if !verdict.is_pass() {
                return verdict;
            }
        }
        ExtVerdict::PASS
    }

    fn filter_late_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        if let Some(d) = self.dra.as_mut() {
            let verdict = d.filter_late_without_pods(node, name, removed_pod_uids);
            if !verdict.is_pass() {
                return verdict;
            }
        }
        ExtVerdict::PASS
    }

    fn is_dra_extended_resource(&self, name: &str) -> bool {
        self.dra
            .as_ref()
            .is_some_and(|d| d.is_dra_extended_resource(name))
    }

    fn prepare_score(&mut self, feasible_node_indices: &[u32]) {
        if let Some(v) = self.volume.as_mut() {
            v.prepare_score(feasible_node_indices);
        }
        if let Some(d) = self.dra.as_mut() {
            d.prepare_score(feasible_node_indices);
        }
    }

    fn score(&mut self, node: NodeId, name: &str) -> i64 {
        let vol = self.volume.as_mut().map_or(0, |v| v.score(node, name));
        let dra = self.dra.as_mut().map_or(0, |d| d.score(node, name));
        vol.saturating_add(dra)
    }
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
    /// [`SchedulerOptions::held_node`]; the gated Node's latest ACCEPTED
    /// object (past the resourceVersion filter) while this core still
    /// holds it; and whether this core opened the gate
    /// ([`Self::on_gate_opened`]). F-326 D20: the core's own view, not the
    /// [`NodeGate`]'s, decides the hold, so opening and Node events are
    /// one serialized sequence: every event accepted before the opening
    /// step updates `held_last`, and the opening releases exactly that.
    held_node: Option<Arc<NodeGate>>,
    held_last: Option<Arc<NodeObject>>,
    gate_open: bool,
    /// F-326 r11: the renewal gate, once begun
    /// ([`Self::begin_renewal_gate`]).
    renewal: Option<RenewalGate>,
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
    /// `DefaultPreemption` options (`None` when disabled).
    preemption: Option<PreemptionOptions>,
    /// PDB informer RV tracker.
    pdb_rv: RvTracker,
    /// `PriorityClass` cache (for pods whose priority / preemptionPolicy were
    /// not stamped by admission).
    priority_classes: HashMap<String, Arc<PriorityClassObject>>,
    /// `PriorityClass` informer RV tracker.
    pc_rv: RvTracker,
    /// Dynamic Resource Allocation (`resource.k8s.io/v1`) state (`None` when
    /// disabled).
    dra: Option<DraControllerState>,
    /// Persistent DRA CEL evaluator + solver scratch lent to each cycle.
    dra_res: DraCycleResources,
    /// `attempt` -> `(pod uid, PreBind plan)` of DRA reservations whose bind
    /// is not **resolved**: released (and their persisted writes recorded)
    /// only once the bind task can no longer write **and** it is known
    /// whether the pod was bound ([`Self::finish_dra_attempt`]), whatever
    /// happened to the ticket. An ambiguous bind ([`BindOutcome::Unknown`])
    /// keeps its record — the only memory of what the attempt wrote to its
    /// claims — until the ambiguity ends (see [`Self::on_bind_completion`]).
    dra_attempts: std::collections::BTreeMap<u64, (Arc<str>, Arc<DraPreBindPlan>)>,
    /// Ambiguous DRA binds whose assumption TTL expired, waiting to be
    /// handed to the driver ([`Self::take_bind_checks`]).
    bind_checks: Vec<BindCheck>,
    /// In-memory nominations from preemptions, authoritative over Pod watch
    /// updates until the informer observes the acknowledged patch.
    active_nominations: HashMap<Arc<str>, ActiveNomination>,
    /// Cancellation tokens of running preemptions (dropping one cancels).
    preempt_tokens: HashMap<Arc<str>, PreemptToken>,
    /// Monotonic preemption attempt id generator.
    next_preempt_attempt: u64,
    /// Reused `namespace/name` key buffer of [`Self::on_pod_event`] (no
    /// per-event key allocation; capacity capped at
    /// [`KEY_BUF_MAX_CAPACITY`]).
    key_buf: String,
}

/// Largest key-buffer capacity [`SchedulerCore::on_pod_event`] retains
/// between events (house `ScratchBuf` rule; real keys are `< 400` B).
const KEY_BUF_MAX_CAPACITY: usize = 64 * 1024;

/// Writes the `namespace/name` key of `pod` (exactly
/// [`crate::translate::pod_key`]) into `buf`, reusing its capacity.
fn write_pod_key(buf: &mut String, pod: &Pod) {
    buf.clear();
    buf.push_str(&pod.metadata.namespace);
    buf.push('/');
    buf.push_str(&pod.metadata.name);
}

/// A nomination this scheduler made, pending informer confirmation.
#[derive(Clone, Debug)]
struct ActiveNomination {
    uid: Arc<str>,
    attempt_id: u64,
    node: String,
    /// resourceVersion of the acknowledged nomination patch (`None` while
    /// the preemption runs).
    ack_rv: Option<u64>,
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
            held_node: options.held_node.clone(),
            held_last: None,
            gate_open: false,
            renewal: None,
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
            preemption: options.preemption,
            pdb_rv: RvTracker::default(),
            priority_classes: HashMap::new(),
            pc_rv: RvTracker::default(),
            dra: options.dra.map(DraControllerState::new),
            dra_res: DraCycleResources::new(),
            dra_attempts: std::collections::BTreeMap::new(),
            bind_checks: Vec::new(),
            active_nominations: HashMap::new(),
            preempt_tokens: HashMap::new(),
            next_preempt_attempt: 0,
            key_buf: String::new(),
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

    /// Cancels `key`'s running preemption and forgets its in-memory
    /// nomination (when owned by `uid`, or any incarnation for `None`).
    fn forget_preemption(&mut self, key: &str, uid: Option<&str>) {
        if self
            .preempt_tokens
            .get(key)
            .is_some_and(|(u, _, _, _)| uid.is_none_or(|x| &**u == x))
        {
            self.preempt_tokens.remove(key);
        }
        if self
            .active_nominations
            .get(key)
            .is_some_and(|a| uid.is_none_or(|x| &*a.uid == x))
        {
            self.active_nominations.remove(key);
        }
    }

    /// In-memory nomination of `key` (node name) while a preemption's patch
    /// is not yet observed by the informer.
    pub fn active_nomination(&self, key: &str) -> Option<&str> {
        self.active_nominations.get(key).map(|a| a.node.as_str())
    }

    /// `true` while a preemption for `key` may still write.
    pub fn preemption_running(&self, key: &str) -> bool {
        self.preempt_tokens.contains_key(key)
    }

    /// Applies an executed preemption's outcome for preemptor `(key, uid)`
    /// nominated on `node`: an acknowledged nomination is kept in memory
    /// until the informer observes `ack_rv`; a failed or cancelled one is
    /// dropped (falling back to the last observed object) and the pod is
    /// requeued with backoff.
    pub fn on_preemption_done(
        &mut self,
        key: &str,
        uid: &str,
        attempt_id: u64,
        node: &str,
        result: &PreemptionResult,
    ) {
        let ours = self
            .preempt_tokens
            .get(key)
            .is_some_and(|(u, id, _, _)| &**u == uid && *id == attempt_id);
        let current = self
            .active_nominations
            .get(key)
            .is_some_and(|a| &*a.uid == uid && a.attempt_id == attempt_id && a.node == node);
        if ours {
            // Only remove this attempt's token, never a newer attempt's.
            self.preempt_tokens.remove(key);
        }
        if !current {
            return;
        }
        match result {
            PreemptionResult::Nominated { ack_rv } => {
                let observed = self
                    .pending
                    .get_key_value(key)
                    .filter(|(_, p)| p.0.metadata.uid == uid)
                    .map(|(k, p)| {
                        (
                            Arc::clone(k),
                            Arc::clone(p),
                            p.0.metadata.resource_version.parse::<u64>().unwrap_or(0),
                        )
                    });
                let caught_up =
                    matches!((&observed, ack_rv), (Some((_, _, rv)), Some(ack)) if *rv >= *ack);
                if caught_up || ack_rv.is_none() {
                    self.active_nominations.remove(key);
                    if let Some((k, obj, _)) = observed {
                        self.update_nomination(&k, &obj);
                    }
                } else if let Some(a) = self.active_nominations.get_mut(key) {
                    a.ack_rv = *ack_rv;
                }
            }
            PreemptionResult::Failed(_) | PreemptionResult::Cancelled => {
                self.active_nominations.remove(key);
                let latest = self
                    .pending
                    .get_key_value(key)
                    .filter(|(_, p)| p.0.metadata.uid == uid)
                    .map(|(k, p)| (Arc::clone(k), Arc::clone(p)));
                match latest {
                    Some((k, obj)) => {
                        self.update_nomination(&k, &obj);
                        if matches!(result, PreemptionResult::Failed(_)) {
                            self.queue.requeue_backoff(key);
                        }
                    }
                    None => self.drop_nomination(uid),
                }
            }
        }
    }

    /// Resolves DRA attempt `(uid, attempt)` — exactly once: its record is
    /// consumed — when its bind task finished and the fate of the binding is
    /// known. Its persisted claim writes keep counting until the claim
    /// informer observes them. `failed`: the pod was definitely not bound by
    /// it — whatever the attempt still owns on its claims (an unsettled
    /// write, its `reservedFor` entry, the allocation or finalizer it wrote)
    /// stays charged as a claim recovery ([`Self::take_dra_recoveries`]),
    /// which removes it with conditional writes. `!failed`: the pod is
    /// bound and keeps (adopts) what the attempt wrote.
    fn finish_dra_attempt(&mut self, uid: &str, attempt: u64, failed: bool) {
        let Some((owner, plan)) = self.dra_attempts.remove(&attempt) else {
            return;
        };
        if &*owner != uid {
            self.dra_attempts.insert(attempt, (owner, plan));
            return;
        }
        let changed = self
            .dra
            .as_mut()
            .is_some_and(|d| d.finish_attempt(uid, attempt, &plan, failed));
        if changed {
            self.queue.on_event(ClusterEvent::RESOURCE_CLAIM_CHANGE);
        }
    }

    /// Records on DRA attempt `(uid, attempt)` the claims its **bound** Pod
    /// references (observed by the Pod watch or a bind check), so its
    /// adoption ([`Self::finish_dra_attempt`]) releases what the attempt
    /// wrote to any other claim instead of leaking that allocation for the
    /// Pod's lifetime.
    fn record_dra_bound_claims(&self, uid: &str, attempt: u64, claims: Vec<String>) {
        if let Some((owner, plan)) = self.dra_attempts.get(&attempt) {
            if &**owner == uid {
                crate::dra::record_bound_claims(plan, claims);
            }
        }
    }

    /// Number of DRA attempts not resolved yet (bind running or ambiguous).
    pub fn dra_attempts_in_flight(&self) -> usize {
        self.dra_attempts.len()
    }

    /// What an orderly stop still has to settle: every unresolved DRA attempt
    /// (both running bind tasks and completed ambiguous tickets whose binding
    /// fate is not yet established) plus this scheduler's own unsettled claim
    /// writes ([`DraControllerState::unsettled_writes`]).
    pub fn dra_outstanding(&self) -> usize {
        self.dra_attempts.len()
            + self
                .dra
                .as_ref()
                .map_or(0, DraControllerState::unsettled_writes)
    }

    /// Updates the `resourceVersion` sent on `pods/binding` for live ticket
    /// `(key, uid, attempt)` (e.g. after PreBind revalidation or expected-node
    /// nomination advanced the pod RV).
    pub fn record_bind_rv(&mut self, key: &str, uid: &str, attempt: u64, rv: &str) {
        if rv.is_empty() {
            return;
        }
        if let Some(t) = self
            .tickets
            .get_mut(key)
            .filter(|t| &*t.uid == uid && t.attempt == attempt)
        {
            rv.clone_into(&mut t.bind_rv);
        }
    }

    /// Queues [`BindCheck`]s for every completed ambiguous DRA ticket that has
    /// not yet been checked (used during orderly shutdown to establish or fence
    /// unresolved binds before releasing claims).
    pub fn queue_ambiguous_bind_checks(&mut self) {
        for (key, t) in &mut self.tickets {
            if t.completed
                && !t.confirmed
                && !t.check_queued
                && self.dra_attempts.contains_key(&t.attempt)
            {
                t.deadline = None;
                t.check_queued = true;
                self.bind_checks.push(BindCheck {
                    key: Arc::clone(key),
                    uid: Arc::clone(&t.uid),
                    attempt: t.attempt,
                    node: t.node.clone(),
                    resource_version: t.bind_rv.clone(),
                });
            }
        }
    }

    /// Orderly stop, step one: retires every bind ticket's PreBind. A bind
    /// task that has not issued `pods/binding` yet issues no further write,
    /// settles and rolls back its claim writes and completes as failed.
    pub fn retire_binds(&mut self) {
        for t in self.tickets.values_mut() {
            t._retire = None;
        }
    }

    /// Drains the ambiguous DRA binds whose assumption TTL expired
    /// ([`Self::expire_assumed`]): the driver reads each pod
    /// ([`establish_bind`]) and reports to [`Self::on_bind_established`].
    pub fn take_bind_checks(&mut self) -> Vec<BindCheck> {
        std::mem::take(&mut self.bind_checks)
    }

    /// Ends the ambiguity of `check`'s bind with what a fresh read of the
    /// pod established:
    ///
    /// * bound on the assumed node: the bind landed late — the attempt is
    ///   adopted (nothing is removed from its claims) and reported once
    ///   through [`Self::take_watch_confirmed`];
    /// * bound elsewhere: this attempt's binding lost, but the pod runs and
    ///   keeps its claim reservations; the node assumption is dropped (the
    ///   Pod watch delivers the assignment);
    /// * not bound: failure is established — the assumption is forgotten,
    ///   the pod requeued, and everything the attempt wrote to its claims is
    ///   removed by claim recoveries ([`Self::take_dra_recoveries`]).
    ///
    /// Returns [`BindCompletion::Stale`] (changing nothing) when the ticket
    /// is no longer the ambiguous one `check` was issued for — whoever
    /// dropped or confirmed it resolved the attempt.
    pub fn on_bind_established(
        &mut self,
        check: &BindCheck,
        established: &BindEstablished,
    ) -> BindCompletion {
        let key: &str = &check.key;
        let live = self.tickets.get(key).is_some_and(|t| {
            t.uid == check.uid && t.attempt == check.attempt && t.completed && !t.confirmed
        });
        if !live {
            return BindCompletion::Stale;
        }
        let Some(t) = self.tickets.remove(key) else {
            return BindCompletion::Stale;
        };
        match established {
            BindEstablished::BoundOn(node, claims) => {
                // Adoption keeps only what the bound Pod references: a
                // competing binder's Pod may use other claims than this
                // attempt wrote, whose writes are released.
                self.record_dra_bound_claims(&check.uid, check.attempt, claims.clone());
                self.finish_dra_attempt(&check.uid, check.attempt, false);
                if *node == t.node {
                    self.queue.delete(key);
                    if !self.snapshot.is_assumed(key) {
                        self.pending.remove(key);
                    }
                    self.watch_confirmed.push(WatchConfirmedBind {
                        key: Arc::clone(&check.key),
                        pod: Arc::clone(&t.pod),
                        node: t.node.clone(),
                    });
                } else {
                    self.unreserve(Some(t));
                    self.rollback(key, &check.uid);
                }
            }
            BindEstablished::NotBound => {
                self.finish_dra_attempt(&check.uid, check.attempt, true);
                self.unreserve(Some(t));
                self.rollback(key, &check.uid);
            }
        }
        BindCompletion::Applied
    }

    /// Drains the queued `ResourceClaim` recoveries: claim writes a failed
    /// bind left unsettled or not rolled back (their reservations stay
    /// charged) and deallocations of claims whose device binding failed. The
    /// driver runs [`recover_claim`] for each and reports the result to
    /// [`Self::on_dra_recovered`]; a claim watch event may settle one first.
    pub fn take_dra_recoveries(&mut self) -> Vec<DraRecoveryJob> {
        self.take_dra_recoveries_up_to(usize::MAX)
    }

    /// [`Self::take_dra_recoveries`], at most `max` of them.
    pub fn take_dra_recoveries_up_to(&mut self, max: usize) -> Vec<DraRecoveryJob> {
        self.dra
            .as_mut()
            .map(|d| d.take_recoveries_up_to(max))
            .unwrap_or_default()
    }

    /// Applies the completion of recovery `id`, releasing exactly its own
    /// reservation and waking pods waiting on `Plugin::DynamicResources`.
    /// Returns `true` when the DRA state changed (`false` for a recovery the
    /// claim watch already settled).
    pub fn on_dra_recovered(&mut self, id: u64, outcome: &DraRecoveryOutcome) -> bool {
        let changed = self
            .dra
            .as_mut()
            .is_some_and(|d| d.complete_recovery(id, outcome));
        if changed {
            self.queue.on_event(ClusterEvent::RESOURCE_CLAIM_CHANGE);
        }
        changed
    }

    /// `VolumeBinding` state (`None` when the plugin is disabled).
    pub fn volume_state(&self) -> Option<&VolumeState> {
        self.volumes.as_ref()
    }

    /// DRA state (`None` when the plugin is disabled).
    pub fn dra_state(&self) -> Option<&DraControllerState> {
        self.dra.as_ref()
    }

    /// Applies a `PodDisruptionBudget` informer event; returns `false` when
    /// dropped as stale.
    pub fn on_pdb_event(&mut self, event: &InformerEvent<PdbObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let m = &obj.0.metadata;
                let key = format!("{}/{}", m.namespace, m.name);
                if !self.pdb_rv.admit_delete(&key, &m.uid, &m.resource_version) {
                    return false;
                }
                if self.snapshot.remove_pdb_key(&key) {
                    self.queue.on_event(ClusterEvent::PDB_CHANGE);
                }
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                let key = format!("{}/{}", m.namespace, m.name);
                if !self.pdb_rv.admit_upsert(&key, &m.uid, &m.resource_version) {
                    return false;
                }
                self.snapshot.upsert_pdb(&pdb_to_input(&obj.0));
                self.queue.on_event(ClusterEvent::PDB_CHANGE);
                true
            }
        }
    }

    /// Seeds `PodDisruptionBudget`s from a lister snapshot listed at `list_rv`.
    pub fn seed_pdbs(&mut self, objs: &[Arc<PdbObject>], list_rv: &str) {
        for o in objs {
            self.on_pdb_event(&InformerEvent::Added(Arc::clone(o)));
        }
        self.pdb_rv.seal(list_rv);
    }

    /// Applies a `PriorityClass` informer event; returns `false` when dropped
    /// as stale.
    pub fn on_priority_class_event(&mut self, event: &InformerEvent<PriorityClassObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let m = &obj.0.metadata;
                if !self
                    .pc_rv
                    .admit_delete(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                self.priority_classes.remove(&m.name);
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                if !self
                    .pc_rv
                    .admit_upsert(&m.name, &m.uid, &m.resource_version)
                {
                    return false;
                }
                self.priority_classes
                    .insert(m.name.clone(), Arc::clone(obj));
                true
            }
        }
    }

    /// Seeds `PriorityClass`es from a lister snapshot listed at `list_rv`.
    pub fn seed_priority_classes(&mut self, objs: &[Arc<PriorityClassObject>], list_rv: &str) {
        for o in objs {
            self.on_priority_class_event(&InformerEvent::Added(Arc::clone(o)));
        }
        self.pc_rv.seal(list_rv);
    }

    /// Applies a DRA informer event (`DeviceClass`, `ResourceSlice`,
    /// `ResourceClaim` — the scheduler runs no `ResourceClaimTemplate`
    /// informer); wakes pods waiting on `Plugin::DynamicResources`. Returns
    /// `false` when disabled or stale.
    pub fn on_dra_event(&mut self, event: &DraEvent) -> bool {
        let Some(dra) = self.dra.as_mut() else {
            return false;
        };
        let Some(ce) = dra.apply(event) else {
            return false;
        };
        if !ce.is_empty() {
            self.queue.on_event(ce);
        }
        true
    }

    /// Seeds one DRA kind from a lister snapshot listed at `list_rv`. Seeding
    /// `ResourceClaim`s also queues the start-up fences
    /// ([`DraControllerState::fence_startup_claims`], run like every claim
    /// recovery via [`Self::take_dra_recoveries`]).
    pub fn seed_dra(
        &mut self,
        kind: DraKind,
        events: impl IntoIterator<Item = DraEvent>,
        list_rv: &str,
    ) {
        for e in events {
            self.on_dra_event(&e);
        }
        if let Some(dra) = self.dra.as_mut() {
            dra.seal(kind, list_rv);
            if kind == DraKind::ResourceClaim {
                // Start-up fencing: no allocation is admitted before every
                // claim a previous scheduler instance may still be writing
                // is past the version that write was issued against.
                dra.fence_startup_claims();
            }
        }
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

    /// Unreserve: reverts a dropped (never confirmed) ticket's volume and DRA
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
        // DRA: a dropped ticket cancels a running PreBind, whose bind task
        // rolls back and completes; the reservation is released there
        // ([`Self::finish_dra_attempt`]) so nothing it wrote can leak. An
        // **ambiguous** ticket has no task any more: dropping it (pod
        // deleted, replaced, terminating, assumption given up) is what
        // establishes that its bind failed, so the attempt is resolved here
        // and its claim writes are handed to claim recoveries.
        if t.completed {
            self.finish_dra_attempt(&t.uid, t.attempt, true);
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
        let mut key = std::mem::take(&mut self.key_buf);
        let applied = self.apply_pod_event(&mut key, event);
        key.clear();
        if key.capacity() > KEY_BUF_MAX_CAPACITY {
            key = String::new();
        }
        self.key_buf = key;
        applied
    }

    /// [`Self::on_pod_event`] with the key built in the reused `key` buffer.
    fn apply_pod_event(&mut self, key: &mut String, event: &InformerEvent<PodObject>) -> bool {
        match event {
            InformerEvent::Deleted(obj) => {
                let pod = &obj.0;
                write_pod_key(key, pod);
                let key = key.as_str();
                if !self
                    .pod_rv
                    .admit_delete(key, &pod.metadata.uid, &pod.metadata.resource_version)
                {
                    return false;
                }
                // A delete of an incarnation the Pod watch shows assigned to
                // its ticket's node (terminal or not, possibly before
                // `BindDone`) proves the bind succeeded: confirm it before
                // the cleanup drops the ticket.
                if is_assigned(pod) {
                    self.confirm_or_drop_ticket(key, pod);
                }
                if let Some(sh) = self.shadow.as_mut() {
                    sh.forget_pod(key);
                }
                self.delete_pod(key, &pod.metadata.uid);
                true
            }
            InformerEvent::Added(obj)
            | InformerEvent::Resync(obj)
            | InformerEvent::Modified { new: obj, .. } => {
                let m = &obj.0.metadata;
                write_pod_key(key, &obj.0);
                let key = key.as_str();
                if !self.pod_rv.admit_upsert(key, &m.uid, &m.resource_version) {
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
    fn resolved_priority(&self, pod: &Pod) -> i32 {
        if let Some(p) = pod.spec.priority {
            return p;
        }
        if !pod.spec.priority_class_name.is_empty() {
            if let Some(pc) = self.priority_classes.get(&pod.spec.priority_class_name) {
                return pc.0.value;
            }
        }
        0
    }

    fn pod_input(&self, pod: &Pod) -> PodInput {
        let mut input = pod_to_input(pod);
        if pod.spec.priority.is_none() && !pod.spec.priority_class_name.is_empty() {
            if let Some(pc) = self.priority_classes.get(&pod.spec.priority_class_name) {
                input.priority = pc.0.value;
                if pod.spec.preemption_policy.is_none() {
                    input.preemption_policy =
                        PreemptionPolicy::parse(pc.0.preemption_policy.as_deref());
                }
            }
        }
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

    fn upsert_pod(&mut self, key: &str, obj: &Arc<PodObject>) {
        let pod = &obj.0;
        let uid = pod.metadata.uid.as_str();
        self.release_previous_incarnation(key, uid);
        if let Some(sh) = self.shadow.as_mut() {
            sh.observe_pod(&Arc::from(key), obj);
        }
        if is_terminal(pod) {
            // A terminal pod first observed already assigned to its ticket's
            // node is a successful bind: confirm it before the cleanup.
            if is_assigned(pod) {
                self.confirm_or_drop_ticket(key, pod);
            }
            self.delete_pod(key, uid);
            return;
        }
        if is_assigned(pod) {
            self.forget_preemption(key, None);
            self.confirm_or_drop_ticket(key, pod);
            if let Some(v) = self.volumes.as_mut() {
                v.binder_mut().set_pod_node(pod, &pod.spec.node_name);
            }
            self.drop_nomination(uid);
            self.pending.remove(key);
            self.compiled.remove(key);
            self.queue.delete(key);
            let existed = self.snapshot.pod_info(key).is_some();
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
                Err(e) => self.record_invalid(key, &e.to_string()),
            }
            return;
        }
        let terminating = pod.metadata.deletion_timestamp.is_some();
        if terminating
            || !self.owns_pods
            || !responsible_for(pod, &self.scheduler_name)
            || is_gated(pod)
        {
            self.drop_unassigned(key, uid);
            if !terminating && !is_gated(pod) {
                self.shadow_evaluate(key, obj);
            }
            return;
        }
        let same_assumed = self.snapshot.is_assumed(key)
            && self
                .snapshot
                .pod_info(key)
                .is_some_and(|info| &*info.uid == uid);
        if same_assumed {
            // Bind in flight for this incarnation: keep the freshest object
            // only (no requeue; a nomination change is applied on rollback).
            // If any scheduling-relevant input changed while PreBind may still
            // be running (`!t.completed`), retire the ticket immediately so
            // PreBind cannot adopt the newer RV and bind against stale Filter
            // results or superseded template claims.
            if let Some(t) = self.tickets.get_mut(key) {
                if !t.completed && !crate::dra::pod_scheduling_inputs_equal(&t.pod.0, &obj.0) {
                    t._retire = None;
                }
            }
            let key = self.shared_key(key);
            self.pending.insert(key, Arc::clone(obj));
            return;
        }
        let key = self.shared_key(key);
        let basis_changed = self
            .preempt_tokens
            .get(&key)
            .is_some_and(|(u, _, _, basis)| &**u == uid && !basis.still_holds(pod));
        if basis_changed {
            // The nomination or the effective requests the running
            // preemption selected its victims for changed (both live in
            // `status`, which `scheduling_equal` ignores): cancel it before
            // its next victim write, fall back to the observed nomination
            // and schedule the pod again.
            self.forget_preemption(&key, Some(uid));
        }
        self.update_nomination(&key, obj);
        let prev = self.pending.insert(Arc::clone(&key), Arc::clone(obj));
        let unchanged = !basis_changed && prev.is_some_and(|p| scheduling_equal(&p.0, pod));
        if !unchanged
            && self
                .preempt_tokens
                .get(&key)
                .is_some_and(|(u, _, _, _)| &**u == uid)
        {
            // A scheduling-relevant field changed (spec, labels,
            // resourceClaimStatuses, ...): cancel the running preemption
            // computed from the stale pod (dropping the token retires it).
            self.preempt_tokens.remove(&key);
        }
        if unchanged && self.queue.location(&key).is_some() {
            // Status-only update (e.g. the scheduler's own PodScheduled
            // patch): nothing a plugin reads changed — don't requeue.
            return;
        }
        let prio = self.resolved_priority(pod);
        self.queue.add_or_update_shared(&key, prio);
    }

    /// `key` as the `Arc<str>` the pending map already holds for it: only a
    /// pod that is not pending yet allocates a new one (an `insert` of an
    /// existing key keeps the map's own key anyway).
    fn shared_key(&self, key: &str) -> Arc<str> {
        self.pending
            .get_key_value(key)
            .map_or_else(|| Arc::from(key), |(k, _)| Arc::clone(k))
    }

    /// Read-only shadow evaluation of a pending pod of a shadowed profile
    /// (once per incarnation): compiles it, runs the kernel cycle against
    /// the current snapshot WITHOUT assuming, and records the verdict (a
    /// pick is re-checked by the independent oracle). Never queues, assumes,
    /// nominates or reports the pod.
    fn shadow_evaluate(&mut self, key: &str, obj: &Arc<PodObject>) {
        if !self.shadow.as_ref().is_some_and(|sh| sh.wants(key, &obj.0)) {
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
                Err((_, message)) => Err(ShadowVerdict::Unschedulable(message)),
                Ok(run) => match run.outcome {
                    ScheduleOutcome::Scheduled(res) => {
                        let node = self
                            .snapshot
                            .node_name(res.node)
                            .unwrap_or_default()
                            .to_owned();
                        Ok((node, res.evaluated_nodes, res.feasible_nodes))
                    }
                    ScheduleOutcome::Unschedulable => {
                        let diagnosis = self.scratch.diagnosis();
                        Err(ShadowVerdict::Unschedulable(
                            diagnosis.message(self.snapshot.interner()),
                        ))
                    }
                    ScheduleOutcome::Error(e) => Err(ShadowVerdict::Error(e.message().to_owned())),
                },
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
        let stale_preemption = self
            .preempt_tokens
            .get(key)
            .map(|(u, _, _, _)| &**u != uid)
            .or_else(|| self.active_nominations.get(key).map(|a| &*a.uid != uid))
            .unwrap_or(false);
        if stale_preemption {
            self.forget_preemption(key, None);
        }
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

    /// The Pod watch reports `key` (incarnation `pod.metadata.uid`)
    /// assigned to `pod.spec.nodeName`: a matching live ticket is a
    /// confirmed successful bind (reported once via
    /// [`Self::take_watch_confirmed`]); its `(uid, attempt)` is retained
    /// until its `pods/binding` completion arrives — even across a Pod
    /// delete — so that completion is deduplicated. Any other ticket for
    /// `key` is dropped.
    ///
    /// Whichever binder won, the claims the bound Pod references are first
    /// recorded on the same-UID ticket's DRA attempt: its adoption (now, or
    /// at the bind completion) releases the attempt's writes on every other
    /// claim.
    fn confirm_or_drop_ticket(&mut self, key: &str, pod: &Pod) {
        let (uid, node) = (pod.metadata.uid.as_str(), pod.spec.node_name.as_str());
        let Some((k, t)) = self.tickets.get_key_value(key) else {
            return;
        };
        if &*t.uid == uid {
            self.record_dra_bound_claims(uid, t.attempt, crate::dra::pod_claim_names(pod));
        }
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
            // The pod is bound: an ambiguous attempt (no bind completion
            // will follow) is adopted — also when the same pod was bound
            // elsewhere, a running pod keeps its claim reservations.
            if let Some(t) = t.as_ref().filter(|t| t.completed && &*t.uid == uid) {
                self.finish_dra_attempt(uid, t.attempt, false);
            }
            if matches {
                // Bound: volume assumptions are superseded by informer
                // updates; the DRA claims of a still running bind stay
                // assumed until its completion records what PreBind
                // persisted.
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
        if let Some(a) = self.active_nominations.get(key) {
            if &*a.uid != uid {
                self.forget_preemption(key, None);
            } else {
                let rv: u64 = pod.metadata.resource_version.parse().unwrap_or(0);
                let caught_up = a.ack_rv.is_some_and(|ack| rv >= ack);
                if !caught_up {
                    // A Pod watch update older than our acknowledged (or
                    // still running) nomination patch: keep the in-memory
                    // nomination instead of the stale observed one.
                    let node = a.node.clone();
                    let mut input = self.pod_input(pod);
                    input.nominated_node_name = node;
                    if let Ok(info) = self.snapshot.compile_pod(&input) {
                        self.snapshot.upsert_nominated(info);
                    }
                    return;
                }
                self.active_nominations.remove(key);
            }
        }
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
        self.forget_preemption(key, Some(uid));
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
        self.forget_preemption(key, Some(uid));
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
                if self
                    .held_last
                    .as_ref()
                    .is_some_and(|h| h.0.metadata.name == m.name)
                {
                    self.held_last = None;
                }
                if let Some(g) = self.renewal.as_mut() {
                    // A deleted UID leaves the renewal gate.
                    let _gone = g.release(&m.uid);
                }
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
                self.upsert_accepted(obj)
            }
        }
    }

    /// Admits an ACCEPTED Node version (past the resourceVersion filter)
    /// unless a gate holds it: not the allowed Node, the gated local Node,
    /// or a Node the renewal gate holds.
    fn upsert_accepted(&mut self, obj: &Arc<NodeObject>) -> bool {
        let m = &obj.0.metadata;
        if self
            .allowed_node
            .as_deref()
            .is_some_and(|allowed| allowed != m.name)
        {
            // Not the single allowed binding candidate: never admit it
            // (and evict it if it was somehow admitted before).
            self.evict_node(&m.name);
            return true;
        }
        if self.local_held(&m.name) {
            // D36: the latest accepted object is kept for the opening step
            // ([`Self::on_gate_opened`]) and admitted now as held.
            self.held_last = Some(Arc::clone(obj));
        }
        // D35/D36: a held Node is admitted too, as no candidate
        // ([`Self::admit_node`]).
        self.renewal_note(obj);
        self.admit_node(obj)
    }

    /// `true` while this core still holds Node `name` as its gated local
    /// Node ([`SchedulerOptions::held_node`], [`Self::on_gate_opened`]).
    fn local_held(&self, name: &str) -> bool {
        !self.gate_open && self.held_node.as_ref().is_some_and(|g| g.node() == name)
    }

    /// Removes Node `name` from the scheduling snapshot (a candidate no
    /// longer), waking the queue when it was there.
    fn evict_node(&mut self, name: &str) {
        let had = self.nodes.remove(name).is_some();
        if self.snapshot.remove_node(name) || had {
            self.queue.on_event(ClusterEvent::NODE_DELETE);
        }
    }

    /// Keeps this accepted version as the latest object of a held UID. A
    /// version of the same name under a new UID ends the old UID's hold (a
    /// re-created Node is never held).
    fn renewal_note(&mut self, obj: &Arc<NodeObject>) {
        let m = &obj.0.metadata;
        let Some(g) = self.renewal.as_mut() else {
            return;
        };
        if let Some(old) = g.uid_of.get(&m.name).filter(|u| **u != m.uid).cloned() {
            let _replaced = g.release(&old);
        }
        if let Some(h) = g.held.get_mut(&m.uid) {
            h.last = Some(Arc::clone(obj));
        }
    }

    /// F-326 r11/r12: begins this run's renewal gate in one step
    /// ([`Self::hold_listed_nodes`], then [`Self::seed_renewal_leases`]).
    pub fn begin_renewal_gate(
        &mut self,
        nodes: &[Arc<NodeObject>],
        leases: &[Arc<LeaseObject>],
        lease_list_rv: &str,
    ) {
        self.hold_listed_nodes(nodes);
        self.seed_renewal_leases(leases, lease_list_rv);
    }

    /// F-326 r11-r13: begins this run's renewal gate
    /// ([`RenewalGateOptions`]) from its initial Node LIST, before the first
    /// cycle: every listed Node (but the [`SchedulerOptions::held_node`]
    /// one) is held, unverified until [`Self::seed_renewal_leases`]. A Node
    /// already admitted is re-admitted as held.
    pub fn hold_listed_nodes(&mut self, nodes: &[Arc<NodeObject>]) {
        let exempt = self.held_node.as_ref().map(|g| g.node().to_owned());
        let mut gate = RenewalGate::default();
        let mut admitted = Vec::new();
        for n in nodes {
            let m = &n.0.metadata;
            if exempt.as_deref() == Some(m.name.as_str()) {
                continue;
            }
            if self.nodes.contains_key(&m.name) {
                admitted.push(Arc::clone(n));
            }
            gate.uid_of.insert(m.name.clone(), m.uid.clone());
            gate.held.insert(
                m.uid.clone(),
                RenewalHeld {
                    name: m.name.clone(),
                    last: Some(Arc::clone(n)),
                    progress: RenewProgress::default(),
                    foreign_times: BTreeSet::new(),
                },
            );
        }
        self.renewal = Some(gate);
        for n in admitted {
            let _held = self.admit_node(&n);
        }
    }

    /// F-326 r12/r13 (D33, D38): seeds the renewal gate from its own Lease
    /// LIST, once: each same-name Lease's `renewTime` in `leases` is its
    /// baseline, and `lease_list_rv` (the `resourceVersion` of that same
    /// Lease snapshot) seals the Lease revision filter. Lease events are
    /// applied from then on. No-op without a gate or once seeded.
    pub fn seed_renewal_leases(&mut self, leases: &[Arc<LeaseObject>], lease_list_rv: &str) {
        let Some(gate) = self.renewal.as_mut().filter(|g| !g.seeded) else {
            return;
        };
        for l in leases {
            let m = &l.0.metadata;
            if m.namespace != NODE_LEASE_NAMESPACE {
                continue;
            }
            let _seeded = gate.revs.admit_upsert(&m.name, &m.uid, &m.resource_version);
            if let Some(held) = gate
                .uid_of
                .get(&m.name)
                .and_then(|uid| gate.held.get_mut(uid))
            {
                // Even an inherited LIST time is a baseline. Restoring it
                // can never count as progress.
                held.progress = RenewProgress::new(l.0.spec.renew_time);
            }
        }
        gate.revs.seal(lease_list_rv);
        gate.seeded = true;
    }

    /// F-326 r11-r13: applies a node Lease informer event to the renewal
    /// gate, in the same serialized sequence as Node events. Before the
    /// gate's Lease LIST is seeded every event is dropped (D38: that LIST,
    /// taken later, covers it). An event the Lease LIST covers, or older
    /// than one applied, is dropped first (D33);
    /// a renewal of a held Node's Lease (D34) releases it, and its latest
    /// accepted object is re-admitted as a candidate. `true` when a Node
    /// was released.
    pub fn on_lease_event(&mut self, event: &InformerEvent<LeaseObject>) -> bool {
        let Some(g) = self.renewal.as_mut().filter(|g| g.seeded) else {
            return false;
        };
        let (lease, deleted) = match event {
            InformerEvent::Added(l)
            | InformerEvent::Resync(l)
            | InformerEvent::Modified { new: l, .. } => (l, false),
            InformerEvent::Deleted(l) => (l, true),
        };
        let m = &lease.0.metadata;
        if m.namespace != NODE_LEASE_NAMESPACE {
            return false;
        }
        let admitted = if deleted {
            g.revs.admit_delete(&m.name, &m.uid, &m.resource_version)
        } else {
            g.revs.admit_upsert(&m.name, &m.uid, &m.resource_version)
        };
        if !admitted {
            return false;
        }
        let Some(uid) = g.renewed(lease, deleted) else {
            return false;
        };
        match g.release(&uid) {
            Some(obj) => self.upsert_accepted(&obj),
            None => false,
        }
    }

    /// `true` while the renewal gate holds Node `name`
    /// ([`Self::begin_renewal_gate`]).
    #[must_use]
    pub fn is_renewal_held(&self, name: &str) -> bool {
        self.renewal
            .as_ref()
            .is_some_and(|g| g.uid_of.contains_key(name))
    }

    /// F-326 D16/D17/D20: the opening step of
    /// [`SchedulerOptions::held_node`], run in the same serialized sequence
    /// as Node events: once the [`NodeGate`] is open, this core stops
    /// holding the Node and re-admits its latest accepted object as a
    /// candidate (a cordon or taint accepted while held is kept; a deletion
    /// while held leaves nothing to admit). Later events are admitted as
    /// usual. `false`: the
    /// gate is still closed, already opened here, or nothing was accepted.
    pub fn on_gate_opened(&mut self) -> bool {
        if self.gate_open || !self.held_node.as_ref().is_some_and(|g| g.is_open()) {
            return false;
        }
        self.gate_open = true;
        match self.held_last.take() {
            Some(obj) => self.admit_node(&obj),
            None => false,
        }
    }

    /// Admits (or updates) an accepted Node in the scheduling snapshot.
    fn admit_node(&mut self, obj: &Arc<NodeObject>) -> bool {
        let m = &obj.0.metadata;
        let mut input = node_to_input(&obj.0);
        // D35/D36: a Node either gate holds counts for every cluster-wide
        // plugin but is no candidate, with the reason of its gate.
        input.hold = if self.local_held(&m.name) {
            NodeHold::LocalKubeletPending
        } else if self
            .renewal
            .as_ref()
            .is_some_and(|g| g.held.contains_key(&m.uid))
        {
            NodeHold::LeaseNotRenewed
        } else {
            NodeHold::None
        };
        if self.nodes.get(&m.name) == Some(&input) {
            // Status heartbeat (conditions, images, ...) that leaves
            // every scheduling input unchanged: the snapshot (and the
            // volume plugin's labels) already hold exactly this node
            // -- `self.nodes` only keeps successfully upserted
            // inputs -- and `node_update_event` would be empty, so
            // re-compiling it would change nothing.
            return true;
        }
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
        // Replace in place: no key `String` for a known node.
        let event = match self.nodes.get_mut(&m.name) {
            None => {
                self.nodes.insert(input.name.clone(), input);
                ClusterEvent::NODE_ADD
            }
            Some(slot) => {
                let old = std::mem::replace(slot, input);
                node_update_event(&old, Some(&*slot))
            }
        };
        self.queue.on_event(event);
        true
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
        // DRA start-up fencing: a pod that needs a new allocation waits —
        // silently, it did not fail — until every claim a previous
        // scheduler instance may still be writing is fenced; the settling
        // recovery (or the claim watch) wakes it.
        if self
            .dra
            .as_ref()
            .is_some_and(|d| d.awaits_startup_fence(&obj.0))
        {
            self.queue
                .done_waiting(&popped.key, PluginSet::of(&[Plugin::DynamicResources]));
            return Some(CycleOutcome::Skipped(popped.key));
        }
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
        let run = match self.run_kernel(&obj, &info) {
            Ok(r) => r,
            Err((plugins, message)) => {
                let clear_nominated_node =
                    self.preemption.is_some() && !obj.0.status.nominated_node_name.is_empty();
                if clear_nominated_node {
                    self.forget_preemption(&popped.key, Some(&info.uid));
                    self.drop_nomination(&info.uid);
                }
                self.queue.done_unschedulable(&popped.key, plugins);
                return Some(CycleOutcome::Unschedulable(UnschedulableReport {
                    key: popped.key,
                    pod: obj,
                    message,
                    plugins,
                    clear_nominated_node,
                }));
            }
        };
        if let Some(message) = run.dra_error {
            // Upstream: a Filter `Error` status (CEL evaluation failure)
            // aborts the cycle; it is never treated as a non-match.
            self.queue.requeue_backoff(&popped.key);
            return Some(CycleOutcome::Error(ErrorReport {
                key: popped.key,
                pod: obj,
                message: format!("running Filter plugin \"DynamicResources\": {message}"),
            }));
        }
        match run.outcome {
            ScheduleOutcome::Scheduled(res) => {
                let dra_plan = match run.dra_plan {
                    Some(Ok(p)) => Some(p),
                    Some(Err(message)) => {
                        self.queue.requeue_backoff(&popped.key);
                        return Some(CycleOutcome::Error(ErrorReport {
                            key: popped.key,
                            pod: obj,
                            message: format!(
                                "running Reserve plugin \"DynamicResources\": {message}"
                            ),
                        }));
                    }
                    None => None,
                };
                Some(self.reserve_and_assume(popped.key, obj, info, res, run.vols, dra_plan))
            }
            ScheduleOutcome::Unschedulable => {
                let diagnosis = self.scratch.diagnosis();
                let message = diagnosis.message(self.snapshot.interner());
                let plugins = diagnosis.failed_plugins();
                self.dra_postfilter_cleanup(&obj.0, &run);
                if self.preemption.is_some() {
                    return Some(self.run_preemption(
                        popped.key,
                        obj,
                        &info,
                        run.vol_claims.as_ref(),
                        run.dra_prefilter.as_ref(),
                        message,
                        plugins,
                    ));
                }
                self.queue.done_unschedulable(&popped.key, plugins);
                Some(CycleOutcome::Unschedulable(UnschedulableReport {
                    key: popped.key,
                    pod: obj,
                    message,
                    plugins,
                    clear_nominated_node: false,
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

    /// PostFilter, upstream order: `DynamicResources` first (cleans up a
    /// stale implicit extended-resource claim or deallocates one idle claim
    /// pinned away from a node the DRA Filter ran on), then `DefaultPreemption`.
    fn dra_postfilter_cleanup(&mut self, pod: &Pod, run: &KernelRun) {
        let Some(d) = self.dra.as_mut() else {
            return;
        };
        if let Some(stale_key) = run
            .dra_prefilter
            .as_ref()
            .and_then(|pf| pf.stale_extended_claim.as_deref())
        {
            d.delete_stale_extended_claim(pod, stale_key);
        } else if !run.dra_off_node.is_empty() {
            d.deallocate_unavailable_claims(pod, SystemTime::now(), &run.dra_off_node);
        }
    }

    /// `VolumeBinding` + `DynamicResources` PreFilter + kernel cycle.
    fn run_kernel(
        &mut self,
        obj: &Arc<PodObject>,
        info: &Arc<PodInfo>,
    ) -> Result<KernelRun, (PluginSet, String)> {
        if self.decline_claims && has_volume_claims(&obj.0) {
            return Err((
                PluginSet::of(&[Plugin::VolumeBinding]),
                declined_message(self.snapshot.num_nodes()),
            ));
        }
        let vol_claims = match self.volumes.as_ref() {
            // With no nodes the kernel reports `no nodes available` first.
            Some(v) if self.snapshot.num_nodes() > 0 => match v.binder().pod_claims(&obj.0) {
                Ok(c) => c,
                Err(e) => {
                    return Err((
                        PluginSet::of(&[Plugin::VolumeBinding]),
                        format!(
                            "0/{} nodes are available: {}.",
                            self.snapshot.num_nodes(),
                            e.message()
                        ),
                    ));
                }
            },
            _ => None,
        };
        let dra_checked = match self.dra.as_ref() {
            Some(d) if self.snapshot.num_nodes() > 0 => d.prefilter_pod(&obj.0),
            _ => Ok(None),
        };
        let dra_prefilter = match dra_checked {
            Ok(pf) => pf,
            Err(reason) => {
                if reason == FailReason::DraClaimNotAvailable {
                    // PostFilter: deallocate a claim whose device binding
                    // failed or timed out so a later cycle can allocate
                    // it again.
                    if let Some(d) = self.dra.as_mut() {
                        d.deallocate_unavailable(&obj.0, std::time::SystemTime::now());
                    }
                }
                // Upstream `resourceclaim.Name` names the pod in this one.
                let subject = if reason == FailReason::DraClaimNotCreated {
                    let m = &obj.0.metadata;
                    format!("pod \"{}/{}\": ", m.namespace, m.name)
                } else {
                    String::new()
                };
                return Err((
                    PluginSet::of(&[Plugin::DynamicResources]),
                    format!(
                        "0/{} nodes are available: {subject}{}.",
                        self.snapshot.num_nodes(),
                        reason.message()
                    ),
                ));
            }
        };

        if vol_claims.is_none() && dra_prefilter.is_none() {
            let outcome = self
                .algorithm
                .schedule_pod(&self.snapshot, info, &mut self.scratch);
            return Ok(KernelRun {
                outcome,
                vols: None,
                dra_plan: None,
                dra_error: None,
                vol_claims: None,
                dra_prefilter: None,
                dra_off_node: Vec::new(),
            });
        }

        let vol_ext = vol_claims
            .as_ref()
            .zip(self.volumes.as_ref())
            .map(|(claims, state)| VolumeFilter::new(state, &obj.0, claims));
        let dra_res = &mut self.dra_res;
        let dra_ext = dra_prefilter
            .as_ref()
            .zip(self.dra.as_ref())
            .map(|(pf, state)| DraFilter::new(&self.snapshot, state, pf, dra_res));
        let mut ext = CombinedExtension {
            volume: vol_ext,
            dra: dra_ext,
        };
        let outcome =
            self.algorithm
                .schedule_pod_with(&self.snapshot, info, &mut self.scratch, &mut ext);
        let dra_error = ext.dra.as_ref().and_then(|d| d.error().map(str::to_owned));
        let dra_off_node = match (&outcome, ext.dra.as_ref()) {
            (ScheduleOutcome::Unschedulable, Some(d)) => d.off_node_claims().to_vec(),
            _ => Vec::new(),
        };
        let (vols, dra_plan) = match &outcome {
            ScheduleOutcome::Scheduled(res) => (
                ext.volume.map(|v| v.take_volumes(res.node)),
                ext.dra.map(|d| d.take_plan(res.node)),
            ),
            _ => (None, None),
        };
        Ok(KernelRun {
            outcome,
            vols,
            dra_plan,
            dra_error,
            vol_claims,
            dra_prefilter,
            dra_off_node,
        })
    }

    /// The nomination a preemption decision for `info` is computed with:
    /// `(overlay node, overlay acknowledgement RV, effective nomination)`.
    /// The overlay is the in-memory nomination of this pod UID that the
    /// compiled pod does not carry yet; without one the effective nomination
    /// is the compiled pod's own.
    fn nomination_overlay(
        &self,
        key: &str,
        info: &PodInfo,
    ) -> (Option<String>, Option<u64>, String) {
        let compiled = self.snapshot.interner().resolve(info.nominated_node);
        let overlay = self
            .active_nominations
            .get(key)
            .filter(|a| *a.uid == *info.uid && compiled != a.node);
        let effective = overlay.map_or(compiled, |a| a.node.as_str()).to_owned();
        (
            overlay.map(|a| a.node.clone()),
            overlay.and_then(|a| a.ack_rv),
            effective,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_preemption(
        &mut self,
        key: Arc<str>,
        obj: Arc<PodObject>,
        info: &Arc<PodInfo>,
        vol_claims: Option<&rk_volume_binding::PodClaims>,
        dra_prefilter: Option<&DraPodPreFilter>,
        message: String,
        plugins: PluginSet,
    ) -> CycleOutcome {
        // Own eligibility uses the in-memory nomination (a stale watch
        // update may not carry it yet).
        let (overlay_node, overlay_ack_rv, computed_nomination) =
            self.nomination_overlay(&key, info);
        let overlay = overlay_node.and_then(|node| {
            let mut input = self.pod_input(&obj.0);
            input.nominated_node_name = node;
            self.snapshot.compile_pod(&input).ok()
        });
        let vol_ext = vol_claims
            .zip(self.volumes.as_ref())
            .map(|(claims, state)| VolumeFilter::new(state, &obj.0, claims));
        let dra_res = &mut self.dra_res;
        let dra_ext = dra_prefilter
            .zip(self.dra.as_ref())
            .map(|(pf, state)| DraFilter::new(&self.snapshot, state, pf, dra_res));
        let mut ext = CombinedExtension {
            volume: vol_ext,
            dra: dra_ext,
        };

        let preemptor: &PodInfo = overlay.as_deref().unwrap_or(info);
        let outcome = select_preemption_candidate_with(&self.snapshot, preemptor, &mut ext);
        let dra_error = ext.dra.as_ref().and_then(|d| d.error().map(str::to_owned));
        drop(ext);
        if let Some(message) = dra_error {
            self.queue.requeue_backoff(&key);
            return CycleOutcome::Error(ErrorReport {
                key,
                pod: obj,
                message: format!("running PostFilter plugin \"DefaultPreemption\": {message}"),
            });
        }
        match outcome {
            PreemptionOutcome::Preempt(cand) => {
                let uid: Arc<str> = Arc::from(&*info.uid);
                self.next_preempt_attempt += 1;
                let attempt_id = self.next_preempt_attempt;
                // Supersede any running preemption of this pod; the new run
                // gets a fresh cancellation token and unique attempt id.
                self.preempt_tokens.remove(&key);
                let (tx, rx) = watch::channel(());
                let basis = Arc::new(PreemptBasis::new(
                    &obj.0,
                    computed_nomination,
                    overlay_ack_rv,
                    &cand.node_name,
                ));
                self.preempt_tokens.insert(
                    Arc::clone(&key),
                    (Arc::clone(&uid), attempt_id, tx, Arc::clone(&basis)),
                );
                self.active_nominations.insert(
                    Arc::clone(&key),
                    ActiveNomination {
                        uid: Arc::clone(&uid),
                        attempt_id,
                        node: cand.node_name.clone(),
                        ack_rv: None,
                    },
                );
                let clear_nominees =
                    self.clear_lower_priority_nominees(&key, info, &cand.node_name);
                // Immediately nominate in memory so lower-priority pods cannot
                // steal the reserved capacity before the API status patch lands.
                let mut nom_input = self.pod_input(&obj.0);
                nom_input.nominated_node_name.clone_from(&cand.node_name);
                if let Ok(nom_info) = self.snapshot.compile_pod(&nom_input) {
                    let prev = self.snapshot.nominated_node(&info.uid).map(str::to_owned);
                    self.snapshot.upsert_nominated(nom_info);
                    if prev.as_deref().is_some_and(|p| p != cand.node_name) {
                        self.queue.on_event(ClusterEvent::NOMINATED_POD_REMOVED);
                    }
                }
                // Ensure POD_DELETE wakes the preemptor once victims terminate.
                let mut wake_plugins = plugins;
                wake_plugins.insert(Plugin::NodeResourcesFit);
                self.queue.done_unschedulable(&key, wake_plugins);
                CycleOutcome::Preempt(PreemptRequest {
                    key,
                    uid,
                    attempt_id,
                    pod: obj,
                    nominated_node: cand.node_name,
                    victims: cand.victims,
                    num_pdb_violations: cand.num_pdb_violations,
                    message,
                    plugins: wake_plugins,
                    cancel: Some(rx),
                    clear_nominees,
                    basis,
                })
            }
            PreemptionOutcome::KeepNomination { .. } => {
                let mut wake_plugins = plugins;
                wake_plugins.insert(Plugin::NodeResourcesFit);
                self.queue.done_unschedulable(&key, wake_plugins);
                CycleOutcome::Unschedulable(UnschedulableReport {
                    key,
                    pod: obj,
                    message,
                    plugins: wake_plugins,
                    clear_nominated_node: false,
                })
            }
            PreemptionOutcome::NoCandidate { clear_nomination } => {
                if clear_nomination {
                    self.forget_preemption(&key, Some(&info.uid));
                    self.drop_nomination(&info.uid);
                }
                self.queue.done_unschedulable(&key, plugins);
                CycleOutcome::Unschedulable(UnschedulableReport {
                    key,
                    pod: obj,
                    message,
                    plugins,
                    clear_nominated_node: clear_nomination,
                })
            }
        }
    }

    /// Upstream `prepareCandidate` / `getLowerPriorityNominatedPods`: every
    /// other pending pod nominated on `node` with a lower priority than the
    /// preemptor loses its nomination (in memory now; its running
    /// preemption is cancelled) and is re-activated. Returns the pods whose
    /// `status.nominatedNodeName` the preemption task clears.
    fn clear_lower_priority_nominees(
        &mut self,
        preemptor_key: &str,
        preemptor: &PodInfo,
        node: &str,
    ) -> Vec<NomineeRef> {
        let lower: Vec<(Arc<str>, Arc<PodObject>)> = self
            .pending
            .iter()
            .filter(|(k, p)| {
                &***k != preemptor_key
                    && p.0.metadata.uid != *preemptor.uid
                    && self.snapshot.nominated_node(&p.0.metadata.uid) == Some(node)
                    && self.resolved_priority(&p.0) < preemptor.priority
            })
            .map(|(k, p)| (Arc::clone(k), Arc::clone(p)))
            .collect();
        let mut out = Vec::with_capacity(lower.len());
        for (k, p) in lower {
            let m = &p.0.metadata;
            self.forget_preemption(&k, Some(&m.uid));
            self.drop_nomination(&m.uid);
            self.queue.activate(&k);
            if !p.0.status.nominated_node_name.is_empty() {
                out.push(NomineeRef {
                    key: Arc::clone(&k),
                    namespace: m.namespace.clone(),
                    name: m.name.clone(),
                    uid: m.uid.clone(),
                    resource_version: m.resource_version.clone(),
                });
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }

    /// Reserve (`VolumeBinding` + `DynamicResources`) + `assume_pod` + bind ticket.
    fn reserve_and_assume(
        &mut self,
        key: Arc<str>,
        obj: Arc<PodObject>,
        info: Arc<PodInfo>,
        res: ScheduleResult,
        vols: Option<PodVolumes>,
        dra_plan: Option<DraPodAllocationPlan>,
    ) -> CycleOutcome {
        let node = self
            .snapshot
            .node_name(res.node)
            .unwrap_or_default()
            .to_owned();
        // The attempt is this cycle's reservation generation: every volume and
        // DRA assumption below is owned by `(pod uid, attempt)`.
        self.next_attempt += 1;
        let attempt = self.next_attempt;
        let plan = match self.reserve_volumes(&obj.0, &node, vols, &info.uid, attempt) {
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
        let dra_prebind = match dra_plan {
            Some(dp)
                if !dp.new_allocations.is_empty()
                    || !dp.existing_claims.is_empty()
                    || dp.extended_allocation.is_some() =>
            {
                match self.dra.as_mut() {
                    Some(state) => match state.reserve(&obj.0, attempt, &dp) {
                        Ok(pb) => Some(Arc::new(pb)),
                        Err(message) => {
                            if let Some(p) = plan.as_deref() {
                                self.release_volumes(p);
                            }
                            self.forget_pod_volumes(&info.uid);
                            self.queue.requeue_backoff(&key);
                            return CycleOutcome::Error(ErrorReport {
                                key,
                                pod: obj,
                                message: format!(
                                    "running Reserve plugin \"DynamicResources\": {message}"
                                ),
                            });
                        }
                    },
                    None => None,
                }
            }
            _ => None,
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
            if dra_prebind.is_some() {
                if let Some(d) = self.dra.as_mut() {
                    d.unreserve(&uid, attempt);
                }
            }
            self.forget_pod_volumes(&uid);
            self.queue.requeue_backoff(&key);
            return CycleOutcome::Skipped(key);
        }
        self.queue.binding(&key);
        // Scheduled: a still-running preemption for this pod must stop.
        self.forget_preemption(&key, None);
        if was_nominated && self.snapshot.nominated_node(&uid).is_none() {
            // The released nomination may have been what blocked
            // equal / lower-priority pods on its nominated node
            // (host port, resources): wake them now.
            self.queue.on_event(ClusterEvent::NOMINATED_POD_REMOVED);
        }
        if let Some(pb) = dra_prebind.as_ref() {
            self.dra_attempts
                .insert(attempt, (Arc::clone(&uid), Arc::clone(pb)));
        }
        let has_prebind = plan.is_some() || dra_prebind.is_some();
        let (retire, retired) = if has_prebind {
            let (tx, rx) = watch::channel(());
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        self.tickets.insert(
            Arc::clone(&key),
            BindTicket {
                uid: Arc::clone(&uid),
                attempt,
                node: node.clone(),
                pod: Arc::clone(&obj),
                bind_rv: obj.0.metadata.resource_version.clone(),
                deadline: None,
                completed: false,
                check_queued: false,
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
            dra: dra_prebind,
            retired,
        })
    }

    /// `VolumeBinding` Reserve: assumes (owned by `(uid, attempt)`) the
    /// node's static bindings / provisions and accounts the pod's volumes —
    /// including the planned CSI volumes of its not-yet-bound claims — on the
    /// node. The [`AssumeOwner`] is only built when there is something to
    /// assume (no `String` per cycle for a pod without claims).
    fn reserve_volumes(
        &mut self,
        pod: &Pod,
        node: &str,
        vols: Option<PodVolumes>,
        uid: &str,
        attempt: u64,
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
        let owner = AssumeOwner::new(uid, attempt);
        let plan = v
            .binder_mut()
            .assume_pod_volumes(pod, view, &vols, &owner)?;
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

    /// Completes an async bind for ticket `(key, uid, attempt)` with
    /// `report` — a [`BindReport`] (as returned by [`run_bind`]), whose
    /// `bind_rv` is recorded on the live ticket before the outcome is applied
    /// ([`Self::record_bind_rv`]), or a bare [`BindOutcome`] (the ticket's
    /// version is kept):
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
    /// # DRA attempts and ambiguous binds
    ///
    /// A pod's DRA attempt record (what its PreBind wrote to each claim) is
    /// resolved exactly once ([`Self::finish_dra_attempt`]). `Bound` adopts
    /// it, `Failed` hands what it still owns to claim recoveries. `Unknown`
    /// **keeps** it — the claims stay allocated to and reserved for the pod,
    /// in the API and in memory — until one of:
    ///
    /// * the Pod watch shows the pod assigned: adopted;
    /// * the pod is deleted, replaced, terminating or otherwise no longer
    ///   ours (no binding can land any more): failed, claims cleaned up;
    /// * the assumption TTL expires: the node assumption is **kept** while a
    ///   fresh read of the pod establishes whether the binding landed
    ///   ([`BindCheck`], [`Self::on_bind_established`]) — adopted when it
    ///   did, cleaned up and requeued when it did not.
    ///
    /// The cleanup is conditional ([`crate::DraClaimRecovery`]): only this
    /// pod's `reservedFor` entry, the allocation only if it is exactly the
    /// one this attempt wrote and nobody else uses it. A binding request
    /// that is still in flight a full TTL after it was issued **and** lands
    /// after that read cannot be fenced (`pods/binding` carries no
    /// precondition this scheduler could invalidate); the pod is then bound
    /// without its reservation, exactly as upstream after a timed-out bind
    /// (`Unreserve`).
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
        report: impl Into<BindReport>,
        assume_deadline: Option<Duration>,
    ) -> BindCompletion {
        let BindReport { outcome, bind_rv } = report.into();
        if let Some(rv) = bind_rv.as_deref() {
            self.record_bind_rv(key, uid, attempt, rv);
        }
        let confirmed = self
            .confirmed_binds
            .iter()
            .position(|(a, u)| *a == attempt && &**u == uid);
        if let Some(i) = confirmed {
            // The Pod watch saw the pod bound: adopted.
            self.finish_dra_attempt(uid, attempt, false);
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
        let pod_already_bound = !self.snapshot.is_assumed(key)
            && self.snapshot.pod_info(key).is_some_and(|i| &*i.uid == uid);
        let live = self
            .tickets
            .get(key)
            .is_some_and(|t| &*t.uid == uid && t.attempt == attempt);
        if !live {
            // The ticket was dropped while the bind was in flight. Adopt if
            // the Pod watch already observed this UID bound (on any node) or
            // if the bind outcome itself proved the pod is bound.
            let failed =
                !pod_already_bound && matches!(outcome, BindOutcome::Failed | BindOutcome::Unknown);
            self.finish_dra_attempt(uid, attempt, failed);
            return BindCompletion::Stale;
        }
        let ticket_confirmed = self.tickets.get(key).is_some_and(|t| t.confirmed);
        if ticket_confirmed {
            self.tickets.remove(key);
            self.finish_dra_attempt(uid, attempt, false);
            return BindCompletion::AlreadyConfirmed;
        }
        if pod_already_bound {
            self.tickets.remove(key);
            self.finish_dra_attempt(uid, attempt, false);
            return BindCompletion::Applied;
        }
        // The bind task finished on a still-unconfirmed live ticket. With a
        // definite result, resolve the DRA attempt now (`Bound` /
        // `BoundElsewhere` adopt; `Failed` hands leftovers to recoveries).
        // `Unknown` keeps the attempt record until binding fate is known.
        if !matches!(outcome, BindOutcome::Unknown) {
            self.finish_dra_attempt(uid, attempt, matches!(outcome, BindOutcome::Failed));
        }
        let Some(ticket) = self.tickets.get_mut(key) else {
            return BindCompletion::Stale;
        };
        match outcome {
            BindOutcome::Bound => {
                self.tickets.remove(key);
                self.queue.delete(key);
                if !self.snapshot.is_assumed(key) {
                    self.pending.remove(key);
                }
            }
            BindOutcome::BoundElsewhere => {
                // Competing bind assigned this pod UID to another node:
                // claims were already adopted above (`failed = false`); drop
                // only our node assumption and wait for the Pod watch.
                let t = self.tickets.remove(key);
                self.unreserve(t);
                self.rollback(key, uid);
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
    /// expired without informer confirmation. An attempt with persisted DRA
    /// claim writes keeps its assumption instead and is queued for
    /// [`Self::take_bind_checks`]: whether its binding landed is established
    /// first. Returns how many expired.
    pub fn expire_assumed(&mut self) -> usize {
        let now = self.queue.clock().now();
        let expired: Vec<(Arc<str>, Arc<str>)> = self
            .tickets
            .iter()
            .filter(|(_, t)| t.deadline.is_some_and(|d| d <= now))
            .map(|(k, t)| (Arc::clone(k), Arc::clone(&t.uid)))
            .collect();
        for (key, uid) in &expired {
            if let Some(t) = self
                .tickets
                .get_mut(key)
                .filter(|t| self.dra_attempts.contains_key(&t.attempt))
            {
                t.deadline = None;
                if !t.check_queued {
                    t.check_queued = true;
                    self.bind_checks.push(BindCheck {
                        key: Arc::clone(key),
                        uid: Arc::clone(uid),
                        attempt: t.attempt,
                        node: t.node.clone(),
                        resource_version: t.bind_rv.clone(),
                    });
                }
                continue;
            }
            let t = self.tickets.remove(key);
            self.unreserve(t);
            self.rollback(key, uid);
        }
        expired.len()
    }
}

/// Output of [`SchedulerCore::run_kernel`].
struct KernelRun {
    outcome: ScheduleOutcome,
    vols: Option<PodVolumes>,
    /// Materialized DRA plan of the selected node (`Err`: inconsistent).
    dra_plan: Option<Result<DraPodAllocationPlan, String>>,
    /// First DRA CEL evaluation error of the cycle (a scheduling error).
    dra_error: Option<String>,
    vol_claims: Option<rk_volume_binding::PodClaims>,
    dra_prefilter: Option<DraPodPreFilter>,
    /// Allocated claims whose `nodeSelector` rejected a node the DRA Filter
    /// ran on (upstream `unavailableClaims`).
    dra_off_node: Vec<String>,
}

/// `true` when nothing the scheduling plugins read changed between `a` and
/// `b` (only status / `resourceVersion` / managed fields differ). Decides
/// whether a pod update requeues the pod; it is **not** the guard of a
/// running preemption, whose inputs include `status` ([`PreemptBasis`]).
fn scheduling_equal(a: &Pod, b: &Pod) -> bool {
    a.metadata.uid == b.metadata.uid
        && a.metadata.labels == b.metadata.labels
        && a.metadata.annotations == b.metadata.annotations
        && a.metadata.deletion_timestamp == b.metadata.deletion_timestamp
        && a.metadata.owner_references == b.metadata.owner_references
        && a.spec == b.spec
        // DRA: the ResourceClaim controller publishes generated template
        // claims here; a change must requeue the pod.
        && a.status.resource_claim_statuses == b.status.resource_claim_statuses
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
    // F-326: a released (or newly held) Node wakes what its rejection
    // parked, like a cordon change (the `NodeUnschedulable` plugin).
    if old.taints != new.taints || old.unschedulable != new.unschedulable || old.hold != new.hold {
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
    /// `DefaultPreemption` nominated `nominated_node` and requested deletion of
    /// `victims`.
    Preempted {
        /// `namespace/name` of the preemptor pod.
        pod: String,
        /// Nominated node name.
        nominated_node: String,
        /// `namespace/name` keys of the evicted victim pods.
        victims: Vec<String>,
    },
    /// A preemption stopped on a failed victim eviction or nomination
    /// patch: nothing was nominated and the preemptor was requeued.
    PreemptionFailed {
        /// `namespace/name` of the preemptor pod.
        pod: String,
        /// Failure.
        message: String,
    },
    /// A preemption was cancelled (preemptor deleted, replaced, bound or
    /// re-preempted) before publishing its nomination.
    PreemptionCancelled {
        /// `namespace/name` of the preemptor pod.
        pod: String,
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
    /// Preemption actions triggered (`DefaultPreemption`).
    pub preemptions: u64,
    /// Victim pods actually evicted by preemption (deleted, or already gone).
    pub victims_evicted: u64,
    /// Preemptions that failed (a victim write or the nomination patch).
    pub preemption_failures: u64,
    /// Preemptions cancelled because the preemptor went away, was bound or
    /// was re-preempted.
    pub preemptions_cancelled: u64,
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
    BoundElsewhere(String),
    Failed(String),
    Unknown(String),
}

impl BindDone {
    /// The outcome together with the version `pods/binding` was sent with
    /// (no binding sent: the version the request was last rebased on).
    fn report(&self) -> BindReport {
        let outcome = match self.result {
            BindResult::Bound => BindOutcome::Bound,
            BindResult::BoundElsewhere(_) => BindOutcome::BoundElsewhere,
            BindResult::Failed(_) => BindOutcome::Failed,
            BindResult::Unknown(_) => BindOutcome::Unknown,
        };
        BindReport {
            outcome,
            bind_rv: Some(if self.bind_rv.is_empty() {
                self.req.pod.0.metadata.resource_version.clone()
            } else {
                self.bind_rv.clone()
            })
            .filter(|rv| !rv.is_empty()),
        }
    }
}

#[derive(Debug)]
struct BindDone {
    req: BindRequest,
    result: BindResult,
    /// `metadata.resourceVersion` sent on `pods/binding` (empty: no binding
    /// was sent — [`Self::report`] then falls back to `req.pod`).
    bind_rv: String,
    /// Absolute assumption deadline `get_started_at + assume_ttl`, fixed
    /// when the reconciliation `GET` began (`None` when none ran). Carried
    /// as an instant so a delayed `BindDone` delivery cannot extend it.
    assume_deadline: Option<tokio::time::Instant>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ReportKind {
    Scheduled,
    Unschedulable,
    Preempted,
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
    Preempt(Box<PreemptRequest>),
    Failure {
        key: Arc<str>,
        pod: Arc<PodObject>,
        kind: ReportKind,
        message: String,
        clear_nominated_node: bool,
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
                ReportJob::Preempt(req) => {
                    self.tasks.spawn(io.preempt_report(*req));
                }
                ReportJob::Failure {
                    key,
                    pod,
                    kind,
                    message,
                    clear_nominated_node,
                } => {
                    self.tasks.spawn(io.failure_report(
                        key,
                        pod,
                        kind,
                        message,
                        clear_nominated_node,
                    ));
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
    nominated_node: String,
    preempted_victims: Vec<String>,
    /// Victims actually evicted (deleted or already gone).
    victims_evicted: u64,
    /// `(preemptor uid, attempt_id, outcome)` of a preemption report.
    preemption: Option<(Arc<str>, u64, PreemptionResult)>,
}

/// Outcome of evicting one preemption victim.
enum VictimEvict {
    /// Deleted by this call.
    Deleted,
    /// Already gone (`404`, replaced UID, or already terminating).
    AlreadyGone,
    /// Preemptor became stale/cancelled before the DELETE was issued.
    Cancelled,
}

const VICTIM_EVICT_ATTEMPTS: usize = 3;

/// Verifies after a `409 Conflict` whether victim `v` is confirmed absent,
/// replaced (different UID), or already terminating (`deletionTimestamp` set).
/// Returns `Ok(true)` if already gone/terminating, `Ok(false)` if the original
/// UID is still active, or `Err(msg)` if the verification `GET` failed.
async fn victim_already_gone<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    v: &VictimPod,
) -> Result<bool, String> {
    match client
        .get_typed::<PodObject>(
            ctx,
            NamespaceScope::namespaced(&v.namespace),
            &v.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(cur) => {
            let gone = (!v.uid.is_empty() && cur.0.metadata.uid != *v.uid)
                || cur.0.metadata.deletion_timestamp.is_some();
            Ok(gone)
        }
        Err(e) if e.is_not_found() => Ok(true),
        Err(e) => Err(format!("verifying victim after conflict: {}", e.message())),
    }
}

/// Verifies the preemptor against the **live API** (not the informer, whose
/// watch may lag a committed competing bind or another scheduler's
/// nomination): `Ok(true)` only while the same UID is still unassigned,
/// ungated, not terminating and not terminal, [`scheduling_equal`] to the pod
/// the victims were computed for, and still holding the nomination and
/// effective requests they were computed with ([`PreemptBasis::still_holds`]).
async fn preemptor_live_in_api<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    preemptor: &Pod,
    uid: &str,
    basis: &PreemptBasis,
) -> Result<bool, String> {
    match client
        .get_typed::<PodObject>(
            ctx,
            NamespaceScope::namespaced(&preemptor.metadata.namespace),
            &preemptor.metadata.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(cur) => Ok(cur.0.metadata.uid == uid
            && cur.0.spec.node_name.is_empty()
            && cur.0.metadata.deletion_timestamp.is_none()
            && !is_terminal(&cur.0)
            && !is_gated(&cur.0)
            && scheduling_equal(&cur.0, preemptor)
            && basis.still_holds(&cur.0)),
        Err(e) if e.is_not_found() => Ok(false),
        Err(e) => Err(format!(
            "verifying preemptor before victim deletion: {}",
            e.message()
        )),
    }
}

/// Evicts one preemption victim: `DisruptionTarget=True` status condition,
/// revalidates the preemptor, then a graceful delete, both with a UID
/// precondition. A `409 Conflict` is verified via `GET` and retried when the
/// original victim UID is still active (never counted as evicted without
/// issuing `DELETE`).
///
/// Immediately before every `DELETE` the preemptor is also re-read from the
/// live API ([`preemptor_live_in_api`]): a competing bind that already
/// committed — or a changed nomination / scheduling input — while its watch
/// event is still delayed (the lister and the cancellation token both still
/// look live) cancels the eviction instead of deleting a victim nobody needs
/// evicted any more.
async fn evict_victim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    component: &str,
    v: &VictimPod,
    preemptor: (&Pod, &str, &PreemptBasis),
    preemptor_live: &impl Fn() -> bool,
) -> Result<VictimEvict, String> {
    let target = ObjectRef::namespaced(PodObject::gvr(), &v.namespace, &v.name);
    let mut patched = false;
    let mut last_patch_err = String::new();
    for _ in 0..VICTIM_EVICT_ATTEMPTS {
        if !preemptor_live() {
            return Ok(VictimEvict::Cancelled);
        }
        let body = disruption_target_patch(&v.uid, component, SystemTime::now());
        match client
            .patch_subresource(
                ctx,
                &target,
                &Subresource::Status,
                PatchBody::strategic_merge_patch(body),
                &PatchOptions::default(),
            )
            .await
        {
            Ok(_) => {
                patched = true;
                break;
            }
            Err(e) if e.is_not_found() => return Ok(VictimEvict::AlreadyGone),
            Err(e) if e.is_conflict() => {
                if victim_already_gone(client, ctx, v).await? {
                    return Ok(VictimEvict::AlreadyGone);
                }
                last_patch_err = format!("setting DisruptionTarget: {}", e.message());
            }
            Err(e) => return Err(format!("setting DisruptionTarget: {}", e.message())),
        }
    }
    if !patched {
        return Err(last_patch_err);
    }
    let mut opts = DeleteOptions::default();
    if !v.uid.is_empty() {
        opts.preconditions = Some(Box::new(Preconditions {
            uid: Some(v.uid.to_string()),
            resource_version: None,
        }));
    }
    let mut last_del_err = String::new();
    for _ in 0..VICTIM_EVICT_ATTEMPTS {
        if !preemptor_live()
            || !preemptor_live_in_api(client, ctx, preemptor.0, preemptor.1, preemptor.2).await?
        {
            return Ok(VictimEvict::Cancelled);
        }
        match client.delete(ctx, &target, &opts).await {
            Ok(_) => return Ok(VictimEvict::Deleted),
            Err(e) if e.is_not_found() => return Ok(VictimEvict::AlreadyGone),
            Err(e) if e.is_conflict() => {
                if victim_already_gone(client, ctx, v).await? {
                    return Ok(VictimEvict::AlreadyGone);
                }
                last_del_err = format!("deleting: {}", e.message());
            }
            Err(e) => return Err(format!("deleting: {}", e.message())),
        }
    }
    Err(last_del_err)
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

/// Preemption informers (`PodDisruptionBudget` and `PriorityClass`).
struct PreemptionInformers {
    pdbs: Option<SharedIndexInformer<PdbObject>>,
    priority_classes: Option<SharedIndexInformer<PriorityClassObject>>,
}

/// Preemption informer subscriptions.
struct PreemptionSubs {
    pdbs: Option<EventSubscription<PdbObject>>,
    priority_classes: Option<EventSubscription<PriorityClassObject>>,
}

enum PreemptionEvent {
    Pdb(InformerEvent<PdbObject>),
    PriorityClass(InformerEvent<PriorityClassObject>),
}

impl PreemptionInformers {
    fn subscribe<C: RkClient + Clone + Send + Sync + 'static>(
        factory: &SharedInformerFactory<C>,
        sub: SubscriptionConfig,
        opts: PreemptionOptions,
    ) -> Result<(Self, PreemptionSubs), InformerError> {
        let (pdbs, pdb_sub) = if opts.watch_pdbs {
            let inf = factory.informer::<PdbObject>()?;
            let s = inf.subscribe(sub)?;
            (Some(inf), Some(s))
        } else {
            (None, None)
        };
        let (pcs, pc_sub) = if opts.watch_priority_classes {
            let inf = factory.informer::<PriorityClassObject>()?;
            let s = inf.subscribe(sub)?;
            (Some(inf), Some(s))
        } else {
            (None, None)
        };
        Ok((
            Self {
                pdbs,
                priority_classes: pcs,
            },
            PreemptionSubs {
                pdbs: pdb_sub,
                priority_classes: pc_sub,
            },
        ))
    }

    fn seed<K: Clock>(&self, core: &mut SchedulerCore<K>) {
        if let Some(inf) = &self.pdbs {
            let snap = inf.lister().snapshot();
            core.seed_pdbs(&snap.list_all(), snap.last_resource_version());
        }
        if let Some(inf) = &self.priority_classes {
            let snap = inf.lister().snapshot();
            core.seed_priority_classes(&snap.list_all(), snap.last_resource_version());
        }
    }
}

async fn recv_opt<T>(sub: &mut Option<EventSubscription<T>>) -> Option<InformerEvent<T>> {
    match sub {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

impl PreemptionSubs {
    async fn recv(&mut self) -> Option<PreemptionEvent> {
        tokio::select! {
            Some(e) = recv_opt(&mut self.pdbs) => Some(PreemptionEvent::Pdb(e)),
            Some(e) = recv_opt(&mut self.priority_classes) => Some(PreemptionEvent::PriorityClass(e)),
            else => None,
        }
    }
}

async fn recv_preemption(subs: &mut Option<Box<PreemptionSubs>>) -> Option<PreemptionEvent> {
    match subs {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

/// DRA `resource.k8s.io/v1` informers.
///
/// As upstream's scheduler, there is none for `ResourceClaimTemplate`:
/// scheduling only reads the claims generated from templates, and the
/// bootstrap `system:kube-scheduler` role grants nothing on
/// `resourceclaimtemplates`, so a mandatory template informer would keep the
/// scheduler from starting under RBAC.
///
/// `DeviceTaintRule`s are watched like upstream's ResourceSlice tracker does
/// with `DRADeviceTaintRules` (GA, default-on in v1.37): their taints are
/// applied to the selected devices before allocation.
struct DraInformers {
    classes: SharedIndexInformer<DeviceClassObject>,
    slices: SharedIndexInformer<ResourceSliceObject>,
    claims: SharedIndexInformer<ResourceClaimObject>,
    taint_rules: SharedIndexInformer<DeviceTaintRuleObject>,
}

/// DRA informer subscriptions.
struct DraSubs {
    classes: EventSubscription<DeviceClassObject>,
    slices: EventSubscription<ResourceSliceObject>,
    claims: EventSubscription<ResourceClaimObject>,
    taint_rules: EventSubscription<DeviceTaintRuleObject>,
}

impl DraInformers {
    fn subscribe<C: RkClient + Clone + Send + Sync + 'static>(
        factory: &SharedInformerFactory<C>,
        sub: SubscriptionConfig,
    ) -> Result<(Self, DraSubs), InformerError> {
        let i = Self {
            classes: factory.informer::<DeviceClassObject>()?,
            slices: factory.informer::<ResourceSliceObject>()?,
            claims: factory.informer::<ResourceClaimObject>()?,
            taint_rules: factory.informer::<DeviceTaintRuleObject>()?,
        };
        let subs = DraSubs {
            classes: i.classes.subscribe(sub)?,
            slices: i.slices.subscribe(sub)?,
            claims: i.claims.subscribe(sub)?,
            taint_rules: i.taint_rules.subscribe(sub)?,
        };
        Ok((i, subs))
    }

    fn seed<K: Clock>(&self, core: &mut SchedulerCore<K>) {
        fn seed_kind<T, K: Clock>(
            core: &mut SchedulerCore<K>,
            kind: DraKind,
            l: &Lister<T>,
            f: fn(InformerEvent<T>) -> DraEvent,
        ) where
            T: ResourceObject,
        {
            let snap = l.snapshot();
            let events = snap
                .list_all()
                .into_iter()
                .map(|o| f(InformerEvent::Added(o)));
            core.seed_dra(kind, events, snap.last_resource_version());
        }
        seed_kind(
            core,
            DraKind::DeviceClass,
            &self.classes.lister(),
            DraEvent::DeviceClass,
        );
        // Rules first, so every seeded slice is translated with its taints.
        seed_kind(
            core,
            DraKind::DeviceTaintRule,
            &self.taint_rules.lister(),
            DraEvent::DeviceTaintRule,
        );
        seed_kind(
            core,
            DraKind::ResourceSlice,
            &self.slices.lister(),
            DraEvent::ResourceSlice,
        );
        seed_kind(
            core,
            DraKind::ResourceClaim,
            &self.claims.lister(),
            DraEvent::ResourceClaim,
        );
    }
}

impl DraSubs {
    async fn recv(&mut self) -> Option<DraEvent> {
        tokio::select! {
            Some(e) = self.classes.recv() => Some(DraEvent::DeviceClass(e)),
            Some(e) = self.slices.recv() => Some(DraEvent::ResourceSlice(e)),
            Some(e) = self.claims.recv() => Some(DraEvent::ResourceClaim(e)),
            Some(e) = self.taint_rules.recv() => Some(DraEvent::DeviceTaintRule(e)),
            else => None,
        }
    }
}

async fn recv_dra(subs: &mut Option<Box<DraSubs>>) -> Option<DraEvent> {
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
        let lease = lease_feed(&client, &ctx, options.renewal_gate.as_ref(), sub)?;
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
        let (preempt_inf, preempt_subs) = if let Some(popts) = options.preemption {
            let (i, subs) = PreemptionInformers::subscribe(&factory, sub, popts)?;
            (Some(Box::new(i)), Some(Box::new(subs)))
        } else {
            (None, None)
        };
        let (dra_inf, dra_subs) = if options.dra.is_some() {
            let (i, subs) = DraInformers::subscribe(&factory, sub)?;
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
            dra_opts: options.dra,
        };
        let limits = (
            options.max_in_flight_binds.max(1),
            options.max_in_flight_reports,
        );
        // Subscribed before seeding: an opening after it always wakes the loop.
        let gated = lease.is_some();
        let (lease_factory, lease_sync, leases) = match lease {
            Some((f, i, l)) => (Some(f), Some(i), Some(l)),
            None => (None, None, None),
        };
        let mut gates = Gates {
            node: options.held_node.as_ref().map(|g| g.subscribe()),
            lease_sync,
            leases,
        };
        drop(options);
        let Some((handle, lease_handle)) =
            start_and_sync(&factory, lease_factory.as_ref(), &mut shutdown).await?
        else {
            return Ok(RunStats::default());
        };
        // Seed the full listed state before the first cycle: every bound pod
        // is accounted before any pending pod is considered.
        if let Some(v) = &volume_inf {
            v.seed(&mut core);
        }
        if let Some(p) = &preempt_inf {
            p.seed(&mut core);
        }
        if let Some(d) = &dra_inf {
            d.seed(&mut core);
        }
        seed_core(
            &mut core,
            (&ns_inf, &node_inf, gated),
            spread_inf.as_ref(),
            &io.pods,
        );

        let mut subs = LiveSubs {
            nodes,
            namespaces,
            pods,
            spread,
            volume,
            preemption: preempt_subs,
            dra: dra_subs,
        };
        // Boxed: keeps the `run` future (and every caller's) small.
        let stats = Box::pin(event_loop(
            &mut core,
            &io,
            &clock,
            &mut subs,
            &mut gates,
            &mut shutdown,
            limits,
        ))
        .await;
        handle.shutdown_and_join().await;
        stop_handle(lease_handle).await;
        Ok(stats)
    }
}

/// Starts `factory` and, under its own handle, `lease_factory` (D38: the
/// node Lease informer stays outside the cache sync the first cycle waits
/// for), then waits for `factory`'s sync. `None`: `shutdown` fired first;
/// both handles are joined on `None` and on an error.
async fn start_and_sync<C: RkClient + Clone + Send + Sync + 'static>(
    factory: &SharedInformerFactory<C>,
    lease_factory: Option<&SharedInformerFactory<C>>,
    shutdown: &mut ShutdownSignal,
) -> Result<Option<(FactoryHandle, Option<FactoryHandle>)>, InformerError> {
    let lease_handle = lease_factory
        .map(SharedInformerFactory::start)
        .transpose()?;
    let handle = factory.start()?;
    let synced = tokio::select! {
        () = shutdown.cancelled() => None,
        r = handle.wait_for_cache_sync() => Some(r),
    };
    match synced {
        Some(Ok(())) => Ok(Some((handle, lease_handle))),
        failed => {
            handle.shutdown_and_join().await;
            stop_handle(lease_handle).await;
            failed.transpose().map(|_| None)
        }
    }
}

/// Shuts down and joins an optional informer handle.
async fn stop_handle(handle: Option<FactoryHandle>) {
    if let Some(h) = handle {
        h.shutdown_and_join().await;
    }
}

/// Resolves once the [`NodeGate`] opens (then `gate` is cleared: it never
/// closes again); `None` at once when there is no gate (the branch stays
/// disabled) or it can no longer open.
async fn gate_opened(gate: &mut Option<watch::Receiver<bool>>) -> Option<()> {
    let opened = {
        let rx = gate.as_mut()?;
        rx.wait_for(|open| *open).await.is_ok()
    };
    *gate = None;
    opened.then_some(())
}

/// The scheduling gates [`event_loop`] watches: the [`NodeGate`]'s opening,
/// the renewal gate's node Lease LIST (D38: awaited here, not before the
/// first cycle) and its node Lease events.
struct Gates {
    node: Option<watch::Receiver<bool>>,
    lease_sync: Option<SharedIndexInformer<LeaseObject>>,
    leases: Option<EventSubscription<LeaseObject>>,
}

/// What [`Gates::changed`] saw.
enum GateChange {
    NodeOpened,
    /// The node Lease snapshot and its `resourceVersion`.
    LeaseSynced(Vec<Arc<LeaseObject>>, String),
    Lease(InformerEvent<LeaseObject>),
}

impl Gates {
    /// Resolves on the next gate change; `None` at once when neither gate
    /// can change any more (the branch stays disabled).
    async fn changed(&mut self) -> Option<GateChange> {
        tokio::select! {
            Some(()) = gate_opened(&mut self.node) => Some(GateChange::NodeOpened),
            Some((l, rv)) = lease_synced(&mut self.lease_sync) => Some(GateChange::LeaseSynced(l, rv)),
            Some(e) = recv_lease(&mut self.leases) => Some(GateChange::Lease(e)),
            else => None,
        }
    }
}

/// Applies one [`GateChange`] ([`event_loop`]).
fn on_gate_change(core: &mut SchedulerCore<TokioClock>, change: GateChange) {
    match change {
        GateChange::NodeOpened => {
            core.on_gate_opened();
        }
        GateChange::LeaseSynced(leases, rv) => core.seed_renewal_leases(&leases, &rv),
        GateChange::Lease(e) => {
            core.on_lease_event(&e);
        }
    }
}

/// The node Lease snapshot once the renewal gate's Lease informer synced
/// (then `sync` is cleared); `None` at once without one (the branch stays
/// disabled) or when it stopped before syncing (the listed Nodes stay
/// held).
async fn lease_synced(
    sync: &mut Option<SharedIndexInformer<LeaseObject>>,
) -> Option<(Vec<Arc<LeaseObject>>, String)> {
    let synced = sync.as_ref()?.wait_for_sync().await;
    let inf = sync.take()?;
    synced.ok()?;
    let snap = inf.lister().snapshot();
    Some((snap.list_all(), snap.last_resource_version().to_owned()))
}

/// The next node Lease event; `None` at once when the renewal gate watches
/// none (the branch stays disabled) or its subscription ended.
async fn recv_lease(
    sub: &mut Option<EventSubscription<LeaseObject>>,
) -> Option<InformerEvent<LeaseObject>> {
    let ev = sub.as_mut()?.recv().await;
    if ev.is_none() {
        *sub = None;
    }
    ev
}

/// Live informer subscriptions multiplexed by [`event_loop`].
struct LiveSubs {
    nodes: EventSubscription<NodeObject>,
    namespaces: EventSubscription<NamespaceObject>,
    pods: EventSubscription<PodObject>,
    spread: Option<SpreadSubs>,
    volume: Option<Box<VolumeSubs>>,
    preemption: Option<Box<PreemptionSubs>>,
    dra: Option<Box<DraSubs>>,
}

/// Most claim recovery tasks (start-up fences included) running at once.
const MAX_RECOVERY_TASKS: usize = 64;

/// Applies one PDB / PriorityClass informer event ([`event_loop`]).
fn on_preemption_event(core: &mut SchedulerCore<TokioClock>, e: &PreemptionEvent) {
    match e {
        PreemptionEvent::Pdb(ev) => {
            core.on_pdb_event(ev);
        }
        PreemptionEvent::PriorityClass(ev) => {
            core.on_priority_class_event(ev);
        }
    }
}

/// The run loop proper: multiplexes informer events, bounded bind / report
/// task completions, the timer and scheduling cycles until `shutdown`, then
/// settles the outstanding DRA attempts ([`settle_on_stop`]) and cancels and
/// joins every remaining task. `limits` is
/// `(max_in_flight_binds, max_in_flight_reports)`.
async fn event_loop<C: RkClient + Clone + Send + Sync + 'static>(
    core: &mut SchedulerCore<TokioClock>,
    io: &Io<C>,
    clock: &TokioClock,
    subs: &mut LiveSubs,
    gates: &mut Gates,
    shutdown: &mut ShutdownSignal,
    limits: (usize, usize),
) -> RunStats {
    let mut stats = RunStats::default();
    let (max_binds, max_reports) = limits;
    let mut binds: JoinSet<BindDone> = JoinSet::new();
    // Recoveries of claim writes a failed bind left unsettled / not rolled
    // back, and deallocations of claims whose device binding failed.
    let mut dra_recoveries: JoinSet<(u64, DraRecoveryOutcome)> = JoinSet::new();
    // Reads establishing whether an ambiguous DRA bind landed.
    let mut bind_checks: JoinSet<(BindCheck, BindEstablished)> = JoinSet::new();
    let mut reports = Reports::new(max_reports);
    // Seeding may already have shadow-evaluated listed pending pods.
    publish_shadow(core, io, &mut stats);
    loop {
        spawn_queued(core, io, &mut dra_recoveries, &mut bind_checks);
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
            Some(change) = gates.changed() => on_gate_change(core, change),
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
            Some(e) = recv_preemption(&mut subs.preemption) => {
                stats.informer_events += 1;
                on_preemption_event(core, &e);
            }
            Some(e) = recv_dra(&mut subs.dra) => {
                stats.informer_events += 1;
                core.on_dra_event(&e);
            }
            Some(done) = binds.join_next(), if !binds.is_empty() => {
                if let Ok(done) = done {
                    let deadline = done.assume_deadline.map(|d| clock.reading_at(d));
                    on_bind_done(core, io, &mut reports, &mut stats, done, deadline);
                }
            }
            Some(done) = bind_checks.join_next(), if !bind_checks.is_empty() => {
                on_bind_check_done(core, io, &mut reports, &mut stats, done.ok());
            }
            Some(done) = dra_recoveries.join_next(), if !dra_recoveries.is_empty() => {
                on_recovery_done(core, done.ok());
            }
            Some(done) = reports.tasks.join_next(), if !reports.tasks.is_empty() => {
                if let Ok(done) = done {
                    on_report_done(core, io, &mut stats, done);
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
    // Orderly stop: settle this scheduler's outstanding claim writes and
    // unresolved ambiguous binds, then cancel and join every remaining task
    // before the informers stop.
    settle_on_stop(core, io, &mut binds, &mut bind_checks, &mut dra_recoveries).await;
    binds.shutdown().await;
    dra_recoveries.shutdown().await;
    bind_checks.shutdown().await;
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

/// Starts the tasks the last event queued in `core`: claim recoveries
/// (failed binds, dropped ambiguous tickets, deallocations, start-up fences;
/// at most [`MAX_RECOVERY_TASKS`] at once) and bind checks.
fn spawn_queued<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    dra_recoveries: &mut JoinSet<(u64, DraRecoveryOutcome)>,
    bind_checks: &mut JoinSet<(BindCheck, BindEstablished)>,
) {
    let room = MAX_RECOVERY_TASKS.saturating_sub(dra_recoveries.len());
    for job in core.take_dra_recoveries_up_to(room) {
        dra_recoveries.spawn(io.recover_claim(job));
    }
    for check in core.take_bind_checks() {
        bind_checks.spawn(io.establish_bind(check));
    }
}

/// Orderly stop of the DRA plugin.
///
/// Guarantee: when this returns with [`SchedulerCore::dra_outstanding`]
/// `== 0`, **no claim write of this scheduler can commit any more** — a
/// successor may allocate at once. It gets there without issuing anything
/// new:
///
/// 1. every bind ticket is retired ([`SchedulerCore::retire_binds`]): a
///    bind task that has not sent `pods/binding` stops, settles the claim
///    write it may have in flight (the metadata fence of
///    [`crate::DraClaimRecovery`]) and rolls back what it wrote; a task
///    already past that point finishes its binding normally;
/// 2. bind completions and the claim recoveries they leave are run to the
///    end — nothing is aborted while it has a write outstanding.
///
/// The wait is bounded by [`DraOptions::prebind_timeout`] from the stop
/// signal. If the API is unreachable for that long the remaining tasks are
/// aborted with their writes unsettled — the same state a **crash** leaves.
/// That case is not this instance's to solve any more: the next instance
/// fences every claim such a write could still land on before it admits an
/// allocation ([`DraControllerState::fence_startup_claims`]).
///
/// Ambiguous binds are left as they are: all their claim writes were
/// acknowledged, so pod and claims are consistent whether or not the
/// binding lands; the next instance sees the claims allocated to and
/// reserved for the pod.
async fn settle_on_stop<C: RkClient + Clone + Send + Sync + 'static>(
    core: &mut SchedulerCore<TokioClock>,
    io: &Io<C>,
    binds: &mut JoinSet<BindDone>,
    bind_checks: &mut JoinSet<(BindCheck, BindEstablished)>,
    dra_recoveries: &mut JoinSet<(u64, DraRecoveryOutcome)>,
) {
    let Some(opts) = io.dra_opts else {
        return;
    };
    core.retire_binds();
    let now = tokio::time::Instant::now();
    let deadline = now.checked_add(opts.prebind_timeout).unwrap_or(now);
    while core.dra_outstanding() > 0 {
        core.queue_ambiguous_bind_checks();
        for check in core.take_bind_checks() {
            bind_checks.spawn(io.establish_bind(check));
        }
        for job in core.take_dra_recoveries() {
            dra_recoveries.spawn(io.recover_claim(job));
        }
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            Some(done) = binds.join_next(), if !binds.is_empty() => {
                if let Ok(done) = done {
                    let report = done.report();
                    let req = &done.req;
                    core.on_bind_completion(&req.key, &req.uid, req.attempt, report, None);
                }
            }
            Some(done) = bind_checks.join_next(), if !bind_checks.is_empty() => {
                if let Ok((check, established)) = done {
                    core.on_bind_established(&check, &established);
                }
            }
            Some(done) = dra_recoveries.join_next(), if !dra_recoveries.is_empty() => {
                on_recovery_done(core, done.ok());
            }
            else => break,
        }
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

/// Message of a bind request carrying DRA PreBind work while the
/// `DynamicResources` plugin options are absent.
pub const DRA_PREBIND_DISABLED: &str = "running PreBind plugin \"DynamicResources\": the bind \
     request carries ResourceClaim writes but DRA options are not configured";

/// The bind task's API work for `req` without DRA options: `VolumeBinding`
/// PreBind (when `req` carries a plan and `volume_opts` enables the plugin),
/// then `POST pods/<name>/binding`. A request carrying a DRA plan is
/// rejected ([`DRA_PREBIND_DISABLED`]) before any write.
///
/// # Errors
///
/// See [`prebind_and_bind_with_dra`].
pub async fn prebind_and_bind<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &BindRequest,
    volume_opts: Option<VolumeBindingOptions>,
) -> Result<Result<Status, ClientError>, String> {
    prebind_and_bind_with_dra(client, ctx, req, volume_opts, None).await
}

/// Runs `VolumeBinding` PreBind and `DynamicResources` PreBind before
/// `POST pods/<name>/binding`.
///
/// A retired ticket ([`BindRequest::retired`] closed) never issues a new
/// write or a binding: retirement is checked synchronously before each
/// PreBind and before `pods/binding`, and while PreBind runs a ready
/// retirement always wins (`biased` select). DRA writes are recorded in the
/// plan's shared [`crate::DraWriteLog`]; on a DRA PreBind error, timeout or
/// cancellation they are reconciled and rolled back here (outside the
/// cancellable future) before returning.
///
/// # Errors
///
/// `Err(message)`: a DRA plan without `dra_opts` ([`DRA_PREBIND_DISABLED`],
/// nothing written), PreBind failed, or the ticket was retired
/// ([`PREBIND_CANCELLED`]); no binding was issued. `Ok(result)` carries the
/// `pods/binding` outcome (the caller rolls the DRA writes back if it
/// definitely failed).
pub async fn prebind_and_bind_with_dra<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &BindRequest,
    volume_opts: Option<VolumeBindingOptions>,
    dra_opts: Option<DraOptions>,
) -> Result<Result<Status, ClientError>, String> {
    let dra = match (req.dra.as_deref(), dra_opts) {
        (Some(_), None) => return Err(DRA_PREBIND_DISABLED.to_owned()),
        (Some(plan), Some(opts)) => Some((plan, opts)),
        (None, _) => None,
    };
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
    if let Some((plan, opts)) = dra {
        if ticket_is_retired(req.retired.as_ref()) {
            return Err(PREBIND_CANCELLED.to_owned());
        }
        let work = Box::pin(bind_pod_dra(client, ctx, plan, opts));
        let res = tokio::select! {
            biased;
            () = ticket_retired(req.retired.clone()) => Err(PREBIND_CANCELLED.to_owned()),
            r = work => r,
        };
        let prebind_err = match res {
            Err(m) => Some(m),
            Ok(()) if ticket_is_retired(req.retired.as_ref()) => Some(PREBIND_CANCELLED.to_owned()),
            Ok(()) => None,
        };
        if let Some(m) = prebind_err {
            // Reconcile live Pod assignment BEFORE rolling back claims so a
            // competing bind during PreBind (e.g. while waiting on driver
            // binding conditions or on ticket retirement) never strips a
            // running pod's claim reservations.
            if should_rollback_dra_after_prebind_error(
                client,
                ctx,
                &req.pod.0,
                &req.uid,
                plan,
                opts.claim_request_timeout,
            )
            .await
            {
                Box::pin(rollback_dra_claims(client, ctx, plan, opts)).await;
            }
            return Err(m);
        }
    }
    if ticket_is_retired(req.retired.as_ref()) {
        return Err(PREBIND_CANCELLED.to_owned());
    }
    let pod = &req.pod.0;
    let mut binding = binding_for(pod, &req.node);
    if let Some(rv) = req.dra.as_deref().and_then(DraPreBindPlan::live_pod_rv) {
        binding.0.metadata.resource_version = rv;
    }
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
    report_watch_confirmed(core, io, reports, stats);
}

/// Applies a finished claim recovery task (`None`: it was cancelled).
fn on_recovery_done<K: Clock>(
    core: &mut SchedulerCore<K>,
    done: Option<(u64, DraRecoveryOutcome)>,
) {
    if let Some((id, outcome)) = done {
        core.on_dra_recovered(id, &outcome);
    }
}

/// Applies what a bind check established (`None`: the task was cancelled);
/// a bind that landed late is reported like a watch-confirmed one.
fn on_bind_check_done<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    reports: &mut Reports,
    stats: &mut RunStats,
    done: Option<(BindCheck, BindEstablished)>,
) {
    if let Some((check, established)) = done {
        core.on_bind_established(&check, &established);
        report_watch_confirmed(core, io, reports, stats);
    }
}

/// Reports the binds `core` confirmed without a `pods/binding` completion.
fn report_watch_confirmed<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    reports: &mut Reports,
    stats: &mut RunStats,
) {
    for c in core.take_watch_confirmed() {
        on_watch_confirmed(io, reports, stats, c);
    }
}

/// Seeds `core` from lister snapshots: namespaces, nodes, selector sources,
/// then pods.
fn seed_core<K: Clock>(
    core: &mut SchedulerCore<K>,
    (ns_inf, node_inf, gated): SeedFeeds<'_>,
    spread_inf: Option<&SpreadInformers>,
    pods: &Lister<PodObject>,
) {
    let ns_snap = ns_inf.lister().snapshot();
    core.seed_namespaces(&ns_snap.list_all(), ns_snap.last_resource_version());
    let node_snap = node_inf.lister().snapshot();
    if gated {
        // F-326 r11-r13: this run's renewal gate holds every Node of its
        // initial LIST before the Nodes are seeded and before the first
        // cycle; its Lease LIST seeds it later ([`Gates`], D38).
        core.hold_listed_nodes(&node_snap.list_all());
    }
    core.seed_nodes(&node_snap.list_all(), node_snap.last_resource_version());
    if let Some(i) = spread_inf {
        seed_spread(core, i);
    }
    let pod_snap = pods.snapshot();
    core.seed_pods(&pod_snap.list_all(), pod_snap.last_resource_version());
}

/// The informers [`seed_core`] seeds from: Namespaces and Nodes, and
/// whether a renewal gate holds the listed Nodes.
type SeedFeeds<'a> = (
    &'a SharedIndexInformer<NamespaceObject>,
    &'a SharedIndexInformer<NodeObject>,
    bool,
);

/// A node Lease informer, its own factory and its live subscription
/// ([`lease_feed`]).
type LeaseFeed<C> = (
    SharedInformerFactory<C>,
    SharedIndexInformer<LeaseObject>,
    EventSubscription<LeaseObject>,
);

/// F-326 r11-r13: the renewal gate's node Lease informer
/// (`kube-node-lease` only, read as [`RenewalGateOptions::lease_identity`],
/// else as `ctx`), in a factory of its own so the first cycle never waits
/// for its sync (D38), relisting after
/// [`LEASE_WATCH_FAILURES_BEFORE_RELIST`] watch failures, reporting to
/// [`RenewalGateOptions::on_lease_feed_health`]; and its live subscription.
/// `None` without a gate.
fn lease_feed<C: RkClient + Clone + Send + Sync + 'static>(
    client: &C,
    ctx: &RequestContext,
    gate: Option<&RenewalGateOptions>,
    sub: SubscriptionConfig,
) -> Result<Option<LeaseFeed<C>>, InformerError> {
    let Some(g) = gate else {
        return Ok(None);
    };
    let lease_ctx = g
        .lease_identity
        .clone()
        .map_or_else(|| ctx.clone(), RequestContext::new);
    let mut cfg = InformerConfig::new()
        .with_request_context(lease_ctx)
        .with_scope(NamespaceScope::namespaced(NODE_LEASE_NAMESPACE))
        .with_relist_after_watch_failures(LEASE_WATCH_FAILURES_BEFORE_RELIST);
    if let Some(hook) = &g.on_lease_feed_health {
        cfg = cfg.with_feed_health(hook.clone(), DEFAULT_FEED_WARN_AFTER);
    }
    let factory = SharedInformerFactory::new(client.clone());
    let inf = factory.informer_with::<LeaseObject>(cfg)?;
    let live = inf.subscribe(sub)?;
    Ok(Some((factory, inf, live)))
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
        Some(CycleOutcome::Preempt(req)) => {
            stats.preemptions += 1;
            reports.submit(io, stats, ReportJob::Preempt(Box::new(req)));
        }
        Some(CycleOutcome::Unschedulable(rep)) => {
            stats.unschedulable += 1;
            let job = ReportJob::Failure {
                key: rep.key,
                pod: rep.pod,
                kind: ReportKind::Unschedulable,
                message: rep.message,
                clear_nominated_node: rep.clear_nominated_node,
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
                clear_nominated_node: false,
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
    let report = done.report();
    let BindDone { req, result, .. } = done;
    let outcome = report.outcome;
    let message = match result {
        BindResult::Bound => None,
        BindResult::BoundElsewhere(m) | BindResult::Failed(m) | BindResult::Unknown(m) => Some(m),
    };
    match core.on_bind_completion(&req.key, &req.uid, req.attempt, report, assume_deadline) {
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
        (BindOutcome::BoundElsewhere, _) => {}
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
                message: bind_failure_message(&message),
                clear_nominated_node: false,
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

fn on_report_done<C: RkClient + Clone + Send + Sync + 'static, K: Clock>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    stats: &mut RunStats,
    done: ReportDone,
) {
    if !done.event_ok {
        stats.event_failures += 1;
    }
    stats.victims_evicted += done.victims_evicted;
    // The observer's pod key is only rendered for a notification actually
    // sent: a `Scheduled` report (every bound pod) and a patched
    // `SchedulerError` report send none.
    if let Some((uid, attempt_id, result)) = &done.preemption {
        core.on_preemption_done(&done.key, uid, *attempt_id, &done.nominated_node, result);
        match result {
            PreemptionResult::Nominated { .. } => {}
            PreemptionResult::Failed(message) => {
                stats.preemption_failures += 1;
                io.notify(SchedulerEvent::PreemptionFailed {
                    pod: done.key.to_string(),
                    message: message.clone(),
                });
                return;
            }
            PreemptionResult::Cancelled => {
                stats.preemptions_cancelled += 1;
                io.notify(SchedulerEvent::PreemptionCancelled {
                    pod: done.key.to_string(),
                });
                return;
            }
        }
    }
    let event = match done.patch {
        PatchResult::Obsolete => {
            stats.obsolete_reports += 1;
            Some(SchedulerEvent::ReportObsolete {
                pod: done.key.to_string(),
            })
        }
        PatchResult::Failed(message) => {
            stats.status_patch_failures += 1;
            Some(SchedulerEvent::ReportFailed {
                pod: done.key.to_string(),
                message,
            })
        }
        PatchResult::Patched | PatchResult::NotNeeded => {
            if matches!(done.patch, PatchResult::Patched) {
                stats.status_patches += 1;
            }
            match done.kind {
                ReportKind::Unschedulable => Some(SchedulerEvent::Unschedulable {
                    pod: done.key.to_string(),
                    message: done.message,
                }),
                ReportKind::Preempted => Some(SchedulerEvent::Preempted {
                    pod: done.key.to_string(),
                    nominated_node: done.nominated_node,
                    victims: done.preempted_victims,
                }),
                ReportKind::Scheduled | ReportKind::SchedulerError => None,
            }
        }
    };
    if let Some(e) = event {
        io.notify(e);
    }
}

/// `PodScheduled=False` / `FailedScheduling` message of a bind attempt that
/// failed with `message` (PreBind or `pods/binding`).
fn bind_failure_message(message: &str) -> String {
    format!("binding rejected: {message}")
}

/// Ends the expected-node nomination `expected` of the failed bind attempt
/// `req` ([`end_expected_node`]): the nomination is cleared and — unless the
/// attempt was cancelled (ticket retired: its failure is not reported) —
/// `PodScheduled=False` is recorded with the failure report's own message in
/// the same patch. `req.pod` then becomes the pod as patched, so that the
/// failure report (computed from `req.pod`) finds its condition in place
/// instead of being dropped as obsolete because of the nomination patch.
async fn end_expectation<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &mut BindRequest,
    expected: Option<(Pod, Duration)>,
    message: &str,
) {
    let Some((nominated, limit)) = expected else {
        return;
    };
    let message = (!ticket_is_retired(req.retired.as_ref())).then(|| bind_failure_message(message));
    let patched = end_expected_node(client, ctx, &nominated, message.as_deref(), limit).await;
    if let (Some(p), Some(_)) = (patched, message) {
        req.pod = Arc::new(PodObject(p));
    }
}

/// Unique Event-name suffix (wall-clock nanos, bumped per call).
pub(crate) fn event_suffix() -> u64 {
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

/// Reconciles live Pod assignment after a DRA PreBind error or ticket
/// retirement BEFORE rolling back claims. Returns `true` only when it is safe
/// to roll back (no claim writes were recorded, or the live Pod is confirmed
/// gone / replaced, or unbound **and fenced**). If the same Pod UID is
/// already bound on any node, records `pod_bound_on` and returns `false` so
/// the running Pod keeps its claim reservations; on a transient Pod `GET`
/// failure after claims were written, records `pod_reconcile_unknown` and
/// returns `false`.
///
/// An unbound observation alone proves nothing about the future: a
/// competing bind against that same Pod `resourceVersion` could still commit
/// before the rollback removes `reservedFor` and the allocation. The observed
/// version is therefore fenced first ([`fence_observed_pod_unbound`]); if the
/// fence loses to a competing bind, the bound Pod's claims are adopted.
async fn should_rollback_dra_after_prebind_error<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pod: &Pod,
    uid: &str,
    plan: &DraPreBindPlan,
    limit: Duration,
) -> bool {
    if plan.pod_bound_on().is_some() {
        return false;
    }
    let touched = {
        let log = plan.lock_log();
        !log.entries.is_empty() || log.in_flight.is_some()
    };
    if !touched {
        return false;
    }
    let get_opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&pod.metadata.namespace),
        &pod.metadata.name,
        &get_opts,
    );
    match tokio::time::timeout(limit, get).await {
        Ok(Ok(p)) => {
            if p.0.metadata.uid != uid {
                return true;
            }
            if !p.0.spec.node_name.is_empty() {
                crate::dra::record_bound_pod(plan, &p.0);
                return false;
            }
            match fence_observed_pod_unbound(client, ctx, p.0, limit).await {
                ObservedPodFence::Fenced(patched) => {
                    plan.lock_log().fenced_pod = patched;
                    true
                }
                ObservedPodFence::Bound(pod) => {
                    crate::dra::record_bound_pod(plan, &pod);
                    false
                }
                ObservedPodFence::Unknown => {
                    plan.lock_log().pod_reconcile_unknown = true;
                    false
                }
            }
        }
        Ok(Err(e)) if e.is_not_found() => true,
        Ok(Err(_)) | Err(_) => {
            plan.lock_log().pod_reconcile_unknown = true;
            false
        }
    }
}

/// Reconciles a failed or ambiguous `pods/binding` response via a bounded
/// `GET` of the pod so a competing bind on this or another node preserves
/// DRA claims instead of rolling them back (Finding 2).
async fn reconcile_bind_error<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &BindRequest,
    reconcile_timeout: Duration,
    message: String,
    ambiguous: bool,
) -> (BindResult, Option<tokio::time::Instant>) {
    let pod = &req.pod.0;
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(reconcile_timeout)
        .or_else(|| now.checked_add(MAX_ASSUME_TTL))
        .unwrap_or(now);
    let get_opts = GetOptions::default();
    let get = client.get_typed::<PodObject>(
        ctx,
        NamespaceScope::namespaced(&pod.metadata.namespace),
        &pod.metadata.name,
        &get_opts,
    );
    let res = tokio::time::timeout_at(deadline, get).await;
    if let (Ok(Ok(p)), Some(plan)) = (&res, req.dra.as_deref()) {
        // Bound (by this attempt or a competing binder): adoption keeps only
        // the claims the bound Pod references (`finish_attempt`).
        if p.0.metadata.uid == *req.uid && !p.0.spec.node_name.is_empty() {
            crate::dra::record_bound_pod(plan, &p.0);
        }
    }
    match res {
        Ok(Ok(p)) => match bind_verdict(Some(&p.0), &req.uid, &req.node) {
            BindVerdict::Bound => (BindResult::Bound, ambiguous.then_some(deadline)),
            BindVerdict::BoundElsewhere => (
                BindResult::BoundElsewhere(message),
                ambiguous.then_some(deadline),
            ),
            BindVerdict::NotBound => (BindResult::Failed(message), ambiguous.then_some(deadline)),
            BindVerdict::Unknown if ambiguous => (BindResult::Unknown(message), Some(deadline)),
            BindVerdict::Unknown => (BindResult::Failed(message), None),
        },
        Ok(Err(g)) if g.is_not_found() => {
            (BindResult::Failed(message), ambiguous.then_some(deadline))
        }
        Ok(Err(_)) | Err(_) => (BindResult::Unknown(message), Some(deadline)),
    }
}

async fn clear_nomination_after_bind<C: RkClient>(client: &C, ctx: &RequestContext, pod: &Pod) {
    let target = ObjectRef::namespaced(
        PodObject::gvr(),
        &pod.metadata.namespace,
        &pod.metadata.name,
    );
    let body = clear_nominated_node_patch(&pod.metadata.uid, "");
    drop(
        client
            .patch_subresource(
                ctx,
                &target,
                &Subresource::Status,
                PatchBody::strategic_merge_patch(body),
                &PatchOptions::default(),
            )
            .await,
    );
}

async fn finish_prebind_error<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    mut req: BindRequest,
    mut expected: Option<(Pod, Duration)>,
    message: String,
) -> BindDone {
    if let Some(bound_node) = req.dra.as_deref().and_then(DraPreBindPlan::pod_bound_on) {
        let result = if bound_node == req.node {
            if expected.is_some() || !req.pod.0.status.nominated_node_name.is_empty() {
                clear_nomination_after_bind(client, ctx, &req.pod.0).await;
            }
            BindResult::Bound
        } else {
            BindResult::BoundElsewhere(message)
        };
        return BindDone {
            bind_rv: String::new(),
            req,
            result,
            assume_deadline: None,
        };
    }
    if req
        .dra
        .as_deref()
        .is_some_and(DraPreBindPlan::pod_reconcile_unknown)
    {
        return BindDone {
            bind_rv: String::new(),
            req,
            result: BindResult::Unknown(message),
            assume_deadline: None,
        };
    }
    rebase_on_fenced_pod(&mut req, &mut expected);
    Box::pin(end_expectation(client, ctx, &mut req, expected, &message)).await;
    BindDone {
        bind_rv: String::new(),
        req,
        result: BindResult::Failed(message),
        assume_deadline: None,
    }
}

/// The pre-rollback fence ([`fence_observed_pod_unbound`]) advanced the
/// Pod's `resourceVersion` with this attempt's own write. Its failure report
/// and nomination clear must build on that version, not on the pre-fence
/// snapshot (which would now only `409`). The expected-node snapshot is
/// rebased only while the fenced Pod still carries the very nomination it
/// recorded, so a nomination another writer moved is never cleared.
fn rebase_on_fenced_pod(req: &mut BindRequest, expected: &mut Option<(Pod, Duration)>) {
    let Some(fenced) = req
        .dra
        .as_deref()
        .and_then(|plan| plan.lock_log().fenced_pod.take())
    else {
        return;
    };
    if fenced.metadata.uid != req.pod.0.metadata.uid || !fenced.spec.node_name.is_empty() {
        return;
    }
    if let Some((nominated, _)) = expected.as_mut() {
        if nominated.metadata.uid == fenced.metadata.uid
            && nominated.status.nominated_node_name == fenced.status.nominated_node_name
        {
            nominated.clone_from(&*fenced);
        }
    }
    req.pod = Arc::new(PodObject(*fenced));
}

/// The bind task of one attempt (see `Io::bind`): nomination, PreBind,
/// `pods/binding`, and reconciliation of a failed or ambiguous binding.
async fn run_bind_attempt<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    mut req: BindRequest,
    reconcile_timeout: Duration,
    volume_opts: Option<VolumeBindingOptions>,
    dra_opts: Option<DraOptions>,
) -> BindDone {
    // Upstream `bindingCycle` (`NominatedNodeNameForExpectation`): a
    // pod whose PreBind has ResourceClaim work publishes the node it
    // is being bound to while that work — e.g. a binding-condition
    // wait — runs.
    let expected = match (req.dra.as_deref(), dra_opts) {
        (Some(plan), Some(o)) if !ticket_is_retired(req.retired.as_ref()) => {
            let limit = o.claim_request_timeout;
            let nominated = Box::pin(nominate_expected_node(
                client, ctx, &req.pod.0, &req.node, limit,
            ))
            .await;
            if let Some(ref p) = nominated {
                if let Err(m) = crate::dra::verify_pod_slots(p, plan) {
                    let m = format!("running PreBind plugin: {m}");
                    let exp = Some((p.clone(), limit));
                    return Box::pin(finish_prebind_error(client, ctx, req, exp, m)).await;
                }
                req.pod = Arc::new(PodObject(p.clone()));
            }
            nominated.map(|p| (p, limit))
        }
        _ => None,
    };
    // `VolumeBinding` + `DynamicResources` PreBind before `pods/binding`.
    let res = match Box::pin(prebind_and_bind_with_dra(
        client,
        ctx,
        &req,
        volume_opts,
        dra_opts,
    ))
    .await
    {
        Ok(res) => res,
        Err(m) => {
            let m = format!("running PreBind plugin: {m}");
            return Box::pin(finish_prebind_error(client, ctx, req, expected, m)).await;
        }
    };
    if let Some(rv) = req.dra.as_deref().and_then(DraPreBindPlan::live_pod_rv) {
        let mut updated = req.pod.0.clone();
        updated.metadata.resource_version = rv;
        req.pod = Arc::new(PodObject(updated));
    }
    // Exactly the version `pods/binding` was sent with (the live PreBind
    // version when there is one, else the nominated / scheduled Pod's):
    // reported with the outcome, whatever the failure path rebases `req`
    // on afterwards.
    let bind_rv = req.pod.0.metadata.resource_version.clone();
    let (result, assume_deadline) = match res {
        Ok(status) if status.status != "Failure" => (BindResult::Bound, None),
        Ok(status) if req.dra.is_some() => {
            reconcile_bind_error(client, ctx, &req, reconcile_timeout, status.message, false).await
        }
        Ok(status) => (BindResult::Failed(status.message), None),
        Err(e) if bind_error_is_ambiguous(&e) => {
            reconcile_bind_error(
                client,
                ctx,
                &req,
                reconcile_timeout,
                e.message().to_owned(),
                true,
            )
            .await
        }
        Err(e) if req.dra.is_some() => {
            reconcile_bind_error(
                client,
                ctx,
                &req,
                reconcile_timeout,
                e.message().to_owned(),
                false,
            )
            .await
        }
        Err(e) => (BindResult::Failed(e.message().to_owned()), None),
    };
    let mut done = Box::pin(finish_bind_attempt(
        client,
        ctx,
        req,
        expected,
        result,
        assume_deadline,
        dra_opts,
    ))
    .await;
    done.bind_rv = bind_rv;
    done
}

/// Applies a `pods/binding` outcome of [`run_bind_attempt`]: a definite
/// failure rolls the DRA claim writes back — fenced and adoption-aware — and
/// ends the expected-node nomination; a bind clears the nomination.
async fn finish_bind_attempt<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    mut req: BindRequest,
    expected: Option<(Pod, Duration)>,
    result: BindResult,
    assume_deadline: Option<tokio::time::Instant>,
    dra_opts: Option<DraOptions>,
) -> BindDone {
    let result = match result {
        BindResult::Failed(m) => {
            if let (Some(plan), Some(opts)) = (req.dra.as_deref(), dra_opts) {
                // A definitive `pods/binding` rejection read the Pod unbound,
                // but a competing binder can still commit at that observed
                // resourceVersion before the rollback strips `reservedFor`
                // and the allocation: exactly like a PreBind error, the
                // observed version is fenced first and a bound Pod's claims
                // are adopted ([`should_rollback_dra_after_prebind_error`]).
                if should_rollback_dra_after_prebind_error(
                    client,
                    ctx,
                    &req.pod.0,
                    &req.uid,
                    plan,
                    opts.claim_request_timeout,
                )
                .await
                {
                    Box::pin(rollback_dra_claims(client, ctx, plan, opts)).await;
                }
                let mut done = Box::pin(finish_prebind_error(client, ctx, req, expected, m)).await;
                if done.assume_deadline.is_none() {
                    done.assume_deadline = assume_deadline;
                }
                return done;
            }
            Box::pin(end_expectation(client, ctx, &mut req, expected, &m)).await;
            BindResult::Failed(m)
        }
        BindResult::Bound => {
            if expected.is_some() || !req.pod.0.status.nominated_node_name.is_empty() {
                clear_nomination_after_bind(client, ctx, &req.pod.0).await;
            }
            BindResult::Bound
        }
        other @ (BindResult::BoundElsewhere(_) | BindResult::Unknown(_)) => other,
    };
    BindDone {
        bind_rv: String::new(),
        req,
        result,
        assume_deadline,
    }
}

/// Runs one bind attempt for `req` exactly like the scheduler's bind task:
/// nomination, `VolumeBinding` / `DynamicResources` PreBind,
/// `POST pods/<name>/binding`, and reconciliation of a failed or ambiguous
/// binding — including the fenced, adoption-aware DRA rollback after a
/// definitive `pods/binding` rejection. Returns the request (rebased on any
/// Pod version the attempt wrote) and the [`BindReport`] to hand to
/// [`SchedulerCore::on_bind_completion`] as is: it carries the outcome
/// together with the Pod `resourceVersion` the binding was actually sent
/// with, which the completion records on the ticket — no separate
/// [`SchedulerCore::record_bind_rv`] call is needed (or possible to forget).
pub async fn run_bind<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: BindRequest,
    reconcile_timeout: Duration,
    volume_opts: Option<VolumeBindingOptions>,
    dra_opts: Option<DraOptions>,
) -> (BindRequest, BindReport) {
    let done = Box::pin(run_bind_attempt(
        client,
        ctx,
        req,
        reconcile_timeout,
        volume_opts,
        dra_opts,
    ))
    .await;
    let report = done.report();
    (done.req, report)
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
    /// `DynamicResources` PreBind options (`None`: plugin disabled).
    dra_opts: Option<DraOptions>,
}

impl<C: RkClient + Clone + Send + Sync + 'static> Io<C> {
    fn notify(&self, event: SchedulerEvent) {
        if let Some(tx) = &self.observer {
            // Best effort: a slow observer must never stall scheduling.
            drop(tx.try_send(event));
        }
    }

    /// Settles and rolls back what a failed bind left on a claim
    /// ([`recover_claim`]).
    fn recover_claim(
        &self,
        job: DraRecoveryJob,
    ) -> impl Future<Output = (u64, DraRecoveryOutcome)> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let opts = self.dra_opts.unwrap_or_default();
        async move {
            let id = job.id;
            (id, recover_claim(&client, &ctx, job, opts).await)
        }
    }

    /// Establishes whether `check`'s ambiguous bind landed
    /// ([`establish_bind`]); a read without an answer is repeated with a
    /// capped backoff (the node assumption and the claims are kept
    /// meanwhile).
    fn establish_bind(
        &self,
        check: BindCheck,
    ) -> impl Future<Output = (BindCheck, BindEstablished)> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let limit = self.reconcile_timeout;
        async move {
            let mut delay = Duration::from_millis(100);
            loop {
                if let Some(e) = establish_bind(&client, &ctx, &check, limit).await {
                    return (check, e);
                }
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(Duration::from_secs(10));
            }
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
        let dra_opts = self.dra_opts;
        async move {
            Box::pin(run_bind_attempt(
                &client,
                &ctx,
                req,
                reconcile_timeout,
                volume_opts,
                dra_opts,
            ))
            .await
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
                nominated_node: String::new(),
                preempted_victims: Vec::new(),
                victims_evicted: 0,
                preemption: None,
            }
        }
    }

    /// Executes `DefaultPreemption` (upstream `prepareCandidate`):
    ///
    /// 1. Before every victim write (status patch and `DELETE` alike) and
    ///    before the nomination patch, the preemptor is revalidated
    ///    (cancellation token still live; the lister still has the same UID,
    ///    unassigned, not terminating, [`scheduling_equal`] to the pod the
    ///    victims were computed for, and still holding the nomination and
    ///    effective requests they were computed with
    ///    ([`PreemptBasis::still_holds`])) — a stale preemptor never evicts
    ///    more pods nor publishes a nomination. A nomination onto this
    ///    preemption's own target node observed **before** the last victim
    ///    write is a foreign change like any other and cancels the run.
    /// 2. Each victim gets `DisruptionTarget=True` (reason
    ///    `PreemptionByScheduler`), then a graceful delete with a UID
    ///    precondition; `404` counts as already gone. A `409` proves nothing
    ///    by itself: the victim is re-read and only a replaced / terminating
    ///    one counts as gone, otherwise the write is retried
    ///    ([`VICTIM_EVICT_ATTEMPTS`]). Any other failure stops the
    ///    preemption: no nomination is published and the preemptor is
    ///    requeued.
    /// 3. Lower-priority nominees on the node lose their
    ///    `status.nominatedNodeName` (UID + RV preconditions).
    /// 4. The preemptor's `/status` gets `nominatedNodeName` +
    ///    `PodScheduled=False`; the acknowledged resourceVersion is reported
    ///    back ([`SchedulerCore::on_preemption_done`]).
    #[allow(clippy::too_many_lines)]
    fn preempt_report(
        &self,
        req: PreemptRequest,
    ) -> impl Future<Output = ReportDone> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let component = self.component.clone();
        let lister = self.pods.clone();
        let attempts = self.patch_attempts;
        async move {
            let p = &req.pod.0;
            let preemptor_live = || {
                !ticket_is_retired(req.cancel.as_ref())
                    && lister
                        .get(&p.metadata.namespace, &p.metadata.name)
                        .is_some_and(|cur| {
                            cur.0.metadata.uid == *req.uid
                                && cur.0.spec.node_name.is_empty()
                                && cur.0.metadata.deletion_timestamp.is_none()
                                && !is_terminal(&cur.0)
                                && !is_gated(&cur.0)
                                && scheduling_equal(&cur.0, p)
                                && req.basis.still_holds(&cur.0)
                        })
            };
            let mut victim_keys = Vec::with_capacity(req.victims.len());
            let mut evicted = 0u64;
            let mut result: Option<PreemptionResult> = None;
            for v in &req.victims {
                if !preemptor_live() {
                    result = Some(PreemptionResult::Cancelled);
                    break;
                }
                match evict_victim(
                    &client,
                    &ctx,
                    &component,
                    v,
                    (p, &*req.uid, &*req.basis),
                    &preemptor_live,
                )
                .await
                {
                    Ok(VictimEvict::Cancelled) => {
                        result = Some(PreemptionResult::Cancelled);
                        break;
                    }
                    Ok(evict) => {
                        evicted += 1;
                        victim_keys.push(v.key.to_string());
                        if matches!(evict, VictimEvict::Deleted) {
                            let mut vpod = Pod::default();
                            vpod.metadata.namespace.clone_from(&v.namespace);
                            vpod.metadata.name.clone_from(&v.name);
                            vpod.metadata.uid = v.uid.to_string();
                            let ev = pod_event(
                                &vpod,
                                &component,
                                EventType::Normal,
                                REASON_PREEMPTED,
                                "Preempting",
                                &format!(
                                    "Preempted by {}/{} on node {}",
                                    p.metadata.namespace, p.metadata.name, req.nominated_node
                                ),
                                event_suffix(),
                            );
                            drop(
                                client
                                    .create_typed(&ctx, &ev, &CreateOptions::default())
                                    .await,
                            );
                        }
                    }
                    Err(m) => {
                        result = Some(PreemptionResult::Failed(format!(
                            "preempting victim {}: {m}",
                            v.key
                        )));
                        break;
                    }
                }
            }
            if result.is_none() && !preemptor_live() {
                result = Some(PreemptionResult::Cancelled);
            }
            if result.is_none() {
                // Every victim write is done and the preemptor still held
                // the basis: only from here on is a nomination onto the
                // target node this run's own.
                req.basis.begin_publish();
                for n in &req.clear_nominees {
                    let target = ObjectRef::namespaced(PodObject::gvr(), &n.namespace, &n.name);
                    let body = clear_nominated_node_patch(&n.uid, &n.resource_version);
                    drop(
                        client
                            .patch_subresource(
                                &ctx,
                                &target,
                                &Subresource::Status,
                                PatchBody::strategic_merge_patch(body),
                                &PatchOptions::default(),
                            )
                            .await,
                    );
                }
            }
            let message = match &result {
                Some(PreemptionResult::Failed(m)) => format!("{}; {m}", req.message),
                _ => req.message.clone(),
            };
            let event_ok = if matches!(result, Some(PreemptionResult::Cancelled)) {
                true
            } else {
                let fail_ev = pod_event(
                    p,
                    &component,
                    EventType::Warning,
                    REASON_FAILED_SCHEDULING,
                    "Scheduling",
                    &message,
                    event_suffix(),
                );
                client
                    .create_typed(&ctx, &fail_ev, &CreateOptions::default())
                    .await
                    .is_ok()
            };
            let (patch, result) = match result {
                Some(r) => (PatchResult::NotNeeded, r),
                None => {
                    let current = lister.get(&p.metadata.namespace, &p.metadata.name);
                    if !preemptor_live() || !report_is_current(current.as_deref().map(|c| &c.0), p)
                    {
                        (PatchResult::Obsolete, PreemptionResult::Cancelled)
                    } else if has_pod_scheduled_false(p, REASON_UNSCHEDULABLE, &req.message)
                        && p.status.nominated_node_name == req.nominated_node
                    {
                        let ack_rv = current
                            .as_deref()
                            .and_then(|c| c.0.metadata.resource_version.parse().ok());
                        (
                            PatchResult::NotNeeded,
                            PreemptionResult::Nominated { ack_rv },
                        )
                    } else {
                        let (patch, ack_rv) = patch_pod_status(
                            &client,
                            &ctx,
                            p,
                            REASON_UNSCHEDULABLE,
                            &req.message,
                            Some(&req.nominated_node),
                            attempts,
                        )
                        .await;
                        let result = match &patch {
                            PatchResult::Patched | PatchResult::NotNeeded => {
                                PreemptionResult::Nominated { ack_rv }
                            }
                            PatchResult::Obsolete => PreemptionResult::Cancelled,
                            PatchResult::Failed(m) => PreemptionResult::Failed(m.clone()),
                        };
                        (patch, result)
                    }
                }
            };
            ReportDone {
                key: req.key,
                kind: ReportKind::Preempted,
                message,
                event_ok,
                patch,
                nominated_node: req.nominated_node,
                preempted_victims: victim_keys,
                victims_evicted: evicted,
                preemption: Some((req.uid, req.attempt_id, result)),
            }
        }
    }

    /// `FailedScheduling` Event, then (when the pod is unchanged since the
    /// cycle and the condition or nomination differs) a `PodScheduled=False`
    /// status patch with UID + resourceVersion preconditions, retried on
    /// transient errors.
    fn failure_report(
        &self,
        key: Arc<str>,
        pod: Arc<PodObject>,
        kind: ReportKind,
        message: String,
        clear_nominated_node: bool,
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
            let clear_needed = clear_nominated_node && !p.status.nominated_node_name.is_empty();
            let nominated_patch = clear_needed.then_some("");
            let patch = if !report_is_current(current.as_deref().map(|c| &c.0), p) {
                PatchResult::Obsolete
            } else if has_pod_scheduled_false(p, reason, &message) && !clear_needed {
                PatchResult::NotNeeded
            } else {
                patch_pod_status(
                    &client,
                    &ctx,
                    p,
                    reason,
                    &message,
                    nominated_patch,
                    attempts,
                )
                .await
                .0
            };
            ReportDone {
                key,
                kind,
                message,
                event_ok,
                patch,
                nominated_node: String::new(),
                preempted_victims: Vec::new(),
                victims_evicted: 0,
                preemption: None,
            }
        }
    }
}

async fn patch_pod_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    p: &Pod,
    reason: &str,
    message: &str,
    nominated_node: Option<&str>,
    attempts: u32,
) -> (PatchResult, Option<u64>) {
    let target = ObjectRef::namespaced(PodObject::gvr(), &p.metadata.namespace, &p.metadata.name);
    let body = pod_status_patch_with_nomination(
        &p.metadata.uid,
        &p.metadata.resource_version,
        reason,
        message,
        nominated_node,
        SystemTime::now(),
    );
    let mut attempt = 0;
    loop {
        attempt += 1;
        let res = client
            .patch_subresource(
                ctx,
                &target,
                &Subresource::Status,
                PatchBody::strategic_merge_patch(body.clone()),
                &PatchOptions::default(),
            )
            .await;
        match res {
            Ok(raw) => {
                let rv = if raw.resource_version.is_empty() {
                    PodObject::decode(&raw.body)
                        .ok()
                        .and_then(|o| o.0.metadata.resource_version.parse().ok())
                } else {
                    raw.resource_version.parse().ok()
                };
                break (PatchResult::Patched, rv);
            }
            Err(e) if e.is_conflict() || e.is_not_found() => break (PatchResult::Obsolete, None),
            Err(e) if e.is_retryable() && attempt < attempts => {
                tokio::time::sleep(patch_retry_delay(attempt)).await;
            }
            Err(e) => break (PatchResult::Failed(e.message().to_owned()), None),
        }
    }
}
