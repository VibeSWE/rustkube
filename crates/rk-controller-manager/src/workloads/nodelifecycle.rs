//! NodeLifecycle controller (upstream `pkg/controller/nodelifecycle` plus
//! the `tainteviction` NoExecute taint manager).
//!
//! * **Health:** a node's probe time (on the injected monotonic clock) is
//!   refreshed whenever its `Ready` condition's `lastHeartbeatTime` or
//!   status changes, OR its `kube-node-lease/<node>` Lease's
//!   `spec.renewTime` advances (upstream `tryUpdateNodeHealth`: kubelets
//!   post the Ready condition only every 5 minutes or on change, and renew
//!   the Lease every 10s). The Lease informer is a startup sync barrier.
//!   Past `node-monitor-grace-period` (50s, the upstream v1.37 default;
//!   the 60s startup grace while `Ready` was never posted) the controller
//!   — after a live `GET` of the node's Lease confirms the informer is not
//!   merely lagging behind a newer renewal (upstream's circuit breaker:
//!   a newer live `renewTime` counts as the heartbeat, a newer
//!   `resourceVersion` suspends the decision until the informer catches
//!   up, and a failed read retries later) — marks `Ready`,
//!   `MemoryPressure`, `DiskPressure` and `PIDPressure` `Unknown`
//!   (`NodeStatusUnknown` / `NodeStatusNeverUpdated`) and marks the node's
//!   pods `Ready=False` (upstream `MarkPodsNotReady`).
//!   Opt-in ([`NodeLifecycleConfig::seed_persisted_heartbeat`]): a node that
//!   already existed when the controller started is NOT handed a fresh
//!   grace period — its probe starts as old as its newest persisted
//!   heartbeat (Lease `renewTime`, `Ready.lastHeartbeatTime`, or its
//!   creation), so a worker that died while the control plane was down is
//!   judged on its real age after a restart.
//! * **NoSchedule taints** mirror conditions: `not-ready` (`Ready=False`,
//!   or NO `Ready` condition at all: a node that never reported `Ready`
//!   keeps the admission-added `not-ready` taint even while it renews its
//!   Lease), `unreachable` (`Ready=Unknown`), `memory-pressure`, `disk-pressure`,
//!   `pid-pressure`, `network-unavailable`, and `unschedulable`
//!   (`spec.unschedulable`).
//! * **NoExecute taints** `not-ready` / `unreachable` (with `timeAdded`)
//!   are added through a per-zone token bucket (burst 1): `evictionRate`
//!   (0.1/s) in healthy zones, `secondaryEvictionRate` (0.01/s) in
//!   partially disrupted zones larger than `largeClusterSizeThreshold` (50),
//!   0 in smaller partially disrupted zones (nodes labelled
//!   `node.kubernetes.io/exclude-disruption` are not counted toward any
//!   zone's health, yet their zone — and its token bucket — still exists
//!   across syncs); when EVERY zone is fully
//!   disrupted the controller assumes a control-plane network problem and
//!   removes the NoExecute taints instead. Swapping `not-ready` ↔
//!   `unreachable` and removal on recovery are immediate.
//! * **Taint eviction:** a pod not tolerating a NoExecute taint is deleted
//!   at once (UID precondition); otherwise its eviction is SCHEDULED at
//!   `firstObserved + min(tolerationSeconds)` (`0` = immediately, absent =
//!   never). The scheduled deadline is stored per pod UID and kept across
//!   re-syncs and bounded-to-bounded taint swaps (upstream
//!   `processPodOnNode` keeps an existing scheduled eviction: `not-ready`
//!   30s → `unreachable` 300s still evicts at the original 30s deadline,
//!   and the reverse keeps its 300s one); it is cancelled only once the
//!   NoExecute taints go away or the toleration becomes unbounded. Pods without
//!   their own `not-ready` / `unreachable` NoExecute toleration get the
//!   `DefaultTolerationSeconds` (300s, configurable) default. Before the
//!   delete the pod gets `DisruptionTarget=True` (`DeletionByTaintManager`,
//!   upstream `addConditionAndDeletePod`; message and `observedGeneration`
//!   refreshed whenever they differ).
//! * Pods are looked up per node through a `spec.nodeName` index.
//!
//! Every deadline is scheduled on a [`DeadlineTimer`] over the injected
//! [`RuntimeClock`](rk_controller_runtime::RuntimeClock), so tests drive
//! the controller with a manual clock and zero real sleeps.

use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_coordination::Lease;
use rk_api_core::{Node, Pod, PodCondition, Taint, Toleration};
use rk_api_meta::{MicroTime, Time};
use rk_client_api::{GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeInstant, WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::gc::is_stale_rv;
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_not_found, is_pod_ready, time_add_secs};
use crate::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_DISK_PRESSURE, TAINT_MEMORY_PRESSURE, TAINT_NETWORK_UNAVAILABLE,
    TAINT_NOT_READY, TAINT_PID_PRESSURE, TAINT_UNREACHABLE, TAINT_UNSCHEDULABLE, delete_with_uid,
    node_condition, tolerates_taint, until,
};
use crate::workloads::timer::DeadlineTimer;

type NodeObj = Kube<Node>;
type PodObj = Kube<Pod>;

/// Upstream v1.37 `--node-monitor-grace-period` default.
pub const DEFAULT_NODE_MONITOR_GRACE_PERIOD: Duration = Duration::from_secs(50);
/// Upstream `nodeMonitorPeriod`: re-check cadence for rate-limited taints.
pub const NODE_MONITOR_PERIOD: Duration = Duration::from_secs(5);
/// `topology.kubernetes.io/zone`.
pub const ZONE_LABEL: &str = "topology.kubernetes.io/zone";
/// `topology.kubernetes.io/region`.
pub const REGION_LABEL: &str = "topology.kubernetes.io/region";
/// Namespace of the per-node heartbeat Leases.
pub const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";
/// Nodes with this label count in no zone (upstream
/// `isNodeExcludedFromDisruptionChecks`).
pub const EXCLUDE_DISRUPTION_LABEL: &str = "node.kubernetes.io/exclude-disruption";
/// Pod condition set before a taint-manager eviction.
pub const DISRUPTION_TARGET: &str = "DisruptionTarget";
/// `DeletionByTaintManager`.
pub const REASON_DELETION_BY_TAINT_MANAGER: &str = "DeletionByTaintManager";
/// Pod-informer index: `spec.nodeName`.
pub const POD_NODE_NAME_INDEX: &str = "rk-nodelifecycle-spec.nodeName";
/// Conditions marked `Unknown` when the kubelet stops posting status.
const WATCHED_CONDITIONS: [&str; 4] = ["Ready", "MemoryPressure", "DiskPressure", "PIDPressure"];
/// NoSchedule taint keys owned by this controller.
pub const MANAGED_NO_SCHEDULE: [&str; 7] = [
    TAINT_NOT_READY,
    TAINT_UNREACHABLE,
    TAINT_MEMORY_PRESSURE,
    TAINT_DISK_PRESSURE,
    TAINT_PID_PRESSURE,
    TAINT_NETWORK_UNAVAILABLE,
    TAINT_UNSCHEDULABLE,
];

/// NodeLifecycle tuning (upstream kube-controller-manager flags).
#[derive(Clone, Debug)]
pub struct NodeLifecycleConfig {
    /// `--node-monitor-grace-period`. Defaults to 50s (upstream v1.37
    /// `defaults.go`). Must exceed the Lease renew interval (10s) by a safe
    /// margin.
    pub grace_period: Duration,
    /// `--node-startup-grace-period` (60s).
    pub startup_grace_period: Duration,
    /// `--node-eviction-rate` (0.1 nodes/s per healthy zone).
    pub eviction_rate: f64,
    /// `--secondary-node-eviction-rate` (0.01 nodes/s).
    pub secondary_eviction_rate: f64,
    /// `--large-cluster-size-threshold` (50).
    pub large_cluster_threshold: usize,
    /// `--unhealthy-zone-threshold` (0.55).
    pub unhealthy_zone_threshold: f64,
    /// `DefaultTolerationSeconds` for `not-ready` / `unreachable` (300s;
    /// `None` disables the default).
    pub default_toleration_seconds: Option<i64>,
    /// Seed a node that existed before the controller started with the age
    /// of its newest persisted heartbeat (Lease `renewTime`,
    /// `Ready.lastHeartbeatTime`, creation time; capped at the grace
    /// period) instead of starting its probe at first observation
    /// (upstream). A control plane that restarts together with this
    /// controller enables it, so a worker that died during the outage is
    /// not schedulable for a fresh grace period. Off by default.
    pub seed_persisted_heartbeat: bool,
    /// Nodes never seeded by [`Self::seed_persisted_heartbeat`]: a kubelet
    /// co-located with (and restarted together with) this controller only
    /// renews after the controller is up.
    pub unseeded_nodes: Vec<String>,
}

impl Default for NodeLifecycleConfig {
    fn default() -> Self {
        Self {
            grace_period: DEFAULT_NODE_MONITOR_GRACE_PERIOD,
            startup_grace_period: Duration::from_secs(60),
            eviction_rate: 0.1,
            secondary_eviction_rate: 0.01,
            large_cluster_threshold: 50,
            unhealthy_zone_threshold: 0.55,
            default_toleration_seconds: Some(300),
            seed_persisted_heartbeat: false,
            unseeded_nodes: Vec::new(),
        }
    }
}

/// Informers the NodeLifecycle controller watches.
#[derive(Clone)]
pub struct NodeLifecycleInformers {
    /// Nodes.
    pub nodes: SharedIndexInformer<NodeObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
    /// `coordination.k8s.io/v1` Leases in `kube-node-lease`.
    pub leases: SharedIndexInformer<Kube<Lease>>,
}

impl core::fmt::Debug for NodeLifecycleInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeLifecycleInformers")
            .finish_non_exhaustive()
    }
}

/// Upstream `ZoneState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneState {
    /// Healthy.
    Normal,
    /// More than 2 and at least `unhealthyZoneThreshold` of nodes not ready.
    PartialDisruption,
    /// No ready node.
    FullDisruption,
}

/// Upstream `ComputeZoneState`.
#[must_use]
pub fn compute_zone_state(ready: usize, not_ready: usize, threshold: f64) -> ZoneState {
    if ready == 0 && not_ready > 0 {
        return ZoneState::FullDisruption;
    }
    let total = u32::try_from(ready.saturating_add(not_ready)).unwrap_or(u32::MAX);
    let bad = u32::try_from(not_ready).unwrap_or(u32::MAX);
    if not_ready > 2 && f64::from(bad) / f64::from(total.max(1)) >= threshold {
        return ZoneState::PartialDisruption;
    }
    ZoneState::Normal
}

/// Upstream `getZoneKey`: `region:\0:zone`.
#[must_use]
pub fn zone_key(node: &Node) -> String {
    let region = node.metadata.label(REGION_LABEL).unwrap_or_default();
    let zone = node.metadata.label(ZONE_LABEL).unwrap_or_default();
    format!("{region}:\u{0}:{zone}")
}

/// Upstream `ReducedQPSFunc` / `HealthyQPSFunc` per zone state.
#[must_use]
pub fn zone_eviction_rate(cfg: &NodeLifecycleConfig, state: ZoneState, zone_size: usize) -> f64 {
    match state {
        ZoneState::Normal | ZoneState::FullDisruption => cfg.eviction_rate,
        ZoneState::PartialDisruption if zone_size > cfg.large_cluster_threshold => {
            cfg.secondary_eviction_rate
        }
        ZoneState::PartialDisruption => 0.0,
    }
}

/// NoSchedule taint keys the node's conditions call for. A node WITHOUT a
/// `Ready` condition (registered, never reported) is not ready: it keeps
/// `not-ready:NoSchedule` until `Ready=True` is actually posted, so a
/// kubelet that only publishes capacity and renews its Lease never becomes
/// schedulable.
#[must_use]
pub fn desired_no_schedule(node: &Node) -> Vec<&'static str> {
    let mut out = Vec::new();
    match node_condition(node, "Ready").map(|c| c.status.as_str()) {
        Some("True") => {}
        Some("Unknown") => out.push(TAINT_UNREACHABLE),
        // `False`, absent, or anything else.
        _ => out.push(TAINT_NOT_READY),
    }
    for (cond, key) in [
        ("MemoryPressure", TAINT_MEMORY_PRESSURE),
        ("DiskPressure", TAINT_DISK_PRESSURE),
        ("PIDPressure", TAINT_PID_PRESSURE),
        ("NetworkUnavailable", TAINT_NETWORK_UNAVAILABLE),
    ] {
        if node_condition(node, cond).is_some_and(|c| c.status == "True") {
            out.push(key);
        }
    }
    if node.spec.unschedulable {
        out.push(TAINT_UNSCHEDULABLE);
    }
    out
}

/// The NoExecute taint key the node's `Ready` condition calls for.
#[must_use]
pub fn desired_no_execute(node: &Node) -> Option<&'static str> {
    match node_condition(node, "Ready").map(|c| c.status.as_str()) {
        Some("False") => Some(TAINT_NOT_READY),
        Some("Unknown") => Some(TAINT_UNREACHABLE),
        _ => None,
    }
}

/// Marks the watched conditions `Unknown` (upstream
/// `tryUpdateNodeHealth`'s grace-period branch). Returns `true` on change.
pub fn mark_conditions_unknown(node: &mut Node, now: Time) -> bool {
    let created = node.metadata.creation_timestamp;
    let mut changed = false;
    for ty in WATCHED_CONDITIONS {
        match node.status.conditions.iter_mut().find(|c| c.type_ == ty) {
            None => {
                node.status.conditions.push(rk_api_core::NodeCondition {
                    type_: ty.to_owned(),
                    status: "Unknown".to_owned(),
                    last_heartbeat_time: created,
                    last_transition_time: now,
                    reason: "NodeStatusNeverUpdated".to_owned(),
                    message: "Kubelet never posted node status.".to_owned(),
                });
                changed = true;
            }
            Some(c) if c.status != "Unknown" => {
                c.status = "Unknown".to_owned();
                c.reason = "NodeStatusUnknown".to_owned();
                c.message = "Kubelet stopped posting node status.".to_owned();
                c.last_transition_time = now;
                changed = true;
            }
            Some(_) => {}
        }
    }
    changed
}

/// What the taint manager does with one pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eviction {
    /// Keep the pod.
    Never,
    /// Delete now.
    Now,
    /// Delete at the given wall time.
    At(Time),
}

/// The pod's tolerations plus the `DefaultTolerationSeconds` defaults for
/// `not-ready` / `unreachable` it does not already tolerate.
#[must_use]
pub fn effective_tolerations(pod: &Pod, default_secs: Option<i64>) -> Vec<Toleration> {
    let mut out = pod.spec.tolerations.clone();
    let Some(secs) = default_secs else {
        return out;
    };
    for key in [TAINT_NOT_READY, TAINT_UNREACHABLE] {
        let probe = Taint {
            key: key.to_owned(),
            effect: NO_EXECUTE.to_owned(),
            ..Taint::default()
        };
        if !pod
            .spec
            .tolerations
            .iter()
            .any(|t| tolerates_taint(t, &probe))
        {
            out.push(Toleration {
                key: key.to_owned(),
                operator: "Exists".to_owned(),
                effect: NO_EXECUTE.to_owned(),
                toleration_seconds: Some(secs),
                ..Toleration::default()
            });
        }
    }
    out
}

/// Upstream `GetMatchingTolerations` + `getMinTolerationTime` over the
/// node's NoExecute taints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TolerationBound {
    /// Some NoExecute taint is not tolerated: evict now.
    Untolerated,
    /// No NoExecute taint, or every one tolerated forever.
    Forever,
    /// Tolerated for this many seconds (`>= 0`).
    Seconds(i64),
}

/// The pod's [`TolerationBound`] under `taints`.
#[must_use]
pub fn toleration_bound(pod: &Pod, taints: &[Taint], default_secs: Option<i64>) -> TolerationBound {
    let mut no_exec = taints.iter().filter(|t| t.effect == NO_EXECUTE).peekable();
    if no_exec.peek().is_none() {
        return TolerationBound::Forever;
    }
    let tolerations = effective_tolerations(pod, default_secs);
    let mut min_secs: Option<i64> = None;
    for taint in no_exec {
        let Some(tol) = tolerations.iter().find(|t| tolerates_taint(t, taint)) else {
            return TolerationBound::Untolerated;
        };
        if let Some(s) = tol.toleration_seconds {
            let s = s.max(0);
            min_secs = Some(min_secs.map_or(s, |m| m.min(s)));
        }
    }
    min_secs.map_or(TolerationBound::Forever, TolerationBound::Seconds)
}

/// Upstream taint-manager decision for a pod whose eviction would be
/// scheduled at `start` (when the taint manager first observed it under a
/// bounded toleration; upstream schedules at `processPodOnNode` time, not
/// at the taint's `timeAdded`).
#[must_use]
pub fn eviction_for(
    pod: &Pod,
    taints: &[Taint],
    default_secs: Option<i64>,
    start: Time,
    now: Time,
) -> Eviction {
    match toleration_bound(pod, taints, default_secs) {
        TolerationBound::Forever => Eviction::Never,
        TolerationBound::Untolerated | TolerationBound::Seconds(0) => Eviction::Now,
        TolerationBound::Seconds(s) => {
            let at = time_add_secs(start, s);
            if at <= now {
                Eviction::Now
            } else {
                Eviction::At(at)
            }
        }
    }
}

/// Taint-eviction `DisruptionTarget` message.
pub const TAINT_EVICTION_MESSAGE: &str = "Taint manager: deleting due to NoExecute taint";

/// Upstream `addConditionAndDeletePod` + `UpdatePodCondition`: sets
/// `DisruptionTarget=True` (`DeletionByTaintManager`) carrying the pod's
/// `generation` as `observedGeneration`; an existing condition is updated
/// whenever status, reason, message or `observedGeneration` differ (its
/// `lastTransitionTime` only moves on a status change). Returns `true` on
/// change.
pub fn set_disruption_target(conds: &mut Vec<PodCondition>, generation: i64, now: Time) -> bool {
    let want = PodCondition {
        type_: DISRUPTION_TARGET.to_owned(),
        observed_generation: generation,
        status: "True".to_owned(),
        reason: REASON_DELETION_BY_TAINT_MANAGER.to_owned(),
        message: TAINT_EVICTION_MESSAGE.to_owned(),
        last_transition_time: now,
        ..PodCondition::default()
    };
    match conds.iter_mut().find(|c| c.type_ == DISRUPTION_TARGET) {
        Some(c)
            if c.status == want.status
                && c.reason == want.reason
                && c.message == want.message
                && c.observed_generation == want.observed_generation =>
        {
            false
        }
        Some(c) => {
            let transition = if c.status == want.status {
                c.last_transition_time
            } else {
                now
            };
            *c = PodCondition {
                last_transition_time: transition,
                last_probe_time: c.last_probe_time,
                ..want
            };
            true
        }
        None => {
            conds.push(want);
            true
        }
    }
}

#[derive(Debug)]
struct Health {
    probe: RuntimeInstant,
    /// Heartbeat age already accumulated at `probe` (a pre-existing node's
    /// persisted age, [`NodeLifecycleConfig::seed_persisted_heartbeat`]);
    /// cleared by every refresh.
    carried: Duration,
    heartbeat: Time,
    status: String,
    /// Last observed Lease `spec.renewTime`.
    renew: Option<MicroTime>,
}

/// Age (capped at `grace`) of a pre-existing node's newest persisted
/// heartbeat (Lease `renewTime` or `Ready.lastHeartbeatTime`; its creation
/// time when it has neither) at controller start: `0` for a node created at
/// or after `started` (upstream: a new node gets the full grace period).
#[must_use]
pub fn persisted_heartbeat_age(
    created: Time,
    ready_heartbeat: Time,
    renew: Option<MicroTime>,
    started: Time,
    now: Time,
    grace: Duration,
) -> Duration {
    let created = created.unix_seconds();
    if created >= started.unix_seconds() {
        return Duration::ZERO;
    }
    // A zero (`0001-01-01`) or pre-epoch time is no heartbeat.
    let renew = renew.map(|r| r.unix_seconds()).filter(|s| *s > 0);
    let heartbeat = Some(ready_heartbeat.unix_seconds()).filter(|s| *s > 0);
    let last = renew.max(heartbeat).unwrap_or(created);
    let age = now.unix_seconds().saturating_sub(last);
    Duration::from_secs(u64::try_from(age).unwrap_or(0)).min(grace)
}

/// Per pod UID: the SCHEDULED eviction deadline (upstream
/// `taintEvictionQueue` work item). An existing deadline is kept across
/// re-syncs and bounded-to-bounded taint swaps; it is dropped on pod
/// deletion, eviction, or cancellation (no NoExecute taint / unbounded
/// toleration), so memory is bounded by pods pending eviction.
#[derive(Clone, Debug, Default)]
pub struct EvictionDeadlines(Arc<Mutex<HashMap<String, Time>>>);

impl EvictionDeadlines {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<String, Time>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// `uid`'s scheduled deadline, scheduling `at` when none exists yet
    /// (upstream `processPodOnNode`: an already scheduled eviction wins).
    pub fn schedule(&self, uid: &str, at: Time) -> Time {
        self.with(|m| *m.entry(uid.to_owned()).or_insert(at))
    }

    /// Cancels `uid`'s pending eviction.
    pub fn cancel(&self, uid: &str) {
        self.with(|m| m.remove(uid));
    }

    /// Number of pending evictions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.with(|m| m.len())
    }

    /// `true` when no eviction is pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// NodeLifecycle + taint-eviction reconciler (one key per node).
pub struct NodeLifecycleController<C, S> {
    ctx: ControllerContext<C, S>,
    nodes: Lister<NodeObj>,
    pods: Lister<PodObj>,
    leases: Lister<Kube<Lease>>,
    pod_index: bool,
    cfg: NodeLifecycleConfig,
    /// Wall time the controller was built (pre-existing nodes predate it).
    started: Time,
    health: Mutex<HashMap<String, Health>>,
    deadlines: EvictionDeadlines,
    /// Per-zone token bucket (burst 1): the next instant a token is free.
    limiters: Mutex<HashMap<String, RuntimeInstant>>,
    timer: DeadlineTimer<ObjectKey>,
}

impl<C, S> core::fmt::Debug for NodeLifecycleController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeLifecycleController")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

fn pod_event_keys(
    nodes: &Lister<NodeObj>,
    deadlines: &EvictionDeadlines,
    ev: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    let pod = ev.object();
    if matches!(ev, InformerEvent::Deleted(_)) {
        deadlines.cancel(&pod.metadata.uid);
        return Vec::new();
    }
    let name = pod.spec.node_name.as_str();
    if name.is_empty() {
        return Vec::new();
    }
    let interesting = nodes.get_cluster(name).is_some_and(|n| {
        n.spec.taints.iter().any(|t| t.effect == NO_EXECUTE)
            || node_condition(&n, "Ready").is_some_and(|c| c.status != "True")
    });
    if interesting {
        vec![ObjectKey::cluster(name)]
    } else {
        Vec::new()
    }
}

enum TaintStep {
    Done,
    RetryAfter(Duration),
}

/// Outcome of the live Lease read guarding an `Unknown` decision.
enum LeaseCheck {
    /// The live Lease carries a renewal the informer has not delivered:
    /// it counts as the heartbeat.
    Renewed,
    /// The live Lease is newer than the informer's copy (same renewal):
    /// wait for the informer to catch up before judging the node.
    Lagging,
    /// No newer renewal (or no Lease at all): the node is unresponsive.
    Confirmed,
}

/// `true` when the informer's `cached` Lease carries a renewal newer than
/// the pre-GET heartbeat `pre_renew` or than the `live` GET response, or a
/// `resourceVersion` strictly ahead of the live response: the live read is
/// stale and must not confirm an unresponsive node.
fn cached_lease_moved_on(pre_renew: Option<MicroTime>, live: &Lease, cached: &Lease) -> bool {
    let cached_renew = cached.spec.renew_time;
    let newer = |base: Option<MicroTime>| cached_renew.is_some_and(|c| base.is_none_or(|b| b < c));
    newer(pre_renew)
        || newer(live.spec.renew_time)
        || is_stale_rv(
            &live.metadata.resource_version,
            &cached.metadata.resource_version,
        )
}

/// The decision on the FINAL cache read after the live GET: only a cached
/// Lease identical to the live response (same `resourceVersion`, no newer
/// renewal) confirms; none at all, one behind (informer lagging) or one
/// ahead / renewed meanwhile defers.
fn final_lease_check(
    pre_renew: Option<MicroTime>,
    live: &Lease,
    cached: Option<&Lease>,
) -> LeaseCheck {
    match cached {
        Some(c)
            if c.metadata.resource_version == live.metadata.resource_version
                && !cached_lease_moved_on(pre_renew, live, c) =>
        {
            LeaseCheck::Confirmed
        }
        _ => LeaseCheck::Lagging,
    }
}

impl<C, S> NodeLifecycleController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        inf: &NodeLifecycleInformers,
        cfg: NodeLifecycleConfig,
    ) -> Self {
        let timer = DeadlineTimer::new(ctx.clock.clone());
        // A shared pods informer may already carry the index (another
        // manager term); any other failure falls back to a full scan.
        let pod_index = match IndexDef::new(POD_NODE_NAME_INDEX, |p: &PodObj, out| {
            if !p.spec.node_name.is_empty() {
                out.push(p.spec.node_name.clone());
            }
        }) {
            Ok(def) => {
                inf.pods.add_index(def).is_ok()
                    || inf.pods.lister().by_index(POD_NODE_NAME_INDEX, "").is_ok()
            }
            Err(_) => false,
        };
        let started = ctx.now();
        Self {
            ctx,
            nodes: inf.nodes.lister(),
            pods: inf.pods.lister(),
            leases: inf.leases.lister(),
            pod_index,
            cfg,
            started,
            health: Mutex::new(HashMap::new()),
            deadlines: EvictionDeadlines::default(),
            limiters: Mutex::new(HashMap::new()),
            timer,
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &NodeLifecycleInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let nodes = self.nodes.clone();
        let deadlines = self.deadlines.clone();
        let timer = self.timer.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_keys(&inf.nodes);
        ctrl.watch_informer_many(&inf.pods, move |ev| pod_event_keys(&nodes, &deadlines, ev));
        // Lease renewals are heartbeats: re-examine the node (also a
        // startup sync barrier, so no node is judged before Leases load).
        ctrl.watch_informer_many(&inf.leases, |ev| {
            let lease = ev.object();
            if lease.metadata.namespace == NODE_LEASE_NAMESPACE {
                vec![ObjectKey::cluster(&lease.metadata.name)]
            } else {
                Vec::new()
            }
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    /// Refreshes the probe time; returns `(time since probe, grace)`.
    fn observe(&self, node: &Node) -> (Duration, Duration) {
        let now = self.ctx.clock.now_monotonic();
        let ready = node_condition(node, "Ready");
        let heartbeat = ready.map(|c| c.last_heartbeat_time).unwrap_or_default();
        let status = ready.map(|c| c.status.clone()).unwrap_or_default();
        let grace = if ready.is_some() {
            self.cfg.grace_period
        } else {
            self.cfg.startup_grace_period
        };
        let renew = self
            .leases
            .get(NODE_LEASE_NAMESPACE, &node.metadata.name)
            .and_then(|l| l.spec.renew_time);
        let mut health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = health
            .entry(node.metadata.name.clone())
            .or_insert_with(|| Health {
                probe: now,
                carried: self.seed_age(node, heartbeat, renew, grace),
                heartbeat,
                status: status.clone(),
                renew,
            });
        if entry.heartbeat != heartbeat || entry.status != status {
            entry.probe = now;
            entry.carried = Duration::ZERO;
            entry.heartbeat = heartbeat;
            entry.status = status;
        }
        // Upstream: `savedLease == nil || savedLease.RenewTime.Before(
        // observedLease.RenewTime)` refreshes the probe.
        if let Some(r) = renew {
            if entry.renew.is_none_or(|old| old < r) {
                entry.probe = now;
                entry.carried = Duration::ZERO;
                entry.renew = Some(r);
            }
        }
        (
            now.saturating_duration_since(entry.probe)
                .saturating_add(entry.carried),
            grace,
        )
    }

    /// Initial probe age of a node seen for the first time
    /// ([`NodeLifecycleConfig::seed_persisted_heartbeat`]).
    fn seed_age(
        &self,
        node: &Node,
        heartbeat: Time,
        renew: Option<MicroTime>,
        grace: Duration,
    ) -> Duration {
        if !self.cfg.seed_persisted_heartbeat
            || self.cfg.unseeded_nodes.contains(&node.metadata.name)
        {
            return Duration::ZERO;
        }
        persisted_heartbeat_age(
            node.metadata.creation_timestamp,
            heartbeat,
            renew,
            self.started,
            self.ctx.now(),
            grace,
        )
    }

    /// Records our own condition write so it does not count as a heartbeat.
    fn record_own_write(&self, node: &Node) {
        let ready = node_condition(node, "Ready");
        let mut health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = health.get_mut(&node.metadata.name) {
            entry.heartbeat = ready.map(|c| c.last_heartbeat_time).unwrap_or_default();
            entry.status = ready.map(|c| c.status.clone()).unwrap_or_default();
        }
    }

    /// Upstream v1.37 circuit breaker (`node_lifecycle_controller.go`): a
    /// quorum read of `kube-node-lease/<node>` before an expired cached
    /// heartbeat is trusted. A renewal the informer has not delivered yet
    /// refreshes the probe; a live Lease newer than the cached one (by
    /// `resourceVersion`) suspends the decision until the informer catches
    /// up (its event re-queues the node); only `NotFound` or a Lease
    /// identical to the cached one confirms the node is unresponsive.
    ///
    /// The informer keeps running while the GET is in flight: a renewal it
    /// delivers meanwhile (a renewTime newer than the pre-GET heartbeat or
    /// than the live response, or a resourceVersion newer than the live
    /// response) makes the older GET response stale, so the decision is
    /// deferred (the Lease event re-queues the node).
    async fn live_lease_check(&self, node: &str) -> Result<LeaseCheck, ControllerError> {
        let pre_renew = self
            .health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(node)
            .and_then(|e| e.renew);
        let live: Kube<Lease> = match self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(NODE_LEASE_NAMESPACE.to_owned()),
                node,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)
        {
            Ok(l) => l,
            Err(e) if is_not_found(&e) => {
                // A Lease the informer delivered meanwhile beats NotFound.
                return Ok(if self.leases.get(NODE_LEASE_NAMESPACE, node).is_some() {
                    LeaseCheck::Lagging
                } else {
                    LeaseCheck::Confirmed
                });
            }
            Err(e) => return Err(e),
        };
        // Post-GET recheck of the informer cache against BOTH the pre-GET
        // heartbeat and the live response.
        if self
            .leases
            .get(NODE_LEASE_NAMESPACE, node)
            .is_some_and(|cached| cached_lease_moved_on(pre_renew, &live, &cached))
        {
            return Ok(LeaseCheck::Lagging);
        }
        if let Some(r) = live.spec.renew_time {
            let now = self.ctx.clock.now_monotonic();
            let mut health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = health.get_mut(node) {
                if entry.renew.is_none_or(|old| old < r) {
                    entry.probe = now;
                    entry.carried = Duration::ZERO;
                    entry.renew = Some(r);
                    return Ok(LeaseCheck::Renewed);
                }
            }
        }
        // Final cache read: the informer may have delivered a renewal since
        // the first recheck. Only a cached Lease IDENTICAL to the live one
        // (same resourceVersion, no newer renewTime) confirms; one behind
        // (informer lagging) or ahead (renewed meanwhile) defers.
        let cached = self.leases.get(NODE_LEASE_NAMESPACE, node);
        Ok(final_lease_check(
            pre_renew,
            &live,
            cached.as_deref().map(|c| &c.0),
        ))
    }

    /// Grace-period pass: may write `Unknown` conditions. Returns the
    /// (possibly fresh) node and the time until the grace period expires
    /// (or until the circuit breaker re-checks).
    async fn health_pass(
        &self,
        node: Arc<NodeObj>,
    ) -> Result<(Arc<NodeObj>, Option<Duration>), ControllerError> {
        let (since, grace) = self.observe(&node);
        if since < grace {
            return Ok((node, Some(grace.saturating_sub(since))));
        }
        let mut updated = (*node).clone();
        if !mark_conditions_unknown(&mut updated, self.ctx.now()) {
            return Ok((node, None));
        }
        match self.live_lease_check(&node.metadata.name).await {
            Ok(LeaseCheck::Renewed) => return Ok((node, Some(grace))),
            // A lagging informer, or a failed read (non-`NotFound`): never
            // judge the node now; re-check on the monitor period.
            Ok(LeaseCheck::Lagging) | Err(_) => return Ok((node, Some(NODE_MONITOR_PERIOD))),
            Ok(LeaseCheck::Confirmed) => {}
        }
        let fresh = self
            .ctx
            .sink
            .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
            .await?;
        self.record_own_write(&fresh);
        Ok((Arc::new(fresh), None))
    }

    /// Upstream `MarkPodsNotReady` for a node whose `Ready` is not `True`.
    async fn mark_pods_not_ready(
        &self,
        node: &Node,
        pods: &[Arc<PodObj>],
    ) -> Result<(), ControllerError> {
        if node_condition(node, "Ready").is_none_or(|c| c.status == "True") {
            return Ok(());
        }
        let now = self.ctx.now();
        for pod in pods
            .iter()
            .filter(|p| is_pod_ready(p) && p.metadata.deletion_timestamp.is_none())
        {
            let mut updated = (**pod).clone();
            for c in updated
                .status
                .conditions
                .iter_mut()
                .filter(|c| c.type_ == "Ready")
            {
                c.status = "False".to_owned();
                c.last_transition_time = now;
            }
            match self
                .ctx
                .sink
                .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if crate::util::is_not_found(&e) || crate::util::is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// `(state, size)` of `zone` plus whether every zone is fully disrupted.
    fn zone_view(&self, zone: &str) -> (ZoneState, usize, bool) {
        let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
        // Zone existence is tracked independently of health counting: a
        // zone holding only excluded nodes keeps its token bucket.
        let mut zones: HashSet<String> = HashSet::new();
        for n in self.nodes.list_all() {
            let key = zone_key(&n);
            if n.metadata.label(EXCLUDE_DISRUPTION_LABEL).is_some() {
                zones.insert(key);
                continue;
            }
            let e = counts.entry(key.clone()).or_insert((0, 0));
            zones.insert(key);
            if node_condition(&n, "Ready").is_some_and(|c| c.status == "True") {
                e.0 += 1;
            } else {
                e.1 += 1;
            }
        }
        let thr = self.cfg.unhealthy_zone_threshold;
        let all_full = !counts.is_empty()
            && counts
                .values()
                .all(|(r, nr)| compute_zone_state(*r, *nr, thr) == ZoneState::FullDisruption);
        self.limiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|z, _| zones.contains(z));
        let (r, nr) = counts.get(zone).copied().unwrap_or((0, 0));
        (compute_zone_state(r, nr, thr), r + nr, all_full)
    }

    /// Takes a zone token or returns how long until one is free.
    fn take_token(&self, zone: &str, rate: f64) -> Result<(), Duration> {
        if rate <= 0.0 {
            return Err(NODE_MONITOR_PERIOD);
        }
        let interval = Duration::try_from_secs_f64(1.0 / rate).unwrap_or(Duration::MAX);
        let now = self.ctx.clock.now_monotonic();
        let mut lim = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        match lim.get(zone) {
            Some(next) if *next > now => Err(next.saturating_duration_since(now)),
            _ => {
                lim.insert(zone.to_owned(), now.saturating_add(interval));
                Ok(())
            }
        }
    }

    /// Computes the node's desired taints; returns the new list (if
    /// different) and the rate-limiter retry.
    fn plan_taints(&self, node: &Node) -> (Option<Vec<Taint>>, TaintStep) {
        let now = self.ctx.now();
        let want_ns = desired_no_schedule(node);
        let mut taints: Vec<Taint> = node
            .spec
            .taints
            .iter()
            .filter(|t| {
                !(t.effect == NO_SCHEDULE
                    && MANAGED_NO_SCHEDULE.contains(&t.key.as_str())
                    && !want_ns.contains(&t.key.as_str()))
            })
            .cloned()
            .collect();
        for key in want_ns {
            if !taints
                .iter()
                .any(|t| t.key == key && t.effect == NO_SCHEDULE)
            {
                taints.push(Taint {
                    key: key.to_owned(),
                    effect: NO_SCHEDULE.to_owned(),
                    ..Taint::default()
                });
            }
        }
        let step = self.plan_no_execute(node, &mut taints, now);
        let changed = taints != node.spec.taints;
        (changed.then_some(taints), step)
    }

    fn plan_no_execute(&self, node: &Node, taints: &mut Vec<Taint>, now: Time) -> TaintStep {
        let is_ne = |t: &Taint, k: &str| t.effect == NO_EXECUTE && t.key == k;
        let Some(want) = desired_no_execute(node) else {
            taints.retain(|t| !is_ne(t, TAINT_NOT_READY) && !is_ne(t, TAINT_UNREACHABLE));
            return TaintStep::Done;
        };
        let other = if want == TAINT_NOT_READY {
            TAINT_UNREACHABLE
        } else {
            TAINT_NOT_READY
        };
        let zone = zone_key(node);
        let (state, size, all_full) = self.zone_view(&zone);
        if all_full {
            // Control-plane disruption mode: stop evicting everywhere.
            taints.retain(|t| !is_ne(t, TAINT_NOT_READY) && !is_ne(t, TAINT_UNREACHABLE));
            return TaintStep::RetryAfter(NODE_MONITOR_PERIOD);
        }
        if taints.iter().any(|t| is_ne(t, want)) {
            taints.retain(|t| !is_ne(t, other));
            return TaintStep::Done;
        }
        let fresh = Taint {
            key: want.to_owned(),
            effect: NO_EXECUTE.to_owned(),
            time_added: Some(now),
            ..Taint::default()
        };
        if let Some(slot) = taints.iter_mut().find(|t| is_ne(t, other)) {
            // Swap is immediate (the node was already being evicted).
            *slot = fresh;
            return TaintStep::Done;
        }
        match self.take_token(&zone, zone_eviction_rate(&self.cfg, state, size)) {
            Ok(()) => {
                taints.push(fresh);
                TaintStep::Done
            }
            Err(wait) => TaintStep::RetryAfter(wait.max(Duration::from_millis(1))),
        }
    }

    /// Taint-manager pass: deletes pods whose toleration ran out; returns
    /// the earliest future eviction.
    async fn evict(
        &self,
        node: &Node,
        pods: &[Arc<PodObj>],
    ) -> Result<Option<Duration>, ControllerError> {
        let now = self.ctx.now();
        let mut next: Option<Duration> = None;
        for pod in pods {
            let uid = pod.metadata.uid.as_str();
            if pod.metadata.deletion_timestamp.is_some() {
                self.deadlines.cancel(uid);
                continue;
            }
            let bound =
                toleration_bound(pod, &node.spec.taints, self.cfg.default_toleration_seconds);
            let at = match bound {
                TolerationBound::Forever => {
                    self.deadlines.cancel(uid);
                    continue;
                }
                TolerationBound::Untolerated => now,
                // An already scheduled eviction keeps its deadline.
                TolerationBound::Seconds(s) => self.deadlines.schedule(uid, time_add_secs(now, s)),
            };
            if at <= now {
                self.evict_pod(pod).await?;
                self.deadlines.cancel(uid);
            } else {
                let d = until(now, at).max(Duration::from_secs(1));
                next = Some(next.map_or(d, |n| n.min(d)));
            }
        }
        Ok(next)
    }

    /// Upstream `addConditionAndDeletePod`: `DisruptionTarget=True`
    /// (`DeletionByTaintManager`) on the pod status, then the delete.
    async fn evict_pod(&self, pod: &PodObj) -> Result<(), ControllerError> {
        let now = self.ctx.now();
        let mut updated = pod.clone();
        let generation = updated.metadata.generation;
        if set_disruption_target(&mut updated.status.conditions, generation, now) {
            match self
                .ctx
                .sink
                .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await
    }

    fn pods_on(&self, node: &str) -> Vec<Arc<PodObj>> {
        if self.pod_index {
            if let Ok(pods) = self.pods.by_index(POD_NODE_NAME_INDEX, node) {
                return pods;
            }
        }
        self.pods
            .list_all()
            .into_iter()
            .filter(|p| p.spec.node_name == node)
            .collect()
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let name = key.name();
        let Some(node) = self.nodes.get_cluster(name) else {
            self.health
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(name);
            self.timer.forget(key);
            return Ok(ReconcileAction::Done);
        };
        if node.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        let (mut node, grace_wake) = self.health_pass(node).await?;
        let pods = self.pods_on(name);
        self.mark_pods_not_ready(&node, &pods).await?;
        let (planned, step) = self.plan_taints(&node);
        if let Some(taints) = planned {
            let mut updated = (*node).clone();
            updated.spec.taints = taints;
            let fresh = self
                .ctx
                .sink
                .update_typed(&self.ctx.request, &updated, &UpdateOptions::default())
                .await?;
            node = Arc::new(fresh);
        }
        let evict_wake = self.evict(&node, &pods).await?;
        let retry = match step {
            TaintStep::Done => None,
            TaintStep::RetryAfter(d) => Some(d),
        };
        // Unhealthy nodes are re-examined every monitor period (upstream
        // `monitorNodeHealth`), so zone-state changes (rate swaps,
        // control-plane disruption mode) reach every affected node.
        let monitor = desired_no_execute(&node).map(|_| NODE_MONITOR_PERIOD);
        let wake = [grace_wake, evict_wake, retry, monitor]
            .into_iter()
            .flatten()
            .min();
        if let Some(d) = wake {
            self.timer.schedule_after(key.clone(), d);
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for NodeLifecycleController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taint(key: &str, effect: &str, added: Option<i64>) -> Taint {
        Taint {
            key: key.to_owned(),
            effect: effect.to_owned(),
            time_added: added.map(Time::from_unix_seconds),
            ..Taint::default()
        }
    }

    fn tol(key: &str, secs: Option<i64>) -> Toleration {
        Toleration {
            key: key.to_owned(),
            operator: "Exists".to_owned(),
            effect: NO_EXECUTE.to_owned(),
            toleration_seconds: secs,
            ..Toleration::default()
        }
    }

    #[test]
    fn zone_states_follow_upstream_thresholds() {
        assert_eq!(compute_zone_state(0, 1, 0.55), ZoneState::FullDisruption);
        assert_eq!(compute_zone_state(0, 0, 0.55), ZoneState::Normal);
        assert_eq!(compute_zone_state(1, 2, 0.55), ZoneState::Normal);
        assert_eq!(compute_zone_state(2, 3, 0.55), ZoneState::PartialDisruption);
        assert_eq!(compute_zone_state(3, 3, 0.55), ZoneState::Normal);
        let cfg = NodeLifecycleConfig::default();
        assert!(zone_eviction_rate(&cfg, ZoneState::PartialDisruption, 10) <= 0.0);
        assert!(zone_eviction_rate(&cfg, ZoneState::PartialDisruption, 51) > 0.0);
        assert!(zone_eviction_rate(&cfg, ZoneState::Normal, 1) > 0.009);
    }

    #[test]
    fn toleration_seconds_drive_eviction_time() {
        let now = Time::from_unix_seconds(1_100);
        // First observed at 1000; the taint's own `timeAdded` (500) is NOT
        // the start (upstream measures from the taint manager's scheduling).
        let start = Time::from_unix_seconds(1_000);
        let taints = vec![taint(TAINT_UNREACHABLE, NO_EXECUTE, Some(500))];
        let mut pod = Pod::default();
        // Default 300s toleration.
        assert_eq!(
            eviction_for(&pod, &taints, Some(300), start, now),
            Eviction::At(Time::from_unix_seconds(1_300))
        );
        // No default and no toleration: immediate.
        assert_eq!(eviction_for(&pod, &taints, None, start, now), Eviction::Now);
        pod.spec.tolerations = vec![tol(TAINT_UNREACHABLE, Some(0))];
        assert_eq!(
            eviction_for(&pod, &taints, Some(300), start, now),
            Eviction::Now
        );
        pod.spec.tolerations = vec![tol(TAINT_UNREACHABLE, None)];
        assert_eq!(
            eviction_for(&pod, &taints, Some(300), start, now),
            Eviction::Never
        );
        pod.spec.tolerations = vec![tol(TAINT_UNREACHABLE, Some(50))];
        assert_eq!(
            eviction_for(&pod, &taints, Some(300), start, now),
            Eviction::Now
        );
        pod.spec.tolerations = vec![tol(TAINT_UNREACHABLE, Some(150))];
        assert_eq!(
            eviction_for(&pod, &taints, Some(300), start, now),
            Eviction::At(Time::from_unix_seconds(1_150))
        );
        // An untolerated custom NoExecute taint evicts at once.
        let custom = vec![taint("example.com/x", NO_EXECUTE, None)];
        assert_eq!(
            eviction_for(&pod, &custom, Some(300), start, now),
            Eviction::Now
        );
        // NoSchedule taints never evict.
        let ns = vec![taint(TAINT_UNREACHABLE, NO_SCHEDULE, None)];
        assert_eq!(
            eviction_for(&Pod::default(), &ns, None, start, now),
            Eviction::Never
        );
    }

    #[test]
    fn toleration_bound_follows_min_seconds() {
        let taints = vec![
            taint(TAINT_NOT_READY, NO_EXECUTE, None),
            taint("example.com/ns", NO_SCHEDULE, None),
        ];
        let mut pod = Pod::default();
        assert_eq!(
            toleration_bound(&pod, &taints, Some(300)),
            TolerationBound::Seconds(300)
        );
        pod.spec.tolerations = vec![tol(TAINT_NOT_READY, Some(-5))];
        assert_eq!(
            toleration_bound(&pod, &taints, Some(300)),
            TolerationBound::Seconds(0)
        );
        pod.spec.tolerations = vec![tol(TAINT_NOT_READY, None)];
        assert_eq!(
            toleration_bound(&pod, &taints, Some(300)),
            TolerationBound::Forever
        );
        assert_eq!(
            toleration_bound(&Pod::default(), &taints, None),
            TolerationBound::Untolerated
        );
        assert_eq!(
            toleration_bound(&Pod::default(), &[], None),
            TolerationBound::Forever
        );
    }

    /// Astra R2 P1-N1: a scheduled deadline survives bounded-to-bounded
    /// swaps in both directions.
    #[test]
    fn scheduled_deadlines_are_kept_until_cancelled() {
        let d = EvictionDeadlines::default();
        let t = Time::from_unix_seconds;
        assert_eq!(d.schedule("a", t(30)), t(30));
        // not-ready 30s -> unreachable 300s: still 30s.
        assert_eq!(d.schedule("a", t(310)), t(30));
        assert_eq!(d.schedule("b", t(300)), t(300));
        // unreachable 300s -> not-ready 30s: still 300s.
        assert_eq!(d.schedule("b", t(40)), t(300));
        assert_eq!(d.len(), 2);
        d.cancel("a");
        assert_eq!(d.schedule("a", t(500)), t(500));
        d.cancel("a");
        d.cancel("b");
        assert!(d.is_empty());
    }

    /// Astra R2 P2-3: `observedGeneration` and the message are refreshed on
    /// an existing `DisruptionTarget` with an equal status and reason.
    #[test]
    fn disruption_target_refreshes_generation_and_message() {
        let mut conds = vec![PodCondition {
            type_: DISRUPTION_TARGET.to_owned(),
            status: "True".to_owned(),
            reason: REASON_DELETION_BY_TAINT_MANAGER.to_owned(),
            message: "stale".to_owned(),
            observed_generation: 1,
            last_transition_time: Time::from_unix_seconds(5),
            ..PodCondition::default()
        }];
        let now = Time::from_unix_seconds(50);
        assert!(set_disruption_target(&mut conds, 4, now));
        let c = conds.first().cloned().unwrap_or_default();
        assert_eq!(c.observed_generation, 4);
        assert_eq!(c.message, TAINT_EVICTION_MESSAGE);
        assert_eq!(c.last_transition_time, Time::from_unix_seconds(5));
        assert!(!set_disruption_target(&mut conds, 4, now));
        assert!(set_disruption_target(&mut conds, 5, now));
        let mut fresh = Vec::new();
        assert!(set_disruption_target(&mut fresh, 2, now));
        assert_eq!(fresh.first().map(|c| c.observed_generation), Some(2));
        assert_eq!(
            NodeLifecycleConfig::default().grace_period,
            Duration::from_secs(50)
        );
    }

    fn lease(rv: &str, renew: i64) -> Lease {
        let mut l = Lease::default();
        l.metadata.resource_version = rv.to_owned();
        l.spec.renew_time = Some(MicroTime::from_unix(renew, 0));
        l
    }

    /// Astra R4 P1-4: the live GET and the first cache read both see RV 10;
    /// the informer then delivers RV 11 (same renewTime) before the FINAL
    /// cache read. A cached Lease ahead of the live response defers the
    /// `Unknown` decision; only an identical one confirms.
    #[test]
    fn final_cache_read_defers_on_an_ahead_resource_version() {
        let pre = Some(MicroTime::from_unix(1_000, 0));
        let live = lease("10", 1_000);
        assert!(!cached_lease_moved_on(pre, &live, &lease("10", 1_000)));
        assert!(cached_lease_moved_on(pre, &live, &lease("11", 1_000)));
        assert!(cached_lease_moved_on(pre, &live, &lease("10", 1_001)));
        assert!(!cached_lease_moved_on(pre, &live, &lease("9", 1_000)));
        assert!(cached_lease_moved_on(None, &live, &lease("10", 1_000)));
        let confirmed =
            |c: Option<&Lease>| matches!(final_lease_check(pre, &live, c), LeaseCheck::Confirmed);
        assert!(confirmed(Some(&lease("10", 1_000))));
        assert!(!confirmed(Some(&lease("11", 1_000))), "ahead RV must defer");
        assert!(
            !confirmed(Some(&lease("9", 1_000))),
            "lagging RV must defer"
        );
        assert!(!confirmed(Some(&lease("10", 1_001))));
        assert!(!confirmed(None));
    }

    /// Astra R1 P1-2 (rk-controllers-workloads): a node that never posted
    /// `Ready` keeps `not-ready:NoSchedule` (only `Ready=True` clears it).
    #[test]
    fn absent_ready_condition_keeps_not_ready_no_schedule() {
        let mut node = Node::default();
        assert_eq!(desired_no_schedule(&node), vec![TAINT_NOT_READY]);
        // No NoExecute for a never-reported node (upstream: the startup
        // grace period marks it `Unknown` first).
        assert_eq!(desired_no_execute(&node), None);
        node.status.conditions.push(rk_api_core::NodeCondition {
            type_: "MemoryPressure".to_owned(),
            status: "False".to_owned(),
            ..rk_api_core::NodeCondition::default()
        });
        assert_eq!(desired_no_schedule(&node), vec![TAINT_NOT_READY]);
        for (status, want) in [
            ("False", vec![TAINT_NOT_READY]),
            ("", vec![TAINT_NOT_READY]),
            ("Unknown", vec![TAINT_UNREACHABLE]),
            ("True", Vec::new()),
        ] {
            node.status.conditions = vec![rk_api_core::NodeCondition {
                type_: "Ready".to_owned(),
                status: status.to_owned(),
                ..rk_api_core::NodeCondition::default()
            }];
            assert_eq!(desired_no_schedule(&node), want, "Ready={status:?}");
        }
    }

    /// Astra R1 P1-1 (rk-controllers-workloads): a node that predates the
    /// controller is judged on its persisted heartbeat age; a new one gets
    /// the full grace period.
    #[test]
    fn persisted_heartbeat_age_seeds_pre_existing_nodes_only() {
        let t = Time::from_unix_seconds;
        let grace = Duration::from_secs(40);
        let started = t(10_000);
        let now = t(10_002);
        let renew = |s| Some(MicroTime::from_unix(s, 0));
        // Worker died 300s before the restart: already past the grace.
        assert_eq!(
            persisted_heartbeat_age(t(1_000), t(9_700), renew(9_700), started, now, grace),
            grace
        );
        // Lease renewed 30s ago, older Ready heartbeat: 32s old now.
        assert_eq!(
            persisted_heartbeat_age(t(1_000), t(5_000), renew(9_970), started, now, grace),
            Duration::from_secs(32)
        );
        // A newer Ready heartbeat than the Lease counts too.
        assert_eq!(
            persisted_heartbeat_age(t(1_000), t(10_001), renew(9_000), started, now, grace),
            Duration::from_secs(1)
        );
        // Lease and heartbeat both older than the creation: they count.
        assert_eq!(
            persisted_heartbeat_age(t(9_990), t(9_000), renew(9_100), started, now, grace),
            grace
        );
        // No Lease and no heartbeat: the creation time.
        assert_eq!(
            persisted_heartbeat_age(t(9_990), Time::default(), None, started, now, grace),
            Duration::from_secs(12)
        );
        // Created at / after the controller start: upstream (fresh probe).
        for created in [10_000, 10_001] {
            assert_eq!(
                persisted_heartbeat_age(t(created), t(1), renew(1), started, now, grace),
                Duration::ZERO
            );
        }
        // A heartbeat ahead of the local clock (skew) never goes negative.
        assert_eq!(
            persisted_heartbeat_age(t(1_000), t(20_000), None, started, now, grace),
            Duration::ZERO
        );
        let cfg = NodeLifecycleConfig::default();
        assert!(!cfg.seed_persisted_heartbeat && cfg.unseeded_nodes.is_empty());
    }

    #[test]
    fn unknown_marking_is_idempotent() {
        let mut node = Node::default();
        let now = Time::from_unix_seconds(5);
        assert!(mark_conditions_unknown(&mut node, now));
        assert_eq!(node.status.conditions.len(), 4);
        assert!(!mark_conditions_unknown(&mut node, now));
        assert_eq!(desired_no_execute(&node), Some(TAINT_UNREACHABLE));
        node.spec.unschedulable = true;
        assert_eq!(
            desired_no_schedule(&node),
            vec![TAINT_UNREACHABLE, TAINT_UNSCHEDULABLE]
        );
    }
}
