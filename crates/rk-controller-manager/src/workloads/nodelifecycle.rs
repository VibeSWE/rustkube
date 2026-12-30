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

mod idle;

use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_coordination::Lease;
use rk_api_core::{Node, Pod, PodCondition, Taint, Toleration};
use rk_api_meta::{MicroTime, ObjectMeta, Time};
use rk_client_api::{GetOptions, NamespaceScope, PatchBody, PatchOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeInstant, WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::gc::is_stale_rv;
use crate::patch::{
    encode_message_array, encode_root, meta_precondition, send_object_patch, send_status_patch,
};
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
/// Deprecated `failure-domain.beta.kubernetes.io/zone`
/// (`k8s.io/component-helpers/node/topology/helpers.go:40`).
pub const LEGACY_ZONE_LABEL: &str = "failure-domain.beta.kubernetes.io/zone";
/// Deprecated `failure-domain.beta.kubernetes.io/region`
/// (`k8s.io/component-helpers/node/topology/helpers.go:45`).
pub const LEGACY_REGION_LABEL: &str = "failure-domain.beta.kubernetes.io/region";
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

/// Upstream `nodetopology.GetZoneKey`
/// (`k8s.io/component-helpers/node/topology/helpers.go:31-58`): checks the
/// deprecated `failure-domain.beta.kubernetes.io/{zone,region}` labels first
/// and falls back to `topology.kubernetes.io/{zone,region}`; returns `""`
/// when both are empty, otherwise `region:\0:zone`.
#[must_use]
pub fn zone_key(node: &Node) -> String {
    let zone = node
        .metadata
        .label(LEGACY_ZONE_LABEL)
        .or_else(|| node.metadata.label(ZONE_LABEL))
        .unwrap_or_default();
    let region = node
        .metadata
        .label(LEGACY_REGION_LABEL)
        .or_else(|| node.metadata.label(REGION_LABEL))
        .unwrap_or_default();
    if region.is_empty() && zone.is_empty() {
        return String::new();
    }
    format!("{region}:\u{0}:{zone}")
}

/// Upstream `ReducedQPSFunc` / `HealthyQPSFunc` per zone state
/// (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:1263-1274`).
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
                "Unknown".clone_into(&mut c.status);
                "NodeStatusUnknown".clone_into(&mut c.reason);
                "Kubelet stopped posting node status.".clone_into(&mut c.message);
                c.last_transition_time = now;
                changed = true;
            }
            Some(_) => {}
        }
    }
    changed
}

/// Targeted JSON Merge Patch updating ONLY `spec.taints` on a `Node`, guarded
/// by `metadata.resourceVersion` + `metadata.uid`.
fn node_taints_patch_bytes(
    meta: &ObjectMeta,
    taints: &[Taint],
) -> Result<Vec<u8>, ControllerError> {
    let mut spec = serde_json::Map::new();
    spec.insert("taints".to_owned(), encode_message_array(taints)?);
    let mut root = serde_json::Map::new();
    root.insert(
        "metadata".to_owned(),
        serde_json::Value::Object(meta_precondition(meta)),
    );
    root.insert("spec".to_owned(), serde_json::Value::Object(spec));
    encode_root(root)
}

/// Targeted JSON Merge Patch updating ONLY `status.conditions` on a `Node`,
/// guarded by `metadata.resourceVersion` + `metadata.uid`.
fn node_conditions_patch_bytes(
    meta: &ObjectMeta,
    conditions: &[rk_api_core::NodeCondition],
) -> Result<Vec<u8>, ControllerError> {
    let mut status = serde_json::Map::new();
    status.insert("conditions".to_owned(), encode_message_array(conditions)?);
    let mut root = serde_json::Map::new();
    root.insert(
        "metadata".to_owned(),
        serde_json::Value::Object(meta_precondition(meta)),
    );
    root.insert("status".to_owned(), serde_json::Value::Object(status));
    encode_root(root)
}

/// Targeted JSON Merge Patch updating ONLY `status.conditions` on a `Pod`,
/// guarded by `metadata.resourceVersion` + `metadata.uid`.
fn pod_conditions_patch_bytes(
    meta: &ObjectMeta,
    conditions: &[PodCondition],
) -> Result<Vec<u8>, ControllerError> {
    let mut status = serde_json::Map::new();
    status.insert("conditions".to_owned(), encode_message_array(conditions)?);
    let mut root = serde_json::Map::new();
    root.insert(
        "metadata".to_owned(),
        serde_json::Value::Object(meta_precondition(meta)),
    );
    root.insert("status".to_owned(), serde_json::Value::Object(status));
    encode_root(root)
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
    /// Grace period currently governing this node (`grace_period` once `Ready`
    /// has been observed, else `startup_grace_period`).
    grace: Duration,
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

/// Single cluster-wide workqueue key used by `NodeLifecycleController` so
/// every monitor pass evaluates ALL nodes' health first, computes cluster/zone
/// disruption second, and applies taints/evictions third (matching upstream
/// `monitorNodeHealth`, `pkg/controller/nodelifecycle/node_lifecycle_controller.go:690-793`).
const CLUSTER_MONITOR_KEY: &str = "__cluster__";

/// Namespace prefix for per-node `NoSchedule` taint mirroring keys, matching
/// upstream's independent `doNoScheduleTaintingPass` loop
/// (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:467`) so
/// `NoSchedule` condition mirroring proceeds even while `monitorNodeHealth`
/// is awaiting a live Lease GET.
const NO_SCHEDULE_KEY_NS: &str = "__noschedule__";

/// Per-zone burst-1 eviction token bucket supporting upstream's `SwapLimiter`
/// drain semantics (`pkg/controller/nodelifecycle/scheduler/rate_limited_queue.go:284-308`).
#[derive(Clone, Debug)]
struct ZoneLimiter {
    qps: f64,
    /// Next instant a token is available (`None` = token immediately available
    /// when `qps > 0.0`).
    next_token: Option<RuntimeInstant>,
}

impl ZoneLimiter {
    fn new(qps: f64) -> Self {
        Self {
            qps,
            next_token: None,
        }
    }

    fn interval_for(qps: f64) -> Duration {
        Duration::try_from_secs_f64(1.0 / qps).unwrap_or(Duration::MAX)
    }

    fn try_accept(&mut self, now: RuntimeInstant) -> bool {
        if self.qps <= 0.0 {
            return false;
        }
        if self.next_token.is_some_and(|next| next > now) {
            return false;
        }
        self.next_token = Some(now.saturating_add(Self::interval_for(self.qps)));
        true
    }

    fn wait_duration(&self, now: RuntimeInstant) -> Duration {
        if self.qps <= 0.0 {
            return NODE_MONITOR_PERIOD;
        }
        self.next_token
            .map_or(Duration::ZERO, |next| next.saturating_duration_since(now))
    }

    /// Upstream `RateLimitedTimedQueue.SwapLimiter` (`rate_limited_queue.go:284-308`):
    /// when QPS changes and the old limiter could not issue a token
    /// (`!old.try_accept(now)`), drain the replacement burst-1 bucket so no
    /// immediate token is issued after recovery.
    fn swap(&mut self, new_qps: f64, now: RuntimeInstant) {
        let same = (self.qps <= 0.0 && new_qps <= 0.0)
            || (self.qps > 0.0 && new_qps > 0.0 && (self.qps - new_qps).abs() <= f64::EPSILON);
        if same {
            return;
        }
        let old_accepted = self.try_accept(now);
        self.qps = new_qps;
        if new_qps <= 0.0 {
            self.next_token = None;
        } else if !old_accepted {
            self.next_token = Some(now.saturating_add(Self::interval_for(new_qps)));
        } else {
            self.next_token = None;
        }
    }
}

/// Prior token-bucket state captured when `take_token` succeeds, used to
/// refund the token if the subsequent node taint update fails.
struct TokenGuard {
    zone: String,
    prev: Option<RuntimeInstant>,
}

/// Controller-wide Lease-cache consistency gate (`node_lifecycle_controller.go:850,972`).
#[derive(Clone, Debug)]
enum LeaseGate {
    /// Waiting until the Lease informer observes `min_rv` (or newer).
    MinRv { min_rv: String },
}

/// Outcome of `health_pass` for one node in Phase 1.
enum HealthOutcome {
    /// Node stayed Ready/within grace or was already Unknown.
    Unchanged(Arc<NodeObj>, Option<Duration>),
    /// Node transitioned to `Unknown` in this pass.
    MarkedUnknown(Arc<NodeObj>),
    /// Live Lease read disagreed with the Lease informer cache: controller-wide
    /// consistency gate is now tripped; suspend all remaining health decisions.
    GateTripped(Arc<NodeObj>),
    /// Transient read error or stale GET (informer already moved ahead): skip
    /// this node for this pass without tripping the controller-wide gate.
    ShortCircuit(Arc<NodeObj>),
}

/// NodeLifecycle + taint-eviction reconciler (runs cluster-wide health,
/// disruption, and tainting passes in upstream `monitorNodeHealth` order).
pub struct NodeLifecycleController<C, S> {
    ctx: ControllerContext<C, S>,
    nodes: Lister<NodeObj>,
    pods: Lister<PodObj>,
    leases: Lister<Kube<Lease>>,
    pod_index: bool,
    cfg: NodeLifecycleConfig,
    /// Wall time the controller was built (pre-existing nodes predate it).
    started: Time,
    health: Arc<Mutex<HashMap<String, Health>>>,
    deadlines: EvictionDeadlines,
    /// Per-zone token bucket (burst 1) with upstream `SwapLimiter` drain semantics.
    limiters: Mutex<HashMap<String, ZoneLimiter>>,
    /// Per-zone last observed `ZoneState` (`node_lifecycle_controller.go:1062-1137`).
    zone_states: Mutex<HashMap<String, ZoneState>>,
    /// Whether every zone was in `FullDisruption` on the previous pass.
    was_all_fully_disrupted: Arc<Mutex<bool>>,
    /// Controller-wide Lease consistency gate (`node_lifecycle_controller.go:850,972`).
    lease_gate: Arc<Mutex<Option<LeaseGate>>>,
    /// Highest `resourceVersion` delivered by the Lease informer so far.
    highest_lease_rv: Arc<Mutex<String>>,
    /// `true` after a clean healthy `sync_cluster` pass (every node `Ready=True`
    /// within grace, no disruption, no gate, no pending eviction/retry) until
    /// any Node, Pod, or non-fast-path Lease event arrives.
    clean_idle: Arc<AtomicBool>,
    /// Monotonic counter bumped by any event that invalidates `clean_idle`,
    /// closing the race between an in-flight `sync_cluster` and concurrent
    /// informer callbacks.
    dirty_gen: Arc<AtomicU64>,
    #[cfg(test)]
    sync_cluster_runs: AtomicU64,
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
        vec![ObjectKey::cluster(CLUSTER_MONITOR_KEY)]
    } else {
        Vec::new()
    }
}

fn rv_at_least(observed: &str, target: &str) -> bool {
    !observed.is_empty() && (observed == target || is_stale_rv(target, observed))
}

enum TaintStep {
    Done,
    RetryAfter(Duration),
}

/// Result of Phase 3 processing for a single node.
#[derive(Default)]
struct Phase3Outcome {
    evict_wake: Option<Duration>,
    retry_wake: Option<Duration>,
    unhealthy: bool,
    err: Option<ControllerError>,
}

/// Outcome of the live Lease read guarding an `Unknown` decision.
enum LeaseCheck {
    /// Live Lease is ahead of (or deleted vs) the informer cache: trip the
    /// controller-wide consistency gate until the Lease informer catches up.
    Lagging,
    /// Informer cache already moved ahead of the in-flight GET response:
    /// defer this node without tripping the controller-wide gate.
    StaleGet,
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
            health: Arc::new(Mutex::new(HashMap::new())),
            deadlines: EvictionDeadlines::default(),
            limiters: Mutex::new(HashMap::new()),
            zone_states: Mutex::new(HashMap::new()),
            was_all_fully_disrupted: Arc::new(Mutex::new(false)),
            lease_gate: Arc::new(Mutex::new(None)),
            highest_lease_rv: Arc::new(Mutex::new(String::new())),
            clean_idle: Arc::new(AtomicBool::new(false)),
            dirty_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            sync_cluster_runs: AtomicU64::new(0),
            timer,
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        mut config: ControllerConfig,
        inf: &NodeLifecycleInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        // Reserve at least 2 workers so the independent `doNoScheduleTaintingPass`
        // (`NO_SCHEDULE_KEY_NS`) never starves behind a live Lease GET in
        // `monitorNodeHealth` (`CLUSTER_MONITOR_KEY`).
        config.max_concurrent_reconciles = config.max_concurrent_reconciles.max(2);
        let nodes = self.nodes.clone();
        let deadlines = self.deadlines.clone();
        let timer = self.timer.clone();
        let clock = self.ctx.clock.clone();
        let health = Arc::clone(&self.health);
        let lease_gate = Arc::clone(&self.lease_gate);
        let was_all_fully_disrupted = Arc::clone(&self.was_all_fully_disrupted);
        let highest_lease_rv = Arc::clone(&self.highest_lease_rv);
        let clean_idle_node = Arc::clone(&self.clean_idle);
        let dirty_gen_node = Arc::clone(&self.dirty_gen);
        let clean_idle_pod = Arc::clone(&self.clean_idle);
        let dirty_gen_pod = Arc::clone(&self.dirty_gen);
        let clean_idle_lease = Arc::clone(&self.clean_idle);
        let dirty_gen_lease = Arc::clone(&self.dirty_gen);
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_many(&inf.nodes, move |ev| {
            dirty_gen_node.fetch_add(1, Ordering::AcqRel);
            clean_idle_node.store(false, Ordering::Release);
            let mut keys = vec![ObjectKey::cluster(CLUSTER_MONITOR_KEY)];
            if !matches!(ev, InformerEvent::Deleted(_)) {
                keys.push(ObjectKey::namespaced(
                    NO_SCHEDULE_KEY_NS,
                    &ev.object().metadata.name,
                ));
            }
            keys
        });
        ctrl.watch_informer_many(&inf.pods, move |ev| {
            let keys = pod_event_keys(&nodes, &deadlines, ev);
            if !keys.is_empty() {
                dirty_gen_pod.fetch_add(1, Ordering::AcqRel);
                clean_idle_pod.store(false, Ordering::Release);
            }
            keys
        });
        // Lease renewals are heartbeats and advance the consistency watermark
        // (also a startup sync barrier, so no node is judged before Leases load).
        // When the cluster is already clean-idle (all nodes Ready=True within
        // grace, no disruption, no consistency gate), a steady-state forward
        // `Modified` renewal refreshes `Health.probe` in place without waking
        // `sync_cluster`; the grace timer re-arms to the exact new deadline.
        ctrl.watch_informer_many(&inf.leases, move |ev| {
            let lease = ev.object();
            if lease.metadata.namespace != NODE_LEASE_NAMESPACE {
                return Vec::new();
            }
            let rv = lease.metadata.resource_version.as_str();
            if !rv.is_empty() {
                let mut high = highest_lease_rv
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if high.is_empty() || is_stale_rv(&high, rv) {
                    rv.clone_into(&mut high);
                }
            }
            if matches!(ev, InformerEvent::Modified { .. })
                && idle::try_fast_lease_heartbeat(
                    lease,
                    &clock,
                    &clean_idle_lease,
                    &lease_gate,
                    &was_all_fully_disrupted,
                    &health,
                )
            {
                return Vec::new();
            }
            dirty_gen_lease.fetch_add(1, Ordering::AcqRel);
            clean_idle_lease.store(false, Ordering::Release);
            vec![ObjectKey::cluster(CLUSTER_MONITOR_KEY)]
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                if k.namespace().is_empty()
                    && k.name() == CLUSTER_MONITOR_KEY
                    && c.reconciler().try_rearm_healthy_idle()
                {
                    return;
                }
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    /// Upstream `consistencyStore.EnsureReady` (`node_lifecycle_controller.go:850`):
    /// returns `true` when the Lease informer has caught up to any recorded
    /// live-read mismatch; clears the gate once satisfied.
    fn lease_gate_ready(&self) -> bool {
        let mut gate = self
            .lease_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(pending) = gate.as_ref() else {
            return true;
        };
        let satisfied = match pending {
            LeaseGate::MinRv { min_rv } => {
                let high_ok = {
                    let high = self
                        .highest_lease_rv
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    rv_at_least(&high, min_rv)
                };
                high_ok
                    || self
                        .leases
                        .list_namespace(NODE_LEASE_NAMESPACE)
                        .iter()
                        .any(|l| rv_at_least(&l.metadata.resource_version, min_rv))
            }
        };
        if satisfied {
            *gate = None;
        }
        satisfied
    }

    fn trip_lease_gate(&self, next: LeaseGate) {
        let mut gate = self
            .lease_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match (gate.as_mut(), &next) {
            (Some(LeaseGate::MinRv { min_rv }), LeaseGate::MinRv { min_rv: incoming }) => {
                if is_stale_rv(min_rv, incoming) {
                    min_rv.clone_from(incoming);
                }
            }
            _ => *gate = Some(next),
        }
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
                grace,
                heartbeat,
                status: status.clone(),
                renew,
            });
        entry.grace = grace;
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

    /// Upstream v1.37 circuit breaker (`node_lifecycle_controller.go:963-990`):
    /// a quorum read of `kube-node-lease/<node>` before an expired cached
    /// heartbeat is trusted. Whenever the live Lease's `resourceVersion`
    /// disagrees with the Lease informer cache (or the cache lags behind a
    /// live deletion), this trips the controller-wide consistency gate
    /// ([`Self::trip_lease_gate`]) so ALL health decisions suspend until the
    /// Lease informer catches up. If the informer moved ahead while the GET
    /// was in flight, the stale GET is ignored for this pass.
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
                // Upstream `node_lifecycle_controller.go:987`: a 404 live
                // Lease GET confirms no newer server renewal exists and is
                // accepted immediately without tripping the consistency gate
                // (so delete + same-name recreate never wedges the gate).
                return Ok(LeaseCheck::Confirmed);
            }
            Err(e) => return Err(e),
        };
        let cached = self.leases.get(NODE_LEASE_NAMESPACE, node);
        if cached
            .as_ref()
            .is_some_and(|c| cached_lease_moved_on(pre_renew, &live, c))
        {
            return Ok(LeaseCheck::StaleGet);
        }
        match final_lease_check(pre_renew, &live, cached.as_deref().map(|c| &c.0)) {
            LeaseCheck::Confirmed => Ok(LeaseCheck::Confirmed),
            LeaseCheck::StaleGet => Ok(LeaseCheck::StaleGet),
            LeaseCheck::Lagging => {
                if !live.metadata.resource_version.is_empty() {
                    self.trip_lease_gate(LeaseGate::MinRv {
                        min_rv: live.metadata.resource_version.clone(),
                    });
                }
                Ok(LeaseCheck::Lagging)
            }
        }
    }

    /// Grace-period pass for one node: may write `Unknown` conditions.
    async fn health_pass(&self, node: Arc<NodeObj>) -> Result<HealthOutcome, ControllerError> {
        let (since, grace) = self.observe(&node);
        if since < grace {
            return Ok(HealthOutcome::Unchanged(
                node,
                Some(grace.saturating_sub(since)),
            ));
        }
        let mut updated = (*node).clone();
        if !mark_conditions_unknown(&mut updated, self.ctx.now()) {
            return Ok(HealthOutcome::Unchanged(node, None));
        }
        match self.live_lease_check(&node.metadata.name).await {
            Ok(LeaseCheck::Lagging) => return Ok(HealthOutcome::GateTripped(node)),
            Ok(LeaseCheck::StaleGet) | Err(_) => return Ok(HealthOutcome::ShortCircuit(node)),
            Ok(LeaseCheck::Confirmed) => {}
        }
        // Upstream `node_lifecycle_controller.go:740-743`: if updating a
        // node's health status fails, skip ONLY that node (do not evict its
        // pods or abort the remaining nodes in the sorted cluster pass).
        let Ok(patch_bytes) =
            node_conditions_patch_bytes(&node.metadata, &updated.status.conditions)
        else {
            return Ok(HealthOutcome::ShortCircuit(node));
        };
        let Ok(fresh) = send_status_patch::<S, Node>(
            &self.ctx.sink,
            &self.ctx.request,
            &node.metadata,
            patch_bytes,
            || updated,
        )
        .await
        else {
            return Ok(HealthOutcome::ShortCircuit(node));
        };
        self.record_own_write(&fresh);
        Ok(HealthOutcome::MarkedUnknown(Arc::new(fresh)))
    }

    /// Upstream `MarkPodsNotReady` for a node whose `Ready` is not `True`.
    /// Continues past per-pod errors so one failing pod status update does not
    /// block marking the remaining pods on the node.
    async fn mark_pods_not_ready(
        &self,
        node: &Node,
        pods: &[Arc<PodObj>],
    ) -> Option<ControllerError> {
        if node_condition(node, "Ready").is_none_or(|c| c.status == "True") {
            return None;
        }
        let now = self.ctx.now();
        let mut first_err: Option<ControllerError> = None;
        for pod in pods
            .iter()
            .filter(|p| is_pod_ready(p) && p.metadata.deletion_timestamp.is_none())
        {
            let mut conditions = pod.status.conditions.clone();
            for c in conditions.iter_mut().filter(|c| c.type_ == "Ready") {
                "False".clone_into(&mut c.status);
                c.last_transition_time = now;
            }
            let patch_bytes = match pod_conditions_patch_bytes(&pod.metadata, &conditions) {
                Ok(b) => b,
                Err(e) => {
                    first_err.get_or_insert(e);
                    continue;
                }
            };
            match self
                .ctx
                .sink
                .patch_status::<PodObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                    &pod.metadata.name,
                    PatchBody::merge_patch(patch_bytes),
                    &PatchOptions::default(),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if crate::util::is_not_found(&e) || crate::util::is_conflict(&e) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        first_err
    }

    /// Phase 2 (`handleDisruption`, `node_lifecycle_controller.go:1050-1138`):
    /// computes zone states from ALL post-health-pass node conditions collected
    /// in Phase 1, updates per-zone rate limiters via [`ZoneLimiter::swap`]
    /// (draining the replacement bucket when the old limiter could not issue a
    /// token, `rate_limited_queue.go:294`), and returns whether the cluster is
    /// in control-plane full-disruption mode.
    fn handle_disruption(&self, evaluated: &[&Node], all_nodes: &[Arc<NodeObj>]) -> bool {
        let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
        let mut zones: HashSet<String> = HashSet::new();
        for n in all_nodes {
            zones.insert(zone_key(n));
        }
        for n in evaluated {
            let key = zone_key(n);
            zones.insert(key.clone());
            if n.metadata.label(EXCLUDE_DISRUPTION_LABEL).is_some() {
                continue;
            }
            let e = counts.entry(key).or_insert((0, 0));
            if node_condition(n, "Ready").is_some_and(|c| c.status == "True") {
                e.0 += 1;
            } else {
                e.1 += 1;
            }
        }
        let all_are_fully_disrupted = !counts.is_empty()
            && counts.values().all(|&(r, nr)| {
                compute_zone_state(r, nr, self.cfg.unhealthy_zone_threshold)
                    == ZoneState::FullDisruption
            });
        let now = self.ctx.clock.now_monotonic();
        let mut limiters = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        let mut zone_states = self
            .zone_states
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut was_all_full = self
            .was_all_fully_disrupted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        limiters.retain(|z, _| zones.contains(z));
        zone_states.retain(|z, _| zones.contains(z));

        // Ensure every known zone has a limiter initialized.
        for z in &zones {
            let (r, nr) = counts.get(z).copied().unwrap_or((0, 0));
            let state = compute_zone_state(r, nr, self.cfg.unhealthy_zone_threshold);
            let target_rate = if all_are_fully_disrupted {
                0.0
            } else {
                zone_eviction_rate(&self.cfg, state, r + nr)
            };
            limiters
                .entry(z.clone())
                .or_insert_with(|| ZoneLimiter::new(target_rate));
        }

        if all_are_fully_disrupted {
            for z in &zones {
                if let Some(lim) = limiters.get_mut(z) {
                    lim.swap(0.0, now);
                }
                zone_states.insert(z.clone(), ZoneState::FullDisruption);
            }
            *was_all_full = true;
            return true;
        }

        if *was_all_full {
            // Exiting control-plane disruption mode (`node_lifecycle_controller.go:1109-1124`):
            // reset probe timestamps on all nodes and swap every zone limiter
            // from 0.0 to its active rate (starting drained).
            let mut health = self.health.lock().unwrap_or_else(PoisonError::into_inner);
            for n in all_nodes {
                if let Some(entry) = health.get_mut(&n.metadata.name) {
                    entry.probe = now;
                    entry.carried = Duration::ZERO;
                }
            }
            drop(health);
            for z in &zones {
                let (r, nr) = counts.get(z).copied().unwrap_or((0, 0));
                let state = compute_zone_state(r, nr, self.cfg.unhealthy_zone_threshold);
                let rate = zone_eviction_rate(&self.cfg, state, r + nr);
                if let Some(lim) = limiters.get_mut(z) {
                    lim.swap(rate, now);
                }
                zone_states.insert(z.clone(), state);
            }
            *was_all_full = false;
            return false;
        }

        // Upstream `node_lifecycle_controller.go:1128-1136`: swap/drain a
        // zone's rate limiter ONLY when the zone's state changes so a stable
        // partially-disrupted zone keeps its existing rate (e.g. 0 QPS).
        for z in &zones {
            let (r, nr) = counts.get(z).copied().unwrap_or((0, 0));
            let state = compute_zone_state(r, nr, self.cfg.unhealthy_zone_threshold);
            if zone_states.get(z).copied() == Some(state) {
                continue;
            }
            let rate = zone_eviction_rate(&self.cfg, state, r + nr);
            if let Some(lim) = limiters.get_mut(z) {
                lim.swap(rate, now);
            }
            zone_states.insert(z.clone(), state);
        }
        false
    }

    /// Takes a zone token from the Phase-2 limiter, returning a [`TokenGuard`]
    /// so the caller can restore the bucket if the node taint write fails
    /// (e.g. 409 Conflict against `sync_no_schedule`), or returns how long until
    /// one is free.
    fn take_token(&self, zone: &str) -> Result<TokenGuard, Duration> {
        let now = self.ctx.clock.now_monotonic();
        let mut lim = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = lim
            .entry(zone.to_owned())
            .or_insert_with(|| ZoneLimiter::new(self.cfg.eviction_rate));
        let prev = entry.next_token;
        if entry.try_accept(now) {
            Ok(TokenGuard {
                zone: zone.to_owned(),
                prev,
            })
        } else {
            Err(entry.wait_duration(now))
        }
    }

    /// Refunds a zone token when a planned `NoExecute` taint update fails
    /// before taking effect (so 409 conflicts never burn the zone's burst).
    fn restore_token(&self, guard: &TokenGuard) {
        let mut lim = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = lim.get_mut(&guard.zone) {
            entry.next_token = guard.prev;
        }
    }

    /// Mirrors ONLY `NoSchedule` taints (leaving `NoExecute` taints untouched)
    /// when a node's health pass was short-circuited by the Lease consistency
    /// gate (`node_lifecycle_controller.go` runs `doNoScheduleTaintingPass`
    /// independently of `monitorNodeHealth`).
    fn plan_no_schedule_only(&self, node: &Node) -> Option<Vec<Taint>> {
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
        (taints != node.spec.taints).then_some(taints)
    }

    /// Mirrors `NoSchedule` taints when a node's health pass was
    /// short-circuited; when the cluster is in control-plane full-disruption
    /// mode (`all_full`), also strips managed `NoExecute` taints
    /// (`node.kubernetes.io/not-ready`, `node.kubernetes.io/unreachable`) from
    /// EVERY node — including short-circuited nodes whose status PUT failed
    /// (`pkg/controller/nodelifecycle/node_lifecycle_controller.go:1092`).
    fn plan_short_circuited_taints(&self, node: &Node, all_full: bool) -> Option<Vec<Taint>> {
        let mut taints = self
            .plan_no_schedule_only(node)
            .unwrap_or_else(|| node.spec.taints.clone());
        if all_full {
            taints.retain(|t| {
                !(t.effect == NO_EXECUTE
                    && (t.key == TAINT_NOT_READY || t.key == TAINT_UNREACHABLE))
            });
        }
        (taints != node.spec.taints).then_some(taints)
    }

    /// Computes the node's desired taints; returns the new list (if
    /// different), the rate-limiter retry, and any consumed zone token so the
    /// caller can restore it if the write conflicts.
    fn plan_taints(
        &self,
        node: &Node,
        all_full: bool,
    ) -> (Option<Vec<Taint>>, TaintStep, Option<TokenGuard>) {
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
        let (step, consumed) = self.plan_no_execute(node, &mut taints, now, all_full);
        let changed = taints != node.spec.taints;
        (changed.then_some(taints), step, consumed)
    }

    fn plan_no_execute(
        &self,
        node: &Node,
        taints: &mut Vec<Taint>,
        now: Time,
        all_full: bool,
    ) -> (TaintStep, Option<TokenGuard>) {
        let is_ne = |t: &Taint, k: &str| t.effect == NO_EXECUTE && t.key == k;
        let Some(want) = desired_no_execute(node) else {
            taints.retain(|t| !is_ne(t, TAINT_NOT_READY) && !is_ne(t, TAINT_UNREACHABLE));
            return (TaintStep::Done, None);
        };
        let other = if want == TAINT_NOT_READY {
            TAINT_UNREACHABLE
        } else {
            TAINT_NOT_READY
        };
        if all_full {
            // Control-plane disruption mode (`node_lifecycle_controller.go:1090`):
            // stop evicting everywhere and strip NoExecute taints.
            taints.retain(|t| !is_ne(t, TAINT_NOT_READY) && !is_ne(t, TAINT_UNREACHABLE));
            return (TaintStep::RetryAfter(NODE_MONITOR_PERIOD), None);
        }
        if taints.iter().any(|t| is_ne(t, want)) {
            taints.retain(|t| !is_ne(t, other));
            return (TaintStep::Done, None);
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
            return (TaintStep::Done, None);
        }
        let zone = zone_key(node);
        match self.take_token(&zone) {
            Ok(guard) => {
                taints.push(fresh);
                (TaintStep::Done, Some(guard))
            }
            Err(wait) => (
                TaintStep::RetryAfter(wait.max(Duration::from_millis(1))),
                None,
            ),
        }
    }

    /// Taint-manager pass: deletes pods whose toleration ran out; returns
    /// the earliest future eviction and the first pod-eviction error (if any)
    /// without blocking remaining pods (`tainteviction/taint_eviction.go:463`).
    async fn evict(
        &self,
        node: &Node,
        pods: &[Arc<PodObj>],
    ) -> (Option<Duration>, Option<ControllerError>) {
        let now = self.ctx.now();
        let mut next: Option<Duration> = None;
        let mut first_err: Option<ControllerError> = None;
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
                match self.evict_pod(pod).await {
                    Ok(()) => self.deadlines.cancel(uid),
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            } else {
                let d = until(now, at).max(Duration::from_secs(1));
                next = Some(next.map_or(d, |n| n.min(d)));
            }
        }
        (next, first_err)
    }

    /// Upstream `addConditionAndDeletePod`: `DisruptionTarget=True`
    /// (`DeletionByTaintManager`) on the pod status, then the delete.
    async fn evict_pod(&self, pod: &PodObj) -> Result<(), ControllerError> {
        let now = self.ctx.now();
        let mut conditions = pod.status.conditions.clone();
        let generation = pod.metadata.generation;
        if set_disruption_target(&mut conditions, generation, now) {
            let patch_bytes = pod_conditions_patch_bytes(&pod.metadata, &conditions)?;
            match self
                .ctx
                .sink
                .patch_status::<PodObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                    &pod.metadata.name,
                    PatchBody::merge_patch(patch_bytes),
                    &PatchOptions::default(),
                )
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

    /// Phase 3 helper: applies NoSchedule-only (plus full-disruption managed
    /// `NoExecute` cleanup, `node_lifecycle_controller.go:1092`) on
    /// short-circuited nodes, or full `MarkPodsNotReady` + taints +
    /// taint-eviction on evaluated nodes. Per-node write errors are captured
    /// and returned alongside eviction results so they never block taint
    /// eviction on this node or on unrelated nodes
    /// (`tainteviction/taint_eviction.go:463`).
    async fn apply_node_phase3(
        &self,
        mut node: Arc<NodeObj>,
        short_circuited: bool,
        all_full: bool,
    ) -> Phase3Outcome {
        let mut out = Phase3Outcome::default();
        if short_circuited {
            if let Some(taints) = self.plan_short_circuited_taints(&node, all_full) {
                match node_taints_patch_bytes(&node.metadata, &taints) {
                    Ok(patch_bytes) => {
                        match send_object_patch::<S, Node>(
                            &self.ctx.sink,
                            &self.ctx.request,
                            &node.metadata,
                            patch_bytes,
                            || {
                                let mut updated = (*node).clone();
                                updated.spec.taints = taints;
                                updated
                            },
                        )
                        .await
                        {
                            Ok(fresh) => node = Arc::new(fresh),
                            Err(e) if is_not_found(&e) => return out,
                            Err(e) => {
                                out.err.get_or_insert(e);
                            }
                        }
                    }
                    Err(e) => {
                        out.err.get_or_insert(e);
                    }
                }
            }
            // Upstream `tainteviction/taint_eviction.go:463`: taint-based
            // pod eviction is independent of `monitorNodeHealth` and the Lease
            // consistency gate, so pods on nodes carrying `NoExecute` taints
            // must still be evicted even while a node's health pass is gated.
            let pods = self.pods_on(&node.metadata.name);
            let (evict_wake, evict_err) = self.evict(&node, &pods).await;
            out.evict_wake = evict_wake;
            if let Some(e) = evict_err {
                out.err.get_or_insert(e);
            }
            return out;
        }
        let pods = self.pods_on(&node.metadata.name);
        if let Some(e) = self.mark_pods_not_ready(&node, &pods).await {
            out.err.get_or_insert(e);
        }
        let (planned, step, consumed_token) = self.plan_taints(&node, all_full);
        if let Some(taints) = planned {
            match node_taints_patch_bytes(&node.metadata, &taints) {
                Ok(patch_bytes) => {
                    match send_object_patch::<S, Node>(
                        &self.ctx.sink,
                        &self.ctx.request,
                        &node.metadata,
                        patch_bytes,
                        || {
                            let mut updated = (*node).clone();
                            updated.spec.taints = taints;
                            updated
                        },
                    )
                    .await
                    {
                        Ok(fresh) => node = Arc::new(fresh),
                        Err(e) if is_not_found(&e) => {
                            if let Some(guard) = consumed_token.as_ref() {
                                self.restore_token(guard);
                            }
                            return Phase3Outcome::default();
                        }
                        Err(e) => {
                            if let Some(guard) = consumed_token.as_ref() {
                                self.restore_token(guard);
                            }
                            out.err.get_or_insert(e);
                        }
                    }
                }
                Err(e) => {
                    if let Some(guard) = consumed_token.as_ref() {
                        self.restore_token(guard);
                    }
                    out.err.get_or_insert(e);
                }
            }
        }
        let (evict_wake, evict_err) = self.evict(&node, &pods).await;
        out.evict_wake = evict_wake;
        if let Some(e) = evict_err {
            out.err.get_or_insert(e);
        }
        out.retry_wake = match step {
            TaintStep::Done => None,
            TaintStep::RetryAfter(d) => Some(d),
        };
        out.unhealthy = desired_no_execute(&node).is_some();
        out
    }

    /// Runs Phase 3 across all listed `observed` nodes (including terminating
    /// nodes still held in the lister by a finalizer) without aborting on
    /// per-node errors (`node_lifecycle_controller.go:1092`,
    /// `tainteviction/taint_eviction.go:463,533`).
    async fn run_phase3(
        &self,
        observed: Vec<Arc<NodeObj>>,
        short_circuited: &HashSet<String>,
        all_full: bool,
    ) -> Phase3Outcome {
        let mut total = Phase3Outcome::default();
        for node in observed {
            let is_sc = short_circuited.contains(&node.metadata.name);
            let res = self.apply_node_phase3(node, is_sc, all_full).await;
            if let Some(d) = res.evict_wake {
                total.evict_wake = Some(total.evict_wake.map_or(d, |w| w.min(d)));
            }
            if let Some(d) = res.retry_wake {
                total.retry_wake = Some(total.retry_wake.map_or(d, |w| w.min(d)));
            }
            total.unhealthy |= res.unhealthy;
            if let Some(e) = res.err {
                total.err.get_or_insert(e);
            }
        }
        total
    }

    /// Upstream `doNoScheduleTaintingPass` (`node_lifecycle_controller.go:467`):
    /// mirrors condition-based `NoSchedule` taints independently of
    /// `monitorNodeHealth`.
    async fn sync_no_schedule(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(node) = self.nodes.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        if let Some(taints) = self.plan_no_schedule_only(&node) {
            let patch_bytes = node_taints_patch_bytes(&node.metadata, &taints)?;
            match self
                .ctx
                .sink
                .patch_typed::<NodeObj>(
                    &self.ctx.request,
                    NamespaceScope::Cluster,
                    &node.metadata.name,
                    PatchBody::merge_patch(patch_bytes),
                    &PatchOptions::default(),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(ReconcileAction::Done)
    }

    /// Cluster-wide monitor pass (`node_lifecycle_controller.go:690-793`):
    ///
    /// 1. Run `health_pass` across ALL listed nodes first (upstream does not
    ///    special-case `deletionTimestamp`; only `EXCLUDE_DISRUPTION_LABEL`
    ///    excludes a listed node from disruption checks, `:745,835,1092`),
    ///    honouring the controller-wide Lease-cache consistency gate (`:850,972`).
    /// 2. Compute cluster/zone disruption states and swap zone rate limiters
    ///    from the collected post-health-pass conditions (`:790,1050-1138`).
    /// 3. Apply `MarkPodsNotReady`, taints, and taint-based pod evictions only
    ///    AFTER the disruption decision is complete.
    async fn sync_cluster(&self) -> Result<ReconcileAction, ControllerError> {
        #[cfg(test)]
        self.sync_cluster_runs.fetch_add(1, Ordering::Relaxed);
        let gen_start = self.dirty_gen.load(Ordering::Acquire);
        self.clean_idle.store(false, Ordering::Release);
        let mut nodes = self.nodes.list_all();
        nodes.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));

        // Prune health state for deleted nodes.
        {
            let live_names: HashSet<&str> =
                nodes.iter().map(|n| n.metadata.name.as_str()).collect();
            self.health
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|k, _| live_names.contains(k.as_str()));
        }

        if nodes.is_empty() {
            self.timer.forget(&ObjectKey::cluster(CLUSTER_MONITOR_KEY));
            return Ok(ReconcileAction::Done);
        }

        // Phase 1: collect ALL listed node health results before any
        // disruption or tainting decision (`node_lifecycle_controller.go:788`).
        let mut observed: Vec<Arc<NodeObj>> = Vec::with_capacity(nodes.len());
        let mut short_circuited: HashSet<String> = HashSet::new();
        let mut grace_wake: Option<Duration> = None;
        let mut gate_tripped = !self.lease_gate_ready();

        for node in nodes {
            if gate_tripped {
                short_circuited.insert(node.metadata.name.clone());
                observed.push(node);
                continue;
            }
            match self.health_pass(node).await? {
                HealthOutcome::Unchanged(n, wake) => {
                    if let Some(d) = wake {
                        grace_wake = Some(grace_wake.map_or(d, |w| w.min(d)));
                    }
                    observed.push(n);
                }
                HealthOutcome::MarkedUnknown(n) => {
                    observed.push(n);
                }
                HealthOutcome::GateTripped(n) => {
                    gate_tripped = true;
                    short_circuited.insert(n.metadata.name.clone());
                    observed.push(n);
                }
                HealthOutcome::ShortCircuit(n) => {
                    short_circuited.insert(n.metadata.name.clone());
                    observed.push(n);
                }
            }
        }

        // Phase 2: apply zone / cluster disruption decision across ALL
        // evaluated nodes and swap per-zone rate limiters (`:790`).
        let evaluated: Vec<&Node> = observed
            .iter()
            .filter(|n| !short_circuited.contains(&n.metadata.name))
            .map(|n| &n.0)
            .collect();
        let all_full = if evaluated.is_empty() {
            *self
                .was_all_fully_disrupted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        } else {
            self.handle_disruption(&evaluated, &observed)
        };

        // Phase 3: mark pods NotReady, apply taints, and run taint eviction
        // separately after Phase 2. Never abort the sorted pass on one node's
        // write error (`tainteviction/taint_eviction.go:463`).
        let all_ready = observed
            .iter()
            .all(|n| node_condition(n, "Ready").is_some_and(|c| c.status == "True"));
        let p3 = self.run_phase3(observed, &short_circuited, all_full).await;

        let monitor =
            (p3.unhealthy || gate_tripped || !short_circuited.is_empty() || p3.err.is_some())
                .then_some(NODE_MONITOR_PERIOD);
        let wake = [grace_wake, p3.evict_wake, p3.retry_wake, monitor]
            .into_iter()
            .flatten()
            .min();
        if let Some(d) = wake {
            self.timer
                .schedule_after(ObjectKey::cluster(CLUSTER_MONITOR_KEY), d);
        }
        let is_clean_idle = all_ready
            && !gate_tripped
            && short_circuited.is_empty()
            && !all_full
            && !p3.unhealthy
            && p3.evict_wake.is_none()
            && p3.retry_wake.is_none()
            && p3.err.is_none()
            && grace_wake.is_some();
        if is_clean_idle && self.dirty_gen.load(Ordering::Acquire) == gen_start {
            self.clean_idle.store(true, Ordering::Release);
        }
        if let Some(err) = p3.err {
            return Err(err);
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
        if key.namespace() == NO_SCHEDULE_KEY_NS {
            return self.sync_no_schedule(key.name()).await;
        }
        self.sync_cluster().await
    }
}

/// Pure zone-state aggregation matching upstream
/// `pkg/controller/nodelifecycle/node_lifecycle_controller.go:748`.
#[cfg(test)]
fn compute_zone_view<'a>(
    cached: impl IntoIterator<Item = &'a Node>,
    current: &Node,
    zone: &str,
    threshold: f64,
) -> (ZoneState, usize, bool, HashSet<String>) {
    let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
    // Zone existence is tracked independently of health counting: a
    // zone holding only excluded nodes keeps its token bucket.
    let mut zones: HashSet<String> = HashSet::new();
    let mut seen_current = false;
    let mut record = |n: &Node| {
        let key = zone_key(n);
        if n.metadata.label(EXCLUDE_DISRUPTION_LABEL).is_some() {
            zones.insert(key);
            return;
        }
        let e = counts.entry(key.clone()).or_insert((0, 0));
        zones.insert(key);
        if node_condition(n, "Ready").is_some_and(|c| c.status == "True") {
            e.0 += 1;
        } else {
            e.1 += 1;
        }
    };
    for n in cached {
        if n.metadata.name == current.metadata.name {
            seen_current = true;
            record(current);
        } else {
            record(n);
        }
    }
    if !seen_current {
        record(current);
    }
    let all_full = !counts.is_empty()
        && counts
            .values()
            .all(|(r, nr)| compute_zone_state(*r, *nr, threshold) == ZoneState::FullDisruption);
    let (r, nr) = counts.get(zone).copied().unwrap_or((0, 0));
    (
        compute_zone_state(r, nr, threshold),
        r + nr,
        all_full,
        zones,
    )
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

    /// Astra R1 P0-3: `zone_key` matches upstream `nodetopology.GetZoneKey`
    /// (`component-helpers/node/topology/helpers.go:31-58`).
    #[test]
    fn p0_3_zone_key_supports_legacy_beta_labels_and_empty() {
        let mut unlabeled = Node::default();
        assert_eq!(zone_key(&unlabeled), "");
        unlabeled.metadata.labels =
            Some([(LEGACY_ZONE_LABEL.to_owned(), "zone-a".to_owned())].into());
        assert_eq!(zone_key(&unlabeled), ":\u{0}:zone-a");
        // Legacy beta label takes precedence over topology label, matching upstream :40.
        let mut both = Node::default();
        both.metadata.labels = Some(
            [
                (LEGACY_REGION_LABEL.to_owned(), "beta-reg".to_owned()),
                (REGION_LABEL.to_owned(), "topo-reg".to_owned()),
                (LEGACY_ZONE_LABEL.to_owned(), "beta-z".to_owned()),
                (ZONE_LABEL.to_owned(), "topo-z".to_owned()),
            ]
            .into(),
        );
        assert_eq!(zone_key(&both), "beta-reg:\u{0}:beta-z");
        let mut topo_only = Node::default();
        topo_only.metadata.labels = Some(
            [
                (REGION_LABEL.to_owned(), "us-east-1".to_owned()),
                (ZONE_LABEL.to_owned(), "us-east-1a".to_owned()),
            ]
            .into(),
        );
        assert_eq!(zone_key(&topo_only), "us-east-1:\u{0}:us-east-1a");
    }

    /// Astra R1 P0-2: when a lone node transitions from `Ready=True` to
    /// `Ready=Unknown` in `health_pass`, `compute_zone_view` MUST use the
    /// fresh `current` node rather than the stale `Ready=True` informer entry
    /// so the zone enters `FullDisruption` in the very same pass.
    #[test]
    fn p0_2_zone_view_uses_fresh_health_pass_node_over_stale_informer() {
        let mut stale = Node::default();
        stale.metadata.name = "lone".to_owned();
        stale.status.conditions = vec![rk_api_core::NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            ..rk_api_core::NodeCondition::default()
        }];
        let mut fresh = stale.clone();
        fresh.status.conditions[0].status = "Unknown".to_owned();
        let (state, size, all_full, _) = compute_zone_view([&stale], &fresh, "", 0.55);
        assert_eq!(state, ZoneState::FullDisruption);
        assert_eq!(size, 1);
        assert!(all_full);
    }

    /// W2-6 P0: `ZoneLimiter::swap` drains the replacement burst-1 bucket when
    /// the old limiter could not issue a token (e.g. recovering from 0 QPS
    /// partial disruption to 0.1 QPS normal), matching upstream
    /// `rate_limited_queue.go:294`.
    #[test]
    fn p0_zone_limiter_swap_drains_when_old_could_not_accept() {
        let clock = rk_controller_runtime::ManualRuntimeClock::with_offsets(Duration::ZERO, 1_000);
        let rt_clock = rk_controller_runtime::RuntimeClock::Manual(Arc::clone(&clock));
        let mut lim = ZoneLimiter::new(0.0);
        assert!(!lim.try_accept(rt_clock.now_monotonic()));
        // Recover from 0 QPS to 0.1 QPS (1 token per 10s): must start drained!
        lim.swap(0.1, rt_clock.now_monotonic());
        assert!(
            !lim.try_accept(rt_clock.now_monotonic()),
            "replacement limiter must start drained after 0 QPS"
        );
        clock.advance(Duration::from_secs(9));
        assert!(
            !lim.try_accept(rt_clock.now_monotonic()),
            "no token before 10s interval elapses"
        );
        clock.advance(Duration::from_secs(1));
        assert!(
            lim.try_accept(rt_clock.now_monotonic()),
            "token available after full 10s interval"
        );
    }
}
