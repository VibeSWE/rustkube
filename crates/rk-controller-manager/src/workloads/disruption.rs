//! Disruption controller (upstream `pkg/controller/disruption`): maintains
//! `PodDisruptionBudget` status.
//!
//! * `expectedPods` / `desiredHealthy` from integer or percentage
//!   `minAvailable` / `maxUnavailable` (percentages scaled against the sum
//!   of the owning controllers' `replicas` — Deployment via its
//!   ReplicaSet, ReplicaSet, ReplicationController, StatefulSet, and any
//!   other kind through its `/scale` subresource (resolved through the
//!   [`ResourceRegistry`], UID-checked) — rounded up, exactly like
//!   upstream `getExpectedPodCount`). A budget whose scale comes from a
//!   generic `/scale` owner (no informer watches it) is re-checked every
//!   [`GENERIC_SCALE_RECHECK`] on the runtime clock, so a `/scale` change
//!   refreshes `expectedPods` / `disruptionsAllowed` even when no pod
//!   changes. Pods WITHOUT a controller are unmanaged: they are skipped
//!   (not a sync failure) and reported in the `DisruptionAllowed` condition
//!   message (upstream `UnmanagedPods`), the list bounded to
//!   [`MAX_CONDITION_MESSAGE_BYTES`] (`" (and N more)"`) so the status
//!   always validates.
//! * `currentHealthy` (Ready, not being deleted, not recently disrupted),
//!   `disruptionsAllowed = max(0, currentHealthy - desiredHealthy)` (`0`
//!   when no pods are expected).
//! * `disruptedPods` entries written by the eviction subresource expire
//!   after the deletion timeout (2 minutes) measured on the injected clock;
//!   the controller wakes exactly at the earliest expiry.
//! * `DisruptionAllowed` condition (`SufficientPods` / `InsufficientPods`,
//!   `SyncFailed` fail-safe), `observedGeneration`; no-op writes skipped.

use core::time::Duration;
use std::collections::{BTreeMap, HashMap, VecDeque};

use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_apps::{Deployment, ReplicaSet, StatefulSet};
use rk_api_autoscaling::Scale;
use rk_api_core::{Pod, PodCondition, ReplicationController};
use rk_api_meta::{Condition, ObjectMeta, OwnerReference, Time};
use rk_api_policy::{PodDisruptionBudget, PodDisruptionBudgetStatus};
use rk_client_api::{GetOptions, NamespaceScope, ObjectRef, RkClient, Subresource};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::registry::ResourceRegistry;
use crate::resource::Kube;
use crate::util::{
    ControllerContext, client_err, controller_ref, is_not_found, is_pod_ready, now_time,
    object_ref, phase, scaled_value_from_int_or_percent, selector_matches, time_add_secs,
};
use crate::workloads::common::{set_status_condition, until};
use crate::workloads::timer::DeadlineTimer;

/// Upstream `DeletionTimeout`: how long an eviction's `disruptedPods` entry
/// shields the pod from counting as healthy
/// (`pkg/controller/disruption/disruption.go:70`).
pub const DEFAULT_DELETION_TIMEOUT: Duration = Duration::from_secs(120);
/// Upstream `stalePodDisruptionTimeout`: maximum time a non-terminating pod
/// may keep `DisruptionTarget=True` before it is reset to `False`
/// (`pkg/controller/disruption/disruption.go:77`).
pub const STALE_POD_DISRUPTION_TIMEOUT: Duration = Duration::from_secs(120);
/// Pod condition type reset on timeout (`DisruptionTarget`).
pub const DISRUPTION_TARGET_CONDITION: &str = "DisruptionTarget";
/// Kubelet-set `DisruptionTarget` reason that is never considered stale
/// (`pkg/controller/disruption/disruption.go:1051`).
pub const REASON_TERMINATION_BY_KUBELET: &str = "TerminationByKubelet";
/// Normal event reason emitted when a PDB selects zero pods
/// (`pkg/controller/disruption/disruption.go:740`).
pub const REASON_NO_PODS: &str = "NoPods";
/// Warning event reason emitted when expected pod count calculation fails
/// (`pkg/controller/disruption/disruption.go:745`).
pub const REASON_CALCULATE_EXPECTED_POD_COUNT_FAILED: &str = "CalculateExpectedPodCountFailed";
/// Warning event reason emitted when a disrupted pod was not deleted before
/// `DeletionTimeout` (`pkg/controller/disruption/disruption.go:963`).
pub const REASON_NOT_DELETED: &str = "NotDeleted";
/// Warning event reason emitted when a pod matches more than one PDB
/// (`pkg/controller/disruption/disruption.go:619`).
pub const REASON_MULTIPLE_PDBS: &str = "MultiplePodDisruptionBudgets";
/// Warning event reason emitted for unmanaged pods under a percentage PDB
/// (`pkg/controller/disruption/disruption.go:751`).
pub const REASON_UNMANAGED_PODS: &str = "UnmanagedPods";

/// Formats `*metav1.LabelSelector` identically to upstream Go's `%v`
/// (`k8s.io/apimachinery/pkg/apis/meta/v1/generated.pb.go:3178-3215`).
#[must_use]
pub fn format_label_selector_go(sel: Option<&rk_api_meta::LabelSelector>) -> String {
    let Some(sel) = sel else {
        return "nil".to_owned();
    };
    let mut out = String::from("&LabelSelector{MatchLabels:map[string]string{");
    if let Some(labels) = sel.match_labels.as_ref() {
        for (k, v) in labels {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push(',');
        }
    }
    out.push_str("},MatchExpressions:[]LabelSelectorRequirement{");
    for req in &sel.match_expressions {
        out.push_str("LabelSelectorRequirement{Key:");
        out.push_str(&req.key);
        out.push_str(",Operator:");
        out.push_str(&req.operator);
        out.push_str(",Values:[");
        for (i, v) in req.values.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(v);
        }
        out.push_str("],},");
    }
    out.push_str("},}");
    out
}
/// Internal workqueue sentinel key triggering stale `DisruptionTarget` cleanup.
const STALE_POD_SENTINEL: &str = "__rk_disruption_stale_pod__";
/// `DisruptionAllowed` condition type.
pub const DISRUPTION_ALLOWED: &str = "DisruptionAllowed";
/// `SufficientPods`.
pub const SUFFICIENT_PODS: &str = "SufficientPods";
/// `InsufficientPods`.
pub const INSUFFICIENT_PODS: &str = "InsufficientPods";
/// `SyncFailed`.
pub const SYNC_FAILED: &str = "SyncFailed";
/// Re-check period of budgets backed by a generic `/scale` owner.
pub const GENERIC_SCALE_RECHECK: Duration = Duration::from_secs(30);
/// Upper bound on the `DisruptionAllowed` condition message (far below the
/// API's 32 KiB condition-message limit).
pub const MAX_CONDITION_MESSAGE_BYTES: usize = 1024;
/// Message prefix reporting selected pods without a controller.
pub const UNMANAGED_PODS_MESSAGE: &str = "Pods selected by this PodDisruptionBudget were found to be unmanaged; their status cannot be calculated correctly. To account for these pods set .spec.minAvailable to an integer value. Unmanaged pods:";

type PdbObj = Kube<PodDisruptionBudget>;
type PodObj = Kube<Pod>;

/// Informers the Disruption controller watches.
#[derive(Clone)]
pub struct DisruptionInformers {
    /// PodDisruptionBudgets.
    pub pdbs: SharedIndexInformer<PdbObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
    /// ReplicaSets (scale lookup).
    pub replicasets: SharedIndexInformer<Kube<ReplicaSet>>,
    /// Deployments (scale lookup).
    pub deployments: SharedIndexInformer<Kube<Deployment>>,
    /// StatefulSets (scale lookup).
    pub statefulsets: SharedIndexInformer<Kube<StatefulSet>>,
    /// ReplicationControllers (scale lookup).
    pub replication_controllers: SharedIndexInformer<Kube<ReplicationController>>,
}

impl core::fmt::Debug for DisruptionInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisruptionInformers")
            .finish_non_exhaustive()
    }
}

/// Upstream `countHealthyPods`.
#[must_use]
pub fn count_healthy(pods: &[Arc<PodObj>], disrupted: &BTreeMap<String, Time>) -> i32 {
    let n = pods
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter(|p| !disrupted.contains_key(&p.metadata.name))
        .filter(|p| is_pod_ready(p))
        .count();
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Upstream `buildDisruptedPodMap` (`pkg/controller/disruption/disruption.go:941-973`):
/// keeps the entries of live pods whose disruption is younger than `timeout`;
/// returns them, the earliest expiry, and any live pods whose disruption
/// timed out without being deleted (for the `NotDeleted` Warning Event).
#[must_use]
pub fn build_disrupted_map_with_expired(
    pdb: &PodDisruptionBudget,
    pods: &[Arc<PodObj>],
    now: Time,
    timeout: Duration,
) -> (BTreeMap<String, Time>, Option<Duration>, Vec<Arc<PodObj>>) {
    let mut out = BTreeMap::new();
    let mut recheck: Option<Duration> = None;
    let mut expired = Vec::new();
    let Some(prev) = pdb.status.disrupted_pods.as_ref() else {
        return (out, None, expired);
    };
    let secs = i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX);
    for pod in pods
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
    {
        let Some(at) = prev.get(&pod.metadata.name) else {
            continue;
        };
        let expires = time_add_secs(*at, secs);
        if expires <= now {
            expired.push(Arc::clone(pod));
            continue;
        }
        let d = until(now, expires);
        recheck = Some(recheck.map_or(d, |r| r.min(d)));
        out.insert(pod.metadata.name.clone(), *at);
    }
    (out, recheck, expired)
}

/// Upstream `buildDisruptedPodMap`: keeps the entries of live pods whose
/// disruption is younger than `timeout`; returns them plus the time until
/// the earliest one expires.
#[must_use]
pub fn build_disrupted_map(
    pdb: &PodDisruptionBudget,
    pods: &[Arc<PodObj>],
    now: Time,
    timeout: Duration,
) -> (BTreeMap<String, Time>, Option<Duration>) {
    let (out, recheck, _) = build_disrupted_map_with_expired(pdb, pods, now, timeout);
    (out, recheck)
}

/// `DisruptionAllowed` condition for a computed status (`message` carries
/// the unmanaged-pods warning, if any).
#[must_use]
pub fn allowed_condition(
    status: &PodDisruptionBudgetStatus,
    now: Time,
    message: String,
) -> Condition {
    let ok = status.disruptions_allowed > 0;
    Condition {
        type_: DISRUPTION_ALLOWED.to_owned(),
        status: if ok { "True" } else { "False" }.to_owned(),
        observed_generation: status.observed_generation,
        last_transition_time: now,
        reason: if ok {
            SUFFICIENT_PODS
        } else {
            INSUFFICIENT_PODS
        }
        .to_owned(),
        message,
    }
}

/// Upstream `getExpectedScale` result: the summed scale, plus the
/// selected pods that have no controller at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedScale {
    /// Sum of the distinct controllers' scale.
    pub total: i32,
    /// Names of selected pods without a controller reference.
    pub unmanaged: Vec<String>,
    /// `true` when some scale came from a generic `/scale` subresource
    /// (no informer event announces its changes).
    pub generic: bool,
}

/// The `DisruptionAllowed` message for `unmanaged` pods: as many names as
/// fit in [`MAX_CONDITION_MESSAGE_BYTES`], then `" (and N more)"`. Empty
/// when there are none.
#[must_use]
pub fn unmanaged_pods_message(unmanaged: &[String]) -> String {
    if unmanaged.is_empty() {
        return String::new();
    }
    let mut msg = String::with_capacity(MAX_CONDITION_MESSAGE_BYTES);
    msg.push_str(UNMANAGED_PODS_MESSAGE);
    msg.push(' ');
    let more = |n: usize| format!(" (and {n} more)");
    for (i, name) in unmanaged.iter().enumerate() {
        let sep = if i == 0 { "" } else { ", " };
        let after = unmanaged.len() - i - 1;
        let reserve = if after == 0 { 0 } else { more(after).len() };
        if msg.len() + sep.len() + name.len() + reserve > MAX_CONDITION_MESSAGE_BYTES {
            msg.push_str(&more(unmanaged.len() - i));
            return msg;
        }
        msg.push_str(sep);
        msg.push_str(name);
    }
    msg
}

/// Callback invoked on a [`ResourceRegistry::lookup_kind`] cache miss when
/// resolving a Pod controller's `/scale` subresource (e.g. a newly installed
/// CRD).
pub type DiscoveryRefresh = Arc<dyn Fn(&ResourceRegistry) + Send + Sync>;

/// Upstream `nonTerminatingPodHasStaleDisruptionCondition`
/// (`pkg/controller/disruption/disruption.go:1043-1059`): returns `Some(wait)`
/// when a non-terminating, non-terminal pod carries `DisruptionTarget=True`
/// (other than `TerminationByKubelet`), with `wait == Duration::ZERO` once
/// `timeout` has elapsed since `lastTransitionTime`.
#[must_use]
pub fn stale_disruption_target_wait(pod: &Pod, now: Time, timeout: Duration) -> Option<Duration> {
    if pod.metadata.deletion_timestamp.is_some()
        || pod.status.phase == phase::SUCCEEDED
        || pod.status.phase == phase::FAILED
    {
        return None;
    }
    let cond = pod
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == DISRUPTION_TARGET_CONDITION)?;
    if cond.status != "True" || cond.reason == REASON_TERMINATION_BY_KUBELET {
        return None;
    }
    let secs = i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX);
    let deadline = time_add_secs(cond.last_transition_time, secs);
    if deadline <= now {
        Some(Duration::ZERO)
    } else {
        Some(until(now, deadline))
    }
}

/// Upstream `syncStalePodDisruption` condition reset
/// (`pkg/controller/disruption/disruption.go:800-804`): updates
/// `DisruptionTarget` to `Status: "False"` carrying `observedGeneration =
/// generation`. Returns `true` when modified.
pub fn reset_disruption_target(conds: &mut Vec<PodCondition>, generation: i64, now: Time) -> bool {
    let want = PodCondition {
        type_: DISRUPTION_TARGET_CONDITION.to_owned(),
        observed_generation: generation,
        status: "False".to_owned(),
        last_transition_time: now,
        ..PodCondition::default()
    };
    match conds
        .iter_mut()
        .find(|c| c.type_ == DISRUPTION_TARGET_CONDITION)
    {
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

/// Disruption reconciler.
pub struct DisruptionController<C, S> {
    ctx: ControllerContext<C, S>,
    pdb_lister: Lister<PdbObj>,
    pod_lister: Lister<PodObj>,
    rs_lister: Lister<Kube<ReplicaSet>>,
    deploy_lister: Lister<Kube<Deployment>>,
    sts_lister: Lister<Kube<StatefulSet>>,
    rc_lister: Lister<Kube<ReplicationController>>,
    registry: ResourceRegistry,
    discovery_refresh: Option<DiscoveryRefresh>,
    timer: DeadlineTimer<ObjectKey>,
    stale_timer: DeadlineTimer<ObjectKey>,
    stale_ready: Arc<Mutex<VecDeque<ObjectKey>>>,
    deletion_timeout: Duration,
    stale_pod_disruption_timeout: Duration,
    scale_recheck: Duration,
}

impl<C, S> core::fmt::Debug for DisruptionController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisruptionController")
            .field("deletion_timeout", &self.deletion_timeout)
            .finish_non_exhaustive()
    }
}

fn pdb_keys_for_labels(
    lister: &Lister<PdbObj>,
    ns: &str,
    labels: &BTreeMap<String, String>,
    out: &mut Vec<ObjectKey>,
) {
    for pdb in lister.list_namespace(ns) {
        if selector_matches(pdb.spec.selector.as_deref(), labels) {
            let k = ObjectKey::namespaced(ns, &pdb.metadata.name);
            if !out.contains(&k) {
                out.push(k);
            }
        }
    }
}

/// The v1.38 `MultiplePodDisruptionBudgets` text: every matching budget by
/// name, sorted, in Go's `%q` form of a string slice.
fn multiple_pdbs_message(pod: &ObjectMeta, pdbs: &[ObjectKey]) -> String {
    let mut names: Vec<String> = pdbs.iter().map(|k| format!("{:?}", k.name())).collect();
    names.sort_unstable();
    format!(
        "Pod {:?}/{:?} matches multiple PodDisruptionBudgets [{}]. Overlapping PDBs are unsupported for eviction.",
        pod.namespace,
        pod.name,
        names.join(" ")
    )
}

fn map_pod_event<C, S>(
    ctx: &ControllerContext<C, S>,
    lister: &Lister<PdbObj>,
    ev: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    let mut current = Vec::new();
    let obj = ev.object();
    pdb_keys_for_labels(
        lister,
        &obj.metadata.namespace,
        obj.metadata.labels_or_empty(),
        &mut current,
    );
    // Upstream `warnMultiplePodDisruptionBudgets`: only for the labels the pod
    // carries now, before the budgets its old labels matched are added.
    if current.len() > 1 && !matches!(ev, InformerEvent::Resync(_)) {
        ctx.emit_event(
            "controllermanager",
            object_ref(&obj.0),
            "Warning",
            REASON_MULTIPLE_PDBS,
            multiple_pdbs_message(&obj.metadata, &current),
        );
    }
    if let Some(old) = ev.old_object() {
        if old.metadata.labels != obj.metadata.labels {
            pdb_keys_for_labels(
                lister,
                &old.metadata.namespace,
                old.metadata.labels_or_empty(),
                &mut current,
            );
        }
    }
    current
}

fn namespace_pdbs(lister: &Lister<PdbObj>, ns: &str) -> Vec<ObjectKey> {
    lister
        .list_namespace(ns)
        .iter()
        .map(|p| ObjectKey::namespaced(ns, &p.metadata.name))
        .collect()
}

impl<C, S> DisruptionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &DisruptionInformers) -> Self {
        let timer = DeadlineTimer::new(ctx.clock.clone());
        let stale_timer = DeadlineTimer::new(ctx.clock.clone());
        Self {
            ctx,
            pdb_lister: inf.pdbs.lister(),
            pod_lister: inf.pods.lister(),
            rs_lister: inf.replicasets.lister(),
            deploy_lister: inf.deployments.lister(),
            sts_lister: inf.statefulsets.lister(),
            rc_lister: inf.replication_controllers.lister(),
            registry: ResourceRegistry::builtin(),
            discovery_refresh: None,
            timer,
            stale_timer,
            stale_ready: Arc::default(),
            deletion_timeout: DEFAULT_DELETION_TIMEOUT,
            stale_pod_disruption_timeout: STALE_POD_DISRUPTION_TIMEOUT,
            scale_recheck: GENERIC_SCALE_RECHECK,
        }
    }

    /// Overrides the generic `/scale` re-check period.
    #[must_use]
    pub const fn with_scale_recheck(mut self, period: Duration) -> Self {
        self.scale_recheck = period;
        self
    }

    /// Uses `registry` to resolve the `/scale` subresource of controller
    /// kinds without a dedicated lister (custom resources).
    #[must_use]
    pub fn with_registry(mut self, registry: ResourceRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Installs a callback invoked on a [`ResourceRegistry::lookup_kind`] cache
    /// miss so newly served custom `/scale` owners are discovered immediately.
    #[must_use]
    pub fn with_discovery_refresh(mut self, refresh: DiscoveryRefresh) -> Self {
        self.discovery_refresh = Some(refresh);
        self
    }

    /// Overrides the `disruptedPods` deletion timeout.
    #[must_use]
    pub const fn with_deletion_timeout(mut self, timeout: Duration) -> Self {
        self.deletion_timeout = timeout;
        self
    }

    /// Overrides the stale `DisruptionTarget` cleanup timeout (default 2m,
    /// `pkg/controller/disruption/disruption.go:77`).
    #[must_use]
    pub const fn with_stale_pod_disruption_timeout(mut self, timeout: Duration) -> Self {
        self.stale_pod_disruption_timeout = timeout;
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &DisruptionInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let lister = self.pdb_lister.clone();
        let pod_ctx = self.ctx.clone();
        let timer = self.timer.clone();
        let stale_timer = self.stale_timer.clone();
        let stale_ready = Arc::clone(&self.stale_ready);
        let clock = self.ctx.clock.clone();
        let stale_timeout = self.stale_pod_disruption_timeout;
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_keys(&inf.pdbs);
        let l = lister.clone();
        let st_timer = stale_timer.clone();
        let st_ready = Arc::clone(&stale_ready);
        ctrl.watch_informer_many(&inf.pods, move |ev| {
            let mut keys = map_pod_event(&pod_ctx, &l, ev);
            let pod = ev.object();
            let pod_key = ObjectKey::namespaced(&pod.metadata.namespace, &pod.metadata.name);
            if matches!(ev, InformerEvent::Deleted(_)) {
                st_timer.forget(&pod_key);
            } else {
                match stale_disruption_target_wait(pod, now_time(&clock), stale_timeout) {
                    Some(wait) if wait.is_zero() => {
                        let mut q = st_ready.lock().unwrap_or_else(PoisonError::into_inner);
                        if !q.contains(&pod_key) {
                            q.push_back(pod_key);
                        }
                        keys.push(ObjectKey::cluster(STALE_POD_SENTINEL));
                    }
                    Some(wait) => {
                        st_timer.schedule_after(pod_key, wait);
                    }
                    None => {
                        st_timer.forget(&pod_key);
                    }
                }
            }
            keys
        });
        let l = lister.clone();
        ctrl.watch_informer_many(&inf.replicasets, move |ev| {
            namespace_pdbs(&l, &ev.object().metadata.namespace)
        });
        let l = lister.clone();
        ctrl.watch_informer_many(&inf.deployments, move |ev| {
            namespace_pdbs(&l, &ev.object().metadata.namespace)
        });
        let l = lister.clone();
        ctrl.watch_informer_many(&inf.statefulsets, move |ev| {
            namespace_pdbs(&l, &ev.object().metadata.namespace)
        });
        let l = lister;
        ctrl.watch_informer_many(&inf.replication_controllers, move |ev| {
            namespace_pdbs(&l, &ev.object().metadata.namespace)
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        let weak_stale: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        stale_timer.spawn(move |pod_key| {
            {
                let mut q = stale_ready.lock().unwrap_or_else(PoisonError::into_inner);
                if !q.contains(&pod_key) {
                    q.push_back(pod_key);
                }
            }
            if let Some(c) = weak_stale.upgrade() {
                c.enqueue(ObjectKey::cluster(STALE_POD_SENTINEL));
            }
        });
        Ok(ctrl)
    }

    /// The `(scale owner UID, replicas)` of the controller owning a pod
    /// through `cref` (a ReplicaSet owned by a Deployment scales with the
    /// Deployment).
    fn scale_of(&self, ns: &str, cref: &rk_api_meta::OwnerReference) -> Option<(String, i32)> {
        match cref.kind.as_str() {
            "ReplicaSet" => {
                let rs = self
                    .rs_lister
                    .get(ns, &cref.name)
                    .filter(|rs| rs.metadata.uid == cref.uid)?;
                let dep = controller_ref(&rs.metadata)
                    .filter(|d| d.kind == "Deployment")
                    .and_then(|d| {
                        self.deploy_lister
                            .get(ns, &d.name)
                            .filter(|x| x.metadata.uid == d.uid)
                    });
                Some(match dep {
                    Some(d) => (d.metadata.uid.clone(), d.spec.replicas.unwrap_or(1)),
                    None => (rs.metadata.uid.clone(), rs.spec.replicas.unwrap_or(1)),
                })
            }
            "StatefulSet" => self
                .sts_lister
                .get(ns, &cref.name)
                .filter(|s| s.metadata.uid == cref.uid)
                .map(|s| (s.metadata.uid.clone(), s.spec.replicas.unwrap_or(1))),
            "ReplicationController" if cref.api_version == "v1" => self
                .rc_lister
                .get(ns, &cref.name)
                .filter(|r| r.metadata.uid == cref.uid)
                .map(|r| (r.metadata.uid.clone(), r.spec.replicas.unwrap_or(1))),
            _ => None,
        }
    }

    /// Upstream `getScaleController`: any kind serving `/scale`, resolved
    /// through the registry; the Scale's UID must match the reference.
    async fn generic_scale(
        &self,
        ns: &str,
        cref: &OwnerReference,
    ) -> Result<Option<(String, i32)>, String> {
        let info = match self.registry.lookup_kind(&cref.api_version, &cref.kind) {
            Some(info) => info,
            None => {
                if let Some(refresh) = &self.discovery_refresh {
                    refresh(&self.registry);
                } else if self.registry.has_discovery_source() {
                    let _refreshed = self.registry.refresh().await;
                }
                let Some(info) = self.registry.lookup_kind(&cref.api_version, &cref.kind) else {
                    return Ok(None);
                };
                info
            }
        };
        let target = ObjectRef::new(
            info.gvr.clone(),
            if info.namespaced {
                NamespaceScope::namespaced(ns.to_owned())
            } else {
                NamespaceScope::Cluster
            },
            cref.name.clone(),
        );
        match self
            .ctx
            .client
            .get_subresource_typed::<Kube<Scale>>(
                &self.ctx.request,
                &target,
                &Subresource::Scale,
                &GetOptions::default(),
            )
            .await
        {
            Ok(scale) if scale.metadata.uid == cref.uid => {
                Ok(Some((scale.metadata.uid.clone(), scale.spec.replicas)))
            }
            Ok(_) => Ok(None),
            Err(e) => {
                let e = client_err(e);
                if is_not_found(&e) {
                    // Upstream `disruption.go:394-401`: distinguish a missing
                    // resource instance from a kind that does not implement
                    // `/scale`.
                    if self.registry.implements_scale(&info.gvr) == Some(false) {
                        let gr = if info.gvr.group.is_empty() {
                            info.gvr.resource.clone()
                        } else {
                            format!("{}.{}", info.gvr.resource, info.gvr.group)
                        };
                        return Err(format!("{gr} does not implement the scale subresource"));
                    }
                    Ok(None)
                } else {
                    Err(format!(
                        "failed to get /scale of {} {:?}: {e}",
                        cref.kind, cref.name
                    ))
                }
            }
        }
    }

    /// Upstream `getExpectedScale`: sum of the distinct controllers' scale.
    /// Pods without a controller are collected as unmanaged (never an
    /// error); a controller that cannot be found is.
    async fn expected_scale(&self, pods: &[Arc<PodObj>]) -> Result<ExpectedScale, String> {
        let mut by_owner: HashMap<String, i32> = HashMap::new();
        let mut seen_refs: HashMap<String, String> = HashMap::new();
        let mut unmanaged = Vec::new();
        let mut generic = false;
        for pod in pods {
            let Some(cref) = controller_ref(&pod.metadata) else {
                unmanaged.push(pod.metadata.name.clone());
                continue;
            };
            if seen_refs.contains_key(&cref.uid) {
                continue;
            }
            let ns = &pod.metadata.namespace;
            let found = match self.scale_of(ns, cref) {
                Some(v) => Some(v),
                None => {
                    generic = true;
                    self.generic_scale(ns, cref).await?
                }
            };
            let Some((owner, n)) = found else {
                return Err(format!(
                    "found no controllers for pod {:?}",
                    pod.metadata.name
                ));
            };
            seen_refs.insert(cref.uid.clone(), owner.clone());
            by_owner.insert(owner, n.max(0));
        }
        let total: i64 = by_owner.values().map(|n| i64::from(*n)).sum();
        Ok(ExpectedScale {
            total: i32::try_from(total).unwrap_or(i32::MAX),
            unmanaged,
            generic,
        })
    }

    /// Upstream `getExpectedPodCount`: `(expectedCount, desiredHealthy,
    /// scale)` (the scale's `total` is unused when it was not looked up).
    async fn expected_and_desired(
        &self,
        pdb: &PodDisruptionBudget,
        pods: &[Arc<PodObj>],
    ) -> Result<(i32, i32, ExpectedScale), String> {
        if let Some(mu) = pdb.spec.max_unavailable.as_ref() {
            let scale = self.expected_scale(pods).await?;
            let expected = scale.total;
            let max_unavailable = scaled_value_from_int_or_percent(Some(mu), expected, true)?;
            return Ok((
                expected,
                expected.saturating_sub(max_unavailable).max(0),
                scale,
            ));
        }
        if let Some(ma) = pdb.spec.min_available.as_ref() {
            if !ma.is_string() {
                return Ok((
                    i32::try_from(pods.len()).unwrap_or(i32::MAX),
                    ma.int_val(),
                    ExpectedScale::default(),
                ));
            }
            let scale = self.expected_scale(pods).await?;
            let expected = scale.total;
            return Ok((
                expected,
                scaled_value_from_int_or_percent(Some(ma), expected, true)?,
                scale,
            ));
        }
        Ok((0, 0, ExpectedScale::default()))
    }

    fn pods_for(&self, pdb: &PodDisruptionBudget) -> Vec<Arc<PodObj>> {
        crate::util::list_namespace_by_meta_selector(
            &self.pod_lister,
            &pdb.metadata.namespace,
            pdb.spec.selector.as_deref(),
        )
    }

    async fn write(
        &self,
        pdb: &PdbObj,
        status: PodDisruptionBudgetStatus,
    ) -> Result<(), ControllerError> {
        if status == pdb.status {
            return Ok(());
        }
        let mut updated = pdb.clone();
        updated.status = status;
        // Upstream disruption-controller RBAC grants `update` (without `patch`)
        // on `poddisruptionbudgets/status`.
        self.ctx
            .sink
            .update_status(
                &self.ctx.request,
                &updated,
                &rk_client_api::UpdateOptions::default(),
            )
            .await
            .map(|_| ())
    }

    /// Upstream `syncStalePodDisruption`
    /// (`pkg/controller/disruption/disruption.go:771-813`): resets a stale
    /// `DisruptionTarget=True` pod condition to `False` once
    /// `stale_pod_disruption_timeout` elapses without a `deletionTimestamp`.
    async fn sync_stale_pod(&self, pod_key: &ObjectKey) -> Result<(), ControllerError> {
        let Some(pod) = self.pod_lister.get(pod_key.namespace(), pod_key.name()) else {
            return Ok(());
        };
        let now = self.ctx.now();
        let Some(wait) = stale_disruption_target_wait(&pod, now, self.stale_pod_disruption_timeout)
        else {
            return Ok(());
        };
        if !wait.is_zero() {
            self.stale_timer.schedule_after_ref(pod_key, wait);
            return Ok(());
        }
        let mut updated = (*pod).clone();
        let generation = updated.metadata.generation;
        if !reset_disruption_target(&mut updated.status.conditions, generation, now) {
            return Ok(());
        }
        let bytes = crate::patch::status_diff_patch_bytes(
            &pod.metadata,
            &pod.status,
            &updated.status,
            None,
        )?;
        match crate::patch::send_status_patch::<S, Pod>(
            &self.ctx.sink,
            &self.ctx.request,
            &pod.metadata,
            bytes,
            || updated,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn sync_stale_sentinel(&self) -> Result<ReconcileAction, ControllerError> {
        let (next_pod, more) = {
            let mut q = self
                .stale_ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (q.pop_front(), !q.is_empty())
        };
        let Some(pod_key) = next_pod else {
            return Ok(ReconcileAction::Done);
        };
        if let Err(e) = self.sync_stale_pod(&pod_key).await {
            let mut q = self
                .stale_ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !q.contains(&pod_key) {
                q.push_back(pod_key);
            }
            return Err(e);
        }
        Ok(if more {
            ReconcileAction::Requeue
        } else {
            ReconcileAction::Done
        })
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        if key.namespace().is_empty() && key.name() == STALE_POD_SENTINEL {
            return self.sync_stale_sentinel().await;
        }
        let Some(pdb) = self.pdb_lister.get(key.namespace(), key.name()) else {
            self.timer.forget(key);
            return Ok(ReconcileAction::Done);
        };
        if pdb.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        let now = self.ctx.now();
        let pods = self.pods_for(&pdb);
        // Upstream `disruption.go:739-741`: emit `Normal/NoPods` when no pods
        // match the PDB selector.
        if pods.is_empty() {
            self.ctx.emit_event(
                "controllermanager",
                object_ref(&pdb.0),
                "Normal",
                REASON_NO_PODS,
                "No matching pods found".to_owned(),
            );
        }
        let (expected, desired, scale) = match self.expected_and_desired(&pdb, &pods).await {
            Ok(v) => v,
            Err(msg) => {
                // Upstream `disruption.go:744-746`: emit
                // `Warning/CalculateExpectedPodCountFailed` before fail-safe.
                self.ctx.emit_event(
                    "controllermanager",
                    object_ref(&pdb.0),
                    "Warning",
                    REASON_CALCULATE_EXPECTED_POD_COUNT_FAILED,
                    format!("Failed to calculate the number of expected pods: {msg}"),
                );
                // Fail safe: no disruption is allowed while the budget can
                // not be computed.
                let mut st = pdb.status.clone();
                st.disruptions_allowed = 0;
                set_status_condition(
                    &mut st.conditions,
                    Condition {
                        type_: DISRUPTION_ALLOWED.to_owned(),
                        status: "False".to_owned(),
                        observed_generation: st.observed_generation,
                        last_transition_time: now,
                        reason: SYNC_FAILED.to_owned(),
                        message: msg.clone(),
                    },
                );
                self.write(&pdb, st).await?;
                return Err(ControllerError::reconcile(msg));
            }
        };
        let (disrupted, recheck, expired_pods) =
            build_disrupted_map_with_expired(&pdb, &pods, now, self.deletion_timeout);
        // Upstream `disruption.go:963-964`: emit `Warning/NotDeleted` on pods
        // that remained live past `DeletionTimeout`.
        for pod in &expired_pods {
            self.ctx.emit_event(
                "controllermanager",
                object_ref(&pod.0),
                "Warning",
                REASON_NOT_DELETED,
                format!(
                    "Pod was expected by PDB {}/{} to be deleted but it wasn't",
                    pdb.metadata.namespace, pdb.metadata.namespace
                ),
            );
        }
        let healthy = count_healthy(&pods, &disrupted);
        let allowed = if expected <= 0 {
            0
        } else {
            healthy.saturating_sub(desired).max(0)
        };
        let mut st = pdb.status.clone();
        st.observed_generation = pdb.metadata.generation;
        st.disrupted_pods =
            (!disrupted.is_empty() || st.disrupted_pods.is_some()).then_some(disrupted);
        st.disruptions_allowed = allowed;
        st.current_healthy = healthy;
        st.desired_healthy = desired;
        st.expected_pods = expected;
        // Upstream `disruption.go:749-755`: unmanaged pods under a percentage
        // PDB emit an `UnmanagedPods` Warning Event rather than stuffing text
        // into the `DisruptionAllowed` condition message, with the selector
        // formatted identically to Go `%v` (`&LabelSelector{...}`).
        if !scale.unmanaged.is_empty() {
            let selector_str = format_label_selector_go(pdb.spec.selector.as_deref());
            let msg = format!(
                "Pods selected by this PodDisruptionBudget (selector: {selector_str}) were found \
                 to be unmanaged. As a result, the status of the PDB cannot be calculated \
                 correctly, which may result in undefined behavior. To account for these \
                 pods please set \".spec.minAvailable\" field of the PDB to an integer value."
            );
            self.ctx.emit_event(
                "controllermanager",
                object_ref(&pdb.0),
                "Warning",
                REASON_UNMANAGED_PODS,
                msg,
            );
        }
        let cond = allowed_condition(&st, now, String::new());
        set_status_condition(&mut st.conditions, cond);
        self.write(&pdb, st).await?;
        // A generic `/scale` owner announces no change through any
        // informer: re-check it periodically (upstream PDB resync).
        let rescale = scale.generic.then_some(self.scale_recheck);
        if let Some(d) = [recheck, rescale].into_iter().flatten().min() {
            self.timer.schedule_after_ref(key, d);
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for DisruptionController<C, S>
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
    use rk_api_core::PodCondition;

    fn pod(name: &str, ready: bool) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.metadata.name = name.to_owned();
        if ready {
            p.status.conditions = vec![PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                ..PodCondition::default()
            }];
        }
        Arc::new(Kube::new(p))
    }

    /// Astra R2 P1-P2: the unmanaged-pods list never pushes the condition
    /// message past [`MAX_CONDITION_MESSAGE_BYTES`].
    #[test]
    fn unmanaged_message_is_bounded() {
        assert_eq!(unmanaged_pods_message(&[]), "");
        let few: Vec<String> = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(
            unmanaged_pods_message(&few),
            format!("{UNMANAGED_PODS_MESSAGE} a, b")
        );
        for n in [5, 50, 10_000] {
            let names: Vec<String> = (0..n).map(|i| format!("{i:0>60}")).collect();
            let msg = unmanaged_pods_message(&names);
            assert!(
                msg.len() <= MAX_CONDITION_MESSAGE_BYTES,
                "{n}: {}",
                msg.len()
            );
            let listed = msg
                .trim_start_matches(UNMANAGED_PODS_MESSAGE)
                .split(", ")
                .filter(|s| !s.trim().is_empty())
                .count();
            if n > 5 {
                assert!(
                    msg.ends_with(&format!(" (and {} more)", n - listed)),
                    "{msg}"
                );
            } else {
                assert!(!msg.contains("more)"));
            }
        }
        let huge = vec!["x".repeat(2_000)];
        let msg = unmanaged_pods_message(&huge);
        assert!(msg.len() <= MAX_CONDITION_MESSAGE_BYTES);
        assert!(msg.ends_with(" (and 1 more)"));
    }

    #[test]
    fn disrupted_entries_expire_after_the_timeout() {
        let mut pdb = PodDisruptionBudget::default();
        let t0 = Time::from_unix_seconds(1_000);
        pdb.status.disrupted_pods = Some(
            [
                ("a".to_owned(), t0),
                ("b".to_owned(), Time::from_unix_seconds(1_060)),
                ("gone".to_owned(), t0),
            ]
            .into(),
        );
        let pods = vec![pod("a", true), pod("b", true), pod("c", true)];
        let timeout = DEFAULT_DELETION_TIMEOUT;
        let (m, recheck) =
            build_disrupted_map(&pdb, &pods, Time::from_unix_seconds(1_119), timeout);
        assert_eq!(m.len(), 2);
        assert_eq!(recheck, Some(Duration::from_secs(1)));
        assert_eq!(count_healthy(&pods, &m), 1);
        let (m, recheck) =
            build_disrupted_map(&pdb, &pods, Time::from_unix_seconds(1_120), timeout);
        assert_eq!(m.keys().map(String::as_str).collect::<Vec<_>>(), vec!["b"]);
        assert_eq!(recheck, Some(Duration::from_secs(60)));
        assert_eq!(count_healthy(&pods, &m), 2);
    }
}
