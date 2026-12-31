//! `DaemonSet` controller (upstream `pkg/controller/daemon`).
//!
//! * One daemon pod per eligible node: `nodeName`/`nodeSelector`/required
//!   node affinity must match and every `NoSchedule`/`NoExecute` taint must
//!   be tolerated (with the upstream default daemon tolerations added to
//!   every pod); a pod keeps running while its node's `NoExecute` taints are
//!   tolerated. Pods on removed or no-longer-eligible nodes are deleted,
//!   failed / succeeded daemon pods are replaced (a repeatedly failing pod
//!   only after a per-`(namespace, name, uid, generation, node)` exponential
//!   backoff on the injected clock, upstream `failedPodsBackoff`: 1s
//!   doubling to 15m — a corrected template, i.e. a new generation, starts
//!   with no backoff), duplicates are trimmed (with `maxSurge`, an old pod
//!   that is no longer Ready goes as soon as its replacement exists, so it
//!   never pins a `hostPort` the new pod needs, upstream
//!   `podsShouldBeOnNode`).
//! * Placement goes through the default scheduler exactly like upstream:
//!   daemon pods are created WITHOUT `spec.nodeName`, carrying a required
//!   node affinity `matchFields metadata.name In [<node>]`; pods are grouped
//!   by their target node (`spec.nodeName` once bound, else that affinity
//!   term, upstream `GetTargetNodeName`), so scheduler-pending pods are
//!   never duplicated.
//! * `ControllerRevision` history (`controller-revision-hash`,
//!   `pod-template-generation`), rollback by revision reuse,
//!   `collisionCount`, and `revisionHistoryLimit` cleanup.
//! * `RollingUpdate` with `maxUnavailable` / `maxSurge` (percentages scaled
//!   against `desiredNumberScheduled`, rounded up) and `OnDelete`.
//! * Expectations-gated creates/deletes; full status with
//!   `minReadySeconds`-aware availability (woken on the injected clock at
//!   the earliest Ready-not-yet-available pod on ANY node, surge pods
//!   included).
//! * Node events only enqueue the DaemonSets whose placement predicate
//!   changed for that node (heartbeat-only updates enqueue nothing).

use core::time::Duration;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_apps::{ControllerRevision, DaemonSet, DaemonSetStatus};
use rk_api_core::{
    Node, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, Pod, Toleration,
};
use rk_client_api::{CreateOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ReconcileAction,
    ReconcileContext, Reconciler, RuntimeInstant, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::replicaset::{DeletionTracker, expectation_requeue, slow_start_batch};
use crate::resource::Kube;
use crate::util::{
    ControllerContext, is_already_exists, is_namespace_terminating, is_not_found, is_pod_available,
    is_pod_ready, new_controller_ref, phase, pod_from_template, pod_ready_time,
    scaled_value_from_int_or_percent, time_add_secs,
};
use crate::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_DISK_PRESSURE, TAINT_MEMORY_PRESSURE, TAINT_NETWORK_UNAVAILABLE,
    TAINT_NOT_READY, TAINT_PID_PRESSURE, TAINT_UNREACHABLE, TAINT_UNSCHEDULABLE, child_event_keys,
    claim_children, owner_key, pod_matches_node_selector_and_affinity, tolerates_all, until,
};
use crate::workloads::history::{
    CONTROLLER_REVISION_HASH_LABEL, CrObj, construct_daemon_history, hash_of, truncate_history,
};
use crate::workloads::timer::DeadlineTimer;

/// `pod-template-generation` pod label (only set when
/// [`DEPRECATED_TEMPLATE_GENERATION_ANNOTATION`] is present on the DaemonSet;
/// `pkg/controller/daemon/util/daemonset_util.go:35,115`).
pub const POD_TEMPLATE_GENERATION_LABEL: &str = "pod-template-generation";
/// `deprecated.daemonset.template.generation` DaemonSet annotation
/// (`k8s.io/api/apps/v1/types.go:30`).
pub const DEPRECATED_TEMPLATE_GENERATION_ANNOTATION: &str =
    "deprecated.daemonset.template.generation";

/// Upstream `util.GetTemplateGeneration`
/// (`pkg/controller/daemon/util/daemonset_util.go:35-45`): parses the
/// deprecated generation annotation if present; returns `None` when absent or
/// unparseable.
#[must_use]
pub fn template_generation(ds: &DaemonSet) -> Option<i64> {
    ds.metadata
        .annotations
        .as_ref()?
        .get(DEPRECATED_TEMPLATE_GENERATION_ANNOTATION)?
        .parse::<i64>()
        .ok()
}

/// Upstream `podutil.IsPodTerminal`: `Succeeded` or `Failed`.
#[must_use]
fn is_pod_terminal(pod: &Pod) -> bool {
    pod.status.phase == phase::SUCCEEDED || pod.status.phase == phase::FAILED
}
/// Upstream DaemonSet `BurstReplicas`.
pub const DS_BURST_REPLICAS: usize = 250;
/// `RollingUpdate` strategy.
pub const ROLLING_UPDATE: &str = "RollingUpdate";
/// `OnDelete` strategy.
pub const ON_DELETE: &str = "OnDelete";
/// Upstream `failedPodsBackoff` initial delay.
pub const FAILED_POD_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Upstream `failedPodsBackoff` maximum delay.
pub const FAILED_POD_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

type DsObj = Kube<DaemonSet>;
type PodObj = Kube<Pod>;
type NodeObj = Kube<Node>;

/// Upstream `NodeShouldRunDaemonPod`: `(shouldRun, shouldContinueRunning)`.
#[must_use]
pub fn node_should_run(ds: &DaemonSet, node: &Node) -> (bool, bool) {
    let pod = daemon_pod_for(ds, &node.metadata.name);
    if !ds.spec.template.spec.node_name.is_empty()
        && ds.spec.template.spec.node_name != node.metadata.name
    {
        return (false, false);
    }
    if !pod_matches_node_selector_and_affinity(&pod, node) {
        return (false, false);
    }
    let taints = &node.spec.taints;
    let tol = &pod.spec.tolerations;
    if !tolerates_all(tol, taints, |e| e == NO_SCHEDULE || e == NO_EXECUTE) {
        return (false, tolerates_all(tol, taints, |e| e == NO_EXECUTE));
    }
    (true, true)
}

fn exists_toleration(key: &str, effect: &str) -> Toleration {
    Toleration {
        key: key.to_owned(),
        operator: "Exists".to_owned(),
        effect: effect.to_owned(),
        ..Toleration::default()
    }
}

/// Upstream `AddOrUpdateDaemonPodTolerations`.
pub fn add_daemon_tolerations(pod: &mut Pod) {
    let mut defaults = vec![
        exists_toleration(TAINT_NOT_READY, NO_EXECUTE),
        exists_toleration(TAINT_UNREACHABLE, NO_EXECUTE),
        exists_toleration(TAINT_DISK_PRESSURE, NO_SCHEDULE),
        exists_toleration(TAINT_MEMORY_PRESSURE, NO_SCHEDULE),
        exists_toleration(TAINT_PID_PRESSURE, NO_SCHEDULE),
        exists_toleration(TAINT_UNSCHEDULABLE, NO_SCHEDULE),
    ];
    if pod.spec.host_network {
        defaults.push(exists_toleration(TAINT_NETWORK_UNAVAILABLE, NO_SCHEDULE));
    }
    for d in defaults {
        if let Some(t) = pod
            .spec
            .tolerations
            .iter_mut()
            .find(|t| t.key == d.key && t.effect == d.effect)
        {
            *t = d;
        } else {
            pod.spec.tolerations.push(d);
        }
    }
}

/// Upstream `NewPod(ds, nodeName)`: the SIMULATED pod `ds` would run on
/// `node` for the placement predicates (template + default tolerations,
/// `nodeName` set as upstream's simulation does). The template's own node
/// affinity is kept so the predicates see it; pods actually created carry
/// no `nodeName`, only the node-name affinity (see `create_on`).
#[must_use]
pub fn daemon_pod_for(ds: &DaemonSet, node: &str) -> Pod {
    let mut pod = Pod::default();
    pod.metadata.namespace.clone_from(&ds.metadata.namespace);
    pod.metadata
        .labels
        .clone_from(&ds.spec.template.metadata.labels);
    pod.spec = ds.spec.template.spec.clone();
    node.clone_into(&mut pod.spec.node_name);
    add_daemon_tolerations(&mut pod);
    pod
}

/// Upstream `ReplaceDaemonSetPodNodeNameNodeAffinity`: the required node
/// affinity selects exactly `node` via `matchFields: metadata.name`.
fn replace_node_name_affinity(pod: &mut Pod, node: &str) {
    let term = NodeSelectorTerm {
        match_expressions: Vec::new(),
        match_fields: vec![NodeSelectorRequirement {
            key: "metadata.name".to_owned(),
            operator: "In".to_owned(),
            values: vec![node.to_owned()],
        }],
    };
    let affinity = pod.spec.affinity.get_or_insert_with(Box::default);
    let na = affinity
        .node_affinity
        .get_or_insert_with(|| Box::new(NodeAffinity::default()));
    na.required_during_scheduling_ignored_during_execution = Some(Box::new(NodeSelector {
        node_selector_terms: Some(vec![term]),
    }));
}

/// Upstream `GetTargetNodeName`: `spec.nodeName` once bound, else the
/// single value of the first required node-affinity `matchFields
/// metadata.name In [...]` requirement (`None` when there is neither).
#[must_use]
pub fn target_node(pod: &Pod) -> Option<&str> {
    if !pod.spec.node_name.is_empty() {
        return Some(&pod.spec.node_name);
    }
    let terms = pod
        .spec
        .affinity
        .as_deref()?
        .node_affinity
        .as_deref()?
        .required_during_scheduling_ignored_during_execution
        .as_deref()?
        .node_selector_terms
        .as_deref()?;
    terms
        .iter()
        .flat_map(|t| t.match_fields.iter())
        .find(|r| r.key == "metadata.name" && r.operator == "In")
        .and_then(|r| match r.values.as_slice() {
            [one] => Some(one.as_str()),
            _ => None,
        })
}

/// Upstream `failedPodsBackoffKey`: one DaemonSet incarnation (`uid`) at
/// one spec `generation` on one node. A template fix bumps the generation,
/// so its pods start without the previous generation's backoff.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BackoffKey {
    ds: ObjectKey,
    uid: String,
    generation: i64,
    node: String,
}

impl BackoffKey {
    fn new(ds: &DaemonSet, node: &str) -> Self {
        Self {
            ds: ObjectKey::namespaced(&ds.metadata.namespace, &ds.metadata.name),
            uid: ds.metadata.uid.clone(),
            generation: ds.metadata.generation,
            node: node.to_owned(),
        }
    }
}

/// Upstream `flowcontrol.Backoff` keyed by [`BackoffKey`]
/// (`failedPodsBackoff`), measured on the injected monotonic clock.
/// Entries expire after `2 * max` idle and are dropped with the DaemonSet,
/// so memory is bounded by recently failing `(DaemonSet, node)` pairs.
#[derive(Debug, Default)]
struct FailedPodBackoff(Mutex<HashMap<BackoffKey, (Duration, RuntimeInstant)>>);

impl FailedPodBackoff {
    fn with<R>(
        &self,
        f: impl FnOnce(&mut HashMap<BackoffKey, (Duration, RuntimeInstant)>) -> R,
    ) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// `IsInBackOffSinceUpdate`: the remaining delay when in backoff.
    fn remaining(&self, key: &BackoffKey, now: RuntimeInstant) -> Option<Duration> {
        self.with(|m| {
            let (d, last) = m.get(key)?;
            let since = now.saturating_duration_since(*last);
            (since < *d).then(|| d.saturating_sub(since))
        })
    }

    /// `Next`: doubles (or starts / restarts after `2 * max` idle) the delay.
    fn next(&self, key: &BackoffKey, now: RuntimeInstant) {
        self.with(|m| {
            m.retain(|_, (_, last)| {
                now.saturating_duration_since(*last) <= FAILED_POD_BACKOFF_MAX * 2
            });
            let e = m.entry(key.clone()).or_insert((Duration::ZERO, now));
            e.0 = if e.0.is_zero() {
                FAILED_POD_BACKOFF_INITIAL
            } else {
                (e.0 * 2).min(FAILED_POD_BACKOFF_MAX)
            };
            e.1 = now;
        });
    }

    fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.retain(|k, _| k.ds != *key));
    }
}

/// `true` when a Node update can change a placement predicate (labels,
/// taints, schedulability); heartbeat / condition-only updates cannot.
fn node_placement_changed(old: &Node, new: &Node) -> bool {
    old.metadata.labels != new.metadata.labels
        || old.spec.taints != new.spec.taints
        || old.spec.unschedulable != new.spec.unschedulable
}

/// Node event → DaemonSets to sync: every DaemonSet on add / delete; on
/// update only those whose `(shouldRun, shouldContinueRunning)` for the
/// node changed (upstream `updateNode` + `shouldIgnoreNodeUpdate`).
fn map_node_event(ds_lister: &Lister<DsObj>, ev: &InformerEvent<NodeObj>) -> Vec<ObjectKey> {
    let key = |ds: &Arc<DsObj>| ObjectKey::namespaced(&ds.metadata.namespace, &ds.metadata.name);
    match ev {
        InformerEvent::Resync(_) => Vec::new(),
        InformerEvent::Added(_) | InformerEvent::Deleted(_) => {
            ds_lister.list_all().iter().map(key).collect()
        }
        InformerEvent::Modified { old, new } => {
            if !node_placement_changed(old, new) {
                return Vec::new();
            }
            ds_lister
                .list_all()
                .iter()
                .filter(|ds| node_should_run(ds, old) != node_should_run(ds, new))
                .map(key)
                .collect()
        }
    }
}

/// `(maxSurge, maxUnavailable)` scaled against `desired` (rounded up;
/// `maxUnavailable = 1` when both are zero).
#[must_use]
pub fn surge_and_unavailable(ds: &DaemonSet, desired: i32) -> (i32, i32) {
    let ru = ds.spec.update_strategy.rolling_update.as_deref();
    let default_unavailable = rk_api_meta::IntOrString::from(1);
    let surge =
        scaled_value_from_int_or_percent(ru.and_then(|r| r.max_surge.as_ref()), desired, true)
            .unwrap_or(0)
            .max(0);
    let unavailable = scaled_value_from_int_or_percent(
        Some(
            ru.and_then(|r| r.max_unavailable.as_ref())
                .unwrap_or(&default_unavailable),
        ),
        desired,
        true,
    )
    .unwrap_or(1)
    .max(0);
    if surge == 0 && unavailable == 0 {
        return (0, 1);
    }
    (surge, unavailable)
}

fn is_rolling(ds: &DaemonSet) -> bool {
    let t = ds.spec.update_strategy.type_.as_str();
    t.is_empty() || t == ROLLING_UPDATE
}

fn pod_hash(pod: &Pod) -> &str {
    pod.metadata
        .label(CONTROLLER_REVISION_HASH_LABEL)
        .unwrap_or_default()
}

/// Upstream `util.IsPodUpdated` (`pkg/controller/daemon/util/daemonset_util.go:165-171`):
/// a pod is up-to-date when EITHER its `controller-revision-hash` label
/// matches `hash` OR its `pod-template-generation` label matches the
/// DaemonSet's `deprecated.daemonset.template.generation` annotation (legacy
/// pod compatibility).
#[must_use]
pub fn is_pod_updated(pod: &Pod, hash: &str, ds_template_generation: Option<i64>) -> bool {
    let hash_matches = !hash.is_empty() && pod_hash(pod) == hash;
    let template_matches = ds_template_generation.is_some_and(|g| {
        pod.metadata
            .label(POD_TEMPLATE_GENERATION_LABEL)
            .is_some_and(|v| v == g.to_string())
    });
    hash_matches || template_matches
}

fn by_creation(a: &Arc<PodObj>, b: &Arc<PodObj>) -> core::cmp::Ordering {
    a.metadata
        .creation_timestamp
        .cmp(&b.metadata.creation_timestamp)
        .then_with(|| a.metadata.name.cmp(&b.metadata.name))
}

/// Upstream `findUpdatedPodsOnNode`: `(new, old)` or `None` when a node
/// carries more than one pod of either kind.
type NewOld = (Option<Arc<PodObj>>, Option<Arc<PodObj>>);

fn split_pods(pods: &[Arc<PodObj>], hash: &str, ds_gen: Option<i64>) -> Option<NewOld> {
    let (mut new, mut old) = (None, None);
    for p in pods {
        let slot = if is_pod_updated(p, hash, ds_gen) {
            &mut new
        } else {
            &mut old
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(Arc::clone(p));
    }
    Some((new, old))
}

/// Writes one sync decided to make.
#[derive(Default)]
struct Plan {
    create_on: Vec<String>,
    delete: Vec<Arc<PodObj>>,
}

/// `DaemonSet` reconciler.
pub struct DaemonSetController<C, S> {
    ctx: ControllerContext<C, S>,
    ds_lister: Lister<DsObj>,
    pod_lister: Lister<PodObj>,
    node_lister: Lister<NodeObj>,
    cr_lister: Lister<CrObj>,
    expectations: ControllerExpectations<ObjectKey>,
    deletions: DeletionTracker,
    timer: DeadlineTimer<ObjectKey>,
    failed_backoff: FailedPodBackoff,
    burst: usize,
}

impl<C, S> core::fmt::Debug for DaemonSetController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DaemonSetController")
            .field("expectations", &self.expectations)
            .finish_non_exhaustive()
    }
}

/// Informers the DaemonSet controller watches.
#[derive(Clone)]
pub struct DaemonSetInformers {
    /// DaemonSets.
    pub daemonsets: SharedIndexInformer<DsObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
    /// Nodes.
    pub nodes: SharedIndexInformer<NodeObj>,
    /// ControllerRevisions.
    pub revisions: SharedIndexInformer<CrObj>,
}

impl core::fmt::Debug for DaemonSetInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DaemonSetInformers").finish_non_exhaustive()
    }
}

fn map_pod_event(
    ds_lister: &Lister<DsObj>,
    expectations: &ControllerExpectations<ObjectKey>,
    deletions: &DeletionTracker,
    event: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    match event {
        InformerEvent::Added(pod) => {
            if let Some(k) = owner_key(ds_lister, &pod.metadata) {
                if pod.metadata.deletion_timestamp.is_some() {
                    deletions.observe(expectations, &k, &pod.metadata.uid);
                } else {
                    expectations.creation_observed(&k);
                }
            }
        }
        InformerEvent::Modified { old, new } => {
            if new.metadata.deletion_timestamp.is_some()
                && old.metadata.deletion_timestamp.is_none()
            {
                if let Some(k) = owner_key(ds_lister, &new.metadata) {
                    deletions.observe(expectations, &k, &new.metadata.uid);
                }
            }
        }
        InformerEvent::Deleted(pod) => {
            if let Some(k) = owner_key(ds_lister, &pod.metadata) {
                deletions.observe(expectations, &k, &pod.metadata.uid);
            }
        }
        InformerEvent::Resync(_) => {}
    }
    child_event_keys(ds_lister, event, |ds: &DaemonSet| {
        ds.spec.selector.as_deref()
    })
}

/// Duplicates to delete on one node (upstream `podsShouldBeOnNode`):
/// keep the oldest pod; with surge, keep the oldest updated AND the
/// oldest old pod, and once both exist delete the old one as soon as it
/// is no longer Ready (a dead old pod must not keep pinning resources —
/// e.g. a `hostPort` — the new pod needs to become Ready) or the new
/// one is available.
fn excess(
    running: Vec<Arc<PodObj>>,
    surge: bool,
    hash: &str,
    ds_gen: Option<i64>,
    available: &impl Fn(&Pod) -> bool,
) -> Vec<Arc<PodObj>> {
    let (mut oldest_new, mut oldest_old): (Option<Arc<PodObj>>, Option<Arc<PodObj>>) = (None, None);
    let mut out = Vec::new();
    for (i, p) in running.into_iter().enumerate() {
        if !surge {
            if i > 0 {
                out.push(p);
            }
            continue;
        }
        let slot = if is_pod_updated(&p, hash, ds_gen) {
            &mut oldest_new
        } else {
            &mut oldest_old
        };
        if slot.is_some() {
            out.push(p);
        } else {
            *slot = Some(p);
        }
    }
    if let (Some(new), Some(old)) = (oldest_new, oldest_old) {
        if !is_pod_ready(&old) || available(&new) {
            out.push(old);
        }
    }
    out
}

impl<C, S> DaemonSetController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        inf: &DaemonSetInformers,
        expectations: ControllerExpectations<ObjectKey>,
    ) -> Self {
        crate::util::ensure_owner_uid_index(&inf.pods);
        crate::util::ensure_owner_uid_index(&inf.revisions);
        let timer = DeadlineTimer::new(ctx.clock.clone());
        Self {
            ctx,
            ds_lister: inf.daemonsets.lister(),
            pod_lister: inf.pods.lister(),
            node_lister: inf.nodes.lister(),
            cr_lister: inf.revisions.lister(),
            expectations,
            deletions: DeletionTracker::default(),
            timer,
            failed_backoff: FailedPodBackoff::default(),
            burst: DS_BURST_REPLICAS,
        }
    }

    /// Hook run at the start of every leadership term (drops expectations
    /// recorded by a previous term).
    pub fn term_reset_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        move || {
            expectations.clear();
            deletions.clear();
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &DaemonSetInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let (ds_lister, expectations, deletions) = (
            self.ds_lister.clone(),
            self.expectations.clone(),
            self.deletions.clone(),
        );
        let timer = self.timer.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_keys(&inf.daemonsets);
        let l = ds_lister.clone();
        ctrl.watch_informer_many(&inf.pods, move |ev| {
            map_pod_event(&l, &expectations, &deletions, ev)
        });
        let l = ds_lister.clone();
        ctrl.watch_informer_many(&inf.nodes, move |ev| map_node_event(&l, ev));
        let l = ds_lister;
        ctrl.watch_informer_many(&inf.revisions, move |ev| {
            owner_key(&l, &ev.object().metadata)
                .into_iter()
                .collect::<Vec<_>>()
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    fn nodes(&self) -> Vec<Arc<NodeObj>> {
        let mut nodes = self.node_lister.list_all();
        nodes.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        nodes
    }

    /// Claimed pods grouped by TARGET node (oldest first): bound pods by
    /// `spec.nodeName`, scheduler-pending pods by their node-name affinity
    /// (upstream `getNodesToDaemonPods`,
    /// `pkg/controller/daemon/daemon_controller.go:802`); pods with neither or
    /// terminal pods carrying a `deletionTimestamp` are skipped, while a
    /// non-terminal (e.g. `Running`) pod with `deletionTimestamp` still counts.
    fn by_node(pods: &[Arc<PodObj>]) -> BTreeMap<String, Vec<Arc<PodObj>>> {
        let mut out: BTreeMap<String, Vec<Arc<PodObj>>> = BTreeMap::new();
        for p in pods {
            if p.metadata.deletion_timestamp.is_some() && is_pod_terminal(p) {
                continue;
            }
            let Some(node) = target_node(p) else {
                continue;
            };
            out.entry(node.to_owned()).or_default().push(Arc::clone(p));
        }
        for v in out.values_mut() {
            v.sort_by(by_creation);
        }
        out
    }

    /// Upstream `manage` + `podsShouldBeOnNode`. Returns the plan and the
    /// earliest failed-pod backoff expiry (a wakeup).
    fn manage(
        &self,
        ds: &DaemonSet,
        nodes: &[Arc<NodeObj>],
        by_node: &BTreeMap<String, Vec<Arc<PodObj>>>,
        hash: &str,
    ) -> (Plan, Option<RuntimeInstant>) {
        let mut plan = Plan::default();
        let mut wake: Option<Duration> = None;
        let now = self.ctx.clock.now_monotonic();
        let wall = self.ctx.now();
        let surge = is_rolling(ds) && surge_and_unavailable(ds, 1).0 > 0;
        let available = |p: &Pod| is_pod_available(p, ds.spec.min_ready_seconds, wall);
        let empty = Vec::new();
        for node in nodes {
            let name = &node.metadata.name;
            let pods = by_node.get(name).unwrap_or(&empty);
            let (should_run, should_continue) = node_should_run(ds, node);
            let mut running: Vec<Arc<PodObj>> = Vec::new();
            for p in pods
                .iter()
                .filter(|p| p.metadata.deletion_timestamp.is_none())
            {
                if p.status.phase == phase::FAILED {
                    if should_continue {
                        // Upstream: the DaemonSet often fights a kubelet
                        // rejecting the pod; back off per (ds, node).
                        let bk = BackoffKey::new(ds, name);
                        if let Some(d) = self.failed_backoff.remaining(&bk, now) {
                            wake = Some(wake.map_or(d, |w| w.min(d)));
                            continue;
                        }
                        self.failed_backoff.next(&bk, now);
                        plan.delete.push(Arc::clone(p));
                    }
                    continue;
                }
                if p.status.phase == phase::SUCCEEDED {
                    if should_continue {
                        plan.delete.push(Arc::clone(p));
                    }
                    continue;
                }
                running.push(Arc::clone(p));
            }
            if should_run && pods.is_empty() {
                plan.create_on.push(name.clone());
            } else if should_run && running.is_empty() {
                // Only terminating / just-deleted failed pods: wait for them.
            } else if !should_continue {
                plan.delete.extend(running);
            } else if running.len() > 1 {
                plan.delete.extend(excess(
                    running,
                    surge,
                    hash,
                    template_generation(ds),
                    &available,
                ));
            }
        }
        // Daemon pods bound to nodes that no longer exist.
        for (node, pods) in by_node {
            if !node.is_empty() && !nodes.iter().any(|n| n.metadata.name == *node) {
                plan.delete.extend(
                    pods.iter()
                        .filter(|p| p.metadata.deletion_timestamp.is_none())
                        .cloned(),
                );
            }
        }
        (plan, wake.map(|delay| now.saturating_add(delay)))
    }

    /// Upstream `rollingUpdate` (both the `maxSurge == 0` and the surge
    /// path, `daemon/update.go`).
    fn rolling_update(
        &self,
        ds: &DaemonSet,
        nodes: &[Arc<NodeObj>],
        by_node: &BTreeMap<String, Vec<Arc<PodObj>>>,
        hash: &str,
        desired: i32,
    ) -> Plan {
        let now = self.ctx.now();
        let min_ready = ds.spec.min_ready_seconds;
        let available = |p: &Pod| is_pod_available(p, min_ready, now);
        let should_run = |name: &str| {
            nodes
                .iter()
                .find(|n| n.metadata.name == name)
                .is_some_and(|n| node_should_run(ds, n).0)
        };
        let (max_surge, max_unavailable) = surge_and_unavailable(ds, desired);
        let mut plan = Plan::default();
        let live = |pods: &Vec<Arc<PodObj>>| -> Vec<Arc<PodObj>> {
            pods.iter()
                .filter(|p| p.metadata.deletion_timestamp.is_none())
                .cloned()
                .collect()
        };
        let ds_gen = template_generation(ds);
        if max_surge == 0 {
            let mut unavailable = 0i32;
            let (mut allowed, mut candidates) = (Vec::new(), Vec::new());
            for pods in by_node.values() {
                match split_pods(&live(pods), hash, ds_gen) {
                    None | Some((None, None) | (Some(_), Some(_))) => unavailable += 1,
                    Some((Some(new), None)) => {
                        if !available(&new) {
                            unavailable += 1;
                        }
                    }
                    Some((None, Some(old))) => {
                        if !available(&old) {
                            // An unavailable old pod is replaced at once AND
                            // consumes maxUnavailable budget.
                            allowed.push(old);
                            unavailable += 1;
                        } else if unavailable < max_unavailable {
                            candidates.push(old);
                        }
                    }
                }
            }
            let remaining = usize::try_from((max_unavailable - unavailable).max(0)).unwrap_or(0);
            plan.delete = allowed;
            plan.delete.extend(candidates.into_iter().take(remaining));
            return plan;
        }
        let (mut surging, mut num_available) = (0i32, 0i32);
        let (mut allowed, mut candidates, mut should_not_run) =
            (Vec::new(), Vec::new(), Vec::new());
        for (node, pods) in by_node {
            let Some((new, old)) = split_pods(&live(pods), hash, ds_gen) else {
                // Excess pods: the manage loop cleans up; counts as surge.
                surging += 1;
                continue;
            };
            if let Some(p) = old.as_ref().or(new.as_ref()) {
                if available(p) {
                    num_available += 1;
                }
            }
            match (new, old) {
                (_, None) => {}
                (None, Some(old)) => {
                    if !available(&old) {
                        if should_run(node) {
                            allowed.push(node.clone());
                        } else {
                            plan.delete.push(old);
                        }
                    } else if !should_run(node) {
                        // E.g. an untolerated NoSchedule taint: the old pod
                        // may stay, but no surge replacement goes there.
                        should_not_run.push(old);
                    } else if surging < max_surge {
                        candidates.push(node.clone());
                    }
                }
                (Some(new), Some(old)) => {
                    if available(&new) {
                        plan.delete.push(old);
                    } else {
                        surging += 1;
                    }
                }
            }
        }
        // 100% availability with surge: only sunset pods on no-longer
        // eligible nodes once enough pods are available elsewhere.
        let deletable = usize::try_from((num_available - desired).max(0)).unwrap_or(0);
        plan.delete
            .extend(should_not_run.into_iter().take(deletable));
        let remaining = usize::try_from((max_surge - surging).max(0)).unwrap_or(0);
        plan.create_on = allowed;
        plan.create_on
            .extend(candidates.into_iter().take(remaining));
        plan
    }

    async fn create_on(
        &self,
        ds: &DaemonSet,
        node: &str,
        hash: &str,
    ) -> Result<bool, ControllerError> {
        let mut pod = pod_from_template(
            &ds.spec.template,
            &ds.metadata.namespace,
            format!("{}-", ds.metadata.name),
            new_controller_ref(ds),
        );
        let labels = pod.metadata.labels.get_or_insert_with(BTreeMap::new);
        labels.insert(CONTROLLER_REVISION_HASH_LABEL.to_owned(), hash.to_owned());
        // Upstream `util.CreatePodTemplate` (`daemonset_util.go:35,115`): only
        // attach `pod-template-generation` when the deprecated annotation is set.
        if let Some(generation) = template_generation(ds) {
            labels.insert(
                POD_TEMPLATE_GENERATION_LABEL.to_owned(),
                generation.to_string(),
            );
        }
        add_daemon_tolerations(&mut pod);
        // Upstream `daemon_controller.go:1085-1093`: add the required node
        // affinity for `node`, preserving any explicit `spec.nodeName` pin on
        // the template.
        replace_node_name_affinity(&mut pod, node);
        match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &pod, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if is_namespace_terminating(&e) || is_already_exists(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Upstream `syncNodes`: expectations-gated deletes then creates.
    async fn sync_nodes(
        &self,
        key: &ObjectKey,
        ds: &DaemonSet,
        plan: Plan,
        hash: &str,
    ) -> Result<(), ControllerError> {
        let mut first_err = None;
        let deletes: Vec<Arc<PodObj>> = plan.delete.into_iter().take(self.burst).collect();
        if !deletes.is_empty() {
            self.deletions.expect(
                &self.expectations,
                key,
                deletes.iter().map(|p| p.metadata.uid.clone()),
            );
            crate::replicaset::run_bounded(
                deletes.iter().map(|pod| async move {
                    let res = self
                        .ctx
                        .sink
                        .delete_typed::<PodObj>(
                            &self.ctx.request,
                            NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                            &pod.metadata.name,
                            &crate::workloads::common::delete_precondition(&pod.metadata, false),
                        )
                        .await;
                    (pod, res)
                }),
                crate::replicaset::MAX_CONCURRENT_BATCH_OPS,
                |(pod, res)| {
                    if let Err(e) = res {
                        self.deletions
                            .observe(&self.expectations, key, &pod.metadata.uid);
                        if !is_not_found(&e) && first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                },
            )
            .await;
        }
        let creates: Vec<String> = plan.create_on.into_iter().take(self.burst).collect();
        if !creates.is_empty() {
            let n = creates.len();
            self.expectations.expect_creations(key.clone(), n);
            let mut it = creates.iter();
            let (ok, err) = slow_start_batch(n, 1, || {
                let node = it.next().cloned().unwrap_or_default();
                async move { self.create_on(ds, &node, hash).await }
            })
            .await;
            for _ in ok..n {
                self.expectations.creation_observed(key);
            }
            if first_err.is_none() {
                first_err = err;
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Upstream `updateDaemonSetStatus` counters.
    fn calculate_status(
        &self,
        ds: &DaemonSet,
        nodes: &[Arc<NodeObj>],
        by_node: &BTreeMap<String, Vec<Arc<PodObj>>>,
        hash: &str,
    ) -> (DaemonSetStatus, Option<Duration>) {
        let now = self.ctx.now();
        let min_ready = ds.spec.min_ready_seconds;
        let mut st = ds.status.clone();
        let (mut desired, mut current, mut miss, mut ready, mut avail, mut updated) =
            (0, 0, 0, 0, 0, 0);
        let mut wake: Option<Duration> = None;
        for node in nodes {
            // Upstream `getNodesToDaemonPods` (`daemon_controller.go:802,1211`):
            // a non-terminal (e.g. Running) pod with `deletionTimestamp` still
            // counts until it reaches a terminal phase (`Succeeded` / `Failed`).
            let pods: Vec<&Arc<PodObj>> = by_node
                .get(&node.metadata.name)
                .map(|v| {
                    v.iter()
                        .filter(|p| {
                            !(p.metadata.deletion_timestamp.is_some() && is_pod_terminal(p))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let (should_run, _) = node_should_run(ds, node);
            let Some(pod) = pods.first() else {
                if should_run {
                    desired += 1;
                }
                continue;
            };
            if !should_run {
                miss += 1;
                continue;
            }
            desired += 1;
            current += 1;
            if is_pod_ready(pod) {
                ready += 1;
                if is_pod_available(pod, min_ready, now) {
                    avail += 1;
                }
            }
            // Wake at the earliest Ready-not-yet-available pod on the node,
            // a surge pod included (the rollout continues off it).
            for p in &pods {
                if is_pod_ready(p) && !is_pod_available(p, min_ready, now) {
                    if let Some(at) = pod_ready_time(p).filter(|t| !t.is_zero()) {
                        let d = until(now, time_add_secs(at, i64::from(min_ready)))
                            .max(Duration::from_secs(1));
                        wake = Some(wake.map_or(d, |w| w.min(d)));
                    }
                }
            }
            if is_pod_updated(pod, hash, template_generation(ds)) {
                updated += 1;
            }
        }
        st.desired_number_scheduled = desired;
        st.current_number_scheduled = current;
        st.number_misscheduled = miss;
        st.number_ready = ready;
        st.number_available = avail;
        st.number_unavailable = (desired - avail).max(0);
        st.updated_number_scheduled = updated;
        st.observed_generation = ds.metadata.generation;
        (st, wake)
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(ds) = self.ds_lister.get(key.namespace(), key.name()) else {
            self.expectations.delete_expectations(key);
            self.deletions.forget(key);
            self.timer.forget(key);
            self.failed_backoff.forget(key);
            return Ok(ReconcileAction::Done);
        };
        if ds.metadata.deletion_timestamp.is_some()
            || ds
                .spec
                .selector
                .as_deref()
                .is_none_or(rk_api_meta::LabelSelector::is_empty)
        {
            return Ok(ReconcileAction::Done);
        }
        // Upstream order: expectations are read BEFORE the pod snapshot.
        let needs_sync = self.expectations.satisfied_expectations(key);
        let selector = ds.spec.selector.as_deref();
        let pods = crate::util::claim_candidates(
            &self.pod_lister,
            key.namespace(),
            &ds.metadata.uid,
            selector,
        );
        let mut pods = claim_children(&self.ctx, &ds.0, selector, pods, |_| true).await?;
        let crs = crate::util::claim_candidates(
            &self.cr_lister,
            key.namespace(),
            &ds.metadata.uid,
            selector,
        );
        let crs = claim_children(&self.ctx, &ds.0, selector, crs, |_| true).await?;
        let history = construct_daemon_history(&self.ctx, &ds.0, crs, &mut pods).await?;
        let hash = hash_of(&history.current).to_owned();
        let nodes = self.nodes();
        let by_node = Self::by_node(&pods);
        let mut result = Ok(());
        let mut backoff_wake = None;
        if needs_sync {
            let (plan, bw) = self.manage(&ds, &nodes, &by_node, &hash);
            backoff_wake = bw;
            let wrote = !plan.create_on.is_empty() || !plan.delete.is_empty();
            result = self.sync_nodes(key, &ds, plan, &hash).await;
            if result.is_ok() && !wrote && is_rolling(&ds) {
                let desired =
                    i32::try_from(nodes.iter().filter(|n| node_should_run(&ds, n).0).count())
                        .unwrap_or(i32::MAX);
                let plan = self.rolling_update(&ds, &nodes, &by_node, &hash, desired);
                result = self.sync_nodes(key, &ds, plan, &hash).await;
            }
            if result.is_ok() {
                let live = |cr: &ControllerRevision| {
                    let h = hash_of(cr);
                    h == hash || pods.iter().any(|p| pod_hash(p) == h)
                };
                result = truncate_history(
                    &self.ctx,
                    &history.old,
                    live,
                    ds.spec.revision_history_limit,
                )
                .await;
            }
        }
        let (status, wake) = self.calculate_status(&ds, &nodes, &by_node, &hash);
        if status != ds.status {
            let mut updated = (*ds).clone();
            updated.status = status;
            // Upstream daemon-set-controller RBAC grants `update` without `patch`.
            self.ctx
                .sink
                .update_status(
                    &self.ctx.request,
                    &updated,
                    &rk_client_api::UpdateOptions::default(),
                )
                .await?;
        }
        result?;
        // Async writes can outlast the backoff. Keep its original deadline.
        if let Some(at) = backoff_wake {
            self.timer.schedule_at_ref(key, at);
        }
        if let Some(d) = wake {
            self.timer.schedule_after_ref(key, d);
        }
        Ok(
            match expectation_requeue(self.expectations.remaining_ttl(key), needs_sync) {
                Some(after) => ReconcileAction::RequeueAfter(after),
                None => ReconcileAction::Done,
            },
        )
    }
}

impl<C, S> Reconciler<ObjectKey> for DaemonSetController<C, S>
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
    use rk_api_apps::RollingUpdateDaemonSet;
    use rk_api_core::Taint;
    use rk_api_meta::IntOrString;

    #[test]
    fn surge_and_unavailable_scale_with_rounding() {
        let mut ds = DaemonSet::default();
        assert_eq!(surge_and_unavailable(&ds, 10), (0, 1));
        ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
            max_unavailable: Some(IntOrString::from("25%")),
            max_surge: Some(IntOrString::from(0)),
        }));
        assert_eq!(surge_and_unavailable(&ds, 10), (0, 3));
        ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
            max_unavailable: Some(IntOrString::from(0)),
            max_surge: Some(IntOrString::from("10%")),
        }));
        assert_eq!(surge_and_unavailable(&ds, 5), (1, 0));
        ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
            max_unavailable: Some(IntOrString::from(0)),
            max_surge: Some(IntOrString::from(0)),
        }));
        assert_eq!(surge_and_unavailable(&ds, 5), (0, 1));
    }

    #[test]
    fn target_node_prefers_node_name_then_name_affinity() {
        let mut pod = Pod::default();
        assert_eq!(target_node(&pod), None);
        replace_node_name_affinity(&mut pod, "n7");
        assert_eq!(target_node(&pod), Some("n7"));
        "bound".clone_into(&mut pod.spec.node_name);
        assert_eq!(target_node(&pod), Some("bound"));
    }

    #[test]
    fn failed_pod_backoff_doubles_and_expires() {
        let clock = rk_controller_runtime::ManualRuntimeClock::paused();
        let rc = rk_controller_runtime::RuntimeClock::Manual(Arc::clone(&clock));
        let b = FailedPodBackoff::default();
        let mut ds = DaemonSet::default();
        ds.metadata.namespace = "ns".to_owned();
        ds.metadata.name = "ds".to_owned();
        ds.metadata.uid = "u1".to_owned();
        ds.metadata.generation = 1;
        let k = ObjectKey::namespaced("ns", "ds");
        let n = BackoffKey::new(&ds, "n");
        let t0 = rc.now_monotonic();
        assert_eq!(b.remaining(&n, t0), None);
        b.next(&n, t0);
        assert_eq!(b.remaining(&n, t0), Some(Duration::from_secs(1)));
        clock.advance(Duration::from_secs(1));
        let t1 = rc.now_monotonic();
        assert_eq!(b.remaining(&n, t1), None);
        b.next(&n, t1);
        assert_eq!(b.remaining(&n, t1), Some(Duration::from_secs(2)));
        assert_eq!(b.remaining(&BackoffKey::new(&ds, "other"), t1), None);
        // Astra R2 P1-D2: a new generation (template fix) or a recreated
        // DaemonSet (new UID) starts without backoff.
        ds.metadata.generation = 2;
        assert_eq!(b.remaining(&BackoffKey::new(&ds, "n"), t1), None);
        ds.metadata.generation = 1;
        ds.metadata.uid = "u2".to_owned();
        assert_eq!(b.remaining(&BackoffKey::new(&ds, "n"), t1), None);
        b.forget(&k);
        assert_eq!(b.remaining(&n, t1), None);
    }

    /// Astra R2 P1-D1: with surge, an unready old pod goes as soon as the
    /// new pod exists (even if that one is not available yet); a Ready old
    /// pod stays until the new one is available.
    #[test]
    fn surge_deletes_unready_old_pod_once_new_exists() {
        let mk = |name: &str, hash: &str, ready: bool, t: i64| {
            let mut p = Pod::default();
            p.metadata.name = name.to_owned();
            p.metadata.creation_timestamp = rk_api_meta::Time::from_unix_seconds(t);
            p.metadata.labels =
                Some([(CONTROLLER_REVISION_HASH_LABEL.to_owned(), hash.to_owned())].into());
            if ready {
                p.status.conditions = vec![rk_api_core::PodCondition {
                    type_: "Ready".to_owned(),
                    status: "True".to_owned(),
                    ..rk_api_core::PodCondition::default()
                }];
            }
            Arc::new(Kube::new(p))
        };
        let never = |_: &Pod| false;
        let names = |v: Vec<Arc<PodObj>>| -> Vec<String> {
            v.iter().map(|p| p.metadata.name.clone()).collect()
        };
        let unready_old = vec![mk("old", "h1", false, 1), mk("new", "h2", false, 2)];
        assert_eq!(
            names(excess(unready_old, true, "h2", None, &never)),
            vec!["old"]
        );
        let ready_old = vec![mk("old", "h1", true, 1), mk("new", "h2", false, 2)];
        assert!(excess(ready_old.clone(), true, "h2", None, &never).is_empty());
        assert_eq!(
            names(excess(ready_old, true, "h2", None, &|_: &Pod| true)),
            vec!["old"]
        );
    }

    #[test]
    fn heartbeat_only_node_updates_are_ignored() {
        let mut old = Node::default();
        old.metadata.name = "n".to_owned();
        let mut new = old.clone();
        new.status.conditions.push(rk_api_core::NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            ..rk_api_core::NodeCondition::default()
        });
        assert!(!node_placement_changed(&old, &new));
        new.spec.unschedulable = true;
        assert!(node_placement_changed(&old, &new));
    }

    #[test]
    fn should_run_honours_taints_and_default_tolerations() {
        let ds = DaemonSet::default();
        let mut node = Node::default();
        node.metadata.name = "n".to_owned();
        assert_eq!(node_should_run(&ds, &node), (true, true));
        // Default daemon tolerations cover not-ready / unschedulable.
        node.spec.taints = vec![
            Taint {
                key: TAINT_NOT_READY.to_owned(),
                effect: NO_EXECUTE.to_owned(),
                ..Taint::default()
            },
            Taint {
                key: TAINT_UNSCHEDULABLE.to_owned(),
                effect: NO_SCHEDULE.to_owned(),
                ..Taint::default()
            },
        ];
        assert_eq!(node_should_run(&ds, &node), (true, true));
        node.spec.taints.push(Taint {
            key: "dedicated".to_owned(),
            effect: NO_SCHEDULE.to_owned(),
            ..Taint::default()
        });
        assert_eq!(node_should_run(&ds, &node), (false, true));
        node.spec.taints.push(Taint {
            key: "evict".to_owned(),
            effect: NO_EXECUTE.to_owned(),
            ..Taint::default()
        });
        assert_eq!(node_should_run(&ds, &node), (false, false));
    }
}
