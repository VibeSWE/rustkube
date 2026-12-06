//! Read-only **shadow mode** (`dogfood-scheduler-on-k3s`): while
//! `rk-scheduler` runs as a secondary profile (or not at all, with
//! [`ShadowOptions::shadow_only`]), it watches the pods of other schedulers
//! (by default `default-scheduler`) and records where it *would* have
//! placed each one, without ever writing for them.
//!
//! # Invariants
//!
//! * **Zero writes.** A shadowed pod never enters the scheduling queue, a
//!   bind ticket, the assume cache, a nomination or a report task: the core
//!   evaluates it synchronously against the current snapshot (no
//!   `assume_pod`, no Reserve) and only emits a [`ShadowDecision`]. No
//!   `pods/binding`, `pods/status` patch or `Event` is ever issued for it.
//! * **Independent feasibility oracle.** Every node the kernel picks is
//!   re-checked by [`node_admits`], a deliberately separate, straight-line
//!   re-implementation of the upstream node-local Filter plugins over the raw
//!   `core/v1` objects: `NodeUnschedulable`, `NodeName`, `TaintToleration`
//!   (`NoSchedule` / `NoExecute`), `NodeAffinity` (`nodeSelector` + required
//!   `nodeSelectorTerms`, `matchFields` `metadata.name`, `In` / `NotIn` /
//!   `Exists` / `DoesNotExist` / `Gt` / `Lt`), `NodePorts` and
//!   `NodeResourcesFit` (`cpu`, `memory`, `ephemeral-storage`, extended and
//!   `hugepages-*` resources, the pod count, sidecar-aware init containers,
//!   pod-level requests and `overhead`). A pick the oracle rejects is
//!   counted [`ShadowStats::infeasible`]; the dogfood gate requires zero.
//!   With `VolumeBinding` enabled the oracle also re-checks that every claim
//!   already bound to a PV admits the picked node (PV node affinity, e.g. a
//!   local PV); with it disabled and
//!   [`crate::SchedulerOptions::decline_volume_claims`], pods with claims are
//!   [`ShadowVerdict::Declined`] instead of evaluated. Inter-pod
//!   (anti-)affinity, topology spread and unbound-claim matching are
//!   enforced by the kernel only; the oracle never claims to re-check them.
//! * **Decision-time evidence.** A pick carries a [`ShadowNodeState`]: the
//!   picked node's labels, taints, allocatable and the occupancy (requests,
//!   pod count, host ports) the oracle evaluated, so an external re-check is
//!   made against the decision instant, never a later cluster snapshot.
//! * **Ground truth.** When the shadowed scheduler later binds the pod, the
//!   decision is compared with its choice ([`ShadowStats::agreed`] /
//!   [`ShadowStats::disagreed`] / [`ShadowStats::missed`]).
//!
//! Each pod incarnation (UID) is evaluated once, at the first observation
//! in which it is pending, not gated and not terminating.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rk_api_core::Node;
use rk_api_core::core_v1::{
    Container, NodeSelectorRequirement, NodeSelectorTerm, Pod, Taint, Toleration,
};
use rk_api_meta::Quantity;

use crate::objects::{NodeObject, PodObject};
use crate::translate::{DEFAULT_SCHEDULER_NAME, is_assigned, is_terminal, quantity_milli};

/// Shadow-mode configuration ([`crate::SchedulerOptions::shadow`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowOptions {
    /// `spec.schedulerName`s whose pending pods are shadow-evaluated (an
    /// empty `schedulerName` counts as `default-scheduler`). Must not
    /// contain the scheduler's own profile name unless
    /// [`Self::shadow_only`] is set.
    pub scheduler_names: Vec<String>,
    /// Never schedule anything: the scheduler's own profile is disabled and
    /// the process is strictly read-only (no Binding, patch or Event at all).
    pub shadow_only: bool,
}

impl Default for ShadowOptions {
    fn default() -> Self {
        Self {
            scheduler_names: vec![DEFAULT_SCHEDULER_NAME.to_owned()],
            shadow_only: false,
        }
    }
}

impl ShadowOptions {
    /// `true` when `pod` belongs to one of the shadowed profiles.
    #[must_use]
    pub fn shadows(&self, pod: &Pod) -> bool {
        let name = if pod.spec.scheduler_name.is_empty() {
            DEFAULT_SCHEDULER_NAME
        } else {
            pod.spec.scheduler_name.as_str()
        };
        self.scheduler_names.iter().any(|n| n == name)
    }
}

/// Result of one shadow evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShadowVerdict {
    /// The kernel picked a node and the independent oracle admits it.
    Feasible,
    /// The kernel picked a node the oracle rejects (the reason names the
    /// upstream Filter plugin). Never expected: the gate fails on any.
    Infeasible(String),
    /// The kernel found no feasible node (`0/N nodes are available: ...`).
    Unschedulable(String),
    /// The pod could not be compiled / the cycle errored.
    Error(String),
    /// The pod was not evaluated: it references volume claims and
    /// `VolumeBinding` is disabled
    /// ([`crate::SchedulerOptions::decline_volume_claims`]). Neither a
    /// feasibility nor an unschedulability claim.
    Declined(String),
}

impl ShadowVerdict {
    /// Stable lower-case label (`feasible`, `infeasible`, `unschedulable`,
    /// `error`).
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Feasible => "feasible",
            Self::Infeasible(_) => "infeasible",
            Self::Unschedulable(_) => "unschedulable",
            Self::Error(_) => "error",
            Self::Declined(_) => "declined",
        }
    }

    /// The message of a non-feasible verdict (`""` for [`Self::Feasible`]).
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Feasible => "",
            Self::Infeasible(m) | Self::Unschedulable(m) | Self::Error(m) | Self::Declined(m) => m,
        }
    }
}

/// The picked node as the oracle saw it at the decision instant (resident
/// pods exclude the evaluated pod itself).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShadowNodeState {
    /// Node labels.
    pub labels: BTreeMap<String, String>,
    /// `(key, value, effect)` of every taint.
    pub taints: Vec<(String, String, String)>,
    /// `spec.unschedulable`.
    pub unschedulable: bool,
    /// `status.allocatable` in milli-units.
    pub allocatable: BTreeMap<String, i128>,
    /// Sum of the resident pods' effective requests ([`pod_requests`]), in
    /// milli-units.
    pub requested: BTreeMap<String, i128>,
    /// Resident (assigned, non-terminal) pods.
    pub pods: u64,
    /// `(protocol, hostIP, hostPort)` used by the resident pods.
    pub host_ports: Vec<(String, String, i32)>,
}

impl ShadowNodeState {
    /// Captures `node` with `node_pods` resident.
    #[must_use]
    pub fn capture(node: &Node, node_pods: &[&Pod]) -> Self {
        let mut allocatable = BTreeMap::new();
        add_into(&mut allocatable, node.status.allocatable.as_ref());
        let mut requested: BTreeMap<String, i128> = BTreeMap::new();
        let mut host_ports_used = Vec::new();
        for p in node_pods {
            for (k, v) in pod_requests(p) {
                let e = requested.entry(k).or_insert(0);
                *e = e.saturating_add(v);
            }
            host_ports_used.extend(host_ports(p));
        }
        Self {
            labels: node.metadata.labels.clone().unwrap_or_default(),
            taints: node
                .spec
                .taints
                .iter()
                .map(|t| (t.key.clone(), t.value.clone(), t.effect.clone()))
                .collect(),
            unschedulable: node.spec.unschedulable,
            allocatable,
            requested,
            pods: u64::try_from(node_pods.len()).unwrap_or(u64::MAX),
            host_ports: host_ports_used,
        }
    }
}

/// Where `rk-scheduler` would have placed a shadowed pod.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowDecision {
    /// `namespace/name`.
    pub pod: String,
    /// Pod UID.
    pub uid: String,
    /// The pod's `spec.schedulerName` (empty resolved to `default-scheduler`).
    pub scheduler_name: String,
    /// Node the kernel picked (`None` when unschedulable / error).
    pub node: Option<String>,
    /// Nodes evaluated by Filter.
    pub evaluated_nodes: u32,
    /// Feasible nodes found by the kernel.
    pub feasible_nodes: u32,
    /// Verdict.
    pub verdict: ShadowVerdict,
    /// The picked node at the decision instant (`None` without a pick or
    /// when the node is unknown).
    pub node_state: Option<Box<ShadowNodeState>>,
}

/// The shadowed scheduler bound a pod that was shadow-evaluated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowComparison {
    /// `namespace/name`.
    pub pod: String,
    /// The shadow decision's node (`None`: shadow found none).
    pub shadow_node: Option<String>,
    /// The node the shadowed scheduler bound the pod to.
    pub actual_node: String,
}

/// Shadow-mode counters (lossless; part of [`crate::RunStats`]).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ShadowStats {
    /// Pods evaluated.
    pub evaluated: u64,
    /// Picks admitted by the oracle.
    pub feasible: u64,
    /// Picks the oracle rejected (must stay `0`).
    pub infeasible: u64,
    /// Pods with no feasible node.
    pub unschedulable: u64,
    /// Evaluation errors.
    pub errors: u64,
    /// Pods not evaluated ([`ShadowVerdict::Declined`]).
    pub declined: u64,
    /// The shadowed scheduler bound the pod to the shadow-picked node.
    pub agreed: u64,
    /// The shadowed scheduler bound the pod to another node (both feasible
    /// is fine: scores and tie-breaks may differ).
    pub disagreed: u64,
    /// The shadowed scheduler bound a pod the shadow found unschedulable
    /// (or errored on / declined).
    pub missed: u64,
}

impl ShadowStats {
    /// `feasible / (feasible + infeasible)` in parts per million
    /// (`1_000_000` when no node was picked yet).
    #[must_use]
    pub fn feasible_ppm(&self) -> u64 {
        let picked = self.feasible.saturating_add(self.infeasible);
        if picked == 0 {
            return 1_000_000;
        }
        let ppm = u128::from(self.feasible) * 1_000_000 / u128::from(picked);
        u64::try_from(ppm).unwrap_or(1_000_000)
    }

    /// `true` while every pick was feasible.
    #[must_use]
    pub const fn all_feasible(&self) -> bool {
        self.infeasible == 0
    }
}

#[derive(Debug)]
struct ShadowRecord {
    uid: String,
    node: Option<String>,
}

/// Raw objects the oracle reads plus per-pod records; owned by the core.
#[derive(Debug)]
pub(crate) struct ShadowState {
    pub(crate) options: ShadowOptions,
    nodes: HashMap<String, Arc<NodeObject>>,
    /// `key -> node` of every assigned, non-terminal pod.
    pod_node: HashMap<Arc<str>, String>,
    /// `node -> key -> pod` of every assigned, non-terminal pod.
    by_node: HashMap<String, HashMap<Arc<str>, Arc<PodObject>>>,
    records: HashMap<Arc<str>, ShadowRecord>,
    decisions: Vec<ShadowDecision>,
    comparisons: Vec<ShadowComparison>,
    pub(crate) stats: ShadowStats,
}

impl ShadowState {
    pub(crate) fn new(options: ShadowOptions) -> Self {
        Self {
            options,
            nodes: HashMap::new(),
            pod_node: HashMap::new(),
            by_node: HashMap::new(),
            records: HashMap::new(),
            decisions: Vec::new(),
            comparisons: Vec::new(),
            stats: ShadowStats::default(),
        }
    }

    pub(crate) fn upsert_node(&mut self, obj: &Arc<NodeObject>) {
        self.nodes
            .insert(obj.0.metadata.name.clone(), Arc::clone(obj));
    }

    pub(crate) fn remove_node(&mut self, name: &str) {
        self.nodes.remove(name);
    }

    /// Tracks `obj` (any profile) as accounted on its node while it is
    /// assigned and not terminal, and compares a pending shadow record with
    /// the shadowed scheduler's binding.
    pub(crate) fn observe_pod(&mut self, key: &Arc<str>, obj: &Arc<PodObject>) {
        let pod = &obj.0;
        self.untrack(key);
        if !is_assigned(pod) {
            return;
        }
        let node = pod.spec.node_name.clone();
        if let Some(rec) = self
            .records
            .remove(key)
            .filter(|r| r.uid == pod.metadata.uid)
        {
            match rec.node.as_deref() {
                Some(n) if n == node => self.stats.agreed += 1,
                Some(_) => self.stats.disagreed += 1,
                None => self.stats.missed += 1,
            }
            self.comparisons.push(ShadowComparison {
                pod: key.to_string(),
                shadow_node: rec.node,
                actual_node: node.clone(),
            });
        }
        if is_terminal(pod) {
            return;
        }
        self.pod_node.insert(Arc::clone(key), node.clone());
        self.by_node
            .entry(node)
            .or_default()
            .insert(Arc::clone(key), Arc::clone(obj));
    }

    pub(crate) fn forget_pod(&mut self, key: &str) {
        self.untrack(key);
        self.records.remove(key);
    }

    fn untrack(&mut self, key: &str) {
        if let Some(n) = self.pod_node.remove(key) {
            let empty = self.by_node.get_mut(&n).is_some_and(|m| {
                m.remove(key);
                m.is_empty()
            });
            if empty {
                self.by_node.remove(&n);
            }
        }
    }

    /// `true` when `pod` (pending) must be evaluated now: a shadowed
    /// profile and an incarnation not yet evaluated.
    pub(crate) fn wants(&self, key: &str, pod: &Pod) -> bool {
        self.options.shadows(pod)
            && self
                .records
                .get(key)
                .is_none_or(|r| r.uid != pod.metadata.uid)
    }

    /// Records the kernel's verdict for `pod`, running the oracle on a pick
    /// (`volume_conflict`: the core's bound-PV node-affinity re-check of the
    /// pick, see [`crate::SchedulerOptions::volume_binding`]).
    pub(crate) fn record(
        &mut self,
        key: &Arc<str>,
        pod: &Pod,
        pick: Result<(String, u32, u32), ShadowVerdict>,
        volume_conflict: Option<String>,
    ) {
        self.stats.evaluated += 1;
        let mut node_state = None;
        let (node, evaluated_nodes, feasible_nodes, verdict) = match pick {
            Ok((node, evaluated, feasible)) => {
                let verdict = match self.nodes.get(&node) {
                    None => ShadowVerdict::Infeasible(format!(
                        "picked node {node:?} is not a known Node"
                    )),
                    Some(n) => {
                        let pods: Vec<&Pod> = self
                            .by_node
                            .get(&node)
                            .map(|m| {
                                m.iter()
                                    .filter(|&(k, _)| **k != **key)
                                    .map(|(_, p)| &p.0)
                                    .collect()
                            })
                            .unwrap_or_default();
                        node_state = Some(Box::new(ShadowNodeState::capture(&n.0, &pods)));
                        match (node_admits(pod, &n.0, &pods), volume_conflict) {
                            (Err(reason), _) | (Ok(()), Some(reason)) => {
                                ShadowVerdict::Infeasible(reason)
                            }
                            (Ok(()), None) => ShadowVerdict::Feasible,
                        }
                    }
                };
                (Some(node), evaluated, feasible, verdict)
            }
            Err(v) => (None, 0, 0, v),
        };
        match &verdict {
            ShadowVerdict::Feasible => self.stats.feasible += 1,
            ShadowVerdict::Infeasible(_) => self.stats.infeasible += 1,
            ShadowVerdict::Unschedulable(_) => self.stats.unschedulable += 1,
            ShadowVerdict::Error(_) => self.stats.errors += 1,
            ShadowVerdict::Declined(_) => self.stats.declined += 1,
        }
        self.records.insert(
            Arc::clone(key),
            ShadowRecord {
                uid: pod.metadata.uid.clone(),
                node: node.clone(),
            },
        );
        let scheduler_name = if pod.spec.scheduler_name.is_empty() {
            DEFAULT_SCHEDULER_NAME.to_owned()
        } else {
            pod.spec.scheduler_name.clone()
        };
        self.decisions.push(ShadowDecision {
            pod: key.to_string(),
            uid: pod.metadata.uid.clone(),
            scheduler_name,
            node,
            evaluated_nodes,
            feasible_nodes,
            verdict,
            node_state,
        });
    }

    pub(crate) fn take_decisions(&mut self) -> Vec<ShadowDecision> {
        std::mem::take(&mut self.decisions)
    }

    pub(crate) fn take_comparisons(&mut self) -> Vec<ShadowComparison> {
        std::mem::take(&mut self.comparisons)
    }
}

// ============================================================================
// Independent feasibility oracle
// ============================================================================

/// `node.kubernetes.io/unschedulable` (`NodeUnschedulable` toleration key).
pub const TAINT_NODE_UNSCHEDULABLE: &str = "node.kubernetes.io/unschedulable";

/// Upstream node-local Filter plugins re-checked over raw objects: `Ok`
/// when kube-scheduler would NOT filter `node` for `pod`, given `node_pods`
/// (the assigned, non-terminal pods already on `node`, excluding `pod`).
///
/// # Errors
///
/// The first failing plugin, as `"<Plugin>: <detail>"`.
pub fn node_admits(pod: &Pod, node: &Node, node_pods: &[&Pod]) -> Result<(), String> {
    let name = node.metadata.name.as_str();
    if !pod.spec.node_name.is_empty() && pod.spec.node_name != name {
        return Err(format!(
            "NodeName: pod requires node {:?}",
            pod.spec.node_name
        ));
    }
    if node.spec.unschedulable {
        let cordon = Taint {
            key: TAINT_NODE_UNSCHEDULABLE.to_owned(),
            value: String::new(),
            effect: "NoSchedule".to_owned(),
            time_added: None,
        };
        if !pod.spec.tolerations.iter().any(|t| tolerates(t, &cordon)) {
            return Err("NodeUnschedulable: node is unschedulable".to_owned());
        }
    }
    for t in &node.spec.taints {
        if (t.effect == "NoSchedule" || t.effect == "NoExecute")
            && !pod.spec.tolerations.iter().any(|tol| tolerates(tol, t))
        {
            return Err(format!(
                "TaintToleration: untolerated taint {{{}: {}}}:{}",
                t.key, t.value, t.effect
            ));
        }
    }
    let empty = BTreeMap::new();
    let labels = node.metadata.labels.as_ref().unwrap_or(&empty);
    if let Some(sel) = pod.spec.node_selector.as_ref() {
        for (k, v) in sel {
            if labels.get(k) != Some(v) {
                return Err(format!("NodeAffinity: nodeSelector {k}={v} not matched"));
            }
        }
    }
    let required = pod
        .spec
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref())
        .and_then(|na| {
            na.required_during_scheduling_ignored_during_execution
                .as_deref()
        });
    if let Some(ns) = required {
        let terms = ns.node_selector_terms.as_deref().unwrap_or_default();
        if !terms.iter().any(|t| term_matches(t, name, labels)) {
            return Err("NodeAffinity: no required nodeSelectorTerm matched".to_owned());
        }
    }
    check_ports(pod, node_pods)?;
    check_fit(pod, node, node_pods)
}

/// Upstream `Toleration.ToleratesTaint`.
#[must_use]
pub fn tolerates(t: &Toleration, taint: &Taint) -> bool {
    if !t.effect.is_empty() && t.effect != taint.effect {
        return false;
    }
    if !t.key.is_empty() && t.key != taint.key {
        return false;
    }
    match t.operator.as_str() {
        "Exists" => true,
        "" | "Equal" => !t.key.is_empty() && t.value == taint.value,
        _ => false,
    }
}

fn term_matches(t: &NodeSelectorTerm, node_name: &str, labels: &BTreeMap<String, String>) -> bool {
    if t.match_expressions.is_empty() && t.match_fields.is_empty() {
        return false;
    }
    t.match_expressions
        .iter()
        .all(|r| requirement_matches(r, labels.get(&r.key).map(String::as_str)))
        && t.match_fields.iter().all(|r| {
            r.key == "metadata.name"
                && matches!(r.operator.as_str(), "In" | "NotIn")
                && requirement_matches(r, Some(node_name))
        })
}

fn requirement_matches(r: &NodeSelectorRequirement, value: Option<&str>) -> bool {
    let has = |v: &str| r.values.iter().any(|x| x == v);
    match r.operator.as_str() {
        "In" => value.is_some_and(has),
        "NotIn" => !value.is_some_and(has),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        "Gt" | "Lt" => {
            let (Some(v), [bound]) = (value, r.values.as_slice()) else {
                return false;
            };
            match (v.parse::<i64>(), bound.parse::<i64>()) {
                (Ok(v), Ok(b)) if r.operator == "Gt" => v > b,
                (Ok(v), Ok(b)) => v < b,
                _ => false,
            }
        }
        _ => false,
    }
}

/// `(protocol, hostIP, hostPort)` of every `hostPort > 0` of the
/// containers and the RESTARTABLE (`restartPolicy: Always`, sidecar) init
/// containers — upstream `GetHostPorts` / `NodePorts`: a regular init
/// container has exited before the app containers start, so its ports are
/// never held.
#[must_use]
pub fn host_ports(pod: &Pod) -> Vec<(String, String, i32)> {
    pod.spec
        .containers
        .iter()
        .flatten()
        .chain(
            pod.spec
                .init_containers
                .iter()
                .filter(|c| c.restart_policy.as_deref() == Some("Always")),
        )
        .flat_map(|c| c.ports.iter())
        .filter(|p| p.host_port > 0)
        .map(|p| {
            let proto = if p.protocol.is_empty() {
                "TCP".to_owned()
            } else {
                p.protocol.clone()
            };
            let ip = if p.host_ip.is_empty() {
                "0.0.0.0".to_owned()
            } else {
                p.host_ip.clone()
            };
            (proto, ip, p.host_port)
        })
        .collect()
}

fn check_ports(pod: &Pod, node_pods: &[&Pod]) -> Result<(), String> {
    let want = host_ports(pod);
    if want.is_empty() {
        return Ok(());
    }
    for other in node_pods {
        for (up, uip, uport) in host_ports(other) {
            for (wp, wip, wport) in &want {
                if uport == *wport
                    && up == *wp
                    && (uip == "0.0.0.0" || wip == "0.0.0.0" || uip == *wip)
                {
                    return Err(format!(
                        "NodePorts: hostPort {wport}/{wp} already used by {}/{}",
                        other.metadata.namespace, other.metadata.name
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `true` for the resources `NodeResourcesFit` compares: the three native
/// ones plus extended (`domain/name`) and `hugepages-*` resources.
fn fit_checked(name: &str) -> bool {
    matches!(name, "cpu" | "memory" | "ephemeral-storage")
        || name.starts_with("hugepages-")
        || name.contains('/')
}

fn add_into(acc: &mut BTreeMap<String, i128>, m: Option<&BTreeMap<String, Quantity>>) {
    for (k, q) in m.into_iter().flatten() {
        let e = acc.entry(k.clone()).or_insert(0);
        *e = e.saturating_add(quantity_milli(q));
    }
}

fn max_into(acc: &mut BTreeMap<String, i128>, other: &BTreeMap<String, i128>) {
    for (k, v) in other {
        let e = acc.entry(k.clone()).or_insert(0);
        *e = (*e).max(*v);
    }
}

fn container_requests(c: &Container) -> BTreeMap<String, i128> {
    let mut m = BTreeMap::new();
    add_into(&mut m, c.resources.requests.as_ref());
    m
}

/// Effective pod requests (milli-units) like upstream
/// `resourcehelper.PodRequests`: `max(sum(containers) + sum(sidecars),
/// max over init containers of (init + sidecars started before it))`,
/// pod-level `spec.resources.requests` overriding per resource, plus
/// `spec.overhead`.
#[must_use]
pub fn pod_requests(pod: &Pod) -> BTreeMap<String, i128> {
    let mut sum = BTreeMap::new();
    for c in pod.spec.containers.iter().flatten() {
        add_into(&mut sum, c.resources.requests.as_ref());
    }
    let mut sidecars: BTreeMap<String, i128> = BTreeMap::new();
    let mut init_max: BTreeMap<String, i128> = BTreeMap::new();
    for c in &pod.spec.init_containers {
        let req = container_requests(c);
        if c.restart_policy.as_deref() == Some("Always") {
            for (k, v) in &req {
                let e = sidecars.entry(k.clone()).or_insert(0);
                *e = e.saturating_add(*v);
            }
            max_into(&mut init_max, &sidecars);
        } else {
            let mut peak = sidecars.clone();
            for (k, v) in &req {
                let e = peak.entry(k.clone()).or_insert(0);
                *e = e.saturating_add(*v);
            }
            max_into(&mut init_max, &peak);
        }
    }
    for (k, v) in &sidecars {
        let e = sum.entry(k.clone()).or_insert(0);
        *e = e.saturating_add(*v);
    }
    max_into(&mut sum, &init_max);
    if let Some(r) = pod.spec.resources.as_deref() {
        for (k, q) in r.requests.iter().flatten() {
            sum.insert(k.clone(), quantity_milli(q));
        }
    }
    add_into(&mut sum, pod.spec.overhead.as_ref());
    sum
}

fn check_fit(pod: &Pod, node: &Node, node_pods: &[&Pod]) -> Result<(), String> {
    let alloc = |name: &str| {
        node.status
            .allocatable
            .as_ref()
            .and_then(|m| m.get(name))
            .map_or(0, quantity_milli)
    };
    // `pods` is a count: milli-units / 1000.
    let allowed_pods = alloc("pods") / 1000;
    let pods_after = i128::try_from(node_pods.len())
        .unwrap_or(i128::MAX)
        .saturating_add(1);
    if pods_after > allowed_pods {
        return Err(format!(
            "NodeResourcesFit: Too many pods ({pods_after} > {allowed_pods})"
        ));
    }
    let want = pod_requests(pod);
    let mut used: BTreeMap<String, i128> = BTreeMap::new();
    for p in node_pods {
        for (k, v) in pod_requests(p) {
            let e = used.entry(k).or_insert(0);
            *e = e.saturating_add(v);
        }
    }
    for (name, req) in &want {
        if *req <= 0 || !fit_checked(name) {
            continue;
        }
        let free = alloc(name).saturating_sub(used.get(name).copied().unwrap_or(0));
        if *req > free {
            return Err(format!(
                "NodeResourcesFit: Insufficient {name} (requested {req}m, free {free}m)"
            ));
        }
    }
    Ok(())
}
