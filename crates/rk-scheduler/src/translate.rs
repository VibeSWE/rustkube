//! `core/v1` → [`rk_scheduler_core`] input translation plus the upstream
//! pod-classification predicates the event handlers need
//! (`pkg/scheduler/eventhandlers.go`).

use std::collections::BTreeMap;

use rk_api_core::Node;
use rk_api_core::core_v1::{
    Container, ContainerStatus, ExtraNodeAllocatableResource, NodeSelectorTerm, Pod,
    PodAffinityTerm, Taint, Toleration, TopologySpreadConstraint,
};
use rk_api_meta::{LabelSelector, Quantity};
use rk_api_policy::PodDisruptionBudget;
use rk_scheduler_core::{
    ContainerInput, HostPortInput, LabelSelectorInput, NodeFeatures, NodeInput,
    NodeSelectorTermInput, PdbInput, PodAffinityInput, PodAffinityTermInput, PodInput, PodResize,
    PreemptionPolicy, RequirementInput, ResourceList, TaintInput, TolerationInput,
    TopologySpreadInput,
};

use crate::report::{CONDITION_SCHEDULER_EVALUATION_COMPLETED, REASON_DEFERRED_POD_RESIZE};

/// `v1.DefaultSchedulerName`.
pub const DEFAULT_SCHEDULER_NAME: &str = "default-scheduler";

/// `namespace/name` cache key (`cache.MetaNamespaceKeyFunc`).
#[must_use]
pub fn pod_key(pod: &Pod) -> String {
    let mut k = String::with_capacity(pod.metadata.namespace.len() + 1 + pod.metadata.name.len());
    k.push_str(&pod.metadata.namespace);
    k.push('/');
    k.push_str(&pod.metadata.name);
    k
}

/// `true` for pods in a terminal phase (`Succeeded` / `Failed`), which free
/// their node resources.
#[must_use]
pub fn is_terminal(pod: &Pod) -> bool {
    matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
}

/// `true` once the pod has a node (`spec.nodeName` set).
#[must_use]
pub fn is_assigned(pod: &Pod) -> bool {
    !pod.spec.node_name.is_empty()
}

/// Upstream `responsibleForPod`: `spec.schedulerName` (empty defaults to
/// [`DEFAULT_SCHEDULER_NAME`]) equals `scheduler_name`.
#[must_use]
pub fn responsible_for(pod: &Pod, scheduler_name: &str) -> bool {
    let name = if pod.spec.scheduler_name.is_empty() {
        DEFAULT_SCHEDULER_NAME
    } else {
        pod.spec.scheduler_name.as_str()
    };
    name == scheduler_name
}

/// `true` while `spec.schedulingGates` is non-empty (`SchedulingGated`).
#[must_use]
pub fn is_gated(pod: &Pod) -> bool {
    !pod.spec.scheduling_gates.is_empty()
}

fn pairs(m: Option<&BTreeMap<String, String>>) -> Vec<(String, String)> {
    m.map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// Nanos per milli-unit.
const NANOS_PER_MILLI: i128 = 1_000_000;

/// Exact `Quantity` in milli-units as `i128` (`MilliValue` rounding: up, away
/// from zero). The sign is kept so the kernel can reject negative amounts;
/// out-of-range magnitudes (`> ~1.7e29n`) saturate to `i128::MIN/MAX`. No
/// `i64` saturation: `9Pi` and `10Pi` stay distinct.
#[must_use]
pub fn quantity_milli(q: &Quantity) -> i128 {
    match q.as_nanos_i128() {
        Some(n) => {
            let (m, r) = (n / NANOS_PER_MILLI, n % NANOS_PER_MILLI);
            match r.signum() {
                1 => m.saturating_add(1),
                -1 => m.saturating_sub(1),
                _ => m,
            }
        }
        None if q.as_str().starts_with('-') => i128::MIN,
        None => i128::MAX,
    }
}

/// Resource list in exact milli-units.
fn quantities(m: Option<&BTreeMap<String, Quantity>>) -> ResourceList {
    m.map(|m| {
        m.iter()
            .map(|(k, q)| (k.clone(), quantity_milli(q)))
            .collect()
    })
    .unwrap_or_default()
}

/// Container inputs of one of the pod's container lists, with the in-place
/// resize status (`KEP-1287`: `status.containerStatuses[].allocatedResources`
/// and `.resources.requests`), followed by the running containers that are no
/// longer in the spec: they hold the resources their status reports until
/// they stop (`containerStatusPairs`).
fn containers<'a>(
    spec: impl Iterator<Item = &'a Container>,
    init: bool,
    statuses: &[ContainerStatus],
) -> Vec<ContainerInput> {
    let status_input = |s: &ContainerStatus| ContainerInput {
        allocated: quantities(s.allocated_resources.as_ref()),
        status_requests: s
            .resources
            .as_deref()
            .map(|r| quantities(r.requests.as_ref()))
            .unwrap_or_default(),
        ..ContainerInput::default()
    };
    let mut names: Vec<&str> = Vec::new();
    let mut out: Vec<ContainerInput> = spec
        .map(|c| {
            names.push(&c.name);
            let status = statuses.iter().find(|s| s.name == c.name);
            ContainerInput {
                requests: quantities(c.resources.requests.as_ref()),
                host_ports: host_ports(c),
                sidecar: init && c.restart_policy.as_deref() == Some("Always"),
                ..status.map(status_input).unwrap_or_default()
            }
        })
        .collect();
    out.extend(
        statuses
            .iter()
            .filter(|s| s.state.running.is_some() && !names.contains(&s.name.as_str()))
            .map(|s| ContainerInput {
                removed: true,
                ..status_input(s)
            }),
    );
    out
}

fn host_ports(c: &Container) -> Vec<HostPortInput> {
    c.ports
        .iter()
        .filter(|p| p.host_port > 0)
        .map(|p| HostPortInput {
            host_ip: p.host_ip.clone(),
            protocol: p.protocol.clone(),
            host_port: p.host_port,
        })
        .collect()
}

/// The requests of the pod entry of `status.extraNodeAllocatableResources`.
pub(crate) fn extra_node_allocatable(entries: &[ExtraNodeAllocatableResource]) -> ResourceList {
    entries
        .iter()
        .find(|e| e.container_name.is_empty())
        .map(|e| quantities(e.requests.as_ref()))
        .unwrap_or_default()
}

/// `resourcehelper.IsPodResizeDeferred` / `IsPodResizeInfeasible`: the first
/// `PodResizePending` condition decides.
#[must_use]
pub fn pod_resize(pod: &Pod) -> PodResize {
    let pending = pod
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "PodResizePending");
    match pending.map(|c| c.reason.as_str()) {
        Some("Deferred") => PodResize::Deferred,
        Some("Infeasible") => PodResize::Infeasible,
        _ => PodResize::None,
    }
}

/// `true` while the scheduler has to evaluate a resize of the bound `pod`: the
/// kubelet deferred it, and `util.IsPodResizeSchedulerEvaluationCompleted` does
/// not hold for the current generation.
#[must_use]
pub fn resize_awaits_evaluation(pod: &Pod) -> bool {
    is_assigned(pod)
        && pod_resize(pod) == PodResize::Deferred
        && !pod
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_SCHEDULER_EVALUATION_COMPLETED)
            .is_some_and(|c| {
                c.status == "True"
                    && c.reason == REASON_DEFERRED_POD_RESIZE
                    && c.observed_generation == pod.metadata.generation
            })
}

fn requirement(key: &str, operator: &str, values: &[String]) -> RequirementInput {
    RequirementInput {
        key: key.to_owned(),
        operator: operator.to_owned(),
        values: values.to_vec(),
    }
}

pub(crate) fn label_selector(sel: Option<&LabelSelector>) -> Option<LabelSelectorInput> {
    sel.map(|s| LabelSelectorInput {
        match_labels: pairs(s.match_labels.as_ref()),
        match_expressions: s
            .match_expressions
            .iter()
            .map(|r| requirement(&r.key, &r.operator, &r.values))
            .collect(),
    })
}

pub(crate) fn node_term(t: &NodeSelectorTerm) -> NodeSelectorTermInput {
    NodeSelectorTermInput {
        match_expressions: t
            .match_expressions
            .iter()
            .map(|r| requirement(&r.key, &r.operator, &r.values))
            .collect(),
        match_fields: t
            .match_fields
            .iter()
            .map(|r| requirement(&r.key, &r.operator, &r.values))
            .collect(),
    }
}

fn affinity_term(t: &PodAffinityTerm) -> PodAffinityTermInput {
    PodAffinityTermInput {
        label_selector: label_selector(t.label_selector.as_deref()),
        namespaces: t.namespaces.clone(),
        namespace_selector: label_selector(t.namespace_selector.as_deref()),
        topology_key: t.topology_key.clone(),
        match_label_keys: t.match_label_keys.clone(),
        mismatch_label_keys: t.mismatch_label_keys.clone(),
    }
}

fn toleration(t: &Toleration) -> TolerationInput {
    TolerationInput {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
    }
}

fn spread(c: &TopologySpreadConstraint) -> TopologySpreadInput {
    TopologySpreadInput {
        max_skew: c.max_skew,
        topology_key: c.topology_key.clone(),
        when_unsatisfiable: c.when_unsatisfiable.clone(),
        label_selector: label_selector(c.label_selector.as_deref()),
        min_domains: c.min_domains,
        node_affinity_policy: c.node_affinity_policy.clone(),
        node_taints_policy: c.node_taints_policy.clone(),
        match_label_keys: c.match_label_keys.clone(),
    }
}

/// Translates a `core/v1` `Pod` into the kernel's owned [`PodInput`]
/// (resources in exact milli-units; `restartPolicy: Always` init containers
/// are sidecars; only `hostPort > 0` ports count). In-place resize status
/// (`allocatedResources`, `status.resources.requests`, container and
/// pod-level) is carried so the kernel charges `max(spec, allocated, actual)`
/// per resource, and an assigned pod's `status.extraNodeAllocatableResources`
/// so it charges the pod's DRA devices; `status.nominatedNodeName` is carried for nominee
/// accounting. Pod (anti-)affinity `labelSelector`s are passed through
/// **verbatim** — the kube-apiserver already merged `matchLabelKeys` /
/// `mismatchLabelKeys` into them once at Pod creation — and the keys
/// themselves are carried but ignored by the kernel (never re-merged from
/// mutable live labels).
#[must_use]
pub fn pod_to_input(pod: &Pod) -> PodInput {
    let meta = &pod.metadata;
    let spec = &pod.spec;
    let mut input = PodInput::new(&meta.namespace, &meta.name);
    input.uid.clone_from(&meta.uid);
    input.labels = pairs(meta.labels.as_ref());
    input.terminating = meta.deletion_timestamp.is_some();
    input.preempted_by_scheduler = pod.status.conditions.iter().any(|c| {
        c.type_ == "DisruptionTarget" && c.status == "True" && c.reason == "PreemptionByScheduler"
    });
    input.mirror = meta
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key("kubernetes.io/config.mirror"));
    input.node_name.clone_from(&spec.node_name);
    input.priority = spec.priority.unwrap_or(0);
    input.preemption_policy = PreemptionPolicy::parse(spec.preemption_policy.as_deref());
    input.start_time_secs = pod
        .status
        .start_time
        .as_ref()
        .filter(|t| !t.is_zero())
        .map(rk_api_meta::Time::unix_seconds);
    input
        .nominated_node_name
        .clone_from(&pod.status.nominated_node_name);
    let status = &pod.status;
    input.containers = containers(
        spec.containers.iter().flatten(),
        false,
        &status.container_statuses,
    );
    input.init_containers = containers(
        spec.init_containers.iter(),
        true,
        &status.init_container_statuses,
    );
    input.pod_requests = spec
        .resources
        .as_ref()
        .map(|r| quantities(r.requests.as_ref()))
        .unwrap_or_default();
    input.status_pod_allocated = quantities(status.allocated_resources.as_ref());
    input.status_pod_requests = status
        .resources
        .as_deref()
        .map(|r| quantities(r.requests.as_ref()))
        .unwrap_or_default();
    input.resize = pod_resize(pod);
    if is_assigned(pod) {
        input.extra_node_allocatable =
            extra_node_allocatable(&status.extra_node_allocatable_resources);
    }
    input.overhead = quantities(spec.overhead.as_ref());
    input.node_selector = pairs(spec.node_selector.as_ref());
    input.tolerations = spec.tolerations.iter().map(toleration).collect();
    input.topology_spread = spec
        .topology_spread_constraints
        .iter()
        .map(spread)
        .collect();
    if let Some(aff) = spec.affinity.as_deref() {
        if let Some(na) = aff.node_affinity.as_deref() {
            input.required_node_affinity = na
                .required_during_scheduling_ignored_during_execution
                .as_deref()
                .map(|ns| {
                    ns.node_selector_terms
                        .iter()
                        .flatten()
                        .map(node_term)
                        .collect()
                });
            input.preferred_node_affinity = na
                .preferred_during_scheduling_ignored_during_execution
                .iter()
                .map(|p| (p.weight, node_term(&p.preference)))
                .collect();
        }
        if let Some(pa) = aff.pod_affinity.as_deref() {
            input.pod_affinity = PodAffinityInput {
                required: pa
                    .required_during_scheduling_ignored_during_execution
                    .iter()
                    .map(affinity_term)
                    .collect(),
                preferred: pa
                    .preferred_during_scheduling_ignored_during_execution
                    .iter()
                    .map(|w| (w.weight, affinity_term(&w.pod_affinity_term)))
                    .collect(),
            };
        }
        if let Some(pa) = aff.pod_anti_affinity.as_deref() {
            input.pod_anti_affinity = PodAffinityInput {
                required: pa
                    .required_during_scheduling_ignored_during_execution
                    .iter()
                    .map(affinity_term)
                    .collect(),
                preferred: pa
                    .preferred_during_scheduling_ignored_during_execution
                    .iter()
                    .map(|w| (w.weight, affinity_term(&w.pod_affinity_term)))
                    .collect(),
            };
        }
    }
    input
}

fn taint(t: &Taint) -> TaintInput {
    TaintInput {
        key: t.key.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
    }
}

/// Translates a `core/v1` `Node` (labels, taints, `spec.unschedulable`,
/// `status.allocatable` in milli-units, `status.declaredFeatures`).
#[must_use]
pub fn node_to_input(node: &Node) -> NodeInput {
    NodeInput {
        name: node.metadata.name.clone(),
        labels: pairs(node.metadata.labels.as_ref()),
        taints: node.spec.taints.iter().map(taint).collect(),
        unschedulable: node.spec.unschedulable,
        allocatable: quantities(node.status.allocatable.as_ref()),
        features: node_features(node),
        resize_preemption_disabled: resize_preemption_disabled(node),
    }
}

/// The `status.declaredFeatures` the scheduler reads.
#[must_use]
pub fn node_features(node: &Node) -> NodeFeatures {
    NodeFeatures::parse(node.status.declared_features.iter().map(String::as_str))
}

/// `spec.podPreemptionPolicy.disableResizePreemption` lists a reason: pods on
/// the node are never preempted for a deferred resize.
#[must_use]
pub fn resize_preemption_disabled(node: &Node) -> bool {
    node.spec
        .pod_preemption_policy
        .as_deref()
        .is_some_and(|p| !p.disable_resize_preemption.is_empty())
}

/// Namespace labels as owned pairs.
#[must_use]
pub fn namespace_labels(ns: &rk_api_core::Namespace) -> Vec<(String, String)> {
    pairs(ns.metadata.labels.as_ref())
}

/// Translates a `policy/v1` `PodDisruptionBudget` into the kernel's [`PdbInput`].
#[must_use]
pub fn pdb_to_input(pdb: &PodDisruptionBudget) -> PdbInput {
    PdbInput {
        namespace: pdb.metadata.namespace.clone(),
        name: pdb.metadata.name.clone(),
        uid: pdb.metadata.uid.clone(),
        selector: label_selector(pdb.spec.selector.as_deref()),
        disruptions_allowed: pdb.status.disruptions_allowed,
        disrupted_pods: pdb
            .status
            .disrupted_pods
            .as_ref()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default(),
    }
}
