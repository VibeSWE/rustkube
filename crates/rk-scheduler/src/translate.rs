//! `core/v1` → [`rk_scheduler_core`] input translation plus the upstream
//! pod-classification predicates the event handlers need
//! (`pkg/scheduler/eventhandlers.go`).

use std::collections::BTreeMap;

use rk_api_core::Node;
use rk_api_core::core_v1::{
    Container, ContainerStatus, NodeSelectorTerm, Pod, PodAffinityTerm, Taint, Toleration,
    TopologySpreadConstraint,
};
use rk_api_meta::{LabelSelector, Quantity};
use rk_api_policy::PodDisruptionBudget;
use rk_scheduler_core::{
    ContainerInput, HostPortInput, LabelSelectorInput, NodeHold, NodeInput, NodeSelectorTermInput,
    PdbInput, PodAffinityInput, PodAffinityTermInput, PodInput, PreemptionPolicy, RequirementInput,
    ResourceList, TaintInput, TolerationInput, TopologySpreadInput,
};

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

/// In-place pod resize inputs of container `name` (`KEP-1287`):
/// `status.containerStatuses[].allocatedResources` and
/// `status.containerStatuses[].resources.requests`.
fn resize_status(statuses: &[ContainerStatus], name: &str) -> (ResourceList, ResourceList) {
    statuses
        .iter()
        .find(|s| s.name == name)
        .map(|s| {
            (
                quantities(s.allocated_resources.as_ref()),
                s.resources
                    .as_deref()
                    .map(|r| quantities(r.requests.as_ref()))
                    .unwrap_or_default(),
            )
        })
        .unwrap_or_default()
}

fn container(c: &Container, sidecar: bool, statuses: &[ContainerStatus]) -> ContainerInput {
    let (allocated, status_requests) = resize_status(statuses, &c.name);
    ContainerInput {
        requests: quantities(c.resources.requests.as_ref()),
        allocated,
        status_requests,
        host_ports: c
            .ports
            .iter()
            .filter(|p| p.host_port > 0)
            .map(|p| HostPortInput {
                host_ip: p.host_ip.clone(),
                protocol: p.protocol.clone(),
                host_port: p.host_port,
            })
            .collect(),
        sidecar,
    }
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
/// per resource; `status.nominatedNodeName` is carried for nominee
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
    input.containers = spec
        .containers
        .iter()
        .flatten()
        .map(|c| container(c, false, &status.container_statuses))
        .collect();
    input.init_containers = spec
        .init_containers
        .iter()
        .map(|c| {
            container(
                c,
                c.restart_policy.as_deref() == Some("Always"),
                &status.init_container_statuses,
            )
        })
        .collect();
    input.pod_requests = spec
        .resources
        .as_ref()
        .map(|r| quantities(r.requests.as_ref()))
        .unwrap_or_default();
    let mut status_pod = quantities(status.allocated_resources.as_ref());
    if let Some(r) = status.resources.as_deref() {
        for (name, v) in quantities(r.requests.as_ref()) {
            match status_pod.iter_mut().find(|(n, _)| *n == name) {
                Some((_, cur)) => *cur = (*cur).max(v),
                None => status_pod.push((name, v)),
            }
        }
    }
    input.status_pod_requests = status_pod;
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
/// `status.allocatable` in milli-units).
#[must_use]
pub fn node_to_input(node: &Node) -> NodeInput {
    NodeInput {
        name: node.metadata.name.clone(),
        labels: pairs(node.metadata.labels.as_ref()),
        taints: node.spec.taints.iter().map(taint).collect(),
        unschedulable: node.spec.unschedulable,
        hold: NodeHold::None,
        allocatable: quantities(node.status.allocatable.as_ref()),
    }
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
