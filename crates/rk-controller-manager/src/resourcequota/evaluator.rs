//! Quota usage evaluators (upstream `pkg/quota/v1/evaluator/core` and
//! `k8s.io/apiserver/pkg/quota/v1/generic`): what one object charges
//! against a `ResourceQuota` and which quota scopes it matches.
//!
//! Everything here is a pure function of the object (and, for pods, the
//! injected time), so the controller and its tests share it.

use std::collections::BTreeMap;

use rk_api_core::{
    Container, ContainerStatus, ExtraNodeAllocatableResource, PersistentVolumeClaim, Pod,
    PodAffinityTerm, ScopedResourceSelectorRequirement, Service, WeightedPodAffinityTerm,
};
use rk_api_meta::wellknown::{Format, Quantity};
use rk_api_resource::{DeviceClass, ResourceClaim};

/// `v1.ResourceList`.
pub type ResourceList = BTreeMap<String, Quantity>;

/// `count/pods`.
pub const COUNT_PODS: &str = "count/pods";
/// `count/services`.
pub const COUNT_SERVICES: &str = "count/services";
/// `count/persistentvolumeclaims`.
pub const COUNT_CLAIMS: &str = "count/persistentvolumeclaims";
/// `<class>.storageclass.storage.k8s.io/<resource>` infix.
pub const STORAGE_CLASS_SUFFIX: &str = ".storageclass.storage.k8s.io/";

const REQUESTS_PREFIX: &str = "requests.";
const HUGEPAGES_PREFIX: &str = "hugepages-";
const REQUESTS_HUGEPAGES_PREFIX: &str = "requests.hugepages-";
const DEVICE_CLASS_PREFIX: &str = "deviceclass.resource.kubernetes.io/";
/// Upstream `corev1.ResourceClaimsPerClass`: `<class>.deviceclass.resource.k8s.io/devices`.
const RESOURCE_CLAIM_DEVICE_SUFFIX: &str = ".deviceclass.resource.k8s.io/devices";
/// Upstream `claimEvaluator`'s `ClaimObjectCountName`.
const COUNT_RESOURCE_CLAIMS: &str = "count/resourceclaims.resource.k8s.io";
/// Upstream `resourceapi.AllocationResultsMaxSize` (worst-case count for `All`).
const ALLOCATION_RESULTS_MAX_SIZE: i64 = 32;
/// Upstream `resourceapi.ExtendedResourceClaimAnnotation`: `"true"` on the
/// claim the scheduler generates for a pod's extended resources.
const EXTENDED_RESOURCE_CLAIM_ANNOTATION: &str = "resource.kubernetes.io/extended-resource-claim";
const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// `podResources`.
const POD_RESOURCES: [&str; 11] = [
    COUNT_PODS,
    "cpu",
    "memory",
    "ephemeral-storage",
    "requests.cpu",
    "requests.memory",
    "requests.ephemeral-storage",
    "limits.cpu",
    "limits.memory",
    "limits.ephemeral-storage",
    "pods",
];

/// `serviceResources`.
const SERVICE_RESOURCES: [&str; 4] = [
    COUNT_SERVICES,
    "services",
    "services.nodeports",
    "services.loadbalancers",
];

/// `pvcResources`.
const CLAIM_RESOURCES: [&str; 2] = ["persistentvolumeclaims", "requests.storage"];

/// `legacyObjectCountAliases`: core resources whose object count also has a
/// bare-name alias.
pub const LEGACY_COUNT_ALIASES: [&str; 4] = [
    "configmaps",
    "resourcequotas",
    "replicationcontrollers",
    "secrets",
];

/// `resource.NewQuantity(n, resource.DecimalSI)`.
#[must_use]
pub fn count(n: i64) -> Quantity {
    Quantity::new(n, Format::DecimalSI)
}

/// `quota.Add`: every key of either list, summed where both have it.
#[must_use]
pub fn add(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut out = a.clone();
    for (name, q) in b {
        let sum = match out.get(name) {
            // A sum past the exact range keeps the left operand.
            Some(have) => have.checked_add(q).unwrap_or_else(|| have.clone()),
            None => q.clone(),
        };
        out.insert(name.clone(), sum);
    }
    out
}

/// `quota.Mask`: the entries of `list` named in `names`.
#[must_use]
pub fn mask(list: &ResourceList, names: &[String]) -> ResourceList {
    list.iter()
        .filter(|(name, _)| names.contains(name))
        .map(|(name, q)| (name.clone(), q.clone()))
        .collect()
}

/// `IsLimitOnlyResource`: resources that never take part in the totals.
fn is_limit_only(name: &str) -> bool {
    name == "swap" || name == "pids"
}

/// `addResourceList`.
fn add_into(dst: &mut ResourceList, src: Option<&ResourceList>) {
    for (name, q) in src.into_iter().flatten() {
        if is_limit_only(name) {
            continue;
        }
        let sum = match dst.get(name) {
            Some(have) => have.checked_add(q).unwrap_or_else(|| have.clone()),
            None => q.clone(),
        };
        dst.insert(name.clone(), sum);
    }
}

/// `maxResourceList`.
fn max_into(dst: &mut ResourceList, src: &ResourceList) {
    for (name, q) in src {
        if is_limit_only(name) {
            continue;
        }
        if dst.get(name).is_none_or(|have| q > have) {
            dst.insert(name.clone(), q.clone());
        }
    }
}

/// `subtractResourceList`: `list` less the matching entries of `other`,
/// never below zero.
fn subtract(list: &ResourceList, other: Option<&ResourceList>) -> ResourceList {
    let zero = count(0);
    let mut out = list.clone();
    for (name, q) in other.into_iter().flatten() {
        if let Some(have) = out.get_mut(name) {
            if let Some(less) = have.checked_sub(q) {
                *have = less.max(zero.clone());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pods
// ---------------------------------------------------------------------------

/// `helper.IsNativeResource`.
fn is_native_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

/// `isExtendedResourceNameForQuota`.
fn is_extended_resource_name_for_quota(name: &str) -> bool {
    let implicit = name
        .strip_prefix(REQUESTS_PREFIX)
        .is_some_and(|n| n.starts_with(DEVICE_CLASS_PREFIX));
    (!is_native_resource(name) || implicit) && name.starts_with(REQUESTS_PREFIX)
}

/// `schedutil.IsDRAExtendedResourceName` (the qualified-name check of
/// `IsExtendedResourceName` is the API server's validation of the pod).
fn is_extended_resource_name(name: &str) -> bool {
    (!is_native_resource(name) && !name.starts_with(REQUESTS_PREFIX))
        || name.starts_with(DEVICE_CLASS_PREFIX)
}

/// `podEvaluator.MatchingResources`.
#[must_use]
pub fn pod_matching_resources(input: &[String]) -> Vec<String> {
    input
        .iter()
        .filter(|name| {
            POD_RESOURCES.contains(&name.as_str())
                || name.starts_with(HUGEPAGES_PREFIX)
                || name.starts_with(REQUESTS_HUGEPAGES_PREFIX)
                || is_extended_resource_name_for_quota(name)
        })
        .cloned()
        .collect()
}

/// `QuotaV1Pod`: whether the pod still counts against compute quota — not
/// terminal, and not stuck terminating past its grace period.
#[must_use]
pub fn quota_v1_pod(pod: &Pod, now_unix: i64) -> bool {
    if pod.status.phase == "Failed" || pod.status.phase == "Succeeded" {
        return false;
    }
    if let (Some(deleted), Some(grace)) = (
        pod.metadata.deletion_timestamp.as_ref(),
        pod.metadata.deletion_grace_period_seconds,
    ) {
        if now_unix > deleted.unix_seconds().saturating_add(grace) {
            return false;
        }
    }
    true
}

/// `IsPodResizeInfeasible`.
fn resize_infeasible(pod: &Pod) -> bool {
    pod.status
        .conditions
        .iter()
        .find(|c| c.type_ == "PodResizePending")
        .is_some_and(|c| c.reason == "Infeasible")
}

/// `containerStatusPairs`: each container with its status, then the statuses
/// of running containers that were removed from the pod. Those hold their
/// resources until they stop.
fn container_pairs<'a>(
    containers: &'a [Container],
    statuses: &'a [ContainerStatus],
) -> impl Iterator<Item = (Option<&'a Container>, Option<&'a ContainerStatus>)> {
    let present = containers
        .iter()
        .map(move |c| (Some(c), statuses.iter().find(|s| s.name == c.name)));
    let removed = statuses
        .iter()
        .filter(move |s| s.state.running.is_some() && !containers.iter().any(|c| c.name == s.name))
        .map(|s| (None, Some(s)));
    present.chain(removed)
}

/// Which per-container list an aggregation reads.
#[derive(Clone, Copy)]
enum Pick {
    SpecRequests,
    AllocatedRequests,
    ActuatedRequests,
    SpecLimits,
    ActuatedLimits,
}

/// `containerSpecRequests` .. `containerActuatedLimits`.
fn pick<'a>(
    c: Option<&'a Container>,
    cs: Option<&'a ContainerStatus>,
    infeasible: bool,
    which: Pick,
) -> Option<&'a ResourceList> {
    let spec_req = c.and_then(|c| c.resources.requests.as_ref());
    let spec_lim = c.and_then(|c| c.resources.limits.as_ref());
    let allocated = cs.and_then(|s| s.allocated_resources.as_ref());
    let actuated = cs.and_then(|s| s.resources.as_deref());
    match which {
        Pick::SpecRequests => spec_req,
        Pick::SpecLimits => spec_lim,
        Pick::AllocatedRequests => allocated.or(if infeasible { None } else { spec_req }),
        Pick::ActuatedRequests => actuated
            .and_then(|r| r.requests.as_ref())
            .or(allocated)
            .or(if infeasible { None } else { spec_req }),
        Pick::ActuatedLimits => {
            actuated
                .and_then(|r| r.limits.as_ref())
                .or(if infeasible { None } else { spec_lim })
        }
    }
}

/// `aggregateContainerResourcesByFn`: the sum over app containers and
/// restartable init containers, raised to the largest init-container
/// footprint. Running containers removed from the spec count too.
fn aggregate(pod: &Pod, which: Pick) -> ResourceList {
    let infeasible = resize_infeasible(pod);
    let mut result = ResourceList::new();
    let containers = pod.spec.containers.as_deref().unwrap_or_default();
    for (c, cs) in container_pairs(containers, &pod.status.container_statuses) {
        add_into(&mut result, pick(c, cs, infeasible, which));
    }
    let mut restartable = ResourceList::new();
    let mut init = ResourceList::new();
    let statuses = &pod.status.init_container_statuses;
    for (c, cs) in container_pairs(&pod.spec.init_containers, statuses) {
        let own = pick(c, cs, infeasible, which);
        if c.is_some_and(|c| c.restart_policy.as_deref() == Some("Always")) {
            add_into(&mut result, own);
            add_into(&mut restartable, own);
            max_into(&mut init, &restartable);
        } else {
            let mut combined = restartable.clone();
            add_into(&mut combined, own);
            max_into(&mut init, &combined);
        }
    }
    max_into(&mut result, &init);
    result
}

/// `IsSupportedPodLevelResource`.
fn is_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with(HUGEPAGES_PREFIX)
}

/// `applyPodLevelResources`.
fn apply_pod_level(result: &mut ResourceList, pod_level: Option<&ResourceList>) {
    for (name, q) in pod_level.into_iter().flatten() {
        if is_pod_level_resource(name) {
            result.insert(name.clone(), q.clone());
        }
    }
}

fn has_pod_level(list: Option<&ResourceList>) -> bool {
    list.is_some_and(|l| l.keys().any(|n| is_pod_level_resource(n)))
}

/// `effectivePodLevelResources`: the largest of the pod-level spec (unless
/// its resize is infeasible) and what the kubelet reports. The reported
/// lists include the pod overhead, which is taken out.
fn effective_pod_level(
    pod: &Pod,
    spec: Option<&ResourceList>,
    reported: [Option<&ResourceList>; 2],
) -> ResourceList {
    let mut result = ResourceList::new();
    if let Some(spec) = spec.filter(|_| !resize_infeasible(pod)) {
        max_into(&mut result, spec);
    }
    for list in reported.into_iter().flatten() {
        max_into(&mut result, &subtract(list, pod.spec.overhead.as_ref()));
    }
    result
}

/// The pod entry of `status.extraNodeAllocatableResources` (DRA
/// allocations): the totals of the whole pod.
fn extra_node_allocatable(pod: &Pod) -> Option<&ExtraNodeAllocatableResource> {
    pod.status
        .extra_node_allocatable_resources
        .iter()
        .find(|e| e.container_name.is_empty())
}

/// `AggregateContainerRequests` with `UseStatusResources`.
fn aggregate_requests(pod: &Pod) -> ResourceList {
    let extra = extra_node_allocatable(pod).and_then(|e| e.requests.as_ref());
    let overhead = pod.spec.overhead.as_ref();
    let status = pod.status.resources.as_deref();
    let mut reqs = ResourceList::new();
    if let (Some(allocated), Some(actuated)) = (
        pod.status.allocated_resources.as_ref(),
        status.and_then(|r| r.requests.as_ref()),
    ) {
        // The pod-level status already holds the totals, with the extra
        // resources and the overhead.
        max_into(&mut reqs, &subtract(actuated, overhead));
        max_into(&mut reqs, &subtract(allocated, overhead));
    } else {
        let mut allocated = aggregate(pod, Pick::AllocatedRequests);
        add_into(&mut allocated, extra);
        max_into(&mut reqs, &aggregate(pod, Pick::ActuatedRequests));
        max_into(&mut reqs, &allocated);
    }
    if !resize_infeasible(pod) {
        let mut spec = aggregate(pod, Pick::SpecRequests);
        add_into(&mut spec, extra);
        max_into(&mut reqs, &spec);
    }
    reqs
}

/// `resourcehelper.PodRequests` with upstream's `podResourcesOptions`
/// (status resources, in-place pod-level resize, extra node allocatable
/// resources): the larger of the desired, allocated and actuated requests,
/// pod-level resources, plus the pod overhead.
#[must_use]
pub fn pod_requests(pod: &Pod) -> ResourceList {
    let mut reqs = aggregate_requests(pod);
    let pod_level = pod.spec.resources.as_deref();
    let spec = pod_level.and_then(|r| r.requests.as_ref());
    if has_pod_level(spec) {
        let status = pod.status.resources.as_deref();
        let reported = [
            status.and_then(|r| r.requests.as_ref()),
            pod.status.allocated_resources.as_ref(),
        ];
        if status.is_some() || pod.status.allocated_resources.is_some() {
            apply_pod_level(&mut reqs, Some(&effective_pod_level(pod, spec, reported)));
        } else {
            apply_pod_level(&mut reqs, spec);
        }
    }
    add_into(&mut reqs, pod.spec.overhead.as_ref());
    reqs
}

/// `AggregateContainerLimits` with `UseStatusResources`. A `cpu` or `memory`
/// limit that some container leaves unset (or zero) is no limit of the pod,
/// and an extra resource raises an `ephemeral-storage` limit but never
/// creates one.
fn aggregate_limits(pod: &Pod) -> ResourceList {
    const STORAGE: &str = "ephemeral-storage";
    let extra = extra_node_allocatable(pod).and_then(|e| e.limits.as_ref());
    let status = pod.status.resources.as_deref();
    let mut limits = ResourceList::new();
    if let Some(actuated) = status.and_then(|r| r.limits.as_ref()) {
        max_into(&mut limits, &subtract(actuated, pod.spec.overhead.as_ref()));
    } else {
        max_into(&mut limits, &aggregate(pod, Pick::ActuatedLimits));
    }
    if !resize_infeasible(pod) {
        let mut spec = aggregate(pod, Pick::SpecLimits);
        add_into(&mut spec, extra);
        max_into(&mut limits, &spec);
    }
    let mut spec_limits = pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
        .map(|c| c.resources.limits.as_ref());
    for name in ["cpu", "memory"] {
        let unset = |list: Option<&ResourceList>| {
            list.and_then(|l| l.get(name)).is_none_or(Quantity::is_zero)
        };
        if spec_limits.clone().any(unset) {
            limits.remove(name);
        }
    }
    if extra.is_some_and(|e| !e.is_empty())
        && !spec_limits.any(|l| l.is_some_and(|l| l.contains_key(STORAGE)))
    {
        limits.remove(STORAGE);
    }
    limits
}

/// `resourcehelper.PodLimits` (same options as [`pod_requests`]).
#[must_use]
pub fn pod_limits(pod: &Pod) -> ResourceList {
    let mut limits = aggregate_limits(pod);
    let pod_level = pod.spec.resources.as_deref();
    let spec = pod_level.and_then(|r| r.limits.as_ref());
    if has_pod_level(pod_level.and_then(|r| r.requests.as_ref())) || has_pod_level(spec) {
        match pod.status.resources.as_deref() {
            Some(status) => {
                let effective = effective_pod_level(pod, spec, [status.limits.as_ref(), None]);
                apply_pod_level(&mut limits, Some(&effective));
            }
            None => apply_pod_level(&mut limits, spec),
        }
    }
    // Overhead only raises a limit that is set.
    for (name, q) in pod.spec.overhead.iter().flatten() {
        if let Some(have) = limits.get(name).filter(|have| !have.is_zero()) {
            let sum = have.checked_add(q).unwrap_or_else(|| have.clone());
            limits.insert(name.clone(), sum);
        }
    }
    limits
}

/// `podComputeUsageHelper`.
fn pod_compute_usage(requests: &ResourceList, limits: &ResourceList) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert("pods".to_owned(), count(1));
    for res in ["cpu", "memory", "ephemeral-storage"] {
        if let Some(q) = requests.get(res) {
            result.insert(res.to_owned(), q.clone());
            result.insert(format!("requests.{res}"), q.clone());
        }
        if let Some(q) = limits.get(res) {
            result.insert(format!("limits.{res}"), q.clone());
        }
    }
    for (name, q) in requests {
        if name.starts_with(HUGEPAGES_PREFIX) {
            result.insert(name.clone(), q.clone());
            result.insert(format!("{REQUESTS_PREFIX}{name}"), q.clone());
        }
        // Extended resources are quota'd as `requests.<name>` only.
        if is_extended_resource_name(name) {
            result.insert(format!("{REQUESTS_PREFIX}{name}"), q.clone());
        }
    }
    result
}

/// `PodUsageFunc`: `count/pods` for every stored pod; the compute
/// resources (and `pods`) only while [`quota_v1_pod`] holds.
#[must_use]
pub fn pod_usage(pod: &Pod, now_unix: i64) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert(COUNT_PODS.to_owned(), count(1));
    if !quota_v1_pod(pod, now_unix) {
        return result;
    }
    add(
        &result,
        &pod_compute_usage(&pod_requests(pod), &pod_limits(pod)),
    )
}

/// `IsTerminating`.
#[must_use]
pub fn is_terminating(pod: &Pod) -> bool {
    pod.spec.active_deadline_seconds.is_some_and(|s| s >= 0)
}

/// `qos.GetPodQOS(pod) == BestEffort`: the persisted class when the
/// status carries one, else no (init) container — or the pod-level
/// resources when set — names a non-zero `cpu` / `memory` request or limit.
#[must_use]
pub fn is_best_effort(pod: &Pod) -> bool {
    if !pod.status.qos_class.is_empty() {
        return pod.status.qos_class == "BestEffort";
    }
    let names_compute = |list: Option<&ResourceList>| {
        list.is_some_and(|l| {
            l.iter()
                .any(|(n, q)| (n == "cpu" || n == "memory") && !q.is_zero())
        })
    };
    let pod_level = pod.spec.resources.as_deref();
    let (pod_requests, pod_limits) = (
        pod_level.and_then(|r| r.requests.as_ref()),
        pod_level.and_then(|r| r.limits.as_ref()),
    );
    if has_pod_level(pod_requests) || has_pod_level(pod_limits) {
        return !names_compute(pod_requests) && !names_compute(pod_limits);
    }
    !pod.spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(&pod.spec.init_containers)
        .any(|c| {
            names_compute(c.resources.requests.as_ref())
                || names_compute(c.resources.limits.as_ref())
        })
}

fn cross_namespace_term(t: &PodAffinityTerm) -> bool {
    !t.namespaces.is_empty() || t.namespace_selector.is_some()
}

fn cross_namespace(required: &[PodAffinityTerm], preferred: &[WeightedPodAffinityTerm]) -> bool {
    required.iter().any(cross_namespace_term)
        || preferred
            .iter()
            .any(|w| cross_namespace_term(&w.pod_affinity_term))
}

/// `usesCrossNamespacePodAffinity`.
#[must_use]
pub fn uses_cross_namespace_pod_affinity(pod: &Pod) -> bool {
    let Some(affinity) = pod.spec.affinity.as_deref() else {
        return false;
    };
    affinity.pod_affinity.as_deref().is_some_and(|a| {
        cross_namespace(
            &a.required_during_scheduling_ignored_during_execution,
            &a.preferred_during_scheduling_ignored_during_execution,
        )
    }) || affinity.pod_anti_affinity.as_deref().is_some_and(|a| {
        cross_namespace(
            &a.required_during_scheduling_ignored_during_execution,
            &a.preferred_during_scheduling_ignored_during_execution,
        )
    })
}

/// Evaluates a `ScopedResourceSelectorRequirement` against a set of referenced
/// attribute values (`PriorityClass` or `VolumeAttributesClass`), matching
/// upstream `ScopedResourceSelectorRequirementsAsSelector` + `Matches`.
fn matches_scope_values(
    values: &[&str],
    selector: &ScopedResourceSelectorRequirement,
) -> Result<bool, String> {
    let invalid = |why: &str| Err(format!("failed to parse and convert selector: {why}"));
    match selector.operator.as_str() {
        "In" | "NotIn" if selector.values.is_empty() => {
            invalid("for 'in', 'notin' operators, values set can't be empty")
        }
        "Exists" | "DoesNotExist" if !selector.values.is_empty() => {
            invalid("values set must be empty for exists and does not exist")
        }
        "In" => Ok(values
            .iter()
            .any(|val| selector.values.iter().any(|want| want == val))),
        "NotIn" => Ok(values.is_empty()
            || values
                .iter()
                .any(|val| !selector.values.iter().any(|want| want == val))),
        "Exists" => Ok(!values.is_empty()),
        "DoesNotExist" => Ok(values.is_empty()),
        other => invalid(&format!("{other:?} is not a valid scope selector operator")),
    }
}

/// `podMatchesSelector`: the requirement evaluated against the label set
/// `{PriorityClass: <pod's priorityClassName>}` (empty without a class).
fn pod_matches_priority_selector(
    pod: &Pod,
    selector: &ScopedResourceSelectorRequirement,
) -> Result<bool, String> {
    let class = pod.spec.priority_class_name.as_str();
    if class.is_empty() {
        matches_scope_values(&[], selector)
    } else {
        matches_scope_values(&[class], selector)
    }
}

/// Upstream `getReferencedVolumeAttributesClassNames`
/// (`pkg/quota/v1/evaluator/core/persistent_volume_claims.go:330`), returned in
/// sorted deduplicated canonical order so sets can be compared directly.
#[must_use]
pub fn referenced_volume_attributes_class_names(pvc: &PersistentVolumeClaim) -> Vec<&str> {
    let mut names = Vec::with_capacity(3);
    if let Some(s) = pvc
        .spec
        .volume_attributes_class_name
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        names.push(s);
    }
    if let Some(s) = pvc
        .status
        .current_volume_attributes_class_name
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        if !names.contains(&s) {
            names.push(s);
        }
    }
    if let Some(s) = pvc
        .status
        .modify_volume_status
        .as_deref()
        .map(|m| m.target_volume_attributes_class_name.as_str())
        .filter(|s| !s.is_empty())
    {
        if !names.contains(&s) {
            names.push(s);
        }
    }
    names.sort_unstable();
    names
}

/// Upstream `pvcMatchesScopeFunc`
/// (`pkg/quota/v1/evaluator/core/persistent_volume_claims.go:293`).
///
/// # Errors
/// Invalid scope selector requirement.
pub fn claim_matches_scope(
    selector: &ScopedResourceSelectorRequirement,
    pvc: &PersistentVolumeClaim,
) -> Result<bool, String> {
    if selector.scope_name != "VolumeAttributesClass" {
        return Ok(false);
    }
    let vac_names = referenced_volume_attributes_class_names(pvc);
    if selector.operator == "Exists" && selector.values.is_empty() {
        return Ok(!vac_names.is_empty());
    }
    matches_scope_values(&vac_names, selector)
}

/// `podMatchesScopeFunc`.
///
/// # Errors
/// See [`pod_matches_priority_selector`].
pub fn pod_matches_scope(
    selector: &ScopedResourceSelectorRequirement,
    pod: &Pod,
) -> Result<bool, String> {
    Ok(match selector.scope_name.as_str() {
        "Terminating" => is_terminating(pod),
        "NotTerminating" => !is_terminating(pod),
        "BestEffort" => is_best_effort(pod),
        "NotBestEffort" => !is_best_effort(pod),
        "PriorityClass" => {
            if selector.operator == "Exists" {
                !pod.spec.priority_class_name.is_empty()
            } else {
                pod_matches_priority_selector(pod, selector)?
            }
        }
        "CrossNamespacePodAffinity" => uses_cross_namespace_pod_affinity(pod),
        _ => false,
    })
}

// ---------------------------------------------------------------------------
// ResourceClaims (DRA quota evaluator: `pkg/quota/v1/evaluator/core/resource_claims.go`)
// ---------------------------------------------------------------------------

/// `extendedresourcecache.ExtendedResourceCache`: which device class backs
/// which extended resource, over the cached [`DeviceClass`]es.
#[derive(Clone, Debug, Default)]
pub struct ExtendedResources {
    /// Class name -> its `spec.extendedResourceName` (classes with one).
    by_class: BTreeMap<String, String>,
}

impl ExtendedResources {
    /// Indexes `classes`.
    pub fn new<'a>(classes: impl IntoIterator<Item = &'a DeviceClass>) -> Self {
        Self {
            by_class: classes
                .into_iter()
                .filter_map(|c| {
                    let name = c.spec.extended_resource_name.as_ref()?;
                    (!name.is_empty()).then(|| (c.metadata.name.clone(), name.clone()))
                })
                .collect(),
        }
    }

    /// `GetExtendedResource`.
    fn of_class(&self, class: &str) -> Option<&str> {
        self.by_class.get(class).map(String::as_str)
    }

    /// `GetDeviceClass(resource) != nil` for an explicit name.
    fn backs(&self, resource: &str) -> bool {
        self.by_class.values().any(|name| name == resource)
    }
}

/// Whether quota `name` limits an extended resource (`requests.<resource>`):
/// what a pod requests of it, and, when a device class backs the resource,
/// what `ResourceClaim`s request of that class.
#[must_use]
pub fn is_extended_resource_quota(name: &str) -> bool {
    is_extended_resource_name_for_quota(name)
}

/// `claimEvaluator.MatchingResources`: the ResourceClaim object count
/// (`count/resourceclaims.resource.k8s.io`), the per-device-class quota
/// names (`<class>.deviceclass.resource.k8s.io/devices`) and, for a class
/// with an extended resource name, both `requests.` names of that resource.
#[must_use]
pub fn resource_claim_matching_resources(
    input: &[String],
    extended: &ExtendedResources,
) -> Vec<String> {
    input
        .iter()
        .filter(|name| {
            name.as_str() == COUNT_RESOURCE_CLAIMS
                || name
                    .strip_suffix(RESOURCE_CLAIM_DEVICE_SUFFIX)
                    .is_some_and(|class| !class.is_empty())
                || name.strip_prefix(REQUESTS_PREFIX).is_some_and(|resource| {
                    match resource.strip_prefix(DEVICE_CLASS_PREFIX) {
                        Some(class) => extended.of_class(class).is_some(),
                        None => {
                            is_extended_resource_name_for_quota(name) && extended.backs(resource)
                        }
                    }
                })
        })
        .cloned()
        .collect()
}

fn requested_device_count(mode: &str, count: i64) -> i64 {
    match mode {
        "ExactCount" => count.max(0),
        "All" => ALLOCATION_RESULTS_MAX_SIZE,
        _ => 0,
    }
}

fn add_count(list: &mut ResourceList, name: String, n: i64) {
    let q = count(n);
    let next = list
        .get(&name)
        .and_then(|cur| cur.checked_add(&q))
        .unwrap_or(q);
    list.insert(name, next);
}

/// `claimEvaluator.Usage`: one claim, plus the worst-case number of
/// devices requested per device class (`firstAvailable` charges the maximum
/// of its subrequests per class; `exactly` charges its allocation count).
#[must_use]
pub fn resource_claim_usage(claim: &ResourceClaim) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert(COUNT_RESOURCE_CLAIMS.to_owned(), count(1));
    for request in claim.spec.devices.requests.iter().flatten() {
        if !request.first_available.is_empty() {
            let mut max_by_class: BTreeMap<String, i64> = BTreeMap::new();
            for sub in &request.first_available {
                let n = requested_device_count(&sub.allocation_mode, sub.count);
                let entry = max_by_class
                    .entry(sub.device_class_name.clone())
                    .or_insert(0);
                if n > *entry {
                    *entry = n;
                }
            }
            for (class, n) in max_by_class {
                add_count(
                    &mut result,
                    format!("{class}{RESOURCE_CLAIM_DEVICE_SUFFIX}"),
                    n,
                );
            }
        } else if let Some(exact) = request.exactly.as_deref() {
            let n = requested_device_count(&exact.allocation_mode, exact.count);
            add_count(
                &mut result,
                format!("{}{RESOURCE_CLAIM_DEVICE_SUFFIX}", exact.device_class_name),
                n,
            );
        }
    }
    result
}

/// The pod `claim` was generated for: the controller owner (`v1` `Pod`) of a
/// claim annotated as an extended resource claim.
fn extended_claim_owner(claim: &ResourceClaim) -> Option<&rk_api_meta::OwnerReference> {
    let annotated = claim
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(EXTENDED_RESOURCE_CLAIM_ANNOTATION))
        .is_some_and(|v| v == "true");
    if !annotated {
        return None;
    }
    claim
        .metadata
        .owner_references
        .iter()
        .find(|o| o.controller == Some(true))
        .filter(|o| o.kind == "Pod" && o.api_version == "v1")
}

/// `getVerifiedPodUsage`: what the pod owning extended resource claim
/// `claim` already charges, so the claim is not charged for it again. `None`
/// when no stored pod vouches for the claim: anyone may write the annotation
/// and an owner reference, and only one claim per pod may be exempted.
fn verified_pod_usage(
    claim: &ResourceClaim,
    pods: &[&Pod],
    claims: &[&ResourceClaim],
    now_unix: i64,
) -> Option<ResourceList> {
    let owner = extended_claim_owner(claim)?;
    let pod = pods
        .iter()
        .find(|p| p.metadata.name == owner.name && p.metadata.uid == owner.uid)?;
    match pod.status.extended_resource_claim_status.as_deref() {
        Some(status) if status.resource_claim_name != claim.metadata.name => return None,
        Some(_) => {}
        // The pod does not name its claim yet: only its oldest one counts.
        None => {
            fn age(c: &ResourceClaim) -> (i64, &str) {
                (
                    c.metadata.creation_timestamp.unix_seconds(),
                    c.metadata.name.as_str(),
                )
            }
            if claims.iter().any(|c| {
                extended_claim_owner(c).is_some_and(|o| o.uid == owner.uid) && age(c) < age(claim)
            }) {
                return None;
            }
        }
    }
    Some(pod_usage(pod, now_unix))
}

/// `claimEvaluator.Usage` with `DRAExtendedResource`: [`resource_claim_usage`]
/// plus, for every requested class, the `requests.` quota names of the class
/// and of its extended resource, less what the owning pod already charges.
#[must_use]
pub fn resource_claim_extended_usage(
    claim: &ResourceClaim,
    extended: &ExtendedResources,
    pods: &[&Pod],
    claims: &[&ResourceClaim],
    now_unix: i64,
) -> ResourceList {
    let mut result = resource_claim_usage(claim);
    let mut requests = ResourceList::new();
    for (name, devices) in &result {
        let Some(class) = name
            .strip_suffix(RESOURCE_CLAIM_DEVICE_SUFFIX)
            .filter(|class| !class.is_empty())
        else {
            continue;
        };
        requests.insert(
            format!("{REQUESTS_PREFIX}{DEVICE_CLASS_PREFIX}{class}"),
            devices.clone(),
        );
        if let Some(resource) = extended.of_class(class) {
            requests.insert(format!("{REQUESTS_PREFIX}{resource}"), devices.clone());
        }
    }
    if requests.is_empty() {
        return result;
    }
    let charged = verified_pod_usage(claim, pods, claims, now_unix).unwrap_or_default();
    for (name, devices) in requests {
        let rest = match charged.get(&name) {
            Some(by_pod) => devices.checked_sub(by_pod).unwrap_or(devices),
            None => devices,
        };
        if rest > count(0) {
            result.insert(name, rest);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

/// `serviceEvaluator.MatchingResources`.
#[must_use]
pub fn service_matching_resources(input: &[String]) -> Vec<String> {
    input
        .iter()
        .filter(|name| SERVICE_RESOURCES.contains(&name.as_str()))
        .cloned()
        .collect()
}

/// `serviceEvaluator.Usage`.
#[must_use]
pub fn service_usage(svc: &Service) -> ResourceList {
    let ports = i64::try_from(svc.spec.ports.len()).unwrap_or(i64::MAX);
    let (node_ports, load_balancers) = match svc.spec.type_.as_str() {
        "NodePort" => (ports, 0),
        // With node-port allocation suppressed only explicit ports count.
        "LoadBalancer" if svc.spec.allocate_load_balancer_node_ports == Some(false) => {
            let explicit = svc.spec.ports.iter().filter(|p| p.node_port != 0).count();
            (i64::try_from(explicit).unwrap_or(i64::MAX), 1)
        }
        "LoadBalancer" => (ports, 1),
        _ => (0, 0),
    };
    ResourceList::from([
        (COUNT_SERVICES.to_owned(), count(1)),
        ("services".to_owned(), count(1)),
        ("services.nodeports".to_owned(), count(node_ports)),
        ("services.loadbalancers".to_owned(), count(load_balancers)),
    ])
}

// ---------------------------------------------------------------------------
// PersistentVolumeClaims
// ---------------------------------------------------------------------------

/// `pvcEvaluator.MatchingResources`.
#[must_use]
pub fn claim_matching_resources(input: &[String]) -> Vec<String> {
    input
        .iter()
        .filter(|name| {
            name.as_str() == COUNT_CLAIMS
                || CLAIM_RESOURCES.contains(&name.as_str())
                || CLAIM_RESOURCES.iter().any(|res| {
                    name.strip_suffix(res)
                        .is_some_and(|rest| rest.ends_with(STORAGE_CLASS_SUFFIX))
                })
        })
        .cloned()
        .collect()
}

/// `storagehelpers.GetPersistentVolumeClaimClass`.
fn claim_class(pvc: &PersistentVolumeClaim) -> &str {
    pvc.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION))
        .or(pvc.spec.storage_class_name.as_ref())
        .map_or("", String::as_str)
}

/// `roundUpFunc`: storage is charged in whole bytes.
fn round_up(q: &Quantity) -> Quantity {
    const NANO: i128 = 1_000_000_000;
    match (q.as_nanos_i128(), q.as_bytes_i64()) {
        (Some(nanos), Some(whole)) if nanos % NANO != 0 => Quantity::new(whole, q.format()),
        _ => q.clone(),
    }
}

/// `pvcEvaluator.getStorageUsage`: the request, or the larger allocated
/// size while an expansion is being recovered.
fn claim_storage(pvc: &PersistentVolumeClaim) -> Option<Quantity> {
    let request = round_up(pvc.spec.resources.requests.as_ref()?.get("storage")?);
    let allocated = pvc
        .status
        .allocated_resources
        .as_ref()
        .and_then(|a| a.get("storage"))
        .filter(|a| **a > request);
    Some(allocated.map_or(request, round_up))
}

/// `pvcEvaluator.Usage`.
#[must_use]
pub fn claim_usage(pvc: &PersistentVolumeClaim) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert("persistentvolumeclaims".to_owned(), count(1));
    result.insert(COUNT_CLAIMS.to_owned(), count(1));
    let class = claim_class(pvc);
    if !class.is_empty() {
        result.insert(
            format!("{class}{STORAGE_CLASS_SUFFIX}persistentvolumeclaims"),
            count(1),
        );
    }
    if let Some(storage) = claim_storage(pvc) {
        if !class.is_empty() {
            result.insert(
                format!("{class}{STORAGE_CLASS_SUFFIX}requests.storage"),
                storage.clone(),
            );
        }
        result.insert("requests.storage".to_owned(), storage);
    }
    result
}

// ---------------------------------------------------------------------------
// Object counts
// ---------------------------------------------------------------------------

/// The `(group, resource)` an object-count quota name refers to:
/// `count/<resource>[.<group>]` or one of [`LEGACY_COUNT_ALIASES`]. `None`
/// for anything else and for the kinds the pod / service / claim evaluators
/// own.
#[must_use]
pub fn counted_resource(name: &str) -> Option<(&str, &str)> {
    if LEGACY_COUNT_ALIASES.contains(&name) {
        return Some(("", name));
    }
    let rest = name.strip_prefix("count/")?;
    let (resource, group) = rest.split_once('.').unwrap_or((rest, ""));
    let special = (group.is_empty()
        && matches!(resource, "pods" | "services" | "persistentvolumeclaims"))
        // ResourceClaims are evaluated (including their object count) by the
        // dedicated DRA evaluator, like upstream's `claimEvaluator`.
        || (group == "resource.k8s.io" && resource == "resourceclaims");
    (!resource.is_empty() && !special).then_some((group, resource))
}

/// `generic.CalculateUsageStats`: every tracked resource starts at zero and
/// each item matching all of the quota's scopes adds its usage.
///
/// A scope that cannot be evaluated ends the walk with what was summed so
/// far, exactly as upstream (`return result, nil`).
pub fn usage_stats<'a, T: 'a>(
    resources: &[String],
    scopes: &[ScopedResourceSelectorRequirement],
    items: impl IntoIterator<Item = &'a T>,
    scope_fn: impl Fn(&ScopedResourceSelectorRequirement, &T) -> Result<bool, String>,
    usage_fn: impl Fn(&T) -> ResourceList,
) -> ResourceList {
    let mut used: ResourceList = resources
        .iter()
        .map(|name| (name.clone(), count(0)))
        .collect();
    for item in items {
        let mut matches = true;
        for scope in scopes {
            match scope_fn(scope, item) {
                Ok(m) => matches &= m,
                Err(_) => return used,
            }
        }
        if matches {
            used = add(&used, &usage_fn(item));
        }
    }
    used
}

/// `getScopeSelectorsFromQuota`: the bare scopes as `Exists` requirements,
/// then the scope selector's expressions.
#[must_use]
pub fn scope_selectors(
    scopes: &[String],
    selector: Option<&rk_api_core::ScopeSelector>,
) -> Vec<ScopedResourceSelectorRequirement> {
    scopes
        .iter()
        .map(|scope| ScopedResourceSelectorRequirement {
            scope_name: scope.clone(),
            operator: "Exists".to_owned(),
            values: Vec::new(),
        })
        .chain(
            selector
                .into_iter()
                .flat_map(|s| s.match_expressions.iter().cloned()),
        )
        .collect()
}
