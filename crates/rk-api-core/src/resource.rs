//! Pod resource arithmetic: a port of `k8s.io/component-helpers/resource`
//! (`helpers.go`, Kubernetes v1.38.0).
//!
//! `PodLevelResources` and `InPlacePodLevelResourcesVerticalScaling` are GA
//! and locked on, so the pod-level `status` lists are always considered when
//! [`PodResourcesOptions::use_status_resources`] is set.

use std::collections::BTreeMap;

use rk_api_meta::Quantity;

use crate::core_v1::{Container, ContainerStatus, Pod, PodSpec, PodStatus};

/// `v1.ResourceList`.
pub type ResourceList = BTreeMap<String, Quantity>;

/// `v1.ResourceHugePagesPrefix`.
pub const HUGE_PAGES_PREFIX: &str = "hugepages-";

/// `PodResourcesOptions`: what [`pod_requests`] and [`pod_limits`] count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodResourcesOptions {
    /// Count what the Pod status reports next to the spec.
    pub use_status_resources: bool,
    /// Leave `spec.overhead` out.
    pub exclude_overhead: bool,
    /// Leave `spec.resources` out.
    pub skip_pod_level_resources: bool,
    /// Count `status.extraNodeAllocatableResources` (DRA).
    pub use_extra_node_allocatable_resources: bool,
}

/// `IsSupportedPodLevelResource`: `cpu`, `memory` and `hugepages-<size>`.
#[must_use]
pub fn is_supported_pod_level_resource(name: &str) -> bool {
    matches!(name, "cpu" | "memory") || name.starts_with(HUGE_PAGES_PREFIX)
}

/// `IsLimitOnlyResource`: resources that only support limits. Requests are
/// neither accepted nor defaulted for them, and no aggregate counts them.
#[must_use]
pub fn is_limit_only_resource(name: &str) -> bool {
    matches!(name, "swap" | "pids")
}

fn has_supported(list: Option<&ResourceList>) -> bool {
    list.into_iter()
        .flatten()
        .any(|(name, _)| is_supported_pod_level_resource(name))
}

/// `IsPodLevelRequestsSet`.
#[must_use]
pub fn is_pod_level_requests_set(spec: &PodSpec) -> bool {
    spec.resources
        .as_deref()
        .is_some_and(|r| has_supported(r.requests.as_ref()))
}

/// `IsPodLevelResourcesSet`.
#[must_use]
pub fn is_pod_level_resources_set(spec: &PodSpec) -> bool {
    spec.resources
        .as_deref()
        .is_some_and(|r| has_supported(r.requests.as_ref()) || has_supported(r.limits.as_ref()))
}

/// `IsPodResizeInfeasible`: the first `PodResizePending` condition says so.
#[must_use]
pub fn is_pod_resize_infeasible(status: &PodStatus) -> bool {
    status
        .conditions
        .iter()
        .find(|c| c.type_ == "PodResizePending")
        .is_some_and(|c| c.reason == "Infeasible")
}

/// `isRestartableInitContainer`: a sidecar.
#[must_use]
pub fn is_restartable_init_container(c: &Container) -> bool {
    c.restart_policy.as_deref() == Some("Always")
}

/// `addResourceList`.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn add_resource_list(into: &mut ResourceList, add: &ResourceList) -> Result<(), String> {
    for (name, q) in add {
        if is_limit_only_resource(name) {
            continue;
        }
        match into.get_mut(name) {
            Some(cur) => {
                let sum = cur.checked_add(q).ok_or_else(|| overflow(name, cur, q))?;
                *cur = sum;
            }
            None => {
                into.insert(name.clone(), q.clone());
            }
        }
    }
    Ok(())
}

#[cold]
fn overflow(name: &str, a: &Quantity, b: &Quantity) -> String {
    format!("resource quantity overflow adding {name} ({a} + {b})")
}

/// `maxResourceList`.
pub fn max_resource_list(into: &mut ResourceList, other: &ResourceList) {
    for (name, q) in other {
        if is_limit_only_resource(name) {
            continue;
        }
        match into.get_mut(name) {
            Some(cur) if *q > *cur => *cur = q.clone(),
            Some(_) => {}
            None => {
                into.insert(name.clone(), q.clone());
            }
        }
    }
}

/// `a - b`, or zero (in the format of `a`) when that is negative.
fn sub_clamped(a: &Quantity, b: &Quantity) -> Quantity {
    let zero = Quantity::new(0, a.format());
    match a.checked_sub(b) {
        Some(d) if d > zero => d,
        _ => zero,
    }
}

/// `subtractResourceList`: `list` without the overhead of the names it has.
fn subtract_resource_list(mut list: ResourceList, sub: Option<&ResourceList>) -> ResourceList {
    for (name, q) in sub.into_iter().flatten() {
        if let Some(cur) = list.get_mut(name) {
            *cur = sub_clamped(cur, q);
        }
    }
    list
}

/// `getResourceList`: what one container counts for. The container is absent
/// when a running container was removed from the spec.
type Getter = for<'a> fn(
    Option<&'a Container>,
    Option<&'a ContainerStatus>,
    bool,
) -> Option<&'a ResourceList>;

fn spec_requests<'a>(
    c: Option<&'a Container>,
    _: Option<&'a ContainerStatus>,
    _: bool,
) -> Option<&'a ResourceList> {
    c?.resources.requests.as_ref()
}

fn allocated_requests<'a>(
    c: Option<&'a Container>,
    s: Option<&'a ContainerStatus>,
    infeasible: bool,
) -> Option<&'a ResourceList> {
    if let Some(allocated) = s.and_then(|s| s.allocated_resources.as_ref()) {
        return Some(allocated);
    }
    if infeasible {
        return None;
    }
    spec_requests(c, s, infeasible)
}

fn actuated_requests<'a>(
    c: Option<&'a Container>,
    s: Option<&'a ContainerStatus>,
    infeasible: bool,
) -> Option<&'a ResourceList> {
    if let Some(actuated) = s
        .and_then(|s| s.resources.as_deref())
        .and_then(|r| r.requests.as_ref())
    {
        return Some(actuated);
    }
    allocated_requests(c, s, infeasible)
}

fn spec_limits<'a>(
    c: Option<&'a Container>,
    _: Option<&'a ContainerStatus>,
    _: bool,
) -> Option<&'a ResourceList> {
    c?.resources.limits.as_ref()
}

fn actuated_limits<'a>(
    c: Option<&'a Container>,
    s: Option<&'a ContainerStatus>,
    infeasible: bool,
) -> Option<&'a ResourceList> {
    if let Some(actuated) = s
        .and_then(|s| s.resources.as_deref())
        .and_then(|r| r.limits.as_ref())
    {
        return Some(actuated);
    }
    if infeasible {
        return None;
    }
    spec_limits(c, s, infeasible)
}

/// `containerStatusPairs`: every container with its status, then the running
/// containers that are no longer in the spec: they hold the resources their
/// status reports until they stop.
fn container_status_pairs<'a>(
    containers: &'a [Container],
    statuses: &'a [ContainerStatus],
) -> impl Iterator<Item = (Option<&'a Container>, Option<&'a ContainerStatus>)> {
    let removed = statuses
        .iter()
        .filter(move |s| s.state.running.is_some() && !containers.iter().any(|c| c.name == s.name));
    containers
        .iter()
        .map(move |c| (Some(c), statuses.iter().find(|s| s.name == c.name)))
        .chain(removed.map(|s| (None, Some(s))))
}

/// `aggregateContainerResourcesByFn`: regular containers and sidecars add up,
/// and each other init container counts at its peak, together with the
/// sidecars started before it. `status` is only given with
/// `UseStatusResources`.
fn aggregate(
    spec: &PodSpec,
    status: Option<&PodStatus>,
    of: Getter,
) -> Result<ResourceList, String> {
    let infeasible = status.is_some_and(is_pod_resize_infeasible);
    let (statuses, init_statuses): (&[ContainerStatus], &[ContainerStatus]) = match status {
        Some(s) => (&s.container_statuses, &s.init_container_statuses),
        None => (&[], &[]),
    };
    let mut total = ResourceList::new();
    let containers = spec.containers.as_deref().unwrap_or_default();
    for (c, s) in container_status_pairs(containers, statuses) {
        if let Some(r) = of(c, s, infeasible) {
            add_resource_list(&mut total, r)?;
        }
    }
    let mut sidecars = ResourceList::new();
    let mut inits = ResourceList::new();
    for (c, s) in container_status_pairs(&spec.init_containers, init_statuses) {
        let own = of(c, s, infeasible);
        if c.is_some_and(is_restartable_init_container) {
            if let Some(own) = own {
                add_resource_list(&mut total, own)?;
                add_resource_list(&mut sidecars, own)?;
            }
            max_resource_list(&mut inits, &sidecars);
        } else {
            let mut peak = ResourceList::new();
            if let Some(own) = own {
                add_resource_list(&mut peak, own)?;
            }
            add_resource_list(&mut peak, &sidecars)?;
            max_resource_list(&mut inits, &peak);
        }
    }
    max_resource_list(&mut total, &inits);
    Ok(total)
}

/// The requests or limits of the pod-level entry of
/// `status.extraNodeAllocatableResources`, which totals the whole Pod.
fn extra_resources(
    status: &PodStatus,
    opts: PodResourcesOptions,
    limits: bool,
) -> Option<&ResourceList> {
    if !opts.use_extra_node_allocatable_resources {
        return None;
    }
    let entry = status
        .extra_node_allocatable_resources
        .iter()
        .find(|e| e.container_name.is_empty())?;
    if limits {
        entry.limits.as_ref()
    } else {
        entry.requests.as_ref()
    }
}

/// `AggregateContainerRequests` over the spec alone.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn aggregate_spec_requests(spec: &PodSpec) -> Result<ResourceList, String> {
    aggregate(spec, None, spec_requests)
}

/// `AggregateContainerLimits` over the spec alone: a `cpu` or `memory` limit
/// that some container leaves unset is omitted, not summed in part.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn aggregate_spec_limits(spec: &PodSpec) -> Result<ResourceList, String> {
    let mut limits = aggregate(spec, None, spec_limits)?;
    omit_partially_set_cpu_mem_limits(spec, &mut limits);
    Ok(limits)
}

/// `AggregateContainerRequests`: never includes `spec.overhead`.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn aggregate_container_requests(
    pod: &Pod,
    opts: PodResourcesOptions,
) -> Result<ResourceList, String> {
    let (spec, status) = (&pod.spec, &pod.status);
    let extra = extra_resources(status, opts, false);
    let with_extra = |mut list: ResourceList| -> Result<ResourceList, String> {
        if let Some(extra) = extra {
            add_resource_list(&mut list, extra)?;
        }
        Ok(list)
    };
    let from_spec = with_extra(aggregate(spec, None, spec_requests)?)?;
    if !opts.use_status_resources {
        return Ok(from_spec);
    }
    // Populated pod-level status lists already hold the totals of all the
    // containers, the DRA allocations and the overhead.
    let pod_status = status.allocated_resources.as_ref().zip(
        status
            .resources
            .as_deref()
            .and_then(|r| r.requests.as_ref()),
    );
    let (allocated, actuated) = if let Some((allocated, actuated)) = pod_status {
        let overhead = spec.overhead.as_ref();
        (
            subtract_resource_list(allocated.clone(), overhead),
            subtract_resource_list(actuated.clone(), overhead),
        )
    } else {
        (
            with_extra(aggregate(spec, Some(status), allocated_requests)?)?,
            aggregate(spec, Some(status), actuated_requests)?,
        )
    };
    let mut out = ResourceList::new();
    if !is_pod_resize_infeasible(status) {
        out = from_spec;
    }
    max_resource_list(&mut out, &actuated);
    max_resource_list(&mut out, &allocated);
    Ok(out)
}

/// `omitPartiallySetCPUMemLimits`: a container without a `cpu` or `memory`
/// limit (or with a zero one) is unlimited, and so is its Pod.
fn omit_partially_set_cpu_mem_limits(spec: &PodSpec, limits: &mut ResourceList) {
    for name in ["cpu", "memory"] {
        let every_container_has_one = spec
            .init_containers
            .iter()
            .chain(spec.containers.iter().flatten())
            .all(|c| {
                c.resources
                    .limits
                    .as_ref()
                    .and_then(|l| l.get(name))
                    .is_some_and(|q| !q.is_zero())
            });
        if !every_container_has_one {
            limits.remove(name);
        }
    }
}

/// `omitPartiallySetEphemeralStorageLimit`: extra node-allocatable resources
/// raise a declared limit but must not create one.
fn omit_undeclared_ephemeral_storage_limit(spec: &PodSpec, limits: &mut ResourceList) {
    const NAME: &str = "ephemeral-storage";
    let declared = spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .any(|c| {
            c.resources
                .limits
                .as_ref()
                .is_some_and(|l| l.contains_key(NAME))
        });
    if !declared {
        limits.remove(NAME);
    }
}

/// `AggregateContainerLimits`: never includes `spec.overhead`.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn aggregate_container_limits(
    pod: &Pod,
    opts: PodResourcesOptions,
) -> Result<ResourceList, String> {
    let (spec, status) = (&pod.spec, &pod.status);
    let extra = extra_resources(status, opts, true);
    let mut limits = aggregate(spec, None, spec_limits)?;
    if let Some(extra) = extra {
        add_resource_list(&mut limits, extra)?;
    }
    if opts.use_status_resources {
        let actuated = match status.resources.as_deref().and_then(|r| r.limits.as_ref()) {
            Some(l) => subtract_resource_list(l.clone(), spec.overhead.as_ref()),
            None => aggregate(spec, Some(status), actuated_limits)?,
        };
        if is_pod_resize_infeasible(status) {
            limits.clear();
        }
        max_resource_list(&mut limits, &actuated);
    }
    omit_partially_set_cpu_mem_limits(spec, &mut limits);
    if extra.is_some_and(|e| !e.is_empty()) {
        omit_undeclared_ephemeral_storage_limit(spec, &mut limits);
    }
    Ok(limits)
}

/// `effectivePodLevelResources` + `applyPodLevelResources`: `out` takes the
/// greatest of `from_spec` and the pod-level `status` lists, which include
/// `spec.overhead`. `status` is `None` when the Pod reports none.
fn apply_pod_level_resources(
    out: &mut ResourceList,
    pod: &Pod,
    from_spec: Option<&ResourceList>,
    status: Option<[Option<&ResourceList>; 2]>,
) {
    let mut effective = match from_spec {
        Some(l) if status.is_none() || !is_pod_resize_infeasible(&pod.status) => l.clone(),
        _ => ResourceList::new(),
    };
    for list in status.into_iter().flatten().flatten() {
        let list = subtract_resource_list(list.clone(), pod.spec.overhead.as_ref());
        max_resource_list(&mut effective, &list);
    }
    out.extend(
        effective
            .into_iter()
            .filter(|(name, _)| is_supported_pod_level_resource(name)),
    );
}

/// `PodRequests`: the requests of the containers, overridden by the pod-level
/// ones, plus the overhead.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn pod_requests(pod: &Pod, opts: PodResourcesOptions) -> Result<ResourceList, String> {
    let mut requests = aggregate_container_requests(pod, opts)?;
    if !opts.skip_pod_level_resources && is_pod_level_requests_set(&pod.spec) {
        let resources = pod.status.resources.as_deref();
        let allocated = pod.status.allocated_resources.as_ref();
        let status = (opts.use_status_resources && (resources.is_some() || allocated.is_some()))
            .then(|| [resources.and_then(|r| r.requests.as_ref()), allocated]);
        let from_spec = pod.spec.resources.as_deref();
        apply_pod_level_resources(
            &mut requests,
            pod,
            from_spec.and_then(|r| r.requests.as_ref()),
            status,
        );
    }
    if !opts.exclude_overhead {
        if let Some(overhead) = pod.spec.overhead.as_ref() {
            add_resource_list(&mut requests, overhead)?;
        }
    }
    Ok(requests)
}

/// `PodLimits`: the limits of the containers, overridden by the pod-level
/// ones, plus the overhead of every non-zero limit.
///
/// # Errors
/// A sum does not fit a [`Quantity`].
pub fn pod_limits(pod: &Pod, opts: PodResourcesOptions) -> Result<ResourceList, String> {
    let mut limits = aggregate_container_limits(pod, opts)?;
    if !opts.skip_pod_level_resources && is_pod_level_resources_set(&pod.spec) {
        let status = pod
            .status
            .resources
            .as_deref()
            .filter(|_| opts.use_status_resources)
            .map(|r| [r.limits.as_ref(), None]);
        let from_spec = pod.spec.resources.as_deref();
        apply_pod_level_resources(
            &mut limits,
            pod,
            from_spec.and_then(|r| r.limits.as_ref()),
            status,
        );
    }
    if !opts.exclude_overhead {
        for (name, q) in pod.spec.overhead.iter().flatten() {
            if let Some(cur) = limits.get_mut(name).filter(|cur| !cur.is_zero()) {
                let sum = cur.checked_add(q).ok_or_else(|| overflow(name, cur, q))?;
                *cur = sum;
            }
        }
    }
    Ok(limits)
}
