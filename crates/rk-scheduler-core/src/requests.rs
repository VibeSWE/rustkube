//! `resourcehelper.PodRequests` (Kubernetes `v1.38.0`
//! `k8s.io/component-helpers/resource/helpers.go`) over [`PodInput`]: the
//! options the scheduler uses, i.e. status resources (in-place resize,
//! container- and pod-level), pod-level resources, pod overhead and the
//! `status.extraNodeAllocatableResources` of a bound pod.

use crate::info::{DEFAULT_MEMORY_REQUEST, DEFAULT_MILLI_CPU_REQUEST};
use crate::input::{ContainerInput, PodInput, PodResize, ResourceList};
use crate::intern::{Interner, Sym};

/// `(resource, milli-units)`, unsorted, one entry per resource.
pub(crate) type MilliList = Vec<(Sym, i128)>;

pub(crate) fn list_get(list: &[(Sym, i128)], k: Sym) -> Option<i128> {
    list.iter().find(|(n, _)| *n == k).map(|&(_, v)| v)
}

fn list_add(dst: &mut MilliList, src: &[(Sym, i128)]) {
    for &(k, v) in src {
        if let Some(slot) = dst.iter_mut().find(|(n, _)| *n == k) {
            slot.1 = slot.1.saturating_add(v);
        } else {
            dst.push((k, v));
        }
    }
}

fn list_max(dst: &mut MilliList, src: &[(Sym, i128)]) {
    for &(k, v) in src {
        if let Some(slot) = dst.iter_mut().find(|(n, _)| *n == k) {
            if v > slot.1 {
                slot.1 = v;
            }
        } else {
            dst.push((k, v));
        }
    }
}

/// `subtractResourceList`: `list - sub`, never below zero.
fn list_sub(list: &mut MilliList, sub: &[(Sym, i128)]) {
    for (k, v) in list.iter_mut() {
        if let Some(s) = list_get(sub, *k) {
            *v = v.saturating_sub(s).max(0);
        }
    }
}

pub(crate) fn intern_list(interner: &mut Interner, list: &[(String, i128)]) -> MilliList {
    let mut out: MilliList = Vec::with_capacity(list.len());
    for (name, milli) in list {
        let k = interner.intern(name);
        list_add(&mut out, &[(k, *milli)]);
    }
    out
}

/// `resourcehelper.IsSupportedPodLevelResource` (`cpu`, `memory`, hugepages).
fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with("hugepages-")
}

/// Which request list of a container an aggregation reads.
#[derive(Clone, Copy)]
enum Pick {
    /// `containerSpecRequests`.
    Spec,
    /// `containerAllocatedRequests`.
    Allocated,
    /// `containerActuatedRequests`.
    Actuated,
}

/// The first list that is set. Resource lists are `omitempty`, so an empty
/// list is one the kubelet did not report.
fn first_set(lists: [Option<&ResourceList>; 3]) -> Option<&ResourceList> {
    lists.into_iter().flatten().find(|l| !l.is_empty())
}

fn pick(c: &ContainerInput, which: Pick, infeasible: bool) -> Option<&ResourceList> {
    let spec = (!infeasible).then_some(&c.requests);
    match which {
        Pick::Spec => Some(&c.requests),
        Pick::Allocated => first_set([Some(&c.allocated), spec, None]),
        Pick::Actuated => first_set([Some(&c.status_requests), Some(&c.allocated), spec]),
    }
}

/// `aggregateContainerResourcesByFn`: app containers and sidecars add up,
/// each other init container counts at its peak together with the sidecars
/// started before it.
fn aggregate(interner: &mut Interner, pod: &PodInput, which: Pick, non_missing: bool) -> MilliList {
    let infeasible = pod.resize == PodResize::Infeasible;
    let mut container = |c: &ContainerInput| {
        let mut out = pick(c, which, infeasible)
            .map(|l| intern_list(interner, l))
            .unwrap_or_default();
        // `NonMissingContainerRequests` applies to containers in the spec.
        if non_missing && !c.removed {
            if list_get(&out, Sym::CPU).is_none() {
                out.push((Sym::CPU, DEFAULT_MILLI_CPU_REQUEST));
            }
            if list_get(&out, Sym::MEMORY).is_none() {
                out.push((Sym::MEMORY, DEFAULT_MEMORY_REQUEST.saturating_mul(1000)));
            }
        }
        out
    };
    let mut reqs = MilliList::new();
    for c in &pod.containers {
        list_add(&mut reqs, &container(c));
    }
    let mut restartable = MilliList::new();
    let mut init = MilliList::new();
    for c in &pod.init_containers {
        let mut own = container(c);
        if c.sidecar {
            list_add(&mut reqs, &own);
            list_add(&mut restartable, &own);
            list_max(&mut init, &restartable);
        } else {
            list_add(&mut own, &restartable);
            list_max(&mut init, &own);
        }
    }
    list_max(&mut reqs, &init);
    reqs
}

/// `AggregateContainerRequests`: `max(spec, allocated, actuated)` of the
/// pod's container aggregates (without `spec` while the resize is
/// infeasible), never including the overhead.
fn aggregate_container_requests(
    interner: &mut Interner,
    pod: &PodInput,
    overhead: &[(Sym, i128)],
    non_missing: bool,
) -> MilliList {
    let extra = intern_list(interner, &pod.extra_node_allocatable);
    let mut reqs = MilliList::new();
    if pod.status_pod_allocated.is_empty() || pod.status_pod_requests.is_empty() {
        // The kubelet does not count the extra node allocatable resources in
        // the containers' `allocatedResources`.
        list_add(
            &mut reqs,
            &aggregate(interner, pod, Pick::Allocated, non_missing),
        );
        list_add(&mut reqs, &extra);
        list_max(
            &mut reqs,
            &aggregate(interner, pod, Pick::Actuated, non_missing),
        );
    } else {
        // Pod-level status holds the aggregate of all containers, including
        // the extra node allocatable resources and the overhead.
        for list in [&pod.status_pod_allocated, &pod.status_pod_requests] {
            let mut status = intern_list(interner, list);
            list_sub(&mut status, overhead);
            list_max(&mut reqs, &status);
        }
    }
    if pod.resize != PodResize::Infeasible {
        let mut spec = aggregate(interner, pod, Pick::Spec, non_missing);
        list_add(&mut spec, &extra);
        list_max(&mut reqs, &spec);
    }
    reqs
}

/// Port of `resourcehelper.PodRequests` in milli-units: the container
/// aggregate, overridden per supported resource by the pod-level requests
/// (`max` of spec and pod-level status without the overhead), plus the
/// overhead.
pub(crate) fn pod_requests_milli(
    interner: &mut Interner,
    pod: &PodInput,
    non_missing: bool,
) -> MilliList {
    let overhead = intern_list(interner, &pod.overhead);
    let mut reqs = aggregate_container_requests(interner, pod, &overhead, non_missing);
    let pod_level_set = pod
        .pod_requests
        .iter()
        .any(|(n, _)| is_supported_pod_level_resource(n));
    if pod_level_set {
        let mut status = MilliList::new();
        for list in [&pod.status_pod_allocated, &pod.status_pod_requests] {
            let mut l = intern_list(interner, list);
            list_sub(&mut l, &overhead);
            list_max(&mut status, &l);
        }
        status.retain(|&(k, _)| is_supported_pod_level_resource(interner.resolve(k)));
        // An infeasible resize leaves only the status, once there is one.
        let infeasible = pod.resize == PodResize::Infeasible && !status.is_empty();
        let pod_level = intern_list(interner, &pod.pod_requests);
        for (k, milli) in pod_level {
            if !is_supported_pod_level_resource(interner.resolve(k)) {
                continue;
            }
            let effective = match list_get(&status, k) {
                Some(s) if infeasible => s,
                Some(s) => s.max(milli),
                None if infeasible => continue,
                None => milli,
            };
            if let Some(slot) = reqs.iter_mut().find(|(n, _)| *n == k) {
                slot.1 = effective;
            } else {
                reqs.push((k, effective));
            }
        }
        // Resources that only the status reports are max'd in and never
        // overwrite the aggregate, so an old, smaller pod-status memory
        // allocation cannot undercharge container memory when only
        // pod-level CPU is set.
        list_max(&mut reqs, &status);
    }
    list_add(&mut reqs, &overhead);
    reqs
}

/// `podInfoWithAllocatedResources`: `pod` with the desired requests replaced
/// by the ones the kubelet allocated, so [`pod_requests_milli`] gives
/// `max(allocated, actuated)`. The kubelet counts a pod with a deferred resize
/// like that when it admits another pod's resize.
pub(crate) fn with_allocated_requests(pod: &PodInput) -> PodInput {
    let mut out = pod.clone();
    if !out.status_pod_allocated.is_empty() {
        let PodInput {
            pod_requests,
            status_pod_allocated,
            overhead,
            ..
        } = &mut out;
        let amount = |list: &ResourceList, name: &str| {
            list.iter()
                .filter(|(n, _)| n == name)
                .fold(None, |sum: Option<i128>, (_, v)| {
                    Some(sum.unwrap_or(0).saturating_add(*v))
                })
        };
        pod_requests.retain_mut(|(name, milli)| {
            amount(status_pod_allocated, name).is_some_and(|allocated| {
                let overhead = amount(overhead, name).unwrap_or(0);
                *milli = allocated.saturating_sub(overhead).max(0);
                true
            })
        });
    }
    for c in out.containers.iter_mut().chain(&mut out.init_containers) {
        if !c.allocated.is_empty() {
            c.requests.clone_from(&c.allocated);
        }
    }
    out
}
