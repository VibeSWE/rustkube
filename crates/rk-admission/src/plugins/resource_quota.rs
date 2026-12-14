//! `ResourceQuota` built-in admission plugin: usage evaluation, scope
//! matching and the quota check (pure; zero I/O).
//!
//! Mirrors upstream `plugin/pkg/admission/resourcequota` +
//! `pkg/quota/v1/evaluator/core` (Kubernetes v1.37.3):
//!
//! * [`object_usage`] is the evaluator `Usage` of one object: Pods
//!   (`pods`, `count/pods`, `requests.*` / `limits.*` / bare `cpu` /
//!   `memory` / `ephemeral-storage`, hugepages and extended resources, with
//!   upstream `PodRequests` / `PodLimits` sidecar-aware aggregation and
//!   end-of-life Pods only charging `count/pods`), Services (`services`,
//!   `services.loadbalancers`, `services.nodeports`), PersistentVolumeClaims
//!   (`persistentvolumeclaims`, `requests.storage`, per-StorageClass
//!   `<class>.storageclass.storage.k8s.io/…`) and the generic object count
//!   (`count/<resource>[.<group>]`, plus the legacy `configmaps`,
//!   `secrets`, `replicationcontrollers`, `resourcequotas` names).
//! * [`quota_matches`] implements quota `scopes` / `scopeSelector`
//!   (`Terminating`, `NotTerminating`, `BestEffort`, `NotBestEffort`,
//!   `PriorityClass`, `CrossNamespacePodAffinity` for Pods;
//!   `VolumeAttributesClass` for PersistentVolumeClaims).
//! * [`charge`] computes, for every matching quota, the new `status.used`
//!   of a write (create, update or removal; signed deltas, never below
//!   zero) and rejects increases that would exceed `status.hard` with the
//!   upstream `403` (`exceeded quota: <q>, requested: …, used: …, limited:
//!   …`), plus the cpu / memory `must specify …` constraint of Pods.
//!
//! The API server commits the returned usage in the **same** conditional
//! batch as the object write, so concurrent writers can never overshoot a
//! quota (a lost race re-reads the quota and re-evaluates).

use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::{Container, ContainerStatus, PersistentVolumeClaim, Pod, ResourceQuota, Service};
use rk_api_meta::{Format, GroupResource, Quantity, Time};

use crate::error::AdmissionError;
use crate::object::AdmissionObject;

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "ResourceQuota";

/// A `ResourceList` (`name -> quantity`).
pub type ResourceList = BTreeMap<String, Quantity>;

/// Annotation naming a PVC's legacy storage class.
pub const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";
/// Per-StorageClass quota resource infix.
pub const STORAGE_CLASS_SUFFIX: &str = ".storageclass.storage.k8s.io/";

fn one() -> Quantity {
    Quantity::new(1, Format::DecimalSI)
}

fn zero() -> Quantity {
    Quantity::new(0, Format::DecimalSI)
}

fn add_to(list: &mut ResourceList, name: &str, q: &Quantity) -> Result<(), String> {
    match list.get_mut(name) {
        Some(cur) => {
            let sum = cur
                .checked_add(q)
                .ok_or_else(|| format!("resource quantity overflow adding {name} ({cur} + {q})"))?;
            *cur = sum;
        }
        None => {
            list.insert(name.to_owned(), q.clone());
        }
    }
    Ok(())
}

fn add_list(into: &mut ResourceList, from: &ResourceList) -> Result<(), String> {
    for (k, v) in from {
        add_to(into, k, v)?;
    }
    Ok(())
}

/// Element-wise max of `into` and `from` (upstream `maxResourceList`).
fn max_list(into: &mut ResourceList, from: &ResourceList) {
    for (k, v) in from {
        match into.get_mut(k) {
            Some(cur) if *cur >= *v => {}
            Some(cur) => *cur = v.clone(),
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// The generic object-count resource name of `(group, resource)`.
#[must_use]
pub fn object_count_name(group: &str, resource: &str) -> String {
    if group.is_empty() {
        format!("count/{resource}")
    } else {
        format!("count/{resource}.{group}")
    }
}

/// Legacy object-count names (`configmaps`, `secrets`, …) of core resources.
const LEGACY_COUNTED: &[&str] = &[
    "configmaps",
    "secrets",
    "replicationcontrollers",
    "resourcequotas",
];

/// Which objects a quota resource name is computed from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrackedResource {
    /// Pods (compute resources, `pods`, `count/pods`).
    Pods,
    /// Services.
    Services,
    /// PersistentVolumeClaims.
    PersistentVolumeClaims,
    /// A plain object count of `(group, resource)`.
    Count {
        /// API group (`""` = core).
        group: String,
        /// Resource (plural).
        resource: String,
    },
}

/// The objects whose usage a quota resource `name` sums.
#[must_use]
pub fn tracked_resource(name: &str) -> TrackedResource {
    if let Some(rest) = name.strip_prefix("count/") {
        let (resource, group) = rest.split_once('.').unwrap_or((rest, ""));
        return match (group, resource) {
            ("", "pods") => TrackedResource::Pods,
            ("", "services") => TrackedResource::Services,
            ("", "persistentvolumeclaims") => TrackedResource::PersistentVolumeClaims,
            _ => TrackedResource::Count {
                group: group.to_owned(),
                resource: resource.to_owned(),
            },
        };
    }
    if LEGACY_COUNTED.contains(&name) {
        return TrackedResource::Count {
            group: String::new(),
            resource: name.to_owned(),
        };
    }
    if name.starts_with("services") {
        return TrackedResource::Services;
    }
    if name == "persistentvolumeclaims"
        || name == "requests.storage"
        || name.contains(STORAGE_CLASS_SUFFIX)
    {
        return TrackedResource::PersistentVolumeClaims;
    }
    TrackedResource::Pods
}

fn container_requests(c: &Container) -> ResourceList {
    c.resources.requests.clone().unwrap_or_default()
}

fn container_limits(c: &Container) -> ResourceList {
    c.resources.limits.clone().unwrap_or_default()
}

/// Per-container resource getter (upstream `getResourceList`): the
/// container, its status (if any) and whether the Pod's resize is
/// infeasible.
type ResourceGetter = fn(&Container, Option<&ContainerStatus>, bool) -> ResourceList;

/// Upstream `containerSpecRequests`.
fn spec_requests(c: &Container, _: Option<&ContainerStatus>, _: bool) -> ResourceList {
    container_requests(c)
}

/// Upstream `containerAllocatedRequests`.
fn allocated_requests(
    c: &Container,
    cs: Option<&ContainerStatus>,
    infeasible: bool,
) -> ResourceList {
    if let Some(a) = cs.and_then(|s| s.allocated_resources.as_ref()) {
        return a.clone();
    }
    if infeasible {
        return ResourceList::new();
    }
    container_requests(c)
}

/// Upstream `containerActuatedRequests`.
fn actuated_requests(
    c: &Container,
    cs: Option<&ContainerStatus>,
    infeasible: bool,
) -> ResourceList {
    if let Some(r) = cs
        .and_then(|s| s.resources.as_deref())
        .and_then(|r| r.requests.as_ref())
    {
        return r.clone();
    }
    if let Some(a) = cs.and_then(|s| s.allocated_resources.as_ref()) {
        return a.clone();
    }
    if infeasible {
        return ResourceList::new();
    }
    container_requests(c)
}

/// Upstream `containerSpecLimits`.
fn spec_limits(c: &Container, _: Option<&ContainerStatus>, _: bool) -> ResourceList {
    container_limits(c)
}

/// Upstream `containerActuatedLimits`.
fn actuated_limits(c: &Container, cs: Option<&ContainerStatus>, infeasible: bool) -> ResourceList {
    if let Some(l) = cs
        .and_then(|s| s.resources.as_deref())
        .and_then(|r| r.limits.as_ref())
    {
        return l.clone();
    }
    if infeasible {
        return ResourceList::new();
    }
    container_limits(c)
}

/// Upstream `findContainerStatus` (regular, then init container statuses).
fn find_container_status<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerStatus> {
    pod.status
        .container_statuses
        .iter()
        .chain(&pod.status.init_container_statuses)
        .find(|s| s.name == name)
}

/// Upstream `IsPodResizeInfeasible`: the first `PodResizePending`
/// condition has reason `Infeasible`.
fn is_pod_resize_infeasible(pod: &Pod) -> bool {
    pod.status
        .conditions
        .iter()
        .find(|c| c.type_ == "PodResizePending")
        .is_some_and(|c| c.reason == "Infeasible")
}

/// Upstream `aggregateContainerResourcesByFn`: regular containers plus
/// restartable (sidecar) init containers, maxed against each one-shot init
/// container (plus the sidecars before it).
fn aggregate(pod: &Pod, infeasible: bool, of: ResourceGetter) -> Result<ResourceList, String> {
    let get = |c: &Container| of(c, find_container_status(pod, &c.name), infeasible);
    let mut total = ResourceList::new();
    for c in pod.spec.containers.iter().flatten() {
        add_list(&mut total, &get(c))?;
    }
    let mut sidecars = ResourceList::new();
    let mut init = ResourceList::new();
    for c in &pod.spec.init_containers {
        let r = get(c);
        if c.restart_policy.as_deref() == Some("Always") {
            add_list(&mut total, &r)?;
            add_list(&mut sidecars, &r)?;
            max_list(&mut init, &sidecars);
        } else {
            let mut tmp = r;
            add_list(&mut tmp, &sidecars)?;
            max_list(&mut init, &tmp);
        }
    }
    max_list(&mut total, &init);
    Ok(total)
}

/// Upstream `AggregateContainerRequests` with `UseStatusResources`
/// (`InPlacePodVerticalScaling` is GA and locked on in v1.37):
/// `max(spec, actuated, allocated)`, or `max(actuated, allocated)` while
/// the Pod's resize is infeasible.
fn aggregate_requests(pod: &Pod) -> Result<ResourceList, String> {
    let infeasible = is_pod_resize_infeasible(pod);
    let actuated = aggregate(pod, infeasible, actuated_requests)?;
    let allocated = aggregate(pod, infeasible, allocated_requests)?;
    let mut out = if infeasible {
        actuated
    } else {
        let mut spec = aggregate(pod, infeasible, spec_requests)?;
        max_list(&mut spec, &actuated);
        spec
    };
    max_list(&mut out, &allocated);
    Ok(out)
}

/// Upstream `AggregateContainerLimits` with `UseStatusResources`:
/// `max(spec, actuated)`, or `actuated` while the resize is infeasible.
fn aggregate_limits(pod: &Pod) -> Result<ResourceList, String> {
    let infeasible = is_pod_resize_infeasible(pod);
    let actuated = aggregate(pod, infeasible, actuated_limits)?;
    if infeasible {
        return Ok(actuated);
    }
    let mut spec = aggregate(pod, infeasible, spec_limits)?;
    max_list(&mut spec, &actuated);
    Ok(spec)
}

fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with("hugepages-")
}

/// Upstream `component-helpers/resource.IsPodLevelResourcesSet`.
fn is_pod_level_resources_set(pod: &Pod) -> bool {
    let Some(r) = pod.spec.resources.as_deref() else {
        return false;
    };
    r.requests
        .iter()
        .flatten()
        .chain(r.limits.iter().flatten())
        .any(|(k, _)| is_supported_pod_level_resource(k))
}

fn pod_level(pod: &Pod, requests: bool, list: &mut ResourceList) {
    let Some(r) = pod.spec.resources.as_deref() else {
        return;
    };
    let src = if requests { &r.requests } else { &r.limits };
    for (k, v) in src.iter().flatten() {
        if is_supported_pod_level_resource(k) {
            list.insert(k.clone(), v.clone());
        }
    }
}

/// Upstream `PodRequests` (with Pod-level resources, overhead and the
/// effective container resources of `status.containerStatuses[*]`
/// `allocatedResources` / `resources`).
///
/// # Errors
/// Returns an error if summing quantities overflows [`Quantity`] precision.
pub fn pod_requests(pod: &Pod) -> Result<ResourceList, String> {
    let mut r = aggregate_requests(pod)?;
    pod_level(pod, true, &mut r);
    if let Some(o) = pod.spec.overhead.as_ref() {
        add_list(&mut r, o)?;
    }
    Ok(r)
}

/// Upstream `PodLimits` (with Pod-level resources, overhead and the
/// actuated container limits of `status.containerStatuses[*].resources`).
///
/// # Errors
/// Returns an error if summing quantities overflows [`Quantity`] precision.
pub fn pod_limits(pod: &Pod) -> Result<ResourceList, String> {
    let mut r = aggregate_limits(pod)?;
    pod_level(pod, false, &mut r);
    if let Some(o) = pod.spec.overhead.as_ref() {
        for (k, v) in o {
            if let Some(cur) = r.get_mut(k) {
                if !cur.is_zero() {
                    let sum = cur.checked_add(v).ok_or_else(|| {
                        format!("resource quantity overflow adding {k} ({cur} + {v})")
                    })?;
                    *cur = sum;
                }
            }
        }
    }
    Ok(r)
}

/// Upstream `QuotaV1Pod`: terminal Pods, and Pods stuck terminating past
/// `deletionTimestamp + deletionGracePeriodSeconds` (strictly before
/// `now`), no longer consume compute quota (`count/pods` still counts them
/// until they leave storage).
///
/// F-332: `deletionTimestamp.Add(time.Duration(grace) * time.Second)`
/// (`pkg/quota/v1/evaluator/core/pods.go:499-505`) wraps like Go, so a
/// `MaxInt64` grace (`-1s`) is past due at once, as upstream.
#[must_use]
pub fn quota_v1_pod(pod: &Pod, now: Time) -> bool {
    if matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") {
        return false;
    }
    let m = &pod.metadata;
    match (
        m.deletion_timestamp.as_ref(),
        m.deletion_grace_period_seconds,
    ) {
        (Some(ts), Some(grace)) => now <= ts.add_go_duration(Time::go_duration_secs(grace)),
        _ => true,
    }
}

/// Whether `pod` stopped consuming compute quota by **time alone**: it is
/// not terminal, but `now` is strictly past `deletionTimestamp +
/// deletionGracePeriodSeconds` ([`quota_v1_pod`] is `false`).
///
/// No write marks that transition, so the delta charge of such a Pod's next
/// write or removal sees zero compute to release while
/// `ResourceQuota.status.used` may still carry its pre-expiry charge: the
/// apiserver follows any such write with an authoritative recount of the
/// namespace's quotas (upstream's quota controller replenishment).
#[must_use]
pub fn pod_released_by_deadline(pod: &Pod, now: Time) -> bool {
    !matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") && !quota_v1_pod(pod, now)
}

fn is_native(name: &str) -> bool {
    !name.contains('/') || name.starts_with("kubernetes.io/")
}

/// Upstream `podComputeUsageHelper`.
fn pod_compute_usage(requests: &ResourceList, limits: &ResourceList) -> ResourceList {
    let mut out = ResourceList::new();
    out.insert("pods".to_owned(), one());
    for base in ["cpu", "memory", "ephemeral-storage"] {
        if let Some(q) = requests.get(base) {
            out.insert(base.to_owned(), q.clone());
            out.insert(format!("requests.{base}"), q.clone());
        }
        if let Some(q) = limits.get(base) {
            out.insert(format!("limits.{base}"), q.clone());
        }
    }
    for (k, q) in requests {
        if k.starts_with("hugepages-") {
            out.insert(k.clone(), q.clone());
            out.insert(format!("requests.{k}"), q.clone());
        } else if !is_native(k) {
            // Extended resources are only quota'd as `requests.<name>`.
            out.insert(format!("requests.{k}"), q.clone());
        }
    }
    out
}

/// Upstream `PodUsageFunc` at `now`.
///
/// # Errors
/// Returns an error if summing Pod quantities overflows [`Quantity`] precision.
pub fn pod_usage(pod: &Pod, now: Time) -> Result<ResourceList, String> {
    let mut out = ResourceList::new();
    out.insert("count/pods".to_owned(), one());
    if quota_v1_pod(pod, now) {
        let reqs = pod_requests(pod)?;
        let lims = pod_limits(pod)?;
        add_list(&mut out, &pod_compute_usage(&reqs, &lims))?;
    }
    Ok(out)
}

fn n_quantity(n: usize) -> Quantity {
    Quantity::new(i64::try_from(n).unwrap_or(i64::MAX), Format::DecimalSI)
}

/// Upstream `serviceEvaluator.Usage`.
#[must_use]
pub fn service_usage(svc: &Service) -> ResourceList {
    let mut out = ResourceList::new();
    out.insert("count/services".to_owned(), one());
    out.insert("services".to_owned(), one());
    out.insert("services.loadbalancers".to_owned(), zero());
    out.insert("services.nodeports".to_owned(), zero());
    let ports = n_quantity(svc.spec.ports.len());
    match svc.spec.type_.as_str() {
        "NodePort" => {
            out.insert("services.nodeports".to_owned(), ports);
        }
        "LoadBalancer" => {
            out.insert("services.loadbalancers".to_owned(), one());
            if svc.spec.allocate_load_balancer_node_ports == Some(false) {
                let explicit = svc.spec.ports.iter().filter(|p| p.node_port != 0).count();
                out.insert("services.nodeports".to_owned(), n_quantity(explicit));
            } else {
                out.insert("services.nodeports".to_owned(), ports);
            }
        }
        _ => {}
    }
    out
}

/// The storage class of a claim (beta annotation first).
#[must_use]
pub fn pvc_class(pvc: &PersistentVolumeClaim) -> String {
    pvc.metadata
        .annotation(BETA_STORAGE_CLASS_ANNOTATION)
        .map(str::to_owned)
        .or_else(|| pvc.spec.storage_class_name.clone())
        .unwrap_or_default()
}

/// Upstream `pvcEvaluator.Usage`.
#[must_use]
pub fn pvc_usage(pvc: &PersistentVolumeClaim) -> ResourceList {
    let mut out = ResourceList::new();
    out.insert("persistentvolumeclaims".to_owned(), one());
    out.insert("count/persistentvolumeclaims".to_owned(), one());
    let class = pvc_class(pvc);
    if !class.is_empty() {
        out.insert(
            format!("{class}{STORAGE_CLASS_SUFFIX}persistentvolumeclaims"),
            one(),
        );
    }
    let req = pvc
        .spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get("storage"));
    let alloc = pvc
        .status
        .allocated_resources
        .as_ref()
        .and_then(|r| r.get("storage"));
    let storage = match (req, alloc) {
        (Some(r), Some(a)) => Some(if a > r { a } else { r }),
        (r, a) => r.or(a),
    };
    if let Some(s) = storage {
        out.insert("requests.storage".to_owned(), s.clone());
        if !class.is_empty() {
            out.insert(
                format!("{class}{STORAGE_CLASS_SUFFIX}requests.storage"),
                s.clone(),
            );
        }
    }
    out
}

fn check_non_negative_usage(list: &ResourceList) -> Result<(), String> {
    let z = zero();
    for (k, v) in list {
        if *v < z {
            return Err(format!("negative resource quantity for {k}: {v}"));
        }
    }
    Ok(())
}

/// Evaluator `Usage` of `obj`, an object of `(group, resource)`, at `now`.
///
/// # Errors
/// Returns an error if computing usage overflows [`Quantity`] precision or
/// encounters a negative resource quantity.
pub fn object_usage(
    group: &str,
    resource: &str,
    obj: &AdmissionObject,
    now: Time,
) -> Result<ResourceList, String> {
    let out = if group.is_empty() {
        match resource {
            "pods" => {
                if let Some(p) = obj.as_pod() {
                    pod_usage(p, now)?
                } else {
                    count_usage(group, resource)
                }
            }
            "services" => {
                if let Some(s) = obj.as_service() {
                    service_usage(s)
                } else {
                    count_usage(group, resource)
                }
            }
            "persistentvolumeclaims" => {
                if let Some(p) = obj.as_pvc() {
                    pvc_usage(p)
                } else {
                    count_usage(group, resource)
                }
            }
            _ => count_usage(group, resource),
        }
    } else {
        count_usage(group, resource)
    };
    check_non_negative_usage(&out)?;
    Ok(out)
}

/// Whether `(group, resource)` is one of the two API surfaces of the one
/// logical Event store (core `v1/events` and `events.k8s.io/v1/events`
/// share `/registry/events/`).
#[must_use]
pub fn is_event_resource(group: &str, resource: &str) -> bool {
    resource == "events" && (group.is_empty() || group == "events.k8s.io")
}

/// Usage of one object that is only counted.
///
/// An Event is one logical object whichever API surface wrote or removed
/// it, so it charges both `count/events` and `count/events.events.k8s.io`
/// (the recount of either name lists the same shared storage), keeping live
/// charges, releases and recounts in agreement.
#[must_use]
pub fn count_usage(group: &str, resource: &str) -> ResourceList {
    let mut out = ResourceList::new();
    if is_event_resource(group, resource) {
        out.insert(object_count_name("", "events"), one());
        out.insert(object_count_name("events.k8s.io", "events"), one());
        return out;
    }
    out.insert(object_count_name(group, resource), one());
    if group.is_empty() && LEGACY_COUNTED.contains(&resource) {
        out.insert(resource.to_owned(), one());
    }
    out
}

fn req_has_nonzero_compute(r: &rk_api_core::ResourceRequirements) -> bool {
    ["cpu", "memory"].iter().any(|k| {
        r.requests
            .as_ref()
            .and_then(|m| m.get(*k))
            .is_some_and(|q| !q.is_zero())
            || r.limits
                .as_ref()
                .and_then(|m| m.get(*k))
                .is_some_and(|q| !q.is_zero())
    })
}

fn pod_is_best_effort(pod: &Pod) -> bool {
    if is_pod_level_resources_set(pod) {
        return pod
            .spec
            .resources
            .as_deref()
            .is_none_or(|r| !req_has_nonzero_compute(r));
    }
    !pod.spec
        .containers
        .iter()
        .flatten()
        .chain(&pod.spec.init_containers)
        .any(|c| req_has_nonzero_compute(&c.resources))
}

fn pod_is_terminating(pod: &Pod) -> bool {
    pod.spec.active_deadline_seconds.is_some_and(|s| s >= 0)
}

/// Whether `a` and `b` match the exact same set of quota scopes.
#[must_use]
pub fn same_quota_scopes(a: &AdmissionObject, b: &AdmissionObject) -> bool {
    if let (Some(pa), Some(pb)) = (a.as_pod(), b.as_pod()) {
        return pod_is_terminating(pa) == pod_is_terminating(pb)
            && pod_is_best_effort(pa) == pod_is_best_effort(pb)
            && pod_has_cross_namespace_affinity(pa) == pod_has_cross_namespace_affinity(pb)
            && pa.spec.priority_class_name == pb.spec.priority_class_name;
    }
    if let (Some(va), Some(vb)) = (a.as_pvc(), b.as_pvc()) {
        return pvc_volume_attributes_class_names(va) == pvc_volume_attributes_class_names(vb);
    }
    a.as_pod().is_none() && b.as_pod().is_none() && a.as_pvc().is_none() && b.as_pvc().is_none()
}

/// Upstream `getReferencedVolumeAttributesClassNames`: the non-empty
/// `spec.volumeAttributesClassName`,
/// `status.currentVolumeAttributesClassName` and
/// `status.modifyVolumeStatus.targetVolumeAttributesClassName`.
#[must_use]
pub fn pvc_volume_attributes_class_names(pvc: &PersistentVolumeClaim) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    let spec = pvc.spec.volume_attributes_class_name.as_deref();
    let current = pvc.status.current_volume_attributes_class_name.as_deref();
    let target = pvc
        .status
        .modify_volume_status
        .as_deref()
        .map(|m| m.target_volume_attributes_class_name.as_str());
    for name in [spec, current, target].into_iter().flatten() {
        if !name.is_empty() {
            out.insert(name);
        }
    }
    out
}

/// Upstream `pvcMatchesScopeFunc`: only the `VolumeAttributesClass` scope
/// applies to claims; `In` / `NotIn` / `Exists` / `DoesNotExist` follow
/// label-selector semantics over `{VolumeAttributesClass: <name>}` for each
/// referenced class (an empty label set when none is referenced).
fn pvc_matches_scope(
    pvc: &PersistentVolumeClaim,
    scope: &str,
    op: &str,
    values: &[String],
) -> bool {
    if scope != "VolumeAttributesClass" {
        return false;
    }
    let names = pvc_volume_attributes_class_names(pvc);
    let listed = |n: &&str| values.iter().any(|v| v == n);
    match op {
        "Exists" => !names.is_empty(),
        "DoesNotExist" => names.is_empty(),
        "In" => names.iter().any(listed),
        "NotIn" => names.is_empty() || names.iter().any(|n| !listed(n)),
        _ => false,
    }
}

fn pod_has_cross_namespace_affinity(pod: &Pod) -> bool {
    let Some(a) = pod.spec.affinity.as_deref() else {
        return false;
    };
    let cross = |t: &rk_api_core::PodAffinityTerm| {
        !t.namespaces.is_empty() || t.namespace_selector.is_some()
    };
    let pa = a.pod_affinity.as_deref();
    let paa = a.pod_anti_affinity.as_deref();
    pa.is_some_and(|x| {
        x.required_during_scheduling_ignored_during_execution
            .iter()
            .any(cross)
            || x.preferred_during_scheduling_ignored_during_execution
                .iter()
                .any(|w| cross(&w.pod_affinity_term))
    }) || paa.is_some_and(|x| {
        x.required_during_scheduling_ignored_during_execution
            .iter()
            .any(cross)
            || x.preferred_during_scheduling_ignored_during_execution
                .iter()
                .any(|w| cross(&w.pod_affinity_term))
    })
}

fn pod_matches_scope(pod: &Pod, scope: &str, op: &str, values: &[String]) -> bool {
    match scope {
        "Terminating" => pod_is_terminating(pod),
        "NotTerminating" => !pod_is_terminating(pod),
        "BestEffort" => pod_is_best_effort(pod),
        "NotBestEffort" => !pod_is_best_effort(pod),
        "CrossNamespacePodAffinity" => pod_has_cross_namespace_affinity(pod),
        "PriorityClass" => {
            let pc = pod.spec.priority_class_name.as_str();
            match op {
                "In" => values.iter().any(|v| v == pc),
                "NotIn" => !values.iter().any(|v| v == pc),
                "Exists" => !pc.is_empty(),
                "DoesNotExist" => pc.is_empty(),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Whether `quota` (its `scopes` and `scopeSelector`) covers `obj`.
#[must_use]
pub fn quota_matches(quota: &ResourceQuota, obj: &AdmissionObject) -> bool {
    let scopes = &quota.spec.scopes;
    let selector = quota
        .spec
        .scope_selector
        .as_deref()
        .map(|s| s.match_expressions.as_slice())
        .unwrap_or_default();
    if scopes.is_empty() && selector.is_empty() {
        return true;
    }
    if let Some(pvc) = obj.as_pvc() {
        // Upstream `getScopeSelectorsFromQuota`: `spec.scopes` are `Exists`.
        return scopes
            .iter()
            .all(|s| pvc_matches_scope(pvc, s, "Exists", &[]))
            && selector
                .iter()
                .all(|r| pvc_matches_scope(pvc, &r.scope_name, &r.operator, &r.values));
    }
    let Some(pod) = obj.as_pod() else {
        return false;
    };
    scopes
        .iter()
        .all(|s| pod_matches_scope(pod, s, "Exists", &[]))
        && selector.iter().all(|r| {
            let op = if r.scope_name == "PriorityClass" {
                r.operator.as_str()
            } else if r.operator == "DoesNotExist" {
                // `<Scope> DoesNotExist` is the negated scope.
                return !pod_matches_scope(pod, &r.scope_name, "Exists", &r.values);
            } else {
                "Exists"
            };
            pod_matches_scope(pod, &r.scope_name, op, &r.values)
        })
}

/// cpu / memory resources whose quota requires every container to state
/// them (upstream `validationSet`).
const VALIDATION_SET: &[&str] = &[
    "cpu",
    "memory",
    "requests.cpu",
    "requests.memory",
    "limits.cpu",
    "limits.memory",
];

/// Upstream `podEvaluator.Constraints`.
fn pod_constraints(pod: &Pod, hard: &ResourceList) -> Result<(), String> {
    // Upstream `pkg/quota/v1/evaluator/core/pods.go`: when Pod-level resources
    // are set, per-container requests/limits are not mandatory.
    if is_pod_level_resources_set(pod) {
        return Ok(());
    }
    let required: BTreeSet<&str> = VALIDATION_SET
        .iter()
        .copied()
        .filter(|r| hard.contains_key(*r))
        .collect();
    if required.is_empty() {
        return Ok(());
    }
    let mut missing: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for c in pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(&pod.spec.init_containers)
    {
        let usage = pod_compute_usage(&container_requests(c), &container_limits(c));
        for r in &required {
            if !usage.contains_key(*r) {
                missing.entry(*r).or_default().insert(c.name.clone());
            }
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let parts: Vec<String> = missing
        .iter()
        .map(|(r, names)| {
            format!(
                "{r} for: {}",
                names.iter().cloned().collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    Err(format!("must specify {}", parts.join("; ")))
}

/// `k=v,k=v` (upstream `prettyPrint`, sorted keys).
#[must_use]
pub fn pretty_print(list: &ResourceList) -> String {
    list.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn mask(list: &ResourceList, keys: &BTreeSet<&str>) -> ResourceList {
    list.iter()
        .filter(|(k, _)| keys.contains(k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// One write handed to [`charge`].
#[derive(Clone, Copy, Debug)]
pub struct QuotaWrite<'a> {
    /// API group of the written resource.
    pub group: &'a str,
    /// Resource (plural).
    pub resource: &'a str,
    /// Object name (for the `403`).
    pub name: &'a str,
    /// The object after the write (`None` = removed from storage).
    pub new: Option<&'a AdmissionObject>,
    /// The object before the write (`None` = created).
    pub old: Option<&'a AdmissionObject>,
    /// Whether increases are checked against `hard` (`false` for writes
    /// that can only release usage, e.g. a Pod reaching a terminal phase).
    pub enforce: bool,
    /// The evaluation clock (upstream `QuotaV1Pod` releases Pods stuck
    /// terminating past their deletion grace deadline).
    pub now: Time,
}

/// Evaluates `w` against `quotas` (`status.hard` is the enforced set):
/// `(index, new status.used)` for every quota whose usage changes.
///
/// # Errors
/// `403 Forbidden` when an increase exceeds a quota or a Pod misses a
/// required cpu / memory request or limit, or `400 BadRequest` when resource
/// quantities are negative or overflow [`Quantity`] precision.
pub fn charge(
    quotas: &[ResourceQuota],
    w: &QuotaWrite<'_>,
) -> Result<Vec<(usize, ResourceList)>, AdmissionError> {
    let new_usage = w
        .new
        .map(|o| object_usage(w.group, w.resource, o, w.now))
        .transpose()
        .map_err(|e| AdmissionError::bad_request(PLUGIN_NAME, &e))?;
    let old_usage = w
        .old
        .map(|o| object_usage(w.group, w.resource, o, w.now))
        .transpose()
        .map_err(|e| AdmissionError::bad_request(PLUGIN_NAME, &e))?;
    let mut out = Vec::new();
    for (i, q) in quotas.iter().enumerate() {
        if let Some(new_used) = charge_one(q, w, new_usage.as_ref(), old_usage.as_ref())? {
            out.push((i, new_used));
        }
    }
    Ok(out)
}

fn charge_one(
    q: &ResourceQuota,
    w: &QuotaWrite<'_>,
    new_usage: Option<&ResourceList>,
    old_usage: Option<&ResourceList>,
) -> Result<Option<ResourceList>, AdmissionError> {
    let Some(hard) = q.status.hard.as_ref().filter(|h| !h.is_empty()) else {
        return Ok(None);
    };
    let gr = GroupResource::new(w.group, w.resource);
    let forbidden = |msg: &str| AdmissionError::forbidden(PLUGIN_NAME, gr, w.name, msg);
    let keys: BTreeSet<&str> = hard.keys().map(String::as_str).collect();
    let new_matches = w.new.is_some_and(|o| quota_matches(q, o));
    let old_matches = w.old.is_some_and(|o| quota_matches(q, o));
    let new_masked = match (new_usage, new_matches) {
        (Some(u), true) => mask(u, &keys),
        _ => ResourceList::new(),
    };
    let old_masked = match (old_usage, old_matches) {
        (Some(u), true) => mask(u, &keys),
        _ => ResourceList::new(),
    };
    if w.enforce && new_matches && (w.old.is_none() || !old_matches) {
        if let Some(pod) = w.new.and_then(AdmissionObject::as_pod) {
            pod_constraints(pod, hard)
                .map_err(|e| forbidden(&format!("failed quota: {}: {e}", q.metadata.name)))?;
        }
    }
    let used = q.status.used.clone().unwrap_or_default();
    let mut new_used = used.clone();
    let mut requested = ResourceList::new();
    let mut changed = false;
    for k in &keys {
        let n = new_masked.get(*k).cloned().unwrap_or_else(zero);
        let o = old_masked.get(*k).cloned().unwrap_or_else(zero);
        if n == o {
            continue;
        }
        let delta = n.checked_sub(&o).ok_or_else(|| {
            AdmissionError::bad_request(
                PLUGIN_NAME,
                &format!("resource quantity overflow computing delta for {k} ({n} - {o})"),
            )
        })?;
        let cur = used.get(*k).cloned().unwrap_or_else(zero);
        let mut next = cur.checked_add(&delta).ok_or_else(|| {
            AdmissionError::bad_request(
                PLUGIN_NAME,
                &format!(
                    "resource quantity overflow updating quota {} for {k} ({cur} + {delta})",
                    q.metadata.name
                ),
            )
        })?;
        if next < zero() {
            next = zero();
        }
        if delta > zero() {
            requested.insert((*k).to_owned(), delta);
        }
        new_used.insert((*k).to_owned(), next);
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    if w.enforce {
        let exceeded: BTreeSet<&str> = requested
            .keys()
            .filter(|k| {
                let h = hard.get(k.as_str());
                let n = new_used.get(k.as_str());
                matches!((h, n), (Some(h), Some(n)) if n > h)
            })
            .map(String::as_str)
            .collect();
        if !exceeded.is_empty() {
            return Err(forbidden(&format!(
                "exceeded quota: {}, requested: {}, used: {}, limited: {}",
                q.metadata.name,
                pretty_print(&mask(&requested, &exceeded)),
                pretty_print(&mask(&used, &exceeded)),
                pretty_print(&mask(hard, &exceeded)),
            )));
        }
    }
    Ok(Some(new_used))
}

/// Adds the usage of `obj` (an object of `(group, resource)`) at `now` to
/// `used` when `quota` covers it, masked to the quota's `hard` keys (a full
/// recount of `status.used`).
///
/// # Errors
/// Returns an error if computing or summing quantities overflows [`Quantity`]
/// precision or encounters a negative resource quantity.
pub fn accumulate(
    quota: &ResourceQuota,
    group: &str,
    resource: &str,
    obj: &AdmissionObject,
    used: &mut ResourceList,
    now: Time,
) -> Result<(), String> {
    let Some(hard) = quota.spec.hard.as_ref() else {
        return Ok(());
    };
    if !quota_matches(quota, obj) {
        return Ok(());
    }
    for (k, v) in object_usage(group, resource, obj, now)? {
        if hard.contains_key(&k) {
            add_to(used, &k, &v)?;
        }
    }
    Ok(())
}

/// A zero `status.used` for every `spec.hard` key.
#[must_use]
pub fn zero_used(quota: &ResourceQuota) -> ResourceList {
    quota
        .spec
        .hard
        .iter()
        .flatten()
        .map(|(k, _)| (k.clone(), zero()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_resource_names() {
        assert_eq!(tracked_resource("pods"), TrackedResource::Pods);
        assert_eq!(tracked_resource("requests.cpu"), TrackedResource::Pods);
        assert_eq!(tracked_resource("count/pods"), TrackedResource::Pods);
        assert_eq!(
            tracked_resource("services.nodeports"),
            TrackedResource::Services
        );
        assert_eq!(
            tracked_resource("gold.storageclass.storage.k8s.io/requests.storage"),
            TrackedResource::PersistentVolumeClaims
        );
        assert_eq!(
            tracked_resource("count/deployments.apps"),
            TrackedResource::Count {
                group: "apps".to_owned(),
                resource: "deployments".to_owned()
            }
        );
        assert_eq!(
            tracked_resource("configmaps"),
            TrackedResource::Count {
                group: String::new(),
                resource: "configmaps".to_owned()
            }
        );
    }

    #[test]
    fn count_names() {
        assert_eq!(object_count_name("", "secrets"), "count/secrets");
        assert_eq!(
            object_count_name("apps", "deployments"),
            "count/deployments.apps"
        );
        let u = count_usage("", "configmaps");
        assert_eq!(u.len(), 2);
        assert_eq!(pretty_print(&u), "configmaps=1,count/configmaps=1");
        // Astra R2 P1-9: one logical Event charges both surfaces' names.
        for group in ["", "events.k8s.io"] {
            assert_eq!(
                pretty_print(&count_usage(group, "events")),
                "count/events=1,count/events.events.k8s.io=1"
            );
        }
    }
}
