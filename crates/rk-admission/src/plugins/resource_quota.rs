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
//!   `PriorityClass`, `CrossNamespacePodAffinity`).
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

use rk_api_core::{Container, PersistentVolumeClaim, Pod, ResourceQuota, Service};
use rk_api_meta::{Format, GroupResource, Quantity};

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

/// Upstream `AggregateContainerRequests` / `AggregateContainerLimits`:
/// regular containers plus restartable (sidecar) init containers, maxed
/// against each one-shot init container (plus the sidecars before it).
fn aggregate(pod: &Pod, of: fn(&Container) -> ResourceList) -> Result<ResourceList, String> {
    let mut total = ResourceList::new();
    for c in pod.spec.containers.iter().flatten() {
        add_list(&mut total, &of(c))?;
    }
    let mut sidecars = ResourceList::new();
    let mut init = ResourceList::new();
    for c in &pod.spec.init_containers {
        let r = of(c);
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

/// Upstream `PodRequests` (with Pod-level resources and overhead).
///
/// # Errors
/// Returns an error if summing quantities overflows [`Quantity`] precision.
pub fn pod_requests(pod: &Pod) -> Result<ResourceList, String> {
    let mut r = aggregate(pod, container_requests)?;
    pod_level(pod, true, &mut r);
    if let Some(o) = pod.spec.overhead.as_ref() {
        add_list(&mut r, o)?;
    }
    Ok(r)
}

/// Upstream `PodLimits` (with Pod-level resources and overhead).
///
/// # Errors
/// Returns an error if summing quantities overflows [`Quantity`] precision.
pub fn pod_limits(pod: &Pod) -> Result<ResourceList, String> {
    let mut r = aggregate(pod, container_limits)?;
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

/// Upstream `QuotaV1Pod`: terminal Pods no longer consume compute quota.
#[must_use]
pub fn quota_v1_pod(pod: &Pod) -> bool {
    !matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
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

/// Upstream `PodUsageFunc`.
///
/// # Errors
/// Returns an error if summing Pod quantities overflows [`Quantity`] precision.
pub fn pod_usage(pod: &Pod) -> Result<ResourceList, String> {
    let mut out = ResourceList::new();
    out.insert("count/pods".to_owned(), one());
    if quota_v1_pod(pod) {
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

/// Evaluator `Usage` of `obj`, an object of `(group, resource)`.
///
/// # Errors
/// Returns an error if computing usage overflows [`Quantity`] precision or
/// encounters a negative resource quantity.
pub fn object_usage(
    group: &str,
    resource: &str,
    obj: &AdmissionObject,
) -> Result<ResourceList, String> {
    let out = if group.is_empty() {
        match resource {
            "pods" => {
                if let Some(p) = obj.as_pod() {
                    pod_usage(p)?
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

/// Usage of one object that is only counted.
#[must_use]
pub fn count_usage(group: &str, resource: &str) -> ResourceList {
    let mut out = ResourceList::new();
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
    match (a.as_pod(), b.as_pod()) {
        (Some(pa), Some(pb)) => {
            pod_is_terminating(pa) == pod_is_terminating(pb)
                && pod_is_best_effort(pa) == pod_is_best_effort(pb)
                && pod_has_cross_namespace_affinity(pa) == pod_has_cross_namespace_affinity(pb)
                && pa.spec.priority_class_name == pb.spec.priority_class_name
        }
        (None, None) => true,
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
        .map(|o| object_usage(w.group, w.resource, o))
        .transpose()
        .map_err(|e| AdmissionError::bad_request(PLUGIN_NAME, &e))?;
    let old_usage = w
        .old
        .map(|o| object_usage(w.group, w.resource, o))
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

/// Adds the usage of `obj` (an object of `(group, resource)`) to `used`
/// when `quota` covers it, masked to the quota's `hard` keys (a full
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
) -> Result<(), String> {
    let Some(hard) = quota.spec.hard.as_ref() else {
        return Ok(());
    };
    if !quota_matches(quota, obj) {
        return Ok(());
    }
    for (k, v) in object_usage(group, resource, obj)? {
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
    }
}
