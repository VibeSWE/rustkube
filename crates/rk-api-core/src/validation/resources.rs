//! Resource names, quantities and requirements: `ValidateContainerResourceName`,
//! `ValidateResourceQuantityValue`, `ValidateContainerResourceRequirements` and
//! `validatePodResources` (`pkg/apis/core/validation/validation.go`,
//! Kubernetes v1.38.0).

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, invalid_each, is_qualified_name, validate_dns1123_label,
};

use super::options::PodValidationOptions;
use crate::core_v1::{PodSpec, ResourceClaim, ResourceRequirements};
use crate::resource::{
    ResourceList, aggregate_spec_limits, aggregate_spec_requests, is_limit_only_resource,
    is_supported_pod_level_resource,
};

const STANDARD_CONTAINER_RESOURCES: [&str; 3] = ["cpu", "memory", "ephemeral-storage"];
const STANDARD_RESOURCES: [&str; 20] = [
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
    "services",
    "replicationcontrollers",
    "resourcequotas",
    "secrets",
    "configmaps",
    "persistentvolumeclaims",
    "storage",
    "requests.storage",
    "services.nodeports",
    "services.loadbalancers",
];

/// `helper.integerResources`: counted in whole units. Extended resources are
/// too, see [`is_integer_resource_name`].
const INTEGER_RESOURCES: [&str; 10] = [
    "pods",
    "resourcequotas",
    "services",
    "replicationcontrollers",
    "secrets",
    "configmaps",
    "persistentvolumeclaims",
    "services.nodeports",
    "services.loadbalancers",
    "pids",
];

pub(super) fn is_huge_page(name: &str) -> bool {
    name.starts_with("hugepages-")
}

/// `helper.IsNativeResource`.
pub(super) fn is_native_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

/// `helper.IsExtendedResourceName`.
fn is_extended_resource(name: &str) -> bool {
    !is_native_resource(name)
        && !name.starts_with("requests.")
        && is_qualified_name(&format!("requests.{name}")).is_empty()
}

/// `helper.IsIntegerResourceName`.
fn is_integer_resource_name(name: &str) -> bool {
    INTEGER_RESOURCES.contains(&name) || is_extended_resource(name)
}

/// `validateResourceName`: a qualified name, and a standard resource unless
/// fully qualified.
pub(super) fn validate_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let mut errs = invalid_each(path, name, is_qualified_name(name));
    if !errs.is_empty() {
        return errs;
    }
    if !(name.contains('/')
        || STANDARD_RESOURCES.contains(&name)
        || is_huge_page(name)
        || name.starts_with("requests.hugepages-"))
    {
        errs.push(FieldError::invalid(
            path,
            name,
            "must be a standard resource type or fully qualified",
        ));
    }
    errs
}

/// `ValidateContainerResourceName`.
pub fn validate_container_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let mut errs = validate_resource_name(name, path);
    if !name.contains('/') {
        if !(STANDARD_CONTAINER_RESOURCES.contains(&name) || is_huge_page(name)) {
            errs.push(FieldError::invalid(
                path,
                name,
                "must be a standard resource for containers",
            ));
        }
    } else if !is_native_resource(name) && !is_extended_resource(name) {
        errs.push(FieldError::invalid(
            path,
            name,
            "doesn't follow extended resource name standard",
        ));
    }
    errs
}

/// `resourcehelper.SupportedPodLevelResources()` (sorted, as `sets.List`
/// prints it): `cpu`, `memory` and every `hugepages-<size>`.
const SUPPORTED_POD_LEVEL_RESOURCES: [&str; 3] = ["cpu", "hugepages-", "memory"];

/// `validatePodResourceName`.
fn validate_pod_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let errs = validate_resource_name(name, path);
    if !errs.is_empty() {
        return errs;
    }
    if is_supported_pod_level_resource(name) {
        errs
    } else {
        FieldError::not_supported(path, name, &SUPPORTED_POD_LEVEL_RESOURCES).into()
    }
}

/// `isIntegerResourceValue`: a whole number of any size, or a fraction that
/// rounds up to a whole number of milli-units.
fn is_integer_resource_value(q: &Quantity) -> bool {
    q.is_integer() || q.as_milli_i64().is_some_and(|m| m % 1000 == 0)
}

/// `ValidateResourceQuantityValue`: non-negative, and whole for resources
/// that are counted in units.
#[must_use]
pub fn validate_resource_quantity_value(name: &str, q: &Quantity, path: &FieldPath) -> ErrorList {
    validate_quantity_at(name, q, || path)
}

/// Defer building a per-resource path until a quantity actually fails.
/// A node heartbeat commonly carries both capacity and allocatable maps.
pub(super) fn validate_quantity_at<P: std::borrow::Borrow<FieldPath>>(
    name: &str,
    q: &Quantity,
    path: impl FnOnce() -> P,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let negative = *q < Quantity::default();
    let fractional = is_integer_resource_name(name) && !is_integer_resource_value(q);
    if !negative && !fractional {
        return errs;
    }
    let path = path();
    if negative {
        errs.push(FieldError::invalid(
            path.borrow(),
            q.as_str(),
            "must be greater than or equal to 0",
        ));
    }
    if fractional {
        errs.push(FieldError::invalid(
            path.borrow(),
            q.as_str(),
            "must be an integer",
        ));
    }
    errs
}

/// `helper.IsHugePageResourceValueDivisible`: the page size parsed from
/// `hugepages-<size>` is a positive whole number of bytes and `q.Value()`
/// is an exact multiple of it.
pub(super) fn is_huge_page_value_divisible(name: &str, q: &Quantity) -> bool {
    let Some(page) = name
        .strip_prefix("hugepages-")
        .and_then(|s| Quantity::parse(s).ok())
    else {
        return false;
    };
    if page <= Quantity::default() || page.as_milli_i64().is_none_or(|m| m % 1000 != 0) {
        return false;
    }
    match (q.as_bytes_i64(), page.as_bytes_i64()) {
        (Some(v), Some(size)) if size > 0 => v % size == 0,
        _ => false,
    }
}

/// `validateResourceQuantityHugePageValue`: a `hugepages-<size>` quantity
/// must be an integer multiple of `<size>` (e.g. `hugepages-2Mi: 3Mi` is
/// rejected) unless `opts.AllowIndivisibleHugePagesValues` (set only on
/// update when the *old* pod already held an indivisible value).
fn validate_huge_page_value(
    name: &str,
    q: &Quantity,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    if opts.allow_indivisible_hugepages
        || !is_huge_page(name)
        || is_huge_page_value_divisible(name, q)
    {
        return ErrorList::new();
    }
    FieldError::invalid(
        path,
        q.as_str(),
        format!("{} is not positive integer multiple of {name}", q.as_str()),
    )
    .into()
}

/// `validateResourceClaimNames` (`pkg/apis/core/validation/validation.go:8332-8387`).
fn validate_resource_claim_names(
    claims: &[ResourceClaim],
    pod_claim_names: &BTreeSet<&str>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for (i, claim) in claims.iter().enumerate() {
        let ip = path.index(i);
        let name = claim.name.as_str();
        if name.is_empty() {
            errs.push(FieldError::required(&ip, ""));
            continue;
        }
        if names.contains(name) {
            errs.push(FieldError::duplicate(&ip, name));
        } else {
            let key = if claim.request.is_empty() {
                for existing in &names {
                    if let Some((prefix, _)) = existing.split_once('/') {
                        if prefix == name {
                            errs.push(FieldError::duplicate(&ip, name));
                        }
                    }
                }
                name.to_owned()
            } else {
                errs.append(validate_dns1123_label(&claim.request, &ip.child("request")));
                format!("{name}/{}", claim.request)
            };
            if names.contains(&key) {
                errs.push(FieldError::duplicate(&ip, &key));
            }
            names.insert(key);
        }
        if !pod_claim_names.contains(name) {
            let mut err = FieldError::not_found(&ip, name);
            if pod_claim_names.is_empty() {
                "must be one of the names in pod.spec.resourceClaims which is empty"
                    .clone_into(&mut err.detail);
            } else {
                let list: Vec<&str> = pod_claim_names.iter().copied().collect();
                err.detail = format!(
                    "must be one of the names in pod.spec.resourceClaims: {}",
                    list.join(", ")
                );
            }
            errs.push(err);
        }
    }
    errs
}

/// `validateResourceRequirements` with the given resource-name validator.
pub(super) fn validate_resource_requirements_with(
    r: &ResourceRequirements,
    name_fn: fn(&str, &FieldPath) -> ErrorList,
    pod_claim_names: &BTreeSet<&str>,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let lim_path = path.child("limits");
    let req_path = path.child("requests");
    let empty = BTreeMap::new();
    let limits = r.limits.as_ref().unwrap_or(&empty);
    let (mut cpu_or_memory, mut huge_pages) = (false, false);
    for (name, q) in limits {
        let p = lim_path.key(name);
        errs.append(name_fn(name, &p));
        errs.append(validate_resource_quantity_value(name, q, &p));
        errs.append(validate_huge_page_value(name, q, opts, &p));
        huge_pages |= is_huge_page(name);
        cpu_or_memory |= matches!(name.as_str(), "cpu" | "memory");
    }
    for (name, q) in r.requests.iter().flatten() {
        let p = req_path.key(name);
        let name_errs = name_fn(name, &p);
        let known_name = name_errs.is_empty();
        errs.append(name_errs);
        errs.append(validate_resource_quantity_value(name, q, &p));
        if is_limit_only_resource(name) {
            if known_name {
                errs.push(FieldError::forbidden(
                    &p,
                    format!("{name} may only be specified in limits, not requests"),
                ));
            }
            continue;
        }
        let overcommit = is_native_resource(name) && !is_huge_page(name);
        match limits.get(name) {
            Some(l) if q != l && !overcommit => errs.push(FieldError::invalid(
                &req_path,
                q.as_str(),
                format!("must be equal to {name} limit of {}", l.as_str()),
            )),
            Some(l) if q > l => errs.push(FieldError::invalid(
                &req_path,
                q.as_str(),
                format!(
                    "must be less than or equal to {name} limit of {}",
                    l.as_str()
                ),
            )),
            None if !overcommit => errs.push(FieldError::required(
                &lim_path,
                "Limit must be set for non overcommitable resources",
            )),
            _ => {}
        }
        errs.append(validate_huge_page_value(name, q, opts, &p));
        huge_pages |= is_huge_page(name);
        cpu_or_memory |= matches!(name.as_str(), "cpu" | "memory");
    }
    if huge_pages && !cpu_or_memory {
        errs.push(FieldError::forbidden(
            path,
            "HugePages require cpu or memory",
        ));
    }
    if let Some(claims) = r.claims.as_deref() {
        errs.append(validate_resource_claim_names(
            claims,
            pod_claim_names,
            &path.child("claims"),
        ));
    }
    errs
}

/// `validateOverhead`: `spec.overhead` follows the rules for container limits.
pub(super) fn validate_overhead(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    if spec.overhead.is_none() {
        return ErrorList::new();
    }
    let overhead = ResourceRequirements {
        limits: spec.overhead.clone(),
        ..ResourceRequirements::default()
    };
    validate_resource_requirements_with(
        &overhead,
        validate_container_resource_name,
        &BTreeSet::new(),
        opts,
        &path.child("overhead"),
    )
}

/// `ValidateContainerResourceRequirements`: valid container resource names
/// and values, `requests <= limits` (by [`Quantity`] value), request ==
/// limit for non-overcommittable (extended / huge-page) resources, and huge
/// pages only alongside `cpu` or `memory`.
#[must_use]
pub fn validate_resource_requirements(r: &ResourceRequirements, path: &FieldPath) -> ErrorList {
    validate_resource_requirements_with(
        r,
        validate_container_resource_name,
        &BTreeSet::new(),
        PodValidationOptions::POD,
        path,
    )
}

/// Every container limit in `limits` that is above the pod's own limit.
fn limits_above_pod<'a>(
    limits: Option<&'a ResourceList>,
    pod_limits: &'a ResourceList,
) -> impl Iterator<Item = (&'a str, &'a Quantity, String)> {
    limits
        .into_iter()
        .flatten()
        .filter_map(move |(name, limit)| {
            let pod = pod_limits.get(name).filter(|pod| limit > *pod)?;
            let msg = format!(
                "must be less than or equal to pod limits of {}",
                pod.as_str()
            );
            Some((name.as_str(), limit, msg))
        })
}

/// Pod-level values below what the containers add up to. A sum that no
/// quantity can hold is an error too: upstream has no such limit, and skipping
/// it would accept the pod.
fn validate_aggregate(
    aggregate: Result<ResourceList, String>,
    pod: &ResourceList,
    kind: &str,
    counts: fn(&str) -> bool,
    path: &FieldPath,
) -> ErrorList {
    let aggregate = match aggregate {
        Ok(aggregate) => aggregate,
        Err(overflow) => return FieldError::forbidden(path, overflow).into(),
    };
    let mut errs = ErrorList::new();
    for (name, ctrs) in aggregate.iter().filter(|(name, _)| counts(name)) {
        if let Some(pod) = pod.get(name).filter(|pod| ctrs > *pod) {
            errs.push(FieldError::invalid(
                &path.key(name),
                pod.as_str(),
                format!(
                    "must be greater than or equal to aggregate container {kind} of {}",
                    ctrs.as_str()
                ),
            ));
        }
    }
    errs
}

/// `validatePodResourceConsistency`. Init-container limits are checked since
/// v1.38 (`PodLevelResourcesFixInitContainerLimits`); an update of a stored
/// pod that already breaks that rule is let through.
fn validate_pod_resource_consistency(
    spec: &PodSpec,
    pod: &ResourceRequirements,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let resources = path.child("resources");
    let empty = ResourceList::new();
    let pod_limits = pod.limits.as_ref().unwrap_or(&empty);
    let mut errs = validate_aggregate(
        aggregate_spec_requests(spec),
        pod.requests.as_ref().unwrap_or(&empty),
        "requests",
        |_| true,
        &resources.child("requests"),
    );
    errs.append(validate_aggregate(
        aggregate_spec_limits(spec),
        pod_limits,
        "limits",
        is_huge_page,
        &resources.child("limits"),
    ));
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        for (name, limit, msg) in limits_above_pod(c.resources.limits.as_ref(), pod_limits) {
            let p = resources.child("containers").index(i).key(name);
            errs.push(FieldError::invalid(&p.child("limits"), limit.as_str(), msg));
        }
    }
    for (i, c) in spec.init_containers.iter().enumerate() {
        for (name, limit, msg) in limits_above_pod(c.resources.limits.as_ref(), pod_limits) {
            if opts.allow_init_container_limits_exceeding_pod_limits
                && !is_limit_only_resource(name)
            {
                continue;
            }
            let p = path.child("initContainers").index(i).child("resources");
            errs.push(FieldError::invalid(
                &p.child("limits").key(name),
                limit.as_str(),
                msg,
            ));
        }
    }
    errs
}

/// The name check of `validatePodResourceRequirements`: `pids` passes here
/// and is refused as a whole by [`validate_pod_resources`].
fn validate_pod_or_pid_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    if name == "pids" {
        return ErrorList::new();
    }
    validate_pod_resource_name(name, path)
}

/// `validatePodResources`: pod-level `spec.resources` use only `cpu`, `memory`
/// and huge pages, satisfy the per-list rules of
/// [`validate_resource_requirements`], and are consistent with the containers.
///
/// `limits[pids]` needs `PerPodPIDLimit`, which is off by default in v1.38.
pub(super) fn validate_pod_resources(
    spec: &PodSpec,
    pod_claim_names: &BTreeSet<&str>,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let Some(r) = spec.resources.as_deref() else {
        return ErrorList::new();
    };
    let rp = path.child("resources");
    if spec.os.as_deref().is_some_and(|os| os.name == "windows") {
        return FieldError::forbidden(&rp, "may not be set for a windows pod").into();
    }
    let mut errs = ErrorList::new();
    if r.claims.is_some() {
        errs.push(FieldError::forbidden(
            &rp.child("claims"),
            "claims may not be set for Resources at pod-level",
        ));
    }
    errs.append(validate_resource_requirements_with(
        r,
        validate_pod_or_pid_resource_name,
        pod_claim_names,
        opts,
        &rp,
    ));
    if r.limits.as_ref().is_some_and(|l| l.contains_key("pids")) {
        errs.push(FieldError::forbidden(
            &rp.child("limits").key("pids"),
            "requires the PerPodPIDLimit feature gate",
        ));
    }
    errs.append(validate_pod_resource_consistency(spec, r, opts, path));
    errs
}
