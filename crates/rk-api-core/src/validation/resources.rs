//! Resource names, quantities and requirements: `ValidateContainerResourceName`,
//! `ValidateResourceQuantityValue`, `ValidateContainerResourceRequirements` and
//! `validatePodResources` (`pkg/apis/core/validation/validation.go`).

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, invalid_each, is_qualified_name, validate_dns1123_label,
};

use super::options::PodValidationOptions;
use crate::core_v1::{PodSpec, ResourceClaim, ResourceRequirements};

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
    if matches!(name, "cpu" | "memory") || is_huge_page(name) {
        errs
    } else {
        FieldError::not_supported(path, name, &SUPPORTED_POD_LEVEL_RESOURCES).into()
    }
}

/// `ValidateResourceQuantityValue`: non-negative, integral for extended
/// resources.
fn validate_quantity_value(name: &str, q: &Quantity, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if *q < Quantity::default() {
        errs.push(FieldError::invalid(
            path,
            q.as_str(),
            "must be greater than or equal to 0",
        ));
    }
    if !is_native_resource(name) && q.as_milli_i64().is_some_and(|m| m % 1000 != 0) {
        errs.push(FieldError::invalid(path, q.as_str(), "must be an integer"));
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
    pod_claim_names: Option<&BTreeSet<&str>>,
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
        errs.append(validate_quantity_value(name, q, &p));
        errs.append(validate_huge_page_value(name, q, opts, &p));
        huge_pages |= is_huge_page(name);
        cpu_or_memory |= matches!(name.as_str(), "cpu" | "memory");
    }
    for (name, q) in r.requests.iter().flatten() {
        let p = req_path.key(name);
        errs.append(name_fn(name, &p));
        errs.append(validate_quantity_value(name, q, &p));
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
    if let Some(pod_claims) = pod_claim_names {
        if let Some(claims) = r.claims.as_deref() {
            errs.append(validate_resource_claim_names(
                claims,
                pod_claims,
                &path.child("claims"),
            ));
        }
    }
    errs
}

/// `ValidateContainerResourceRequirements`: valid container resource names
/// and values, `requests <= limits` (by [`Quantity`] value), request ==
/// limit for non-overcommittable (extended / huge-page) resources, and huge
/// pages only alongside `cpu` or `memory`.
#[must_use]
pub fn validate_resource_requirements(r: &ResourceRequirements, path: &FieldPath) -> ErrorList {
    let empty = BTreeSet::new();
    validate_resource_requirements_with(
        r,
        validate_container_resource_name,
        Some(&empty),
        PodValidationOptions::POD,
        path,
    )
}

type ResourceList = BTreeMap<String, Quantity>;

/// `addResourceList`.
fn add_resource_list(into: &mut ResourceList, add: &ResourceList) {
    for (k, v) in add {
        match into.get_mut(k) {
            Some(cur) => {
                if let Some(sum) = cur.checked_add(v) {
                    *cur = sum;
                }
            }
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `maxResourceList`.
fn max_resource_list(into: &mut ResourceList, other: &ResourceList) {
    for (k, v) in other {
        match into.get_mut(k) {
            Some(cur) if *v > *cur => *cur = v.clone(),
            Some(_) => {}
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `resourcehelper.AggregateContainerRequests` / `AggregateContainerLimits`
/// (no overhead, no in-place-resize status): the sum over regular and
/// restartable (sidecar) init containers, maxed against every init
/// container's own value plus the sidecars started before it.
fn aggregate_containers(
    spec: &PodSpec,
    pick: fn(&ResourceRequirements) -> Option<&ResourceList>,
) -> ResourceList {
    let empty = ResourceList::new();
    let mut total = ResourceList::new();
    for c in spec.containers.iter().flatten() {
        add_resource_list(&mut total, pick(&c.resources).unwrap_or(&empty));
    }
    let mut sidecars = ResourceList::new();
    let mut inits = ResourceList::new();
    for c in &spec.init_containers {
        let own = pick(&c.resources).unwrap_or(&empty);
        if c.restart_policy.as_deref() == Some("Always") {
            add_resource_list(&mut total, own);
            add_resource_list(&mut sidecars, own);
            max_resource_list(&mut inits, &sidecars);
        } else {
            let mut tmp = own.clone();
            add_resource_list(&mut tmp, &sidecars);
            max_resource_list(&mut inits, &tmp);
        }
    }
    max_resource_list(&mut total, &inits);
    total
}

/// `validatePodResourceConsistency`.
fn validate_pod_resource_consistency(
    spec: &PodSpec,
    pod: &ResourceRequirements,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let empty = ResourceList::new();
    let (pod_reqs, pod_lims) = (
        pod.requests.as_ref().unwrap_or(&empty),
        pod.limits.as_ref().unwrap_or(&empty),
    );
    let req_path = path.child("requests");
    for (name, ctr) in aggregate_containers(spec, |r| r.requests.as_ref()) {
        if let Some(p) = pod_reqs.get(&name) {
            if ctr > *p {
                errs.push(FieldError::invalid(
                    &req_path.key(&name),
                    p.as_str(),
                    format!(
                        "must be greater than or equal to aggregate container requests of {}",
                        ctr.as_str()
                    ),
                ));
            }
        }
    }
    for (name, ctr) in aggregate_containers(spec, |r| r.limits.as_ref()) {
        if !is_huge_page(&name) {
            continue;
        }
        if let Some(p) = pod_lims.get(&name) {
            if ctr > *p {
                errs.push(FieldError::invalid(
                    &path.child("limits").key(&name),
                    p.as_str(),
                    format!(
                        "must be greater than or equal to aggregate container limits of {}",
                        ctr.as_str()
                    ),
                ));
            }
        }
    }
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        for (name, lim) in c.resources.limits.iter().flatten() {
            if let Some(p) = pod_lims.get(name) {
                if lim > p {
                    errs.push(FieldError::invalid(
                        &path.child("containers").index(i).key(name).child("limits"),
                        lim.as_str(),
                        format!("must be less than or equal to pod limits of {}", p.as_str()),
                    ));
                }
            }
        }
    }
    errs
}

/// `validatePodResources` (`PodLevelResources` is on by default in
/// v1.38): pod-level `spec.resources` use only `cpu`, `memory` and
/// huge pages, satisfy the per-list rules of
/// [`validate_resource_requirements`], and are consistent with the
/// containers (aggregate requests, huge-page limits, per-container limits).
pub(super) fn validate_pod_resources(
    spec: &PodSpec,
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
    if r.claims.as_deref().is_some_and(|c| !c.is_empty()) {
        errs.push(FieldError::forbidden(
            &rp.child("claims"),
            "claims may not be set for Resources at pod-level",
        ));
    }
    errs.append(validate_resource_requirements_with(
        r,
        validate_pod_resource_name,
        None,
        opts,
        &rp,
    ));
    errs.append(validate_pod_resource_consistency(spec, r, &rp));
    errs
}
