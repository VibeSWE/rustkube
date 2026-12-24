//! `pods/resize` (KEP-1287): `podResizeStrategy.PrepareForUpdate`
//! (`pkg/registry/core/pod/strategy.go`) and `ValidatePodResize`
//! (`pkg/apis/core/validation/validation.go`), Kubernetes v1.38.0.
//!
//! In-place resize of init containers, of pod-level resources and of
//! memory-backed `emptyDir` volumes is on by default.

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, json_quote, validate_object_meta_update,
};

use super::options::PodValidationOptions;
use super::pod::validate_pod_metadata_and_spec;
use super::pod_subresource::{compute_pod_qos, get_pod_qos, is_mirror_pod, reset_meta_for_status};
use super::resources::is_huge_page;
use crate::core_v1::{Container, Pod, PodSpec, ResourceRequirements};
use crate::defaults::default_pod_level_resources;
use crate::resource::{
    PodResourcesOptions, ResourceList, aggregate_container_limits, aggregate_container_requests,
    is_pod_level_resources_set, is_restartable_init_container, is_supported_pod_level_resource,
};
use crate::semantic_eq;

/// `v1.NotRequired` (`resizePolicy[].restartPolicy`).
pub const RESIZE_NOT_REQUIRED: &str = "NotRequired";
/// `v1.RestartContainer` (`resizePolicy[].restartPolicy`).
pub const RESIZE_RESTART_CONTAINER: &str = "RestartContainer";

/// `resizableResourceSet`.
const RESIZE_RESOURCES: [&str; 2] = ["cpu", "memory"];

// ---------------------------------------------------------------------------
// Strategy.
// ---------------------------------------------------------------------------

/// `dropNonResizeUpdatesForContainers`: `old` with `new`'s `resources` and
/// `resizePolicy`; `None` when a container was renamed / reordered (the
/// request is then kept as-is so validation reports it).
fn merge_resize(new: &[Container], old: &[Container]) -> Option<Vec<Container>> {
    let mut merged = old.to_vec();
    for (m, n) in merged.iter_mut().zip(new) {
        if m.name != n.name {
            return None;
        }
        m.resources.clone_from(&n.resources);
        m.resize_policy.clone_from(&n.resize_policy);
    }
    Some(merged)
}

/// `dropNonResizeUpdates`: everything except container / init-container
/// `resources` and `resizePolicy`, pod-level `spec.resources` and
/// `spec.volumes` is taken from the stored pod. A request that adds, removes,
/// renames or reorders containers is left untouched so that
/// [`validate_pod_resize`] rejects it.
fn keep_resize_updates(new: &mut Pod, old: &Pod) {
    let (nc, oc) = (
        new.spec.containers.as_deref().unwrap_or_default(),
        old.spec.containers.as_deref().unwrap_or_default(),
    );
    if nc.len() != oc.len() || new.spec.init_containers.len() != old.spec.init_containers.len() {
        return;
    }
    let containers = merge_resize(nc, oc).unwrap_or_else(|| nc.to_vec());
    let inits = merge_resize(&new.spec.init_containers, &old.spec.init_containers)
        .unwrap_or_else(|| new.spec.init_containers.clone());
    let resources = new.spec.resources.take();
    let volumes = core::mem::take(&mut new.spec.volumes);
    new.spec = old.spec.clone();
    new.spec.resources = resources;
    new.spec.volumes = volumes;
    new.status = old.status.clone();
    reset_meta_for_status(new, old);
    if old.spec.containers.is_some() {
        new.spec.containers = Some(containers);
    }
    new.spec.init_containers = inits;
}

/// `podResizeStrategy.PrepareForUpdate`: only what a resize may change comes
/// from the request, and pod-level resources are defaulted again so that a
/// list which only names `cpu` still gets its `memory`.
pub fn drop_non_resize_updates(new: &mut Pod, old: &Pod) {
    keep_resize_updates(new, old);
    // `PodLevelResourcesFixDefaulting`: a pod-level-resources-unaware client
    // that dropped the field keeps the stored value.
    if new.spec.resources.is_none() {
        new.spec.resources.clone_from(&old.spec.resources);
    }
    default_pod_level_resources(new);
}

// ---------------------------------------------------------------------------
// Validation.
// ---------------------------------------------------------------------------

/// `resourcesRemoved`.
fn resources_removed(new: Option<&ResourceList>, old: Option<&ResourceList>) -> bool {
    old.into_iter()
        .flatten()
        .any(|(name, _)| new.is_none_or(|new| !new.contains_key(name)))
}

/// `validateContainerResize`: requests and limits are never removed. `what`
/// is how the message names them.
fn validate_not_removed(
    new: &ResourceRequirements,
    old: &ResourceRequirements,
    what: &str,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if resources_removed(new.requests.as_ref(), old.requests.as_ref()) {
        errs.push(FieldError::forbidden(
            &path.child("requests"),
            format!("{what} requests cannot be removed"),
        ));
    }
    if resources_removed(new.limits.as_ref(), old.limits.as_ref()) {
        errs.push(FieldError::forbidden(
            &path.child("limits"),
            format!("{what} limits cannot be removed"),
        ));
    }
    errs
}

/// `dropResizableResourceUpdates`: `list` with the stored `cpu` and `memory`.
fn revert_list(list: &mut Option<ResourceList>, old: Option<&ResourceList>) {
    if list.is_none() && old.is_none() {
        return;
    }
    let list = list.get_or_insert_default();
    for res in RESIZE_RESOURCES {
        match old.and_then(|o| o.get(res)) {
            Some(q) => list.insert(res.to_owned(), q.clone()),
            None => list.remove(res),
        };
    }
}

/// `dropResizableResourceRequirementsUpdates`: `new` with the stored `cpu`
/// and `memory` requests and limits.
fn revert_resources(new: &mut ResourceRequirements, old: Option<&ResourceRequirements>) {
    revert_list(&mut new.requests, old.and_then(|o| o.requests.as_ref()));
    revert_list(&mut new.limits, old.and_then(|o| o.limits.as_ref()));
}

/// The first container that `containers` yields whose limit, plus what DRA
/// allocated to it, is above the pod-level limit
/// (`validateContainerLimitsCoverDRA`).
fn container_limit_above_pod<'a>(
    pod: &Pod,
    mut containers: impl Iterator<Item = &'a Container>,
) -> Option<String> {
    let pod_limits = pod.spec.resources.as_deref()?.limits.as_ref()?;
    containers.find_map(|c| {
        let extra = pod
            .status
            .extra_node_allocatable_resources
            .iter()
            .find(|e| e.container_name == c.name)
            .and_then(|e| e.limits.as_ref());
        let above = |name: &str, limit: &Quantity| {
            let Some(pod_limit) = pod_limits.get(name).filter(|_| !is_huge_page(name)) else {
                return false;
            };
            match extra.and_then(|e| e.get(name)) {
                // A sum that no quantity can hold is above every limit.
                Some(extra) => limit.checked_add(extra).is_none_or(|sum| sum > *pod_limit),
                None => limit > pod_limit,
            }
        };
        let mut limits = c.resources.limits.iter().flatten();
        let (name, _) = limits.find(|(name, limit)| above(name, limit))?;
        Some(format!(
            "pod level limit for {name} is insufficient to cover the limit and DRA overhead for container {}",
            c.name
        ))
    })
}

/// `validatePodLevelResourcesCoverDRA`: why the pod-level resources do not
/// cover the containers plus what DRA allocated.
fn pod_level_shortfall(pod: &Pod, allow_init_limits: bool) -> Option<String> {
    let opts = PodResourcesOptions {
        skip_pod_level_resources: true,
        use_extra_node_allocatable_resources: true,
        ..PodResourcesOptions::default()
    };
    let pod_level = pod.spec.resources.as_deref()?;
    if let Some(requests) = pod_level.requests.as_ref() {
        let needed = match aggregate_container_requests(pod, opts) {
            Ok(needed) => needed,
            Err(overflow) => return Some(overflow),
        };
        let short = requests.iter().find(|(name, q)| {
            is_supported_pod_level_resource(name) && needed.get(*name).is_some_and(|n| n > *q)
        });
        if let Some((name, _)) = short {
            return Some(format!(
                "pod level request for {name} is insufficient to cover the aggregated container and node-allocatable DRA requests"
            ));
        }
    }
    let limits = pod_level.limits.as_ref()?;
    let needed = match aggregate_container_limits(pod, opts) {
        Ok(needed) => needed,
        Err(overflow) => return Some(overflow),
    };
    let short = needed
        .iter()
        .find(|(name, n)| is_huge_page(name) && limits.get(*name).is_some_and(|q| *n > q));
    if let Some((name, _)) = short {
        return Some(format!(
            "pod level limit for {name} is insufficient to cover the aggregated container and node-allocatable DRA limits"
        ));
    }
    let inits = pod.spec.init_containers.iter();
    container_limit_above_pod(
        pod,
        inits
            .filter(|_| !allow_init_limits)
            .chain(pod.spec.containers.iter().flatten()),
    )
}

/// `json.Marshal` of the internal `core.ResourceRequirements`, whose fields
/// have no JSON names. Pod-level claims are refused, so they are left out.
fn go_requirements(r: &ResourceRequirements) -> BadValue {
    let list = |l: Option<&ResourceList>| {
        let Some(l) = l else {
            return "null".to_owned();
        };
        let entries: Vec<String> = l
            .iter()
            .map(|(k, v)| format!("{}:{}", json_quote(k), json_quote(v.as_str())))
            .collect();
        format!("{{{}}}", entries.join(","))
    };
    BadValue::GoSyntax(format!(
        "{{\"Limits\":{},\"Requests\":{},\"Claims\":null}}",
        list(r.limits.as_ref()),
        list(r.requests.as_ref())
    ))
}

/// `validatePodLevelResourcesResize`.
fn validate_pod_level_resize(
    new: &Pod,
    old: &Pod,
    opts: PodValidationOptions,
    sp: &FieldPath,
) -> ErrorList {
    let rp = sp.child("resources");
    let stored = old.spec.resources.as_deref();
    let Some(resources) = new.spec.resources.as_deref() else {
        return FieldError::forbidden(&rp, "pod-level resources cannot be removed").into();
    };
    let mut errs = stored.map_or_else(ErrorList::new, |stored| {
        validate_not_removed(resources, stored, "pod-level resource", &rp)
    });
    let mut reverted = resources.clone();
    revert_resources(&mut reverted, stored);
    if !semantic_eq(
        &reverted,
        stored.unwrap_or(&ResourceRequirements::default()),
    ) {
        errs.push(FieldError::forbidden(
            sp,
            "only cpu and memory resources are mutable at pod-level",
        ));
    }
    let extra = |pod: &Pod| !pod.status.extra_node_allocatable_resources.is_empty();
    if extra(new) {
        // A pod whose init containers already ask for too much may be resized.
        let allow_init_limits = opts.allow_init_container_limits_exceeding_pod_limits
            || (extra(old)
                && container_limit_above_pod(old, old.spec.init_containers.iter()).is_some());
        if let Some(msg) = pod_level_shortfall(new, allow_init_limits) {
            errs.push(FieldError::invalid(&rp, go_requirements(resources), msg));
        }
    }
    errs
}

/// `validatePodResizeContainerOrdering`.
fn validate_resize_ordering(new: &Pod, old: &Pod, sp: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut check = |n: &[Container], o: &[Container], field: &str| {
        let p = sp.child(field);
        if n.len() != o.len() {
            errs.push(FieldError::forbidden(
                &p,
                format!("{field} may not be added or removed on resize"),
            ));
            return;
        }
        for (i, (nc, oc)) in n.iter().zip(o).enumerate() {
            if nc.name != oc.name {
                errs.push(FieldError::forbidden(
                    &p.index(i).child("name"),
                    format!("{field} may not be renamed or reordered on resize"),
                ));
            }
        }
    };
    check(
        new.spec.containers.as_deref().unwrap_or_default(),
        old.spec.containers.as_deref().unwrap_or_default(),
        "containers",
    );
    check(
        &new.spec.init_containers,
        &old.spec.init_containers,
        "initContainers",
    );
    errs
}

/// The volume half of `validateResizableSpecChanges`: the size limit of an
/// `emptyDir` volume may change when it is memory-backed. Puts the stored
/// limits back into `munged`.
fn validate_volume_resize(munged: &mut PodSpec, old: &PodSpec, sp: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if munged.volumes.len() != old.volumes.len() {
        return errs;
    }
    for (i, (new, old)) in munged.volumes.iter_mut().zip(&old.volumes).enumerate() {
        if new.name != old.name {
            continue;
        }
        let (Some(new), Some(old)) = (
            new.volume_source.empty_dir.as_deref_mut(),
            old.volume_source.empty_dir.as_deref(),
        ) else {
            continue;
        };
        if new.size_limit != old.size_limit && new.medium != "Memory" {
            errs.push(FieldError::forbidden(
                &sp.child("volumes")
                    .index(i)
                    .child("emptyDir")
                    .child("sizeLimit"),
                "sizeLimit is only mutable for memory-backed emptyDir volumes",
            ));
        }
        new.size_limit.clone_from(&old.size_limit);
    }
    errs
}

/// `validateResizableSpecChanges`: checks the changes to resizable fields and
/// puts their stored values back into `munged`, a copy of `new.spec`. Changes
/// to any other field are left for the caller.
fn validate_resizable_changes(
    new: &Pod,
    old: &Pod,
    opts: PodValidationOptions,
    munged: &mut PodSpec,
    sp: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if is_pod_level_resources_set(&old.spec) || is_pod_level_resources_set(&new.spec) {
        errs.append(validate_pod_level_resize(new, old, opts, sp));
        munged.resources.clone_from(&old.spec.resources);
    }
    // The rest needs the containers to be in the same order.
    let order = validate_resize_ordering(new, old, sp);
    if !order.is_empty() {
        errs.append(order);
        return errs;
    }
    const RESOURCE: &str = "resource";
    let containers = munged.containers.iter_mut().flatten();
    for (i, (n, o)) in containers
        .zip(old.spec.containers.iter().flatten())
        .enumerate()
    {
        let p = sp.child("containers").index(i).child("resources");
        errs.append(validate_not_removed(
            &n.resources,
            &o.resources,
            RESOURCE,
            &p,
        ));
        revert_resources(&mut n.resources, Some(&o.resources));
    }
    let inits = munged.init_containers.iter_mut();
    for (i, (n, o)) in inits.zip(&old.spec.init_containers).enumerate() {
        let p = sp.child("initContainers").index(i);
        errs.append(validate_not_removed(
            &n.resources,
            &o.resources,
            RESOURCE,
            &p.child("resources"),
        ));
        if !is_restartable_init_container(o) && !semantic_eq(&n.resources, &o.resources) {
            for policy in &n.resize_policy {
                if policy.restart_policy == RESIZE_RESTART_CONTAINER {
                    errs.push(FieldError::forbidden(
                        &p,
                        "non-sidecar init containers with a resize policy of RestartContainer cannot be resized",
                    ));
                }
            }
        }
        revert_resources(&mut n.resources, Some(&o.resources));
    }
    errs.append(validate_volume_resize(munged, &old.spec, sp));
    errs
}

/// Whatever still differs once the resizable fields have their stored values.
fn validate_nothing_else_changed(munged: &PodSpec, old: &PodSpec, sp: &FieldPath) -> ErrorList {
    const ONLY_CPU_MEMORY: &str = "only cpu and memory resources are mutable";
    let mut errs = ErrorList::new();
    let containers = munged.containers.iter().flatten();
    for (n, o) in containers.zip(old.containers.iter().flatten()) {
        if !semantic_eq(n, o) {
            errs.push(FieldError::forbidden(sp, ONLY_CPU_MEMORY));
        }
    }
    let inits = munged.init_containers.iter().zip(&old.init_containers);
    for (i, (n, o)) in inits.enumerate() {
        if !semantic_eq(n, o) {
            errs.push(FieldError::forbidden(
                &sp.child("initContainers").index(i),
                "only cpu and memory resources for init or sidecar containers are mutable",
            ));
        }
    }
    let vp = sp.child("volumes");
    if munged.volumes.len() == old.volumes.len() {
        for (i, (n, o)) in munged.volumes.iter().zip(&old.volumes).enumerate() {
            if n.name != o.name {
                errs.push(FieldError::forbidden(
                    &vp.index(i).child("name"),
                    "volumes may not be renamed or reordered on resize",
                ));
            } else if !semantic_eq(n, o) {
                errs.push(FieldError::forbidden(
                    &vp.index(i),
                    "only sizeLimit of memory-backed emptyDir volumes is mutable on resize",
                ));
            }
        }
    } else {
        errs.push(FieldError::forbidden(
            &vp,
            "volumes may not be added or removed on resize",
        ));
    }
    if errs.is_empty() && !semantic_eq(munged, old) {
        errs.push(FieldError::forbidden(sp, ONLY_CPU_MEMORY));
    }
    errs
}

/// `ValidatePodResize`: `new` is the output of [`drop_non_resize_updates`].
///
/// * static (mirror) and Windows pods are never resized;
/// * the QoS class must not change;
/// * requests and limits of `cpu` and `memory` may change, at pod level and
///   in every container, but are never removed;
/// * pod-level resources must still cover the containers and what DRA
///   allocated to them;
/// * the size limit of a memory-backed `emptyDir` volume may change;
/// * containers and volumes are not added, removed, renamed or reordered.
#[must_use]
pub fn validate_pod_resize(new: &Pod, old: &Pod) -> ErrorList {
    let opts = PodValidationOptions::for_pod_update(old);
    let root = |msg: &str| -> ErrorList { FieldError::forbidden(&FieldPath::new(""), msg).into() };
    if is_mirror_pod(old) {
        return root("static pods cannot be resized");
    }
    let os = old.spec.os.as_deref();
    if os.is_some_and(|os| os.name == "windows") {
        return root("windows pods cannot be resized");
    }
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_pod_metadata_and_spec(new, opts));
    let sp = FieldPath::new("spec");
    if get_pod_qos(old) != compute_pod_qos(&new.spec) {
        errs.push(FieldError::invalid(
            &sp,
            &new.status.qos_class,
            "Pod QOS Class may not change as a result of resizing",
        ));
    }
    let mut munged = new.spec.clone();
    errs.append(validate_resizable_changes(new, old, opts, &mut munged, &sp));
    if errs.is_empty() {
        errs = validate_nothing_else_changed(&munged, &old.spec, &sp);
    }
    errs
}
