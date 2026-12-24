//! Validation and strategy helpers of the two pod subresources that write
//! `spec`: `pods/resize` (KEP-1287, `ValidatePodResize` +
//! `podResizeStrategy`) and `pods/ephemeralcontainers`
//! (`ValidatePodEphemeralContainersUpdate` +
//! `podEphemeralContainersStrategy`), plus the per-container validators
//! they share with `ValidatePodSpec` (`validateResizePolicy`,
//! `validateEphemeralContainers`, `validateHostUsers`) and `ComputePodQOS`.
//!
//! Every message and field path is upstream v1.37's
//! (`pkg/apis/core/validation/validation.go`,
//! `pkg/registry/core/pod/strategy.go`).

use std::collections::BTreeMap;

use rk_api_meta::Quantity;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath, validate_object_meta_update};

use super::options::PodValidationOptions;
use super::pod::{MIRROR_POD_ANNOTATION_KEY, validate_pod_metadata_and_spec};
use crate::core_v1::{Container, EphemeralContainerCommon, Pod, PodSpec, ResourceRequirements};

/// `v1.NotRequired` (`resizePolicy[].restartPolicy`).
pub const RESIZE_NOT_REQUIRED: &str = "NotRequired";
/// `v1.RestartContainer` (`resizePolicy[].restartPolicy`).
pub const RESIZE_RESTART_CONTAINER: &str = "RestartContainer";

/// `supportedResizeResources`, sorted like upstream `sets.List`.
const RESIZE_RESOURCES: [&str; 2] = ["cpu", "memory"];

type ResourceList = BTreeMap<String, Quantity>;

/// `EphemeralContainerCommon` viewed as the `Container` it is field-for-field
/// (upstream converts with `(*core.Container)(&ec.EphemeralContainerCommon)`).
#[must_use]
pub fn ephemeral_as_container(c: &EphemeralContainerCommon) -> Container {
    Container {
        name: c.name.clone(),
        image: c.image.clone(),
        command: c.command.clone(),
        args: c.args.clone(),
        working_dir: c.working_dir.clone(),
        ports: c.ports.clone().unwrap_or_default(),
        env_from: c.env_from.clone(),
        env: c.env.clone(),
        resources: c.resources.clone(),
        resize_policy: c.resize_policy.clone().unwrap_or_default(),
        restart_policy: c.restart_policy.clone(),
        restart_policy_rules: c.restart_policy_rules.clone().unwrap_or_default(),
        volume_mounts: c.volume_mounts.clone(),
        volume_devices: c.volume_devices.clone(),
        liveness_probe: c.liveness_probe.clone(),
        readiness_probe: c.readiness_probe.clone(),
        startup_probe: c.startup_probe.clone(),
        lifecycle: c.lifecycle.clone(),
        termination_message_path: c.termination_message_path.clone(),
        termination_message_policy: c.termination_message_policy.clone(),
        image_pull_policy: c.image_pull_policy.clone(),
        security_context: c.security_context.clone(),
        stdin: c.stdin,
        stdin_once: c.stdin_once,
        tty: c.tty,
        host_cgroup_namespace: c.host_cgroup_namespace,
    }
}

// ---------------------------------------------------------------------------
// QoS.
// ---------------------------------------------------------------------------

fn quantity_of<'a>(list: Option<&'a ResourceList>, name: &str) -> Option<&'a Quantity> {
    list.and_then(|m| m.get(name))
}

/// `resourceQOS`: the QoS "shape" of one resource in `r`.
fn resource_qos(r: &ResourceRequirements, res: &str) -> &'static str {
    let zero = Quantity::default();
    let req = quantity_of(r.requests.as_ref(), res).unwrap_or(&zero);
    let lim = quantity_of(r.limits.as_ref(), res).unwrap_or(&zero);
    if req != lim {
        "Burstable"
    } else if req.is_zero() {
        "BestEffort"
    } else {
        "Guaranteed"
    }
}

/// `requirementsQOS`.
fn requirements_qos(r: &ResourceRequirements) -> &'static str {
    let empty = |l: Option<&ResourceList>| l.is_none_or(BTreeMap::is_empty);
    if empty(r.requests.as_ref()) && empty(r.limits.as_ref()) {
        return "BestEffort";
    }
    let (cpu, mem) = (resource_qos(r, "cpu"), resource_qos(r, "memory"));
    if cpu == "Burstable" || mem == "Burstable" || cpu != mem {
        "Burstable"
    } else {
        cpu
    }
}

/// Upstream `qos.ComputePodQOS` (v1.37, `PodLevelResources` on): pod-level
/// resources decide when set; otherwise init and regular containers are
/// aggregated (any `Burstable`, or a mix of `BestEffort` and `Guaranteed`,
/// makes the pod `Burstable`).
#[must_use]
pub fn compute_pod_qos(spec: &PodSpec) -> &'static str {
    if let Some(r) = spec.resources.as_deref() {
        let set = |l: Option<&ResourceList>| l.is_some_and(|m| !m.is_empty());
        if set(r.requests.as_ref()) || set(r.limits.as_ref()) {
            return requirements_qos(r);
        }
    }
    let mut pod_qos = "";
    for c in spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
    {
        let q = requirements_qos(&c.resources);
        if q == "Burstable" {
            return q;
        } else if pod_qos.is_empty() {
            pod_qos = q;
        } else if pod_qos != q {
            return "Burstable";
        }
    }
    if pod_qos.is_empty() {
        "BestEffort"
    } else {
        pod_qos
    }
}

/// Upstream `qos.GetPodQOS`: the recorded `status.qosClass`, else computed.
#[must_use]
pub fn get_pod_qos(pod: &Pod) -> &str {
    if pod.status.qos_class.is_empty() {
        compute_pod_qos(&pod.spec)
    } else {
        pod.status.qos_class.as_str()
    }
}

// ---------------------------------------------------------------------------
// pods/ephemeralcontainers.
// ---------------------------------------------------------------------------

/// `metav1.ResetObjectMetaForStatus`: only `resourceVersion` is taken from
/// the request by the two spec-writing pod subresources (the pipeline
/// carries it); every other metadata field is the stored one.
fn reset_meta_for_status(new: &mut Pod, old: &Pod) {
    let rv = core::mem::take(&mut new.metadata.resource_version);
    new.metadata = old.metadata.clone();
    new.metadata.resource_version = rv;
}

/// `dropNonEphemeralContainerUpdates`
/// (`podEphemeralContainersStrategy.PrepareForUpdate`): everything except
/// `spec.ephemeralContainers` is taken from the stored pod.
pub fn drop_non_ephemeral_container_updates(new: &mut Pod, old: &Pod) {
    let ephemeral = core::mem::take(&mut new.spec.ephemeral_containers);
    new.spec = old.spec.clone();
    new.status = old.status.clone();
    reset_meta_for_status(new, old);
    new.spec.ephemeral_containers = ephemeral;
}

fn is_mirror_pod(pod: &Pod) -> bool {
    pod.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(MIRROR_POD_ANNOTATION_KEY))
}

// ---------------------------------------------------------------------------
// pods/resize.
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

/// `dropNonResizeUpdates` (`podResizeStrategy.PrepareForUpdate`, v1.37
/// defaults: `InPlacePodLevelResourcesVerticalScaling` on,
/// `InPlacePodVerticalScalingMemoryBackedVolumes` off): everything except
/// container / init-container `resources` and `resizePolicy` (and the
/// pod-level `spec.resources`) is taken from the stored pod. A request that
/// adds, removes, renames or reorders containers is left untouched so that
/// [`validate_pod_resize`] rejects it.
pub fn drop_non_resize_updates(new: &mut Pod, old: &Pod) {
    let (nc, oc) = (
        new.spec.containers.as_deref().unwrap_or_default(),
        old.spec.containers.as_deref().unwrap_or_default(),
    );
    if nc.len() != oc.len() || new.spec.init_containers.len() != old.spec.init_containers.len() {
        return;
    }
    let pod_resources = new.spec.resources.take();
    let containers = merge_resize(nc, oc).unwrap_or_else(|| nc.to_vec());
    let inits = merge_resize(&new.spec.init_containers, &old.spec.init_containers)
        .unwrap_or_else(|| new.spec.init_containers.clone());
    new.spec = old.spec.clone();
    // `PodLevelResourcesFixDefaulting`: a pod-level-resources-unaware client
    // that dropped the field keeps the stored value.
    new.spec.resources = pod_resources.or_else(|| old.spec.resources.clone());
    new.status = old.status.clone();
    reset_meta_for_status(new, old);
    if old.spec.containers.is_some() {
        new.spec.containers = Some(containers);
    }
    new.spec.init_containers = inits;
}

/// `resourcesRemoved`.
fn resources_removed(new: Option<&ResourceList>, old: Option<&ResourceList>) -> bool {
    let empty = ResourceList::new();
    let (new, old) = (new.unwrap_or(&empty), old.unwrap_or(&empty));
    old.len() > new.len() || old.keys().any(|k| !new.contains_key(k))
}

/// `validateContainerResize`: requests / limits are never removed.
fn validate_container_resize(
    new: &ResourceRequirements,
    old: &ResourceRequirements,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if resources_removed(new.requests.as_ref(), old.requests.as_ref()) {
        errs.push(FieldError::forbidden(
            &path.child("requests"),
            "resource requests cannot be removed",
        ));
    }
    if resources_removed(new.limits.as_ref(), old.limits.as_ref()) {
        errs.push(FieldError::forbidden(
            &path.child("limits"),
            "resource limits cannot be removed",
        ));
    }
    errs
}

/// `dropCPUMemoryUpdates`.
fn drop_cpu_memory_updates(
    list: Option<&ResourceList>,
    old: Option<&ResourceList>,
) -> Option<ResourceList> {
    if list.is_none() && old.is_none() {
        return None;
    }
    let mut munged = list.cloned().unwrap_or_default();
    for res in RESIZE_RESOURCES {
        munged.remove(res);
        if let Some(q) = old.and_then(|o| o.get(res)) {
            munged.insert(res.to_owned(), q.clone());
        }
    }
    Some(munged)
}

/// Upstream compares with `apiequality.Semantic.DeepEqual`, under which a
/// `nil` and an empty `ResourceList` differ; `dropCPUMemoryUpdates` only
/// yields an empty (non-nil) list where the old one was non-nil, so
/// normalising both sides keeps the comparison exact without tracking
/// nil-ness.
fn resource_lists_equal(a: Option<&ResourceList>, b: Option<&ResourceList>) -> bool {
    let empty = ResourceList::new();
    a.unwrap_or(&empty) == b.unwrap_or(&empty)
}

/// `dropCPUMemoryResourcesFromContainer` + `DeepEqual` against the old
/// container: `true` when only cpu / memory requests and limits (and
/// nothing else of the container) differ.
fn only_cpu_memory_changed(new: &Container, old: &Container) -> bool {
    let lim = drop_cpu_memory_updates(new.resources.limits.as_ref(), old.resources.limits.as_ref());
    let req = drop_cpu_memory_updates(
        new.resources.requests.as_ref(),
        old.resources.requests.as_ref(),
    );
    if !resource_lists_equal(lim.as_ref(), old.resources.limits.as_ref())
        || !resource_lists_equal(req.as_ref(), old.resources.requests.as_ref())
        || new.resources.claims != old.resources.claims
    {
        return false;
    }
    let mut n = new.clone();
    n.resources = old.resources.clone();
    n == *old
}

/// `isPodResizeRequestSupported`: once a container runs, its status must
/// carry `resources` (the node's kubelet reports them, i.e. supports
/// resize); with nothing running yet the node is assumed to support it.
fn resize_supported(pod: &Pod) -> bool {
    pod.status
        .container_statuses
        .iter()
        .find(|s| s.state.running.is_some())
        .is_none_or(|s| s.resources.is_some())
}

fn pod_level_resources_set(pod: &Pod) -> bool {
    pod.spec.resources.as_deref().is_some_and(|r| {
        r.requests.as_ref().is_some_and(|m| !m.is_empty())
            || r.limits.as_ref().is_some_and(|m| !m.is_empty())
    })
}

/// `dropCPUMemoryResourceRequirementsUpdates` + `validatePodLevelResourcesResize`
/// (upstream `pkg/apis/core/validation/validation.go:6711`, v1.37 default
/// `InPlacePodLevelResourcesVerticalScaling` enabled).
fn validate_pod_level_resources_resize(new: &Pod, old: &Pod, sp: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let old_res = old.spec.resources.as_deref();
    let new_res = new.spec.resources.as_deref();
    if old_res.is_some() && new_res.is_none() {
        errs.push(FieldError::forbidden(
            &sp.child("resources"),
            "pod-level resources cannot be removed",
        ));
        return errs;
    }
    if let (Some(n), Some(o)) = (new_res, old_res) {
        if resources_removed(n.requests.as_ref(), o.requests.as_ref()) {
            errs.push(FieldError::forbidden(
                &sp.child("resources").child("requests"),
                "pod-level resource requests cannot be removed",
            ));
        }
        if resources_removed(n.limits.as_ref(), o.limits.as_ref()) {
            errs.push(FieldError::forbidden(
                &sp.child("resources").child("limits"),
                "pod-level resource limits cannot be removed",
            ));
        }
    }
    if let Some(n) = new_res {
        let old_req = old_res.and_then(|o| o.requests.as_ref());
        let old_lim = old_res.and_then(|o| o.limits.as_ref());
        let old_claims = old_res.map_or(&[][..], |o| o.claims.as_slice());
        let masked_req = drop_cpu_memory_updates(n.requests.as_ref(), old_req);
        let masked_lim = drop_cpu_memory_updates(n.limits.as_ref(), old_lim);
        if !resource_lists_equal(masked_req.as_ref(), old_req)
            || !resource_lists_equal(masked_lim.as_ref(), old_lim)
            || n.claims.as_slice() != old_claims
        {
            errs.push(FieldError::forbidden(
                sp,
                "only cpu and memory resources are mutable at pod-level",
            ));
        }
    }
    errs
}

/// `validatePodResizeContainerOrdering`.
fn validate_resize_ordering(new: &Pod, old: &Pod, sp: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let check = |n: &[Container], o: &[Container], field: &str, errs: &mut ErrorList| {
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
        &mut errs,
    );
    check(
        &new.spec.init_containers,
        &old.spec.init_containers,
        "initContainers",
        &mut errs,
    );
    errs
}

/// Per-container rules of [`validate_pod_resize`]: requests / limits are
/// never removed, only `cpu` / `memory` change, and a non-sidecar init
/// container whose resize policy says `RestartContainer` is not resizable.
fn validate_resized_containers(new: &Pod, old: &Pod, sp: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let (nc, oc) = (
        new.spec.containers.as_deref().unwrap_or_default(),
        old.spec.containers.as_deref().unwrap_or_default(),
    );
    for (i, (n, o)) in new
        .spec
        .init_containers
        .iter()
        .zip(&old.spec.init_containers)
        .enumerate()
    {
        let p = sp.child("initContainers").index(i).child("resources");
        errs.append(validate_container_resize(&n.resources, &o.resources, &p));
    }
    for (i, (n, o)) in nc.iter().zip(oc).enumerate() {
        let p = sp.child("containers").index(i).child("resources");
        errs.append(validate_container_resize(&n.resources, &o.resources, &p));
    }
    for (n, o) in nc.iter().zip(oc) {
        if !only_cpu_memory_changed(n, o) {
            errs.push(FieldError::forbidden(
                sp,
                "only cpu and memory resources are mutable",
            ));
        }
    }
    for (i, (n, o)) in new
        .spec
        .init_containers
        .iter()
        .zip(&old.spec.init_containers)
        .enumerate()
    {
        let ip = sp.child("initContainers").index(i);
        if !only_cpu_memory_changed(n, o) {
            errs.push(FieldError::forbidden(
                &ip,
                "only cpu and memory resources for init or sidecar containers are mutable",
            ));
        }
        if n != o && n.restart_policy.as_deref() != Some("Always") {
            for p in &n.resize_policy {
                if p.restart_policy == RESIZE_RESTART_CONTAINER {
                    errs.push(FieldError::forbidden(
                        &ip,
                        "non-sidecar init containers with a resize policy of RestartContainer cannot be resized",
                    ));
                }
            }
        }
    }
    errs
}

/// `ValidatePodResize` (v1.37 gates: `InPlacePodVerticalScaling`,
/// `InPlacePodVerticalScalingInitContainers`, and
/// `InPlacePodLevelResourcesVerticalScaling` enabled by default;
/// `InPlacePodVerticalScalingMemoryBackedVolumes` off).
///
/// The request is the output of [`drop_non_resize_updates`], so `new` and
/// `old` differ at most in container `resources` / `resizePolicy` and
/// pod-level `spec.resources`:
///
/// * static (mirror) and Windows pods are never resized;
/// * the QoS class must not change;
/// * a pod with a running container whose status lacks `resources` runs on
///   a node without resize support;
/// * pod-level `spec.resources` may be resized in cpu / memory (and never
///   removed, nor mutated on non-cpu/memory resources);
/// * containers are not added, removed, renamed or reordered;
/// * requests / limits are never removed, and only `cpu` / `memory` change;
/// * a non-sidecar init container with a `RestartContainer` resize policy
///   is not resizable; volumes are immutable.
#[must_use]
pub fn validate_pod_resize(new: &Pod, old: &Pod) -> ErrorList {
    let mp = FieldPath::new("metadata");
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &mp);
    errs.append(validate_pod_metadata_and_spec(
        new,
        PodValidationOptions::for_pod_update(old),
    ));
    let single = |msg: &str| {
        let mut only = ErrorList::new();
        only.push(FieldError::forbidden(&FieldPath::new(""), msg));
        only
    };
    if is_mirror_pod(old) {
        return single("static pods cannot be resized");
    }
    if old
        .spec
        .os
        .as_deref()
        .is_some_and(|os| os.name == "windows")
    {
        return single("windows pods cannot be resized");
    }
    let sp = FieldPath::new("spec");
    if get_pod_qos(old) != compute_pod_qos(&new.spec) {
        errs.push(FieldError::invalid(
            &sp,
            &new.status.qos_class,
            "Pod QOS Class may not change as a result of resizing",
        ));
    }
    if !resize_supported(old) {
        errs.push(FieldError::forbidden(
            &sp,
            "Pod running on node without support for resize",
        ));
    }
    if pod_level_resources_set(old) || pod_level_resources_set(new) {
        errs.append(validate_pod_level_resources_resize(new, old, &sp));
    }
    let order = validate_resize_ordering(new, old, &sp);
    if !order.is_empty() {
        errs.append(order);
        return errs;
    }
    errs.append(validate_resized_containers(new, old, &sp));
    let oc = old.spec.containers.as_deref().unwrap_or_default();
    if new.spec.volumes != old.spec.volumes {
        errs.push(FieldError::forbidden(
            &sp.child("volumes"),
            "volumes are immutable on resize when InPlacePodVerticalScalingMemoryBackedVolumes feature gate is disabled",
        ));
    }
    if !errs.is_empty() {
        return errs;
    }
    // Everything but container / pod-level cpu / memory must equal the stored spec.
    let mut munged = new.spec.clone();
    munged.resources.clone_from(&old.spec.resources);
    for (m, o) in munged.containers.iter_mut().flatten().zip(oc) {
        m.resources.clone_from(&o.resources);
    }
    for (m, o) in munged
        .init_containers
        .iter_mut()
        .zip(&old.spec.init_containers)
    {
        m.resources.clone_from(&o.resources);
    }
    if munged != old.spec {
        errs.push(FieldError::forbidden(
            &sp,
            "only cpu and memory resources are mutable",
        ));
    }
    errs
}
