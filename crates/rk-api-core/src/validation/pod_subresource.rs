//! What the two pod subresources that write `spec` share
//! (`pods/ephemeralcontainers` here, `pods/resize` in `pod_resize.rs`), and
//! `ComputePodQOS` (`pkg/apis/core/helper/qos/qos.go`), Kubernetes v1.38.0.

use std::collections::BTreeMap;

use rk_api_meta::Quantity;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};

use super::pod::MIRROR_POD_ANNOTATION_KEY;
use crate::core_v1::{Container, EphemeralContainerCommon, Pod, PodSpec, ResourceRequirements};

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

/// `hasQoSComputeResources`: a request or a limit for a resource that the QoS
/// class depends on.
fn has_qos_compute_resources(r: &ResourceRequirements) -> bool {
    [r.requests.as_ref(), r.limits.as_ref()]
        .into_iter()
        .flatten()
        .any(|list| list.contains_key("cpu") || list.contains_key("memory"))
}

/// `qos.ComputePodQOS`: pod-level resources decide when they set `cpu` or
/// `memory`; otherwise init and regular containers are aggregated (any
/// `Burstable`, or a mix of `BestEffort` and `Guaranteed`, makes the pod
/// `Burstable`).
#[must_use]
pub fn compute_pod_qos(spec: &PodSpec) -> &'static str {
    let pod_level = spec.resources.as_deref();
    if let Some(r) = pod_level.filter(|r| has_qos_compute_resources(r)) {
        return requirements_qos(r);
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
pub(super) fn reset_meta_for_status(new: &mut Pod, old: &Pod) {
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

pub(super) fn is_mirror_pod(pod: &Pod) -> bool {
    pod.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(MIRROR_POD_ANNOTATION_KEY))
}

/// `validateAddedContainerName`: a new container may not take the name of a
/// removed one whose status is still there. A name that the new spec holds
/// twice is reported as a duplicate instead.
pub(super) fn validate_added_container_name(
    name: &str,
    new: &PodSpec,
    old: &Pod,
    path: &FieldPath,
) -> ErrorList {
    let status = &old.status;
    let has_status = status
        .init_container_statuses
        .iter()
        .chain(&status.container_statuses)
        .chain(&status.ephemeral_container_statuses)
        .any(|s| s.name == name);
    let named = new
        .init_containers
        .iter()
        .chain(new.containers.iter().flatten())
        .map(|c| c.name.as_str())
        .chain(
            new.ephemeral_containers
                .iter()
                .map(|c| c.ephemeral_container_common.name.as_str()),
        )
        .filter(|n| *n == name)
        .count();
    if !has_status || named > 1 {
        return ErrorList::new();
    }
    let msg = format!(
        "a status for container {name:?} is still present; the name may not be reused until the previous container's status is removed"
    );
    FieldError::forbidden(path, msg).into()
}
