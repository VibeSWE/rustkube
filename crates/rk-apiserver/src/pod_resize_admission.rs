//! Node-aware `PodResizeValidator` admission for `pods/resize`
//! (upstream `plugin/pkg/admission/podresize/admission.go`).
//!
//! Enforces that a bound pod's resized CPU and memory requests do not exceed
//! the bound `Node`'s total `status.allocatable` (and that the node exists and
//! runs Linux). Resizes that fit the node's total allocatable still pass
//! admission so the kubelet can legitimately `Defer` them when other pods
//! currently occupy node capacity, and so does one that changes no request
//! (only limits).

use std::collections::BTreeMap;

use rk_api_core::resource::{PodResourcesOptions, pod_requests};
use rk_api_core::{Container, Node, Pod, ResourceRequirements};
use rk_api_meta::{Quantity, Status, StatusCause, StatusDetails};

use crate::error::{ApiError, ApiResult, gr};

/// Canonical upstream admission plugin name.
pub const PLUGIN_NAME: &str = "PodResizeValidator";
/// Cause type for a resize exceeding node total allocatable capacity.
pub const REASON_NODE_CAPACITY: &str = "NodeCapacity";
/// Cause type for a resize targeting a non-Linux node.
pub const REASON_UNSUPPORTED_PLATFORM: &str = "UnsupportedPlatform";

const LABEL_OS_STABLE: &str = "kubernetes.io/os";

#[cold]
#[inline(never)]
fn forbidden_resize(pod_name: &str, message: &str, cause: Option<&str>) -> ApiError {
    let mut status = Status::forbidden(gr("", "pods"), pod_name, message);
    if let Some(ty) = cause {
        let details = status
            .details
            .get_or_insert_with(|| Box::new(StatusDetails::default()));
        details.causes.push(StatusCause {
            reason: ty.to_owned(),
            ..StatusCause::default()
        });
    }
    ApiError::from_status(status)
}

/// The requests that count for [`requests_changed`]: none and empty are equal.
fn requests(r: &ResourceRequirements) -> Option<&BTreeMap<String, Quantity>> {
    r.requests.as_ref().filter(|r| !r.is_empty())
}

/// `requestsChanged`: whether the pod-level requests or the requests of a
/// container differ, or a container with requests was added or removed.
fn requests_changed(old: &Pod, new: &Pod) -> bool {
    fn pod_level(pod: &Pod) -> Option<&BTreeMap<String, Quantity>> {
        pod.spec.resources.as_deref().and_then(requests)
    }
    fn of_any_container(old: &[Container], new: &[Container]) -> bool {
        let stored = |name: &str| old.iter().find(|c| c.name == name);
        let kept = |name: &str| new.iter().any(|c| c.name == name);
        new.iter().any(|c| {
            let stored = stored(&c.name).and_then(|c| requests(&c.resources));
            requests(&c.resources) != stored
        }) || old
            .iter()
            .any(|c| !kept(&c.name) && requests(&c.resources).is_some())
    }
    pod_level(old) != pod_level(new)
        || of_any_container(&old.spec.init_containers, &new.spec.init_containers)
        || of_any_container(
            old.spec.containers.as_deref().unwrap_or_default(),
            new.spec.containers.as_deref().unwrap_or_default(),
        )
}

/// `validateRequestsWithinAllocatable`: the message for the CPU and memory
/// requests of `pod`, counting what its DRA drivers added, that exceed
/// `allocatable`.
///
/// # Errors
/// The message, also when the requests do not add up to a [`Quantity`].
pub fn validate_requests_within_allocatable(
    pod: &Pod,
    allocatable: Option<&BTreeMap<String, Quantity>>,
) -> Result<(), String> {
    type Value = fn(&Quantity) -> Option<i64>;
    let requests = pod_requests(
        pod,
        PodResourcesOptions {
            use_extra_node_allocatable_resources: true,
            ..PodResourcesOptions::default()
        },
    )?;
    let checked: [(&str, Value); 2] = [
        ("cpu", Quantity::as_milli_i64),
        ("memory", Quantity::as_bytes_i64),
    ];
    let zero = Quantity::default();
    let mut exceeded = Vec::new();
    for (name, value) in checked {
        let requested = requests.get(name).unwrap_or(&zero);
        let allocatable = allocatable.and_then(|m| m.get(name)).unwrap_or(&zero);
        if requested > allocatable {
            exceeded.push(format!(
                "{name}, requested: {}, allocatable: {}",
                value(requested).unwrap_or(i64::MAX),
                value(allocatable).unwrap_or(i64::MAX)
            ));
        }
    }
    if exceeded.is_empty() {
        return Ok(());
    }
    Err(format!(
        "node didn't have enough allocatable resources: {}",
        exceeded.join("; ")
    ))
}

/// Validates a bound `pods/resize` update against its target `Node`
/// (upstream `PodResizeValidator.Validate` + `validatePodResize`).
///
/// # Errors
/// `403 Forbidden` when the bound node is missing, non-Linux
/// ([`REASON_UNSUPPORTED_PLATFORM`]), or has less total `status.allocatable`
/// CPU/memory than the pod's changed requests ([`REASON_NODE_CAPACITY`]).
pub fn validate_pod_resize_against_node(
    pod: &Pod,
    old_pod: &Pod,
    node: Option<&Node>,
) -> ApiResult<()> {
    if pod.spec.node_name.is_empty() {
        return Ok(());
    }
    if old_pod.metadata.generation == pod.metadata.generation {
        return Ok(());
    }
    let pod_name = pod.metadata.name.as_str();
    let Some(node) = node else {
        return Err(forbidden_resize(
            pod_name,
            &format!("node {:?} not found", pod.spec.node_name),
            None,
        ));
    };
    if let Some(os) = node
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL_OS_STABLE))
    {
        if os != "linux" {
            return Err(forbidden_resize(
                pod_name,
                &format!(
                    "pod resize is only supported on linux nodes, node {:?} is {os:?}",
                    node.metadata.name
                ),
                Some(REASON_UNSUPPORTED_PLATFORM),
            ));
        }
    }
    if requests_changed(old_pod, pod) {
        validate_requests_within_allocatable(pod, node.status.allocatable.as_ref())
            .map_err(|message| forbidden_resize(pod_name, &message, Some(REASON_NODE_CAPACITY)))?;
    }
    Ok(())
}
