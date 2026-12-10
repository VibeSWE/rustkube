//! Node-aware `PodResizeValidator` admission for `pods/resize`
//! (upstream `plugin/pkg/admission/podresize/admission.go`).
//!
//! Enforces that a bound pod's resized CPU and memory requests do not exceed
//! the bound `Node`'s total `status.allocatable` (and that the node exists and
//! runs Linux). Resizes that fit the node's total allocatable still pass
//! admission so the kubelet can legitimately `Defer` them when other pods
//! currently occupy node capacity.

use rk_api_core::{Container, Node, Pod};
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

fn try_milli(pod_name: &str, field: &str, q: Option<&Quantity>) -> ApiResult<i64> {
    let Some(q) = q else {
        return Ok(0);
    };
    q.as_milli_i64().filter(|v| *v >= 0).ok_or_else(|| {
        forbidden_resize(
            pod_name,
            &format!("unrepresentable {field} quantity {:?}", q.as_str()),
            Some(REASON_NODE_CAPACITY),
        )
    })
}

fn try_bytes(pod_name: &str, field: &str, q: Option<&Quantity>) -> ApiResult<i64> {
    let Some(q) = q else {
        return Ok(0);
    };
    q.as_bytes_i64().filter(|v| *v >= 0).ok_or_else(|| {
        forbidden_resize(
            pod_name,
            &format!("unrepresentable {field} quantity {:?}", q.as_str()),
            Some(REASON_NODE_CAPACITY),
        )
    })
}

fn checked_add(pod_name: &str, resource: &str, a: i64, b: i64) -> ApiResult<i64> {
    a.checked_add(b).ok_or_else(|| {
        forbidden_resize(
            pod_name,
            &format!("aggregate {resource} request overflows i64"),
            Some(REASON_NODE_CAPACITY),
        )
    })
}

fn is_sidecar(c: &Container) -> bool {
    c.restart_policy.as_deref() == Some("Always")
}

/// Upstream `resource.PodRequests` for `(cpu_milli, memory_bytes)`, rejecting
/// unrepresentable or overflowing quantities.
fn pod_requests(pod: &Pod) -> ApiResult<(i64, i64)> {
    let name = pod.metadata.name.as_str();
    let req = |prefix: &str, c: &Container| -> ApiResult<(i64, i64)> {
        let r = c.resources.requests.as_ref();
        Ok((
            try_milli(
                name,
                &format!("{prefix}[{}].requests.cpu", c.name),
                r.and_then(|m| m.get("cpu")),
            )?,
            try_bytes(
                name,
                &format!("{prefix}[{}].requests.memory", c.name),
                r.and_then(|m| m.get("memory")),
            )?,
        ))
    };
    let (mut cpu, mut mem) = (0i64, 0i64);
    for c in pod.spec.containers.iter().flatten() {
        let (c_cpu, c_mem) = req("containers", c)?;
        cpu = checked_add(name, "cpu", cpu, c_cpu)?;
        mem = checked_add(name, "memory", mem, c_mem)?;
    }
    let (mut side_cpu, mut side_mem) = (0i64, 0i64);
    let (mut init_cpu, mut init_mem) = (0i64, 0i64);
    for c in &pod.spec.init_containers {
        let (c_cpu, c_mem) = req("initContainers", c)?;
        if is_sidecar(c) {
            side_cpu = checked_add(name, "cpu", side_cpu, c_cpu)?;
            side_mem = checked_add(name, "memory", side_mem, c_mem)?;
            init_cpu = init_cpu.max(side_cpu);
            init_mem = init_mem.max(side_mem);
        } else {
            init_cpu = init_cpu.max(checked_add(name, "cpu", c_cpu, side_cpu)?);
            init_mem = init_mem.max(checked_add(name, "memory", c_mem, side_mem)?);
        }
    }
    cpu = checked_add(name, "cpu", cpu, side_cpu)?.max(init_cpu);
    mem = checked_add(name, "memory", mem, side_mem)?.max(init_mem);
    if let Some(r) = pod
        .spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
    {
        if let Some(q) = r.get("cpu") {
            cpu = try_milli(name, "spec.resources.requests.cpu", Some(q))?;
        }
        if let Some(q) = r.get("memory") {
            mem = try_bytes(name, "spec.resources.requests.memory", Some(q))?;
        }
    }
    if let Some(o) = pod.spec.overhead.as_ref() {
        cpu = checked_add(
            name,
            "cpu",
            cpu,
            try_milli(name, "spec.overhead.cpu", o.get("cpu"))?,
        )?;
        mem = checked_add(
            name,
            "memory",
            mem,
            try_bytes(name, "spec.overhead.memory", o.get("memory"))?,
        )?;
    }
    Ok((cpu, mem))
}

/// Validates a bound `pods/resize` update against its target `Node`
/// (upstream `PodResizeValidator.Validate` + `validatePodResize`).
///
/// # Errors
/// `403 Forbidden` when the bound node is missing, non-Linux
/// ([`REASON_UNSUPPORTED_PLATFORM`]), or has less total `status.allocatable`
/// CPU/memory than the pod's resized requests ([`REASON_NODE_CAPACITY`]).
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
    let (req_cpu, req_mem) = pod_requests(pod)?;
    let alloc = node.status.allocatable.as_ref();
    let alloc_cpu = try_milli(
        pod_name,
        "node.status.allocatable.cpu",
        alloc.and_then(|m| m.get("cpu")),
    )?;
    let alloc_mem = try_bytes(
        pod_name,
        "node.status.allocatable.memory",
        alloc.and_then(|m| m.get("memory")),
    )?;
    let mut exceeded = Vec::new();
    if req_cpu > alloc_cpu {
        exceeded.push(format!(
            "cpu, requested: {req_cpu}, allocatable: {alloc_cpu}"
        ));
    }
    if req_mem > alloc_mem {
        exceeded.push(format!(
            "memory, requested: {req_mem}, allocatable: {alloc_mem}"
        ));
    }
    if !exceeded.is_empty() {
        return Err(forbidden_resize(
            pod_name,
            &format!(
                "node didn't have enough allocatable resources: {}",
                exceeded.join("; ")
            ),
            Some(REASON_NODE_CAPACITY),
        ));
    }
    Ok(())
}
