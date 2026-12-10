//! API payloads the scheduler writes: the `pods/binding` body, `core/v1`
//! `Event`s (`Scheduled` / `FailedScheduling`), the strategic-merge
//! `pods/status` patch setting `PodScheduled=False` (`Unschedulable` /
//! `SchedulerError`) guarded by `metadata.uid` + `metadata.resourceVersion`
//! preconditions, and the pure decision helpers for ambiguous-bind
//! reconciliation and obsolete-report detection.

use std::time::SystemTime;

use rk_api_core::core_v1::{Binding, Event, EventSource, ObjectReference, Pod};
use rk_api_meta::{ObjectMeta, Time, write_json_string};
use rk_client_api::{ClientError, ClientErrorKind, ResourceObject};

use crate::objects::{BindingObject, EventObject};

/// `PodScheduled` condition type.
pub const CONDITION_POD_SCHEDULED: &str = "PodScheduled";
/// `PodReasonUnschedulable`.
pub const REASON_UNSCHEDULABLE: &str = "Unschedulable";
/// `FailedScheduling` event reason.
pub const REASON_FAILED_SCHEDULING: &str = "FailedScheduling";
/// `Scheduled` event reason.
pub const REASON_SCHEDULED: &str = "Scheduled";
/// `Preempted` event reason (recorded on each evicted victim pod).
pub const REASON_PREEMPTED: &str = "Preempted";
/// `SchedulerError` condition reason (bind / internal failure).
pub const REASON_SCHEDULER_ERROR: &str = "SchedulerError";

/// `v1.Binding{ObjectMeta{ns, name, uid, resourceVersion}, Target{Kind: "Node", Name: node}}`.
#[must_use]
pub fn binding_for(pod: &Pod, node: &str) -> BindingObject {
    BindingObject(Binding {
        type_meta: BindingObject::type_meta(),
        metadata: ObjectMeta {
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            resource_version: pod.metadata.resource_version.clone(),
            ..ObjectMeta::default()
        },
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: node.to_owned(),
            ..ObjectReference::default()
        },
    })
}

/// Event type (`Normal` / `Warning`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EventType {
    /// `Normal`.
    Normal,
    /// `Warning`.
    Warning,
}

impl EventType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
        }
    }
}

/// A `core/v1` `Event` about `pod` (`involvedObject` = the pod), named
/// `<pod>.<unique hex>` like `record.EventRecorder`.
#[must_use]
pub fn pod_event(
    pod: &Pod,
    component: &str,
    event_type: EventType,
    reason: &str,
    action: &str,
    message: &str,
    unique: u64,
) -> EventObject {
    let now = Time::from_system_time(SystemTime::now());
    EventObject(Event {
        type_meta: EventObject::type_meta(),
        metadata: ObjectMeta {
            namespace: pod.metadata.namespace.clone(),
            name: format!("{}.{unique:x}", pod.metadata.name),
            ..ObjectMeta::default()
        },
        involved_object: ObjectReference {
            kind: "Pod".to_owned(),
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            api_version: "v1".to_owned(),
            resource_version: pod.metadata.resource_version.clone(),
            ..ObjectReference::default()
        },
        reason: reason.to_owned(),
        message: message.to_owned(),
        source: EventSource {
            component: component.to_owned(),
            host: String::new(),
        },
        first_timestamp: now,
        last_timestamp: now,
        count: 1,
        type_: event_type.as_str().to_owned(),
        action: action.to_owned(),
        reporting_component: component.to_owned(),
        ..Event::default()
    })
}

/// `true` when `pod` already carries `PodScheduled=False/Unschedulable` with
/// `message` (upstream skips the redundant status patch).
#[must_use]
pub fn has_unschedulable_condition(pod: &Pod, message: &str) -> bool {
    has_pod_scheduled_false(pod, REASON_UNSCHEDULABLE, message)
}

/// `true` when `pod` already carries `PodScheduled=False` with `reason` and
/// `message`.
#[must_use]
pub fn has_pod_scheduled_false(pod: &Pod, reason: &str, message: &str) -> bool {
    pod.status.conditions.iter().any(|c| {
        c.type_ == CONDITION_POD_SCHEDULED
            && c.status == "False"
            && c.reason == reason
            && c.message == message
    })
}

/// Strategic-merge patch body for `pods/status` (conditions merge on
/// `type`): `PodScheduled=False`, `reason`, `message`, with optional
/// `status.nominatedNodeName` update (`Some(name)` to set, `Some("")` to clear,
/// `None` to leave untouched) and `metadata.uid` + `metadata.resourceVersion`
/// preconditions.
#[must_use]
pub fn pod_status_patch_with_nomination(
    uid: &str,
    resource_version: &str,
    reason: &str,
    message: &str,
    nominated_node: Option<&str>,
    now: SystemTime,
) -> Vec<u8> {
    let extra = nominated_node.map_or(0, |n| 32 + n.len());
    let mut out =
        Vec::with_capacity(224 + message.len() + uid.len() + resource_version.len() + extra);
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"#);
    if let Some(node) = nominated_node {
        out.extend_from_slice(br#""nominatedNodeName":"#);
        write_json_string(node, &mut out);
        out.push(b',');
    }
    out.extend_from_slice(br#""conditions":[{"type":"PodScheduled","status":"False","reason":"#);
    write_json_string(reason, &mut out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(message, &mut out);
    out.extend_from_slice(br#","lastProbeTime":null,"lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}]}}"#);
    out
}

/// Upstream `DisruptionTarget` condition reason set on scheduler-preempted
/// victims.
pub const REASON_PREEMPTION_BY_SCHEDULER: &str = "PreemptionByScheduler";

/// Strategic-merge patch body for a victim's `pods/status` adding
/// `DisruptionTarget=True` (reason `PreemptionByScheduler`) before its
/// deletion, with a `metadata.uid` precondition.
#[must_use]
pub fn disruption_target_patch(uid: &str, scheduler: &str, now: SystemTime) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + uid.len() + scheduler.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(
        br#"},"status":{"conditions":[{"type":"DisruptionTarget","status":"True","reason":"#,
    );
    write_json_string(REASON_PREEMPTION_BY_SCHEDULER, &mut out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(
        &format!("{scheduler}: preempting to accommodate a higher priority pod"),
        &mut out,
    );
    out.extend_from_slice(br#","lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}]}}"#);
    out
}

/// Strategic-merge patch body for `pods/status` clearing a stale
/// `status.nominatedNodeName` (e.g. once the pod has been bound).
#[must_use]
pub fn clear_nominated_node_patch(uid: &str, resource_version: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + uid.len() + resource_version.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    if !resource_version.is_empty() {
        out.extend_from_slice(br#","resourceVersion":"#);
        write_json_string(resource_version, &mut out);
    }
    out.extend_from_slice(br#"},"status":{"nominatedNodeName":""}}"#);
    out
}

/// Strategic-merge patch body for `pods/status` (conditions merge on
/// `type`): `PodScheduled=False`, `reason`, `message`, with
/// `metadata.uid` + `metadata.resourceVersion` preconditions so the
/// apiserver rejects (`409 Conflict`) a patch computed from a stale or
/// recreated pod.
#[must_use]
pub fn pod_scheduled_false_patch(
    uid: &str,
    resource_version: &str,
    reason: &str,
    message: &str,
    now: SystemTime,
) -> Vec<u8> {
    pod_status_patch_with_nomination(uid, resource_version, reason, message, None, now)
}

/// [`pod_scheduled_false_patch`] with reason `Unschedulable`.
#[must_use]
pub fn unschedulable_status_patch(pod: &Pod, message: &str, now: SystemTime) -> Vec<u8> {
    pod_scheduled_false_patch(
        &pod.metadata.uid,
        &pod.metadata.resource_version,
        REASON_UNSCHEDULABLE,
        message,
        now,
    )
}

/// `true` while a status report computed from `reported` still applies to
/// the cached `current` pod: same UID, same `resourceVersion`, still
/// unassigned. Otherwise the report is obsolete and must be dropped.
#[must_use]
pub fn report_is_current(current: Option<&Pod>, reported: &Pod) -> bool {
    current.is_some_and(|c| {
        c.metadata.uid == reported.metadata.uid
            && c.metadata.resource_version == reported.metadata.resource_version
            && c.spec.node_name.is_empty()
    })
}

/// `true` when a failed `pods/binding` call may still have been persisted,
/// so its outcome must be reconciled with a `GET` of the pod instead of
/// releasing the assumption immediately:
///
/// * transport, timeout, cancellation and stream-closure errors (the request
///   may have reached the apiserver);
/// * **response decode** errors ([`ClientErrorKind::Codec`]: the binding
///   was sent, only its `Status` reply could not be decoded);
/// * `429` and **every** `5xx` status (`500..=599`), including codes with an
///   unrecognized reason such as a proxy's `502 Bad Gateway`.
///
/// Only request-side argument errors and definite `4xx` rejections (e.g.
/// `409 Conflict`, `404`) are unambiguous failures.
#[must_use]
pub fn bind_error_is_ambiguous(e: &ClientError) -> bool {
    match e.kind() {
        ClientErrorKind::InvalidArgument => false,
        ClientErrorKind::Transport
        | ClientErrorKind::Codec
        | ClientErrorKind::Timeout
        | ClientErrorKind::Cancelled
        | ClientErrorKind::StreamClosed => true,
        ClientErrorKind::ApiStatus => {
            e.is_retryable() || e.status_code().is_some_and(|c| (500..=599).contains(&c))
        }
    }
}

/// Result of reconciling an ambiguous `pods/binding` error
/// ([`bind_error_is_ambiguous`]: the bind may or may not have been
/// persisted).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BindVerdict {
    /// The pod (same UID) is bound to the chosen node: the bind landed.
    Bound,
    /// The pod (same UID) is bound to another node: a competing bind won, so
    /// this attempt's node assumption must be dropped while preserving the
    /// running pod's claim reservations.
    BoundElsewhere,
    /// Definitely not bound to any node and never will be by this request
    /// (gone, recreated, terminating / terminal): forget assumption and claims.
    NotBound,
    /// Could not observe the pod, or the same UID is still pending (the
    /// request may yet commit): keep the assumption until the TTL.
    Unknown,
}

/// Decides an ambiguous bind from a fresh `GET` of the pod (`None` = `404`).
///
/// If the same pod UID is already bound to another node, returns
/// [`BindVerdict::BoundElsewhere`] so the caller drops only its own node
/// assumption without rolling back the running pod's DRA claim reservations
/// (matching the expiry path).
///
/// If the same pod UID is still observed pending (`spec.nodeName` empty, not
/// deleting, not terminal), the in-flight `pods/binding` request may still
/// commit on the apiserver: classify as [`BindVerdict::Unknown`] so the bind
/// ticket keeps reconciling rather than prematurely rolling back DRA claims.
#[must_use]
pub fn bind_verdict(observed: Option<&Pod>, uid: &str, node: &str) -> BindVerdict {
    match observed {
        Some(p) if p.metadata.uid == uid && p.spec.node_name == node => BindVerdict::Bound,
        Some(p) if p.metadata.uid == uid && !p.spec.node_name.is_empty() => {
            BindVerdict::BoundElsewhere
        }
        Some(p)
            if p.metadata.uid == uid
                && p.spec.node_name.is_empty()
                && p.metadata.deletion_timestamp.is_none()
                && !matches!(p.status.phase.as_str(), "Succeeded" | "Failed") =>
        {
            BindVerdict::Unknown
        }
        _ => BindVerdict::NotBound,
    }
}
