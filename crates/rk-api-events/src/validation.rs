//! `core/v1` and `events.k8s.io/v1` Event validation: port of
//! `ValidateEventCreate` / `ValidateEventUpdate` / `legacyValidateEvent` from
//! `k8s.io/kubernetes/pkg/apis/core/validation/events.go` (Kubernetes v1.38.0).
//!
//! Upstream switches on the request `GroupVersion`
//! (`pkg/registry/core/event/strategy.go:61-65, 78-83`,
//! `pkg/apis/core/validation/events.go:40-46, 73-79, 137-140`):
//! * `core/v1` (`v1`) runs only `legacyValidateEvent` (reporting controller
//!   field `"reportingComponent"`), followed on create by generic
//!   `rest.ValidateCreate` `ObjectMeta` checks (`rest/create.go:148-160`).
//! * `events.k8s.io/v1` runs `legacyValidateEvent` (field
//!   `"reportingController"`) followed by strict `ValidateObjectMeta`, series,
//!   `eventTime`, `type`, deprecated-unset, and update immutability checks.
//!
//! Paths use the internal (`core.Event`) field names upstream reports
//! (`involvedObject`, `message`, `series.count`, ...).

use crate::events_v1::Event;
use rk_api_core::core_v1::{EventSource, ObjectReference};

pub use rk_api_meta::validation::*;

/// `ReportingInstanceLengthLimit` (`pkg/apis/core/validation/events.go:34`).
pub const REPORTING_INSTANCE_LENGTH_LIMIT: usize = 128;
/// `ActionLengthLimit` (`pkg/apis/core/validation/events.go:35`).
pub const ACTION_LENGTH_LIMIT: usize = 128;
/// `ReasonLengthLimit` (`pkg/apis/core/validation/events.go:36`).
pub const REASON_LENGTH_LIMIT: usize = 128;
/// `NoteLengthLimit` (`pkg/apis/core/validation/events.go:37`).
pub const NOTE_LENGTH_LIMIT: usize = 1024;

/// Request `GroupVersion` switch in upstream `ValidateEventCreate` /
/// `ValidateEventUpdate` / `legacyValidateEvent`
/// (`pkg/apis/core/validation/events.go:43, 76, 138`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventRequestVersion {
    /// Legacy `v1` (`/api/v1/namespaces/<ns>/events`).
    CoreV1,
    /// Strict `events.k8s.io/v1` (`/apis/events.k8s.io/v1/namespaces/<ns>/events`).
    EventsV1,
}

struct LegacyEventView<'a> {
    namespace: &'a str,
    involved_namespace: &'a str,
    event_time_zero: bool,
    reporting_controller: &'a str,
    reporting_instance: &'a str,
    action: &'a str,
    reason: &'a str,
    message: &'a str,
}

fn root(name: &str) -> FieldPath {
    FieldPath::new(name)
}

/// `Required` when empty, `Invalid("", "can have at most N characters")`
/// when too long.
fn bounded(value: &str, limit: usize, path: &FieldPath, errs: &mut ErrorList) {
    if value.is_empty() {
        errs.push(FieldError::required(path, ""));
    }
    if value.len() > limit {
        errs.push(FieldError::invalid(
            path,
            "",
            format!("can have at most {limit} characters"),
        ));
    }
}

/// Shared port of `legacyValidateEvent`
/// (`pkg/apis/core/validation/events.go:132-188`) for both `core/v1` and
/// `events.k8s.io/v1` requests.
fn legacy_validate_event_view(v: &LegacyEventView<'_>, version: EventRequestVersion) -> ErrorList {
    let mut errs = ErrorList::new();
    let reporting_field = match version {
        EventRequestVersion::CoreV1 => "reportingComponent",
        EventRequestVersion::EventsV1 => "reportingController",
    };
    let ns = v.namespace;
    let inv_ns = v.involved_namespace;
    let mismatch = if v.event_time_zero {
        // `events.go:143-155`
        if inv_ns.is_empty() {
            !matches!(ns, "" | "default")
        } else {
            ns != inv_ns
        }
    } else {
        // `events.go:158-160`
        inv_ns.is_empty() && !matches!(ns, "default" | "kube-system")
    };
    if mismatch {
        errs.push(FieldError::invalid(
            &root("involvedObject").child("namespace"),
            inv_ns,
            "does not match event.namespace",
        ));
    }
    if !v.event_time_zero {
        // `events.go:161-185`
        let rc = root(reporting_field);
        if v.reporting_controller.is_empty() {
            errs.push(FieldError::required(&rc, ""));
        }
        errs.append(validate_qualified_name(v.reporting_controller, &rc));
        bounded(
            v.reporting_instance,
            REPORTING_INSTANCE_LENGTH_LIMIT,
            &root("reportingInstance"),
            &mut errs,
        );
        bounded(v.action, ACTION_LENGTH_LIMIT, &root("action"), &mut errs);
        bounded(v.reason, REASON_LENGTH_LIMIT, &root("reason"), &mut errs);
        if v.message.len() > NOTE_LENGTH_LIMIT {
            errs.push(FieldError::invalid(
                &root("message"),
                "",
                format!("can have at most {NOTE_LENGTH_LIMIT} characters"),
            ));
        }
    }
    errs
}

fn core_event_view(e: &rk_api_core::Event) -> LegacyEventView<'_> {
    LegacyEventView {
        namespace: e.metadata.namespace.as_str(),
        involved_namespace: e.involved_object.namespace.as_str(),
        event_time_zero: e.event_time.is_zero(),
        reporting_controller: e.reporting_component.as_str(),
        reporting_instance: e.reporting_instance.as_str(),
        action: e.action.as_str(),
        reason: e.reason.as_str(),
        message: e.message.as_str(),
    }
}

fn legacy_validate_event(e: &Event) -> ErrorList {
    let view = LegacyEventView {
        namespace: e.metadata.namespace.as_str(),
        involved_namespace: e.regarding.namespace.as_str(),
        event_time_zero: e.event_time.is_zero(),
        reporting_controller: e.reporting_controller.as_str(),
        reporting_instance: e.reporting_instance.as_str(),
        action: e.action.as_str(),
        reason: e.reason.as_str(),
        message: e.note.as_str(),
    };
    legacy_validate_event_view(&view, EventRequestVersion::EventsV1)
}

/// `ValidateEventCreate` for `core/v1` requests
/// (`pkg/apis/core/validation/events.go:40-46`,
/// `pkg/registry/core/event/strategy.go:61-65`, and generic
/// `rest.ValidateCreate` in `apiserver/pkg/registry/rest/create.go:145-160`):
/// runs `legacyValidateEvent(..., v1)`, and when that succeeds runs generic
/// `apimachinery` `ObjectMeta` validation (`validate_generic_object_meta` with
/// path-segment name rules) without `core/validation.ValidateObjectMeta`.
#[must_use]
pub fn validate_core_event(e: &rk_api_core::Event) -> ErrorList {
    let mut errs = legacy_validate_event_view(&core_event_view(e), EventRequestVersion::CoreV1);
    if errs.is_empty() {
        errs.append(validate_generic_object_meta(
            &e.metadata,
            true,
            validate_path_segment_name,
            &root("metadata"),
        ));
    }
    errs
}

/// `ValidateEventUpdate` for `core/v1` requests
/// (`pkg/apis/core/validation/events.go:73-79`,
/// `pkg/registry/core/event/strategy.go:78-83`): runs only
/// `legacyValidateEvent(newEvent, v1)`. Generic `ObjectMeta` create/update
/// checks are run by the REST pipeline's `validate_common_fields`.
#[must_use]
pub fn validate_core_event_update(
    new: &rk_api_core::Event,
    _old: &rk_api_core::Event,
) -> ErrorList {
    legacy_validate_event_view(&core_event_view(new), EventRequestVersion::CoreV1)
}

/// `validateV1EventSeries`.
fn validate_series(e: &Event) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(s) = e.series.as_deref() {
        if s.count < 2 {
            errs.push(FieldError::invalid(
                &root("series.count"),
                "",
                "should be at least 2",
            ));
        }
        if s.last_observed_time.is_zero() {
            errs.push(FieldError::required(&root("series.lastObservedTime"), ""));
        }
    }
    errs
}

/// `ValidateEventCreate` (`events.k8s.io/v1`): legacy checks, then a
/// namespaced DNS-subdomain name, series, a set `eventTime`, `type` of
/// `Normal` / `Warning`, and unset deprecated fields.
#[must_use]
pub fn validate_event(e: &Event) -> ErrorList {
    let mut errs = legacy_validate_event(e);
    errs.append(validate_object_meta(
        &e.metadata,
        true,
        name_is_dns_subdomain,
        &root("metadata"),
    ));
    errs.append(validate_series(e));
    if e.event_time.is_zero() {
        errs.push(FieldError::required(&root("eventTime"), ""));
    }
    if !matches!(e.type_.as_str(), "Normal" | "Warning") {
        errs.push(FieldError::invalid(
            &root("type"),
            "",
            format!("has invalid value: {}", e.type_),
        ));
    }
    const UNSET: &str = "needs to be unset";
    if !e.deprecated_first_timestamp.is_zero() {
        errs.push(FieldError::invalid(&root("firstTimestamp"), "", UNSET));
    }
    if !e.deprecated_last_timestamp.is_zero() {
        errs.push(FieldError::invalid(&root("lastTimestamp"), "", UNSET));
    }
    if e.deprecated_count != 0 {
        errs.push(FieldError::invalid(&root("count"), "", UNSET));
    }
    if !e.deprecated_source.component.is_empty() || !e.deprecated_source.host.is_empty() {
        errs.push(FieldError::invalid(&root("source"), "", UNSET));
    }
    errs
}

/// `json.Marshal` of the internal `core.ObjectReference`
/// (`pkg/apis/core/types.go`). `ErrorBody` renders a struct bad value this
/// way; the internal type has no JSON tags, so the Go field names appear and
/// empty fields are kept.
#[cold]
#[inline(never)]
fn object_reference_bad(r: &ObjectReference) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"Kind\":{},\"Namespace\":{},\"Name\":{},\"UID\":{},\"APIVersion\":{},\"ResourceVersion\":{},\"FieldPath\":{}}}",
        json_quote(&r.kind),
        json_quote(&r.namespace),
        json_quote(&r.name),
        json_quote(&r.uid),
        json_quote(&r.api_version),
        json_quote(&r.resource_version),
        json_quote(&r.field_path),
    ))
}

/// `json.Marshal` of the internal, untagged `core.EventSource`.
#[cold]
#[inline(never)]
fn event_source_bad(s: &EventSource) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"Component\":{},\"Host\":{}}}",
        json_quote(&s.component),
        json_quote(&s.host),
    ))
}

fn immutable<T: PartialEq + ?Sized>(
    new: &T,
    old: &T,
    name: &str,
    value: impl FnOnce() -> BadValue,
) -> ErrorList {
    validate_immutable_field(new, old, &root(name), value)
}

/// `ValidateEventUpdate` (`events.k8s.io/v1`): legacy checks, metadata
/// update rules, series re-validation when changed, and immutability of
/// everything but `series` (`eventTime` compared at microsecond precision).
/// Struct-valued bad values are rendered as upstream's `ErrorBody` does, from
/// the internal `core.Event` field types.
#[must_use]
pub fn validate_event_update(new: &Event, old: &Event) -> ErrorList {
    let mut errs = legacy_validate_event(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &root("metadata"),
    ));
    if new.series != old.series {
        errs.append(validate_series(new));
    }
    errs.append(immutable(
        &new.regarding,
        &old.regarding,
        "involvedObject",
        || object_reference_bad(&new.regarding),
    ));
    errs.append(immutable(&new.reason, &old.reason, "reason", || {
        BadValue::from(&new.reason)
    }));
    errs.append(immutable(&new.note, &old.note, "message", || {
        BadValue::from(&new.note)
    }));
    errs.append(immutable(
        &new.deprecated_source,
        &old.deprecated_source,
        "source",
        || event_source_bad(&new.deprecated_source),
    ));
    errs.append(immutable(
        &new.deprecated_first_timestamp,
        &old.deprecated_first_timestamp,
        "firstTimestamp",
        || BadValue::from(&new.deprecated_first_timestamp),
    ));
    errs.append(immutable(
        &new.deprecated_last_timestamp,
        &old.deprecated_last_timestamp,
        "lastTimestamp",
        || BadValue::from(&new.deprecated_last_timestamp),
    ));
    errs.append(immutable(
        &new.deprecated_count,
        &old.deprecated_count,
        "count",
        || BadValue::from(new.deprecated_count),
    ));
    errs.append(immutable(&new.reason, &old.reason, "reason", || {
        BadValue::from(&new.reason)
    }));
    errs.append(immutable(&new.type_, &old.type_, "type", || {
        BadValue::from(&new.type_)
    }));
    let (nt, ot) = (
        new.event_time.truncate_to_micros(),
        old.event_time.truncate_to_micros(),
    );
    errs.append(immutable(&nt, &ot, "eventTime", || {
        BadValue::from(&new.event_time)
    }));
    errs.append(immutable(&new.action, &old.action, "action", || {
        BadValue::from(&new.action)
    }));
    errs.append(immutable(&new.related, &old.related, "related", || {
        new.related
            .as_deref()
            .map_or(BadValue::Null, object_reference_bad)
    }));
    errs.append(immutable(
        &new.reporting_controller,
        &old.reporting_controller,
        "reportingController",
        || BadValue::from(&new.reporting_controller),
    ));
    errs.append(immutable(
        &new.reporting_instance,
        &old.reporting_instance,
        "reportingInstance",
        || BadValue::from(&new.reporting_instance),
    ));
    errs
}
