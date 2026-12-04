//! `events.k8s.io/v1` validation: port of `ValidateEventCreate` /
//! `ValidateEventUpdate` from `k8s.io/kubernetes/pkg/apis/core/validation`
//! (Kubernetes v1.37.3) for requests made through `events.k8s.io/v1`, i.e.
//! the legacy checks followed by the strict v1 checks. Paths use the
//! internal (`core.Event`) field names upstream reports (`involvedObject`,
//! `message`, `series.count`, ...).

use crate::events_v1::Event;

pub use rk_api_meta::validation::*;

/// `ReportingInstanceLengthLimit`.
pub const REPORTING_INSTANCE_LENGTH_LIMIT: usize = 128;
/// `ActionLengthLimit`.
pub const ACTION_LENGTH_LIMIT: usize = 128;
/// `ReasonLengthLimit`.
pub const REASON_LENGTH_LIMIT: usize = 128;
/// `NoteLengthLimit`.
pub const NOTE_LENGTH_LIMIT: usize = 1024;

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

/// `legacyValidateEvent` for an event with `eventTime` set (and the
/// namespace agreement rule otherwise).
fn legacy_validate_event(e: &Event) -> ErrorList {
    let mut errs = ErrorList::new();
    let ns = e.metadata.namespace.as_str();
    let inv_ns = e.regarding.namespace.as_str();
    let mismatch = if e.event_time.is_zero() {
        if inv_ns.is_empty() {
            !matches!(ns, "" | "default")
        } else {
            ns != inv_ns
        }
    } else {
        inv_ns.is_empty() && !matches!(ns, "default" | "kube-system")
    };
    if mismatch {
        errs.push(FieldError::invalid(
            &root("involvedObject").child("namespace"),
            inv_ns,
            "does not match event.namespace",
        ));
    }
    if !e.event_time.is_zero() {
        let rc = root("reportingController");
        if e.reporting_controller.is_empty() {
            errs.push(FieldError::required(&rc, ""));
        }
        errs.append(validate_qualified_name(&e.reporting_controller, &rc));
        bounded(
            &e.reporting_instance,
            REPORTING_INSTANCE_LENGTH_LIMIT,
            &root("reportingInstance"),
            &mut errs,
        );
        bounded(&e.action, ACTION_LENGTH_LIMIT, &root("action"), &mut errs);
        bounded(&e.reason, REASON_LENGTH_LIMIT, &root("reason"), &mut errs);
        if e.note.len() > NOTE_LENGTH_LIMIT {
            errs.push(FieldError::invalid(
                &root("message"),
                "",
                format!("can have at most {NOTE_LENGTH_LIMIT} characters"),
            ));
        }
    }
    errs.append(invalid_each(
        &root("namespace"),
        ns,
        is_dns1123_subdomain(ns),
    ));
    errs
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
/// Struct-valued bad values are omitted.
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
    let omitted = || BadValue::Omitted;
    errs.append(immutable(
        &new.regarding,
        &old.regarding,
        "involvedObject",
        omitted,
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
        omitted,
    ));
    errs.append(immutable(
        &new.deprecated_first_timestamp,
        &old.deprecated_first_timestamp,
        "firstTimestamp",
        omitted,
    ));
    errs.append(immutable(
        &new.deprecated_last_timestamp,
        &old.deprecated_last_timestamp,
        "lastTimestamp",
        omitted,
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
    errs.append(immutable(&nt, &ot, "eventTime", omitted));
    errs.append(immutable(&new.action, &old.action, "action", || {
        BadValue::from(&new.action)
    }));
    errs.append(immutable(&new.related, &old.related, "related", omitted));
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
