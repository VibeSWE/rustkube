//! F-333: `format` names, errors, the int-or-string arm and ratcheting
//! against upstream v1.37.3.

use rk_dyndoc::DynDoc;

use super::{FormatKind, is_unrecognized_format};
use crate::compile::CompiledSchema;

fn schema(union: bool, fmt_json: &str) -> CompiledSchema {
    let node = if union {
        format!(r#"{{"x-kubernetes-int-or-string":true,"format":{fmt_json}}}"#)
    } else {
        format!(r#"{{"type":"string","format":{fmt_json}}}"#)
    };
    CompiledSchema::from_json_str(&format!(
        r#"{{"type":"object","properties":{{"v":{node}}}}}"#
    ))
    .expect("schema compiles")
}

#[test]
fn f333_format_names_normalize_like_upstream() {
    for (name, kind) in [
        ("date-time", FormatKind::DateTime),
        ("datetime", FormatKind::DateTime),
        ("d-a-t-e", FormatKind::Date),
        ("k8s-short-name", FormatKind::K8sShortName),
        ("k8sshortname", FormatKind::K8sShortName),
        ("bson-object-id", FormatKind::BsonObjectId),
        ("int32", FormatKind::Int32),
        ("int-32", FormatKind::Other),
        ("Date", FormatKind::Other),
        ("custom-x", FormatKind::Other),
    ] {
        assert_eq!(FormatKind::parse(name), kind, "{name}");
    }
    // strategy.go:126-197 / formats.go:126-155.
    assert!(is_unrecognized_format("string", "custom-x"));
    assert!(is_unrecognized_format("", "int32"));
    assert!(is_unrecognized_format("string", "int32"));
    assert!(!is_unrecognized_format("string", "date-time"));
    assert!(!is_unrecognized_format("", "hostname"));
    assert!(!is_unrecognized_format("integer", "int64"));
    assert!(is_unrecognized_format("integer", "date"));
    assert!(!is_unrecognized_format("number", "double"));
    assert!(is_unrecognized_format("number", "int32"));
    assert!(is_unrecognized_format("boolean", "byte"));
    assert!(is_unrecognized_format("object", "date"));
    assert!(!is_unrecognized_format("object", ""));
}

#[test]
fn f333_error_quotes_the_format_as_written() {
    let s = schema(false, r#""d-a-t-e""#);
    let errs = s.validate(&DynDoc::parse_str(r#"{"v":"2026-13-01"}"#).expect("p"));
    let msg = errs.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(
        msg,
        [r#"v: Invalid value: "2026-13-01": v in body must be of type d-a-t-e: "2026-13-01""#]
    );
}

#[test]
fn f333_union_integer_arm_skips_string_formats() {
    let s = schema(true, r#""date""#);
    assert!(
        s.validate(&DynDoc::parse_str(r#"{"v":5}"#).expect("p"))
            .is_empty()
    );
    assert!(
        !s.validate(&DynDoc::parse_str(r#"{"v":"5"}"#).expect("p"))
            .is_empty()
    );
    assert!(
        s.validate(&DynDoc::parse_str(r#"{"v":"2026-02-28"}"#).expect("p"))
            .is_empty()
    );
}

/// Upstream ratchets format errors on unchanged values
/// (`validation.go:120-126`, `CRDValidationRatcheting` locked on).
#[test]
fn f333_unchanged_invalid_values_ratchet_on_update() {
    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{"host":{"type":"string","format":"hostname"},"n":{"type":"integer"}}}"#,
    )
    .expect("schema");
    let old = DynDoc::parse_str(r#"{"host":"a b","n":1}"#).expect("p");
    assert_eq!(s.validate(&old).len(), 1, "stored value is invalid today");
    let other_field = DynDoc::parse_str(r#"{"host":"a b","n":2}"#).expect("p");
    assert!(s.validate_update(&other_field, &old).is_empty());
    let changed = DynDoc::parse_str(r#"{"host":"c d","n":2}"#).expect("p");
    assert_eq!(s.validate_update(&changed, &old).len(), 1);
    let fixed = DynDoc::parse_str(r#"{"host":"example.com","n":2}"#).expect("p");
    assert!(s.validate_update(&fixed, &old).is_empty());
}
