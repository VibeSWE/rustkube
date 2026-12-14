//! F-333: `format` validation against upstream v1.37.3.
//!
//! `f333_formats_golden_{a,b}.tsv` is the differential corpus (`a`: chosen
//! edge cases and the int-or-string arm, `b`: seeded mutations of them).
//! Every line is
//! `<ok>\t<int-or-string>\t<format JSON>\t<value JSON>`, where `ok` is what
//! upstream's own `validation.NewSchemaValidator` + `ValidateCustomResource`
//! (apiextensions-apiserver v0.37.3 built with Go 1.26, the toolchain of
//! v1.37.3) returned for `{"type":"string","format":F}` (or
//! `{"x-kubernetes-int-or-string":true,"format":F}`) and that value.

use std::collections::HashMap;

use rk_dyndoc::DynDoc;

use super::{FormatKind, is_unrecognized_format};
use crate::compile::CompiledSchema;

// NEGCTL: corpus c (F-333 r2 A2-04/A2-05) against the r1 code.
const GOLDEN: [&str; 3] = [
    include_str!("../../tests/fixtures/f333_formats_golden_a.tsv"),
    include_str!("../../tests/fixtures/f333_formats_golden_b.tsv"),
    include_str!("../../tests/fixtures/f333_formats_golden_c.tsv"),
];

fn schema(kind: &str, fmt_json: &str) -> CompiledSchema {
    let node = match kind {
        "1" | "u" => format!(r#"{{"x-kubernetes-int-or-string":true,"format":{fmt_json}}}"#),
        "p" => format!(r#"{{"x-kubernetes-preserve-unknown-fields":true,"format":{fmt_json}}}"#),
        _ => format!(r#"{{"type":"string","format":{fmt_json}}}"#),
    };
    CompiledSchema::from_json_str(&format!(
        r#"{{"type":"object","properties":{{"v":{node}}}}}"#
    ))
    .expect("schema compiles")
}

#[test]
fn f333_formats_match_upstream_golden_corpus() {
    let mut schemas: HashMap<(String, String), CompiledSchema> = HashMap::new();
    let mut mismatches = Vec::new();
    let mut cases = 0usize;
    for line in GOLDEN
        .iter()
        .flat_map(|g| g.lines())
        .filter(|l| !l.is_empty())
    {
        let mut cols = line.splitn(4, '\t');
        let (Some(ok), Some(kind), Some(fmt), Some(value)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            mismatches.push(format!("malformed golden line {line:?}"));
            continue;
        };
        let schema = schemas
            .entry((kind.to_owned(), fmt.to_owned()))
            .or_insert_with(|| schema(kind, fmt));
        let doc = DynDoc::parse_str(&format!(r#"{{"v":{value}}}"#)).expect("golden value parses");
        let errs = schema.validate(&doc);
        cases += 1;
        if errs.is_empty() != (ok == "1") {
            mismatches.push(format!(
                "format {fmt} schema={kind} value {value}: upstream ok={ok}, rk errors {errs:?}"
            ));
        }
    }
    assert!(cases > 1500, "golden corpus too small: {cases}");
    assert!(
        mismatches.is_empty(),
        "{} of {cases} cases differ from upstream:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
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
    let s = schema("s", r#""d-a-t-e""#);
    let errs = s.validate(&DynDoc::parse_str(r#"{"v":"2026-13-01"}"#).expect("p"));
    let msg = errs.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(
        msg,
        [r#"v: Invalid value: "2026-13-01": v in body must be of type d-a-t-e: "2026-13-01""#]
    );
}

#[test]
fn f333_union_integer_arm_skips_string_formats() {
    let s = schema("u", r#""date""#);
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
