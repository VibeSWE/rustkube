//! F-333: `format` validation against upstream v1.37.3.
//!
//! `f333_formats_golden_{a,b,c}.tsv` is the differential corpus (`a`: chosen
//! edge cases and the int-or-string arm, `b`: seeded mutations of them, `c`:
//! arrays on a string node, untyped `x-kubernetes-preserve-unknown-fields`
//! nodes, and `hostname` characters whose Unicode 15 and 16 categories
//! differ, U+1FAE8/U+1FAE9 among them; F-333 audit2 A2-04/A2-05).
//! Every line is `<ok>\t<schema>\t<format JSON>\t<value JSON>`, where `ok`
//! is what upstream's own `validation.NewSchemaValidator` +
//! `ValidateCustomResource` (apiextensions-apiserver v0.37.3 built with Go
//! 1.26, the toolchain of v1.37.3) returned for that value under
//! `{"type":"string","format":F}` (schema `0` or `s`),
//! `{"x-kubernetes-int-or-string":true,"format":F}` (`1` or `u`) or
//! `{"x-kubernetes-preserve-unknown-fields":true,"format":F}` (`p`).

use std::collections::HashMap;

use rk_dyndoc::DynDoc;

use super::{FormatKind, is_unrecognized_format};
use crate::compile::CompiledSchema;
use crate::error::ValidationErrorKind;

const GOLDEN: [&str; 3] = [
    include_str!("../../tests/fixtures/f333_formats_golden_a.tsv"),
    include_str!("../../tests/fixtures/f333_formats_golden_b.tsv"),
    include_str!("../../tests/fixtures/f333_formats_golden_c.tsv"),
];

/// The golden corpus' schema column.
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
    assert!(cases > 1850, "golden corpus too small: {cases}");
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

/// F-333 audit2 A2-06/A2-07: a format error is `FieldValueTypeInvalid` and
/// quotes like Go `%q` (`\a`, not Rust's `\u{7}`).
#[test]
fn f333_r2_format_errors_are_type_invalid_and_go_quoted() {
    let s = schema("s", r#""hostname""#);
    let errs = s.validate(&DynDoc::parse_str(r#"{"v":"a\u0007b"}"#).expect("p"));
    let got: Vec<_> = errs
        .iter()
        .map(|e| (e.kind, e.field.as_str(), e.detail.as_str()))
        .collect();
    assert_eq!(
        got,
        [(
            ValidationErrorKind::TypeInvalid,
            "v",
            r#"Invalid value: "a\ab": v in body must be of type hostname: "a\ab""#
        )]
    );
    assert_eq!(
        errs.iter()
            .map(|e| e.to_status_cause().reason)
            .collect::<Vec<_>>(),
        ["FieldValueTypeInvalid"]
    );
}

/// F-333 audit2 A2-04: the kept format drives the type check
/// (`validate/type.go:157-167`); messages are upstream's (oracle output).
#[test]
fn f333_r2_kept_format_type_decisions() {
    let string_node = schema("s", r#""hostname""#);
    assert!(
        string_node
            .validate(&DynDoc::parse_str(r#"{"v":[1]}"#).expect("p"))
            .is_empty()
    );
    let stripped = schema("s", r#""custom-x""#);
    assert_eq!(
        stripped
            .validate(&DynDoc::parse_str(r#"{"v":[1]}"#).expect("p"))
            .len(),
        1
    );
    let untyped = schema("p", r#""hostname""#);
    for (value, data_format) in [
        ("true", ""),
        ("{}", ""),
        ("5", "int64"),
        ("2.5", "float64"),
        ("9223372036854775808", "float64"),
    ] {
        let errs = untyped.validate(&DynDoc::parse_str(&format!(r#"{{"v":{value}}}"#)).expect("p"));
        let got: Vec<_> = errs.iter().map(|e| (e.kind, e.detail.clone())).collect();
        assert_eq!(
            got,
            [(
                ValidationErrorKind::TypeInvalid,
                format!(
                    r#"Invalid value: "{data_format}": v in body must be of type hostname: "{data_format}""#
                )
            )],
            "{value}"
        );
    }
    for ok in [r#""example.com""#, "[1]", "null"] {
        assert!(
            untyped
                .validate(&DynDoc::parse_str(&format!(r#"{{"v":{ok}}}"#)).expect("p"))
                .is_empty(),
            "{ok}"
        );
    }
}

/// F-333 audit2 A2-02, as the F-333-A2-R3-1 ruling changes it (deliberate):
/// a persisted object is never refused for its values; the report-only
/// findings skip format checks only.
#[test]
fn f333_r2_persisted_values_skip_only_format_checks() {
    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{"host":{"type":"string","format":"hostname"},
            "free":{"x-kubernetes-preserve-unknown-fields":true,"format":"date"},
            "n":{"type":"integer","maximum":3}}}"#,
    )
    .expect("schema");
    let doc = DynDoc::parse_str(r#"{"host":"a b","free":true,"n":1}"#).expect("p");
    assert_eq!(s.validate(&doc).len(), 2);
    assert!(s.validate_persisted(&doc).is_empty());
    assert!(s.persisted_value_findings(&doc).is_empty());
    let other = DynDoc::parse_str(r#"{"host":5,"n":4}"#).expect("p");
    assert!(s.validate_persisted(&other).is_empty());
    assert_eq!(
        s.persisted_value_findings(&other).len(),
        2,
        "types and bounds are reported"
    );
}

/// F-333-A2-R3-1: removing a format is a legal CRD update; a stored
/// `host: [1]` that `type: string, format: hostname` admitted is still
/// served, ratchets on an unchanged update, and moves with the store. It
/// is only a report-only finding under the plain-string schema. Only the
/// envelope refuses a persisted object.
#[test]
fn f333_r3_1_persisted_checks_are_envelope_only() {
    let p = |j: &str| DynDoc::parse_str(j).expect("p");
    let kept = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{"host":{"type":"string","format":"hostname"}}}"#,
    )
    .expect("kept");
    let plain = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{"host":{"type":"string"}}}"#,
    )
    .expect("plain");
    let stored = p(r#"{"host":[1]}"#);
    assert!(
        kept.validate(&stored).is_empty(),
        "admitted by the kept format"
    );
    assert_eq!(plain.validate(&stored).len(), 1, "a new write is refused");
    assert!(
        plain.validate_update(&stored, &stored).is_empty(),
        "ratchets"
    );
    assert!(plain.validate_persisted(&stored).is_empty(), "moves");
    assert_eq!(plain.persisted_value_findings(&stored).len(), 1);
    // The envelope: a non-object root, or a non-object CR `metadata`.
    assert_eq!(plain.validate_persisted(&p("[1]")).len(), 1);
    assert_eq!(plain.validate_persisted(&p(r#"{"metadata":1}"#)).len(), 1);
    assert!(
        plain
            .validate_persisted(&p(r#"{"metadata":{},"host":[1]}"#))
            .is_empty()
    );
}

/// F-333 audit2 R2-01: persisted validation omits a format-dependent
/// combinator, which a skipped format would decide wrongly: `not` of a
/// format, `oneOf`/`anyOf` arms that differ only by format. An `allOf` arm
/// without a format is still checked. Live validation keeps them all.
#[test]
fn f333_r3_persisted_validation_omits_format_dependent_combinators() {
    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{
            "n":{"type":"string","not":{"format":"hostname"}},
            "o":{"type":"string","oneOf":[{"format":"hostname"},{"format":"ipv4"}]},
            "a":{"type":"string","anyOf":[{"format":"date"},{"format":"uuid"}]},
            "l":{"type":"string","allOf":[{"format":"hostname"},{"maxLength":3}]},
            "x":{"type":"string","oneOf":[{"maxLength":1},{"maxLength":2}]}}}"#,
    )
    .expect("schema");
    let v = |doc: &str| DynDoc::parse_str(doc).expect("p");
    let fields = |errs: crate::ErrorList| {
        let mut f: Vec<String> = errs.iter().map(|e| e.field.clone()).collect();
        f.sort();
        f
    };
    // Valid live and persisted.
    let ok = v(r#"{"n":"a b","o":"example.com","a":"2026-12-14","l":"abc","x":"aa"}"#);
    assert!(s.validate(&ok).is_empty(), "{:?}", s.validate(&ok));
    assert!(
        s.persisted_value_findings(&ok).is_empty(),
        "{:?}",
        s.persisted_value_findings(&ok)
    );
    // Values a live write refuses only through a format: no finding.
    let tightened = v(r#"{"n":"example.com","o":"a b","a":"nope","l":"a b"}"#);
    assert_eq!(fields(s.validate(&tightened)), ["a", "l", "n", "o"]);
    assert!(s.persisted_value_findings(&tightened).is_empty());
    // Format-free constraints are reported: the allOf length arm, a plain
    // oneOf. A persisted object is never refused for them
    // (F-333-A2-R3-1 ruling, deliberate change).
    let bad = v(r#"{"l":"abcd","x":"a"}"#);
    assert_eq!(fields(s.persisted_value_findings(&bad)), ["l", "x"]);
    for doc in [&ok, &tightened, &bad] {
        assert!(s.validate_persisted(doc).is_empty());
    }
}

/// F-333 audit2 R2-05/R2-06: the `/status` validator has its own empty
/// root: `kind` and `apiVersion` right under `status` never ratchet once a
/// sibling changed (an unchanged status still does, and a nested `kind`
/// does), and paths follow `field.NewPath("status").Child(<kube-openapi
/// path>)`, so an array status renders `status.[0]` with `[0] in body`.
#[test]
fn f333_r3_status_validator_has_its_own_root() {
    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{"status":{"type":"object","properties":{
            "kind":{"type":"string","format":"hostname"},
            "apiVersion":{"type":"string","format":"hostname"},
            "ready":{"type":"boolean"},
            "sub":{"type":"object","properties":{"kind":{"type":"string","format":"hostname"}}}}}}}"#,
    )
    .expect("schema");
    let doc = |status: &str| DynDoc::parse_str(&format!(r#"{{"status":{status}}}"#)).expect("p");
    let old = doc(r#"{"kind":"a b","apiVersion":"c d","ready":false,"sub":{"kind":"e f"}}"#);
    let new = doc(r#"{"kind":"a b","apiVersion":"c d","ready":true,"sub":{"kind":"e f"}}"#);
    let fields = |errs: &crate::ErrorList| {
        let mut f: Vec<String> = errs.iter().map(|e| e.field.clone()).collect();
        f.sort();
        f
    };
    let errs = s.validate_update_property("status", &new, Some(&old));
    assert_eq!(
        fields(&errs),
        ["status.apiVersion", "status.kind"],
        "{errs:?}"
    );
    assert!(
        errs.iter()
            .all(|e| e.kind == ValidationErrorKind::TypeInvalid)
    );
    assert!(
        s.validate_update_property("status", &old, Some(&old))
            .is_empty(),
        "an unchanged status ratchets"
    );

    let roots = [
        (
            r#"{"type":"array","items":{"type":"string","format":"hostname"}}"#,
            r#"["a b"]"#,
            "status.[0]",
            "[0]",
        ),
        (
            r#"{"type":"object","additionalProperties":{"type":"string","format":"hostname"}}"#,
            r#"{"k":"a b"}"#,
            "status.k",
            "k",
        ),
        (
            r#"{"type":"string","format":"hostname"}"#,
            r#""a b""#,
            "status",
            "",
        ),
    ];
    for (schema, value, field, inner) in roots {
        let s = CompiledSchema::from_json_str(&format!(
            r#"{{"type":"object","properties":{{"status":{schema}}}}}"#
        ))
        .expect("schema");
        let errs = s.validate_update_property("status", &doc(value), None);
        let got: Vec<_> = errs
            .iter()
            .map(|e| (e.kind, e.field.as_str(), e.detail.as_str()))
            .collect();
        let detail =
            format!(r#"Invalid value: "a b": {inner} in body must be of type hostname: "a b""#);
        assert_eq!(
            got,
            [(ValidationErrorKind::TypeInvalid, field, detail.as_str())],
            "{schema}"
        );
    }
}

/// F-333 audit2 A2-03/A2-06: a `/status` write validates only `status`,
/// from the status node: the cause field is `status.<path>` and the message
/// names the path below `status` (`customresource/validator.go:111-113`).
#[test]
fn f333_r2_status_property_validation_starts_at_status() {
    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{
            "metadata":{"type":"object","properties":{"name":{"type":"string","format":"k8s-short-name"}}},
            "spec":{"type":"object","properties":{"host":{"type":"string","format":"hostname"}}},
            "status":{"type":"object","properties":{"host":{"type":"string","format":"hostname"},
                "inner":{"type":"object","properties":{"host":{"type":"string","format":"hostname"}}}}}}}"#,
    )
    .expect("schema");
    let old = DynDoc::parse_str(r#"{"metadata":{"name":"a.b"},"spec":{"host":"x y"}}"#).expect("p");
    let new = DynDoc::parse_str(
        r#"{"metadata":{"name":"a.b"},"spec":{"host":"x y"},"status":{"host":"a b","inner":{"host":"c d"}}}"#,
    )
    .expect("p");
    let errs = s.validate_update_property("status", &new, Some(&old));
    let got: Vec<_> = errs
        .iter()
        .map(|e| (e.kind, e.field.as_str(), e.detail.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (
                ValidationErrorKind::TypeInvalid,
                "status.host",
                r#"Invalid value: "a b": host in body must be of type hostname: "a b""#
            ),
            (
                ValidationErrorKind::TypeInvalid,
                "status.inner.host",
                r#"Invalid value: "c d": inner.host in body must be of type hostname: "c d""#
            ),
        ]
    );
    // Unchanged status values ratchet; no status, no errors.
    assert!(
        s.validate_update_property("status", &new, Some(&new))
            .is_empty()
    );
    assert!(
        s.validate_update_property("status", &old, Some(&old))
            .is_empty()
    );
    // The whole-object update keeps the old dotted name (ratcheted) ...
    let relabeled = DynDoc::parse_str(
        r#"{"metadata":{"name":"a.b","labels":{"x":"y"}},"spec":{"host":"x y"}}"#,
    )
    .expect("p");
    assert!(s.validate_update(&relabeled, &old).is_empty());
    // ... and rejects a new invalid one.
    let renamed =
        DynDoc::parse_str(r#"{"metadata":{"name":"c.d"},"spec":{"host":"x y"}}"#).expect("p");
    let errs = s.validate_update(&renamed, &old);
    assert!(errs.iter().any(|e| e.field == "metadata.name"), "{errs:?}");
}

/// Go 1.26's Unicode 15 tables, at the edges the audit named.
#[test]
fn f333_r2_unicode15_tables() {
    use super::unicode15::{LETTER, SYMBOL, contains};
    assert!(contains(&SYMBOL, '\u{1fae8}'));
    assert!(!contains(&SYMBOL, '\u{1fae9}'));
    assert!(!contains(&LETTER, '\u{1fae9}'));
    assert!(contains(&LETTER, '\u{aa}') && contains(&LETTER, '\u{e9}'));
    assert!(contains(&SYMBOL, '\u{d7}') && !contains(&LETTER, '\u{d7}'));
    assert!(!contains(&LETTER, '\u{a0}') && !contains(&SYMBOL, '\u{a0}'));
    for t in [&LETTER[..], &SYMBOL[..]] {
        assert!(t.len() % 2 == 0 && t.windows(2).all(|w| w.first() <= w.get(1)));
    }
}

/// F-333 audit2 A2-01: a default is format-checked when it is admitted
/// (Strict, and Unchanged: an API update validates the defaults of its
/// unchanged versions too, F-320 audit2 R5-3), never when a persisted CRD
/// is compiled (Stored).
#[test]
fn f333_r2_defaults_are_format_checked_only_on_admission() {
    use rk_api_meta::validation::{FieldErrorType, FieldPath};

    use crate::compile::{CompileOptions, SchemaAdmission};
    use crate::props::JsonSchemaProps;
    let props = JsonSchemaProps::from_json_str(
        r#"{"type":"object","properties":{"spec":{"type":"object","properties":{
            "host":{"type":"string","format":"hostname","default":"a b"}}}}}"#,
    )
    .expect("props");
    // Compilation never validates defaults (F-320 r7); create and update
    // admission run `validate_defaults`, whose raw kube-openapi formats
    // refuse the default with `FieldValueTypeInvalid`.
    for admission in [
        SchemaAdmission::Strict,
        SchemaAdmission::Unchanged,
        SchemaAdmission::Stored,
    ] {
        let opts = CompileOptions {
            admission,
            ..CompileOptions::default()
        };
        let s = CompiledSchema::compile_with_options(&props, &opts).expect("compiles");
        let errs = s.validate_defaults(
            &FieldPath::new("s"),
            true,
            &mut crate::SchemaOnly,
            1_000_000,
        );
        assert!(
            errs.iter().any(|e| e.type_ == FieldErrorType::TypeInvalid
                && e.field == "s.properties[spec].properties[host].default"
                && e.detail.contains("must be of type hostname")),
            "{errs:?}"
        );
    }
    assert!(SchemaAdmission::Strict.validates_defaults());
    assert!(SchemaAdmission::Unchanged.validates_defaults());
    assert!(
        !SchemaAdmission::Stored.validates_defaults(),
        "a stored default is kept"
    );
}

/// F-320 audit2 A2-4, F-333 audit2 R2-02: an int-or-string union enforces
/// a supported string format on its string values whatever `type` it
/// declares: upstream converts it to the effective type
/// `[integer,string]` (`validation.go:261-269`) before stripping formats
/// (`formats.go:98-108`, a two-element type keeps string formats).
/// Integers carry no format.
#[test]
fn f320_a2_4_typed_union_enforces_string_formats() {
    for t in [
        "",
        r#""type":"string","#,
        r#""type":"integer","#,
        r#""type":"object","#,
        // Structural schemas need `items` (schema/validation.go:113-115).
        r#""type":"array","items":{"type":"string"},"#,
    ] {
        let s = CompiledSchema::from_json_str(&format!(
            r#"{{"type":"object","properties":{{"v":{{{t}"format":"hostname","x-kubernetes-int-or-string":true}}}}}}"#
        ))
        .unwrap_or_else(|e| panic!("{t}: {e}"));
        let v = |x: &str| s.validate(&DynDoc::parse_str(&format!(r#"{{"v":{x}}}"#)).expect("p"));
        assert!(v(r#""example.com""#).is_empty(), "{t}");
        assert!(v("7").is_empty(), "{t}");
        let bad = v(r#""bad host""#);
        assert_eq!(bad.len(), 1, "{t}: {bad:?}");
        assert!(
            bad.iter()
                .all(|e| e.kind == crate::ValidationErrorKind::TypeInvalid),
            "{t}: {bad:?}"
        );
    }
}

/// F-333-R3-NUMRANGE: the numeric validator's range checks
/// (kube-openapi `validate/validator.go:139-204`, `values.go:329-386`).
fn numrange_schema() -> CompiledSchema {
    CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{
            "i":{"type":"integer","format":"int32"},
            "f":{"type":"number","format":"float"},
            "d":{"type":"number","format":"double"},
            "m":{"type":"integer","format":"int32","maximum":5000000000},
            "u":{"type":"integer","format":"int32","x-kubernetes-int-or-string":true},
            "status":{"type":"object","properties":{"i":{"type":"integer","format":"int32"}}}}}"#,
    )
    .expect("schema")
}

/// `(kind, field, detail)` of every error.
fn numrange_errors(errs: &crate::ErrorList) -> Vec<(ValidationErrorKind, String, String)> {
    errs.iter()
        .map(|e| (e.kind, e.field.clone(), e.detail.clone()))
        .collect()
}

/// The error upstream reports at a custom resource validator's root
/// (`field.Invalid(nil, "", msg)`, rendered `<nil>`).
fn numrange_cause(msg: &str) -> Vec<(ValidationErrorKind, String, String)> {
    vec![(
        ValidationErrorKind::Invalid,
        "<nil>".to_owned(),
        format!(r#"Invalid value: "": {msg}"#),
    )]
}

/// `int32` refuses a value past `i32` (upstream rejects 3000000000) and
/// accepts `i32::MAX`; persisted validation skips the check like formats
/// (F-333 audit2 R2-01), and a custom resource's int-or-string node has two
/// types, so nothing is checked there.
#[test]
fn f333_r3_numrange_int32_values_must_fit_i32() {
    let s = numrange_schema();
    let doc = |j: &str| DynDoc::parse_str(j).expect("p");
    assert_eq!(
        numrange_errors(&s.validate(&doc(r#"{"i":3000000000}"#))),
        numrange_cause("Checked value must be of type integer with format int32 in i")
    );
    assert!(s.validate(&doc(r#"{"i":2147483647}"#)).is_empty());
    assert!(s.validate(&doc(r#"{"i":-2147483648}"#)).is_empty());
    assert!(s.validate_persisted(&doc(r#"{"i":3000000000}"#)).is_empty());
    assert!(s.validate(&doc(r#"{"u":3000000000}"#)).is_empty());
    // A `/status` validator reports at its own root, `status`.
    let st = doc(r#"{"status":{"i":3000000000}}"#);
    let errs = s.validate_update_property("status", &st, None);
    assert_eq!(
        numrange_errors(&errs),
        [(
            ValidationErrorKind::Invalid,
            "status".to_owned(),
            r#"Invalid value: "": Checked value must be of type integer with format int32 in i"#
                .to_owned()
        )]
    );
}

/// `float` refuses a number that overflows `f32` (`ConvertFloat32`);
/// `double` checks nothing.
#[test]
fn f333_r3_numrange_float_values_must_fit_f32() {
    let s = numrange_schema();
    let doc = |j: &str| DynDoc::parse_str(j).expect("p");
    assert_eq!(
        numrange_errors(&s.validate(&doc(r#"{"f":1e39}"#))),
        numrange_cause("Checked value must be of type number with format float in f")
    );
    assert!(s.validate(&doc(r#"{"f":3.4e38}"#)).is_empty());
    assert!(s.validate(&doc(r#"{"d":1e300}"#)).is_empty());
}

/// A bound outside the format's range is reported for every value, before
/// the bound is compared (`validator.go:170-185`).
#[test]
fn f333_r3_numrange_bounds_are_range_checked() {
    let s = numrange_schema();
    let doc = |j: &str| DynDoc::parse_str(j).expect("p");
    assert_eq!(
        numrange_errors(&s.validate(&doc(r#"{"m":1}"#))),
        numrange_cause("Maximum boundary value must be of type integer with format int32 in m")
    );
}

/// Defaults are range-checked too, with `ToKubeOpenAPI`'s declared type: the
/// int-or-string node keeps `type: integer` there.
#[test]
fn f333_r3_numrange_defaults_use_the_declared_type() {
    use rk_api_meta::validation::{FieldErrorType, FieldPath};

    let s = CompiledSchema::from_json_str(
        r#"{"type":"object","properties":{
            "u":{"type":"integer","format":"int32","x-kubernetes-int-or-string":true,"default":3000000000}}}"#,
    )
    .expect("schema");
    let errs = s.validate_defaults(
        &FieldPath::new("s"),
        true,
        &mut crate::SchemaOnly,
        1_000_000,
    );
    let got: Vec<_> = errs
        .iter()
        .map(|e| (e.type_, e.field.as_str(), e.detail.as_str()))
        .collect();
    assert_eq!(
        got,
        [(
            FieldErrorType::Invalid,
            "s.properties[u].default",
            "Checked value must be of type integer with format int32 in "
        )]
    );
}
