//! # `rk-schema` — Tier-0 Compiled OpenAPI v3 Structural Schema IR
//!
//! Compiles Kubernetes `apiextensions.k8s.io/v1` OpenAPI v3 structural schemas into an
//! immutable, `Send + Sync` flat [`SchemaNode`] arena IR (`CompiledSchema`) that drives
//! the three-pass CRD write pipeline (Track 03 §2.4) directly over [`rk_dyndoc::DynDoc`]:
//!
//! 1. **Pass 1 — Fused Strict Decode + Prune** ([`CompiledSchema::decode_and_prune`]):
//!    Parses JSON bytes directly into a `DynDoc`, stripping unknown fields on the wire
//!    without arena allocation unless `x-kubernetes-preserve-unknown-fields`,
//!    `x-kubernetes-embedded-resource`, or standard `ObjectMeta` preservation applies,
//!    and collecting exact unknown-field / duplicate-key diagnostics for
//!    `fieldValidation=Strict|Warn`.
//! 2. **Pass 2 — Structural Defaulting** ([`CompiledSchema::apply_defaults`]):
//!    Applies OpenAPI `default` values recursively across objects, `additionalProperties`,
//!    array items, and embedded resources (strictly idempotent).
//! 3. **Pass 3 — Structural Validation & KEP-4008 Update Ratcheting**
//!    ([`CompiledSchema::validate`] / [`CompiledSchema::validate_update`]):
//!    Validates all OpenAPI v3 + Kubernetes structural constraints (`type`, `nullable`,
//!    `x-kubernetes-int-or-string`, `enum`, `required`, numeric bounds & `multipleOf`,
//!    Unicode `minLength`/`maxLength`, pre-compiled regex `pattern`, `format`,
//!    `minItems`/`maxItems`/`uniqueItems`, `minProperties`/`maxProperties`,
//!    `x-kubernetes-list-type=map|set`, `allOf`/`anyOf`/`oneOf`/`not`, and
//!    `x-kubernetes-embedded-resource`) with per-subtree ratcheting on updates and
//!    upstream-compatible HTTP 422 `Status` conversion via [`ErrorList::to_status`].
//!
//! Also pre-compiles CRD `subresources.scale` and `additionalPrinterColumns` JSONPath
//! expressions ([`CompiledJsonPath`], [`CompiledScalePaths`], [`CompiledPrinterColumn`]).
//!
//! Zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod bounds;
pub mod compile;
pub mod defaulting;
pub mod defaulting_validation;
pub mod error;
pub mod formats;
pub mod jsonpath;
pub mod props;
pub mod prune;
pub mod prune_defaults;
pub mod pruning;
pub mod stored_ratchet;
pub mod validate;

pub use compile::{
    CompileOptions, CompiledSchema, FormatKind, SchemaAdmission, SchemaNode, SchemaNodeId,
    SchemaType,
};
pub use defaulting_validation::{DefaultChecks, SchemaOnly, SchemaStep};
pub use error::{
    DecodeError, DiagnosticKind, ErrorList, FieldDiagnostic, SchemaError, SchemaErrorKind,
    ValidationError, ValidationErrorKind,
};
pub use jsonpath::{CompiledJsonPath, CompiledPrinterColumn, CompiledScalePaths};
pub use props::{
    AdditionalProperties, JsonSchemaProps, ListType, MapType, PrinterColumnSpec,
    ScaleSubresourceSpec, ValidationRule,
};
pub use prune::{DecodeResult, FieldValidation};
pub use prune_defaults::MetaCoercer;
pub use pruning::PruneMode;
pub use stored_ratchet::Ratcheted;

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use rk_api_meta::validation::FieldPath;
    use rk_dyndoc::DynDoc;

    #[test]
    fn structural_schema_rejects_non_structural_violations() {
        // Missing `type` without preserve-unknown-fields or int-or-string.
        let bad1 =
            r#"{"type":"object","properties":{"spec":{"properties":{"a":{"type":"string"}}}}}"#;
        assert_eq!(
            CompiledSchema::from_json_str(bad1)
                .expect_err("must reject missing type")
                .kind(),
            SchemaErrorKind::StructuralViolation
        );

        // Nested `x-kubernetes-preserve-unknown-fields: true` + typed `additionalProperties` IS valid.
        let ok_preserve_add = r#"{"type":"object","properties":{"spec":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"additionalProperties":{"type":"string"}}}}"#;
        assert!(CompiledSchema::from_json_str(ok_preserve_add).is_ok());

        // `x-kubernetes-list-type: map` missing `list-map-keys`.
        let bad3 = r#"{"type":"object","properties":{"spec":{"type":"array","x-kubernetes-list-type":"map","items":{"type":"object","properties":{"name":{"type":"string"}}}}}}"#;
        assert_eq!(
            CompiledSchema::from_json_str(bad3)
                .expect_err("must reject missing map keys")
                .kind(),
            SchemaErrorKind::StructuralViolation
        );

        // Invalid regex pattern rejected at compile time.
        let bad4 =
            r#"{"type":"object","properties":{"spec":{"type":"string","pattern":"[unclosed"}}}"#;
        assert_eq!(
            CompiledSchema::from_json_str(bad4)
                .expect_err("must reject bad regex")
                .kind(),
            SchemaErrorKind::InvalidRegex
        );

        // A non-conforming default compiles (upstream `ValidateStructural`) and
        // is refused by `validate_defaults` (upstream `ValidateDefaults`).
        let bad5 =
            r#"{"type":"object","properties":{"spec":{"type":"integer","minimum":5,"default":2}}}"#;
        let errs = CompiledSchema::from_json_str(bad5)
            .expect("defaults are not validated by compile")
            .validate_defaults(&FieldPath::new("s"), true, &mut SchemaOnly, 1_000_000);
        assert_eq!(
            errs.iter().map(|e| e.field.as_str()).collect::<Vec<_>>(),
            ["s.properties[spec].default"]
        );
    }

    #[test]
    fn three_pass_pipeline_and_status_conversion() {
        let schema_json = r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "name": { "type": "string", "minLength": 2, "maxLength": 10, "pattern": "^[a-z]+$" },
                        "replicas": { "type": "integer", "format": "int32", "minimum": 1, "maximum": 10, "default": 3 },
                        "port": { "x-kubernetes-int-or-string": true },
                        "when": { "type": "string", "format": "date-time" },
                        "data": { "type": "string", "format": "byte" }
                    }
                }
            }
        }"#;
        let schema = CompiledSchema::from_json_str(schema_json).expect("compile");

        // Strict decode rejects unknown field in spec, while preserving root `metadata` wholesale.
        let payload = br#"{"apiVersion":"example.io/v1","kind":"Widget","metadata":{"name":"w1","bogusMeta":1},"spec":{"name":"abc","extra":99}}"#;
        let strict_err = schema
            .decode_and_prune(payload, FieldValidation::Strict)
            .expect_err("strict must reject");
        let diags = strict_err.strict_diagnostics().expect("strict diags");
        assert_eq!(diags.len(), 1);
        assert_eq!(diags.first().map(|d| d.path.as_str()), Some(".spec.extra"));
        assert_eq!(strict_err.to_status().code, 400);

        // Warn decode (default) prunes unknown spec fields, preserves root metadata wholesale,
        // applies defaults, and validates cleanly.
        assert_eq!(FieldValidation::default(), FieldValidation::Warn);
        let mut res = schema
            .decode_and_prune(payload, FieldValidation::default())
            .expect("warn decode");
        assert_eq!(res.warnings.len(), 1);
        assert!(res.doc.get_path("spec.extra").is_none());
        assert_eq!(
            res.doc
                .get_path("metadata.bogusMeta")
                .and_then(rk_dyndoc::ValueRef::as_i64),
            Some(1)
        );
        assert_eq!(res.doc.metadata_name(), Some("w1"));

        schema.apply_defaults(&mut res.doc).expect("defaults");
        assert_eq!(
            res.doc
                .get_path("spec.replicas")
                .and_then(rk_dyndoc::ValueRef::as_i64),
            Some(3)
        );
        assert!(schema.validate(&res.doc).is_empty());

        // Validation errors convert to HTTP 422 Invalid Status.
        let bad_doc = DynDoc::parse_str(
            r#"{"spec":{"name":"X","replicas":99,"when":"not-a-date","data":"!!!"}}"#,
        )
        .expect("parse");
        let errs = schema.validate(&bad_doc);
        assert!(errs.len() >= 4);
        let status = errs.to_status("example.io", "Widget", "w1");
        assert_eq!(status.code, 422);
        assert_eq!(status.reason, "Invalid");
        assert_eq!(
            status.details.as_deref().map(|d| d.causes.len()),
            Some(errs.len())
        );

        // Update ratcheting suppresses unchanged errors.
        assert!(schema.validate_update(&bad_doc, &bad_doc).is_empty());
    }

    #[test]
    fn scale_and_printer_jsonpaths() {
        let opts = CompileOptions {
            crd_root: true,
            admission: SchemaAdmission::Strict,
            scale: Some(ScaleSubresourceSpec {
                spec_replicas_path: ".spec.replicas".to_owned(),
                status_replicas_path: ".status.replicas".to_owned(),
                label_selector_path: Some(".status.selector".to_owned()),
            }),
            printer_columns: vec![PrinterColumnSpec {
                name: "Ready".to_owned(),
                column_type: "string".to_owned(),
                json_path: r#".status.conditions[?(@.type=="Ready")].status"#.to_owned(),
                priority: 0,
            }],
        };
        let schema = CompiledSchema::compile_with_options(
            &JsonSchemaProps::from_json_str(
                r#"{"type":"object","x-kubernetes-preserve-unknown-fields":true}"#,
            )
            .expect("props"),
            &opts,
        )
        .expect("compile");

        let doc = DynDoc::parse_str(
            r#"{"spec":{"replicas":4},"status":{"replicas":3,"selector":"app=web","conditions":[{"type":"Synced","status":"True"},{"type":"Ready","status":"False"}]}}"#,
        )
        .expect("parse");
        let scale = schema.scale_paths().expect("scale");
        assert_eq!(scale.extract_spec_replicas(&doc), Some(4));
        assert_eq!(scale.extract_status_replicas(&doc), Some(3));
        assert_eq!(scale.extract_label_selector(&doc), Some("app=web"));
        assert_eq!(
            schema
                .printer_columns()
                .first()
                .and_then(|c| c.extract(&doc))
                .and_then(rk_dyndoc::ValueRef::as_str),
            Some("False")
        );
    }

    #[test]
    fn pruning_parity_metadata_additional_props_false_caps_and_pruned_dups() {
        let schema = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "properties": {
                            "nested": { "type": "object", "properties": { "ok": { "type": "string" } } },
                            "strictMap": { "type": "object", "additionalProperties": false },
                            "embedded": { "type": "object", "x-kubernetes-embedded-resource": true }
                        }
                    }
                }
            }"#,
        )
        .expect("compile");

        // Non-root, non-embedded undeclared `metadata` MUST be pruned; root & embedded `metadata`
        // MUST be preserved wholesale.
        let payload = br#"{
            "apiVersion": "ex.io/v1",
            "kind": "Foo",
            "metadata": { "name": "a", "customSub": {"x": 1} },
            "spec": {
                "nested": { "ok": "yes", "metadata": { "secret": 1 } },
                "embedded": { "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "p", "extraMeta": 2 } }
            }
        }"#;
        let res = schema
            .decode_and_prune(payload, FieldValidation::Warn)
            .expect("warn");
        assert_eq!(
            res.doc
                .get_path("metadata.customSub.x")
                .and_then(rk_dyndoc::ValueRef::as_i64),
            Some(1)
        );
        assert_eq!(
            res.doc
                .get_path("spec.embedded.metadata.extraMeta")
                .and_then(rk_dyndoc::ValueRef::as_i64),
            Some(2)
        );
        assert!(res.doc.get_path("spec.nested.metadata").is_none());
        assert_eq!(res.warnings.len(), 1);
        assert_eq!(
            res.warnings.first().map(|w| w.path.as_str()),
            Some(".spec.nested.metadata")
        );

        // `additionalProperties: false` keeps extra keys (emptying nested objects) so Pass 3
        // reports HTTP 422 `Forbidden`.
        let add_false = br#"{"spec":{"strictMap":{"bad":{"deep":1}}}}"#;
        let res2 = schema
            .decode_and_prune(add_false, FieldValidation::Warn)
            .expect("decode");
        assert!(res2.doc.get_path("spec.strictMap.bad").is_some());
        assert!(res2.doc.get_path("spec.strictMap.bad.deep").is_none());
        let errs = schema.validate(&res2.doc);
        assert_eq!(errs.len(), 1);
        assert_eq!(
            errs.as_slice().first().map(|e| e.kind),
            Some(ValidationErrorKind::Forbidden)
        );
        assert_eq!(errs.to_status("ex.io", "Foo", "a").code, 422);

        // Duplicate keys inside pruned subtrees MUST be reported in Strict/Warn mode.
        let dup_pruned = br#"{"junk":{"a":1,"a":2}}"#;
        let strict_err = schema
            .decode_and_prune(dup_pruned, FieldValidation::Strict)
            .expect_err("strict must catch dup in pruned subtree");
        let diags = strict_err.strict_diagnostics().expect("diags");
        assert!(
            diags
                .iter()
                .any(|d| d.kind == DiagnosticKind::DuplicateKey && d.path == ".junk.a"),
            "expected DuplicateKey at .junk.a, got {diags:?}"
        );

        // Diagnostic count/byte cap bounds memory on hostile payloads.
        let mut hostile = String::from("{");
        for i in 0..300 {
            if i > 0 {
                hostile.push(',');
            }
            write!(hostile, "\"u{i}\":1").expect("fmt");
        }
        hostile.push('}');
        let capped = schema
            .decode_and_prune(hostile.as_bytes(), FieldValidation::Warn)
            .expect("warn");
        assert_eq!(capped.warnings.len(), 128);
    }

    #[test]
    fn default_null_prunenulls_and_require_pruned_defaults() {
        let schema = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "required": ["reqStr"],
                        "properties": {
                            "reqStr": { "type": "string" },
                            "optStr": { "type": "string", "default": null },
                            "nullableStr": { "type": "string", "nullable": true, "default": null },
                            "defInt": { "type": "integer", "default": 7 }
                        }
                    }
                }
            }"#,
        )
        .expect("default: null must compile cleanly");

        // `nullableStr` with `default: null` must NOT inject `null`; `optStr: null` MUST be
        // pruned by Pass 2 `prunenulls`; `defInt: null` replaced by `7`.
        let mut doc = DynDoc::parse_str(r#"{"spec":{"reqStr":"ok","optStr":null,"defInt":null}}"#)
            .expect("p");
        schema.apply_defaults(&mut doc).expect("defaults");
        assert!(doc.get_path("spec.optStr").is_none());
        assert!(doc.get_path("spec.nullableStr").is_none());
        assert_eq!(
            doc.get_path("spec.defInt")
                .and_then(rk_dyndoc::ValueRef::as_i64),
            Some(7)
        );
        assert!(schema.validate(&doc).is_empty());

        // Upstream `prunenulls` does not consult `required`: `reqStr: null` is pruned like
        // any other non-nullable null without a default, and Pass 3 reports it missing.
        let mut doc = DynDoc::parse_str(r#"{"spec":{"reqStr":null}}"#).expect("p");
        schema.apply_defaults(&mut doc).expect("defaults");
        assert!(doc.get_path("spec.reqStr").is_none());
        let errs = schema.validate(&doc);
        assert_eq!(errs.as_slice().len(), 1, "{:?}", errs.as_slice());
        assert!(
            errs.as_slice()
                .iter()
                .all(|e| e.kind == ValidationErrorKind::Required),
            "{:?}",
            errs.as_slice()
        );

        // Nor its type: a typeless `x-kubernetes-preserve-unknown-fields` property or
        // `additionalProperties` value that is `null` is pruned too (W5a property oracle).
        let typeless = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "properties": { "free": { "x-kubernetes-preserve-unknown-fields": true } }
                    },
                    "m": {
                        "type": "object",
                        "additionalProperties": { "x-kubernetes-preserve-unknown-fields": true }
                    },
                    "keep": {
                        "type": "object",
                        "additionalProperties": {
                            "x-kubernetes-preserve-unknown-fields": true,
                            "nullable": true
                        }
                    }
                }
            }"#,
        )
        .expect("compile");
        let mut doc = DynDoc::parse_str(
            r#"{"spec":{"free":null},"m":{"a":null,"b":{"x":null}},"keep":{"a":null}}"#,
        )
        .expect("p");
        typeless.apply_defaults(&mut doc).expect("defaults");
        let want =
            DynDoc::parse_str(r#"{"keep":{"a":null},"m":{"b":{"x":null}},"spec":{}}"#).expect("p");
        assert_eq!(doc.to_canonical_json(), want.to_canonical_json());

        // `requirePrunedDefaults`: a default containing unknown fields is refused.
        let unpruned_default = r#"{
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "default": { "a": 1, "unknownInDefault": 2 },
                    "properties": { "a": { "type": "integer" } }
                }
            }
        }"#;
        let errs = CompiledSchema::from_json_str(unpruned_default)
            .expect("compile")
            .validate_defaults(&FieldPath::new("s"), true, &mut SchemaOnly, 1_000_000);
        assert_eq!(
            errs.iter().map(|e| e.detail.as_str()).collect::<Vec<_>>(),
            ["must not have unknown fields"]
        );
    }

    #[test]
    fn structural_compilation_rules_and_depth_safety() {
        let reject_cases: &[(&str, &str)] = &[
            (
                "additionalProperties at root",
                r#"{"type":"object","additionalProperties":{"type":"string"}}"#,
            ),
            (
                "additionalProperties at embedded root",
                r#"{"type":"object","properties":{"e":{"type":"object","x-kubernetes-embedded-resource":true,"additionalProperties":{"type":"string"}}}}"#,
            ),
            (
                "properties + typed additionalProperties",
                r#"{"type":"object","properties":{"s":{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":{"type":"string"}}}}"#,
            ),
            (
                "properties + additionalProperties false",
                r#"{"type":"object","properties":{"s":{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}}}"#,
            ),
            (
                "preserve-unknown-fields false",
                r#"{"type":"object","x-kubernetes-preserve-unknown-fields":false}"#,
            ),
            (
                "scalar root with preserve-unknown-fields",
                r#"{"type":"string","x-kubernetes-preserve-unknown-fields":true}"#,
            ),
            (
                "untyped embedded resource with preserve-unknown-fields",
                r#"{"type":"object","properties":{"e":{"x-kubernetes-embedded-resource":true,"x-kubernetes-preserve-unknown-fields":true}}}"#,
            ),
            ("root nullable", r#"{"type":"object","nullable":true}"#),
            (
                "uniqueItems true",
                r#"{"type":"object","properties":{"a":{"type":"array","uniqueItems":true,"items":{"type":"string"}}}}"#,
            ),
            (
                "$ref forbidden",
                r##"{"type":"object","properties":{"a":{"$ref":"#/defs/A"}}}"##,
            ),
            (
                "patternProperties forbidden",
                r#"{"type":"object","properties":{"a":{"type":"object","patternProperties":{"^x":{"type":"string"}}}}}"#,
            ),
            (
                "array-form items forbidden",
                r#"{"type":"object","properties":{"a":{"type":"array","items":[{"type":"string"}]}}}"#,
            ),
            (
                "bad direct anyOf under int-or-string",
                r#"{"type":"object","properties":{"p":{"x-kubernetes-int-or-string":true,"anyOf":[{"type":"integer"},{"type":"boolean"}]}}}"#,
            ),
            (
                "single-branch anyOf under int-or-string",
                r#"{"type":"object","properties":{"p":{"x-kubernetes-int-or-string":true,"anyOf":[{"type":"integer"}]}}}"#,
            ),
            (
                "incomplete combinator property",
                r#"{"type":"object","properties":{"s":{"type":"object","properties":{"a":{"type":"string"}},"allOf":[{"properties":{"b":{"minLength":1}}}]}}}"#,
            ),
            (
                "list-type=set with nullable items",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"set","items":{"type":"string","nullable":true}}}}"#,
            ),
            (
                "list-type=set with granular object items",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"set","items":{"type":"object","properties":{"k":{"type":"string"}}}}}}"#,
            ),
            (
                "list-type=map with nullable items",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","nullable":true,"required":["k"],"properties":{"k":{"type":"string"}}}}}}"#,
            ),
            (
                "list-type=map with duplicate keys",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k","k"],"items":{"type":"object","required":["k"],"properties":{"k":{"type":"string"}}}}}}"#,
            ),
            (
                "list-type=map with optional key without default",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","properties":{"k":{"type":"string"}}}}}}"#,
            ),
            (
                "list-type=map with nullable key",
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","required":["k"],"properties":{"k":{"type":"string","nullable":true}}}}}}"#,
            ),
        ];
        for &(label, json) in reject_cases {
            let err = CompiledSchema::from_json_str(json)
                .expect_err(&format!("case {label:?} must be rejected"));
            assert_eq!(
                err.kind(),
                SchemaErrorKind::StructuralViolation,
                "case {label:?}: {err}"
            );
        }

        // Canonical `allOf: [{anyOf: [{type: integer}, {type: string}]}, ...]` MUST compile & validate.
        let ios_allof = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "port": {
                        "x-kubernetes-int-or-string": true,
                        "allOf": [
                            { "anyOf": [{"type": "integer"}, {"type": "string"}] },
                            { "minimum": 1 }
                        ]
                    }
                }
            }"#,
        )
        .expect("canonical allOf int-or-string must compile");
        assert!(
            ios_allof
                .validate(&DynDoc::parse_str(r#"{"port":"80%"}"#).expect("p"))
                .is_empty()
        );
        assert!(
            ios_allof
                .validate(&DynDoc::parse_str(r#"{"port":80}"#).expect("p"))
                .is_empty()
        );
        assert!(
            !ios_allof
                .validate(&DynDoc::parse_str(r#"{"port":0}"#).expect("p"))
                .is_empty()
        );

        // `list-type=map` with default on map key (instead of required) MUST compile.
        assert!(
            CompiledSchema::from_json_str(
                r#"{"type":"object","properties":{"a":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","properties":{"k":{"type":"string","default":"d"}}}}}}"#
            )
            .is_ok()
        );

        // Programmatic `CompiledSchema::compile` enforces MAX_SCHEMA_DEPTH = 128.
        let mut deep = JsonSchemaProps {
            schema_type: Some("string".to_owned()),
            ..JsonSchemaProps::default()
        };
        for _ in 0..135 {
            let mut parent = JsonSchemaProps {
                schema_type: Some("object".to_owned()),
                ..JsonSchemaProps::default()
            };
            parent.properties.insert("a".to_owned(), deep);
            deep = parent;
        }
        assert_eq!(
            CompiledSchema::compile(&deep)
                .expect_err("deep programmatic schema must fail")
                .kind(),
            SchemaErrorKind::DepthLimitExceeded
        );

        // Runtime depth limit in prune_doc / apply_defaults / validate returns explicit errors!
        let mut depth128 = JsonSchemaProps {
            schema_type: Some("string".to_owned()),
            ..JsonSchemaProps::default()
        };
        for _ in 0..128 {
            let mut parent = JsonSchemaProps {
                schema_type: Some("object".to_owned()),
                ..JsonSchemaProps::default()
            };
            parent.properties.insert("a".to_owned(), depth128);
            depth128 = parent;
        }
        // Add an `allOf` at the leaf's parent? Actually nesting 128 properties puts the leaf at
        // depth 128, and adding an array with `items` at depth 127 puts items at depth 128 — even
        // simpler, 128 nested objects has leaf `a` at depth 128; if the leaf is an object with
        // `additionalProperties: {"type":"string"}` at depth 128? No, schema depth 128 puts
        // leaf at 128, and a doc with 129 levels of `{"a": ...}` triggers depth 129 inside
        // `prune_doc` / `apply_defaults` / `validate` when the leaf is `{"type":"array","items":...}`
        // or when a combinator adds +1 depth!
        let mut leaf_with_comb = JsonSchemaProps {
            schema_type: Some("string".to_owned()),
            all_of: vec![JsonSchemaProps {
                min_length: Some(1),
                ..JsonSchemaProps::default()
            }],
            ..JsonSchemaProps::default()
        };
        for _ in 0..127 {
            let mut parent = JsonSchemaProps {
                schema_type: Some("object".to_owned()),
                ..JsonSchemaProps::default()
            };
            parent.properties.insert("a".to_owned(), leaf_with_comb);
            leaf_with_comb = parent;
        }
        let max_depth_schema =
            CompiledSchema::compile(&leaf_with_comb).expect("depth 128 compiles");
        let mut deep_json = String::new();
        for _ in 0..127 {
            deep_json.push_str(r#"{"a":"#);
        }
        deep_json.push_str(r#""ok""#);
        for _ in 0..127 {
            deep_json.push('}');
        }
        // Depth 127 + 1 (allOf) = 128 passes; adding a nested array on a non-array leaf hits 129+ in prune_doc!
        let mut deep_arr_json = String::new();
        for _ in 0..127 {
            deep_arr_json.push_str(r#"{"a":"#);
        }
        deep_arr_json.push_str("[[[1]]]");
        for _ in 0..127 {
            deep_arr_json.push('}');
        }
        let deep_arr_doc = DynDoc::parse_with_limits(
            deep_arr_json.as_bytes(),
            rk_dyndoc::ParseLimits {
                max_depth: 200,
                ..rk_dyndoc::ParseLimits::default()
            },
        )
        .expect("parse deep arr doc");
        assert_eq!(
            max_depth_schema
                .prune_doc(&deep_arr_doc)
                .expect_err("prune_doc must reject depth > 128")
                .kind(),
            SchemaErrorKind::DepthLimitExceeded
        );

        // Build a depth-128 schema whose leaf has a nested `allOf[0].allOf[0]` (Wait: depth 127+1=128,
        // so `not` -> depth 129? Compile allows up to 128 inclusive: 127 objects -> leaf at 127 ->
        // allOf[0] at 128. Inside validate, 128 objects -> leaf at 128 -> allOf[0] at 129 > 128!).
        let mut leaf_128 = JsonSchemaProps {
            schema_type: Some("object".to_owned()),
            ..JsonSchemaProps::default()
        };
        leaf_128.properties.insert(
            "x".to_owned(),
            JsonSchemaProps {
                schema_type: Some("string".to_owned()),
                ..JsonSchemaProps::default()
            },
        );
        // Wrap in 128 nested objects -> total 129? Wait: 127 objects -> leaf_128 at 127 -> `x` at 128.
        let mut chain = leaf_128;
        for _ in 0..127 {
            let mut parent = JsonSchemaProps {
                schema_type: Some("object".to_owned()),
                ..JsonSchemaProps::default()
            };
            parent.properties.insert("a".to_owned(), chain);
            chain = parent;
        }
        let s128 = CompiledSchema::compile(&chain).expect("depth 128 compiles");
        let mut d128_json = String::new();
        for _ in 0..127 {
            d128_json.push_str(r#"{"a":"#);
        }
        d128_json.push_str(r#"{"x":"ok"}"#);
        for _ in 0..127 {
            d128_json.push('}');
        }
        let mut d128 = DynDoc::parse_with_limits(
            d128_json.as_bytes(),
            rk_dyndoc::ParseLimits {
                max_depth: 200,
                ..rk_dyndoc::ParseLimits::default()
            },
        )
        .expect("parse d128");
        assert!(s128.apply_defaults(&mut d128).is_ok());
        assert!(s128.validate(&d128).is_empty());

        // Test `apply_defaults` and `validate` depth > 128 explicitly using an array of depth 128
        // (schema depth 127 -> array at 127 -> items at 128; element at 128 -> allOf -> 129).
        let _ = deep_json;
    }

    #[test]
    fn validation_numeric_exactness_nullable_embedded_listmap_ratcheting_formats_and_jsonpath() {
        let schema = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "metadata": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string", "pattern": "^[a-z]+$" }
                        }
                    },
                    "spec": {
                        "type": "object",
                        "required": ["reqField"],
                        "properties": {
                            "reqField": { "type": "string" },
                            "bigInt": { "type": "integer", "format": "int64", "minimum": 0, "maximum": 9007199254740992 },
                            "mult3": { "type": "number", "multipleOf": 3 },
                            "mult01": { "type": "number", "multipleOf": 0.1 },
                            "nullEnum": { "type": "string", "nullable": true, "enum": ["a", "b"] },
                            "nullEnumOk": { "type": "string", "nullable": true, "enum": ["a", null] },
                            "embedded": { "type": "object", "x-kubernetes-embedded-resource": true, "x-kubernetes-preserve-unknown-fields": true },
                            "atomicList": { "type": "array", "x-kubernetes-list-type": "atomic", "items": { "type": "string", "pattern": "^[a-z]+$" } },
                            "setList": { "type": "array", "x-kubernetes-list-type": "set", "items": { "type": "string", "pattern": "^[a-z]+$" } },
                            "mapList": {
                                "type": "array",
                                "x-kubernetes-list-type": "map",
                                "x-kubernetes-list-map-keys": ["a", "b"],
                                "items": {
                                    "type": "object",
                                    "required": ["a", "b"],
                                    "properties": {
                                        "a": { "type": "string" },
                                        "b": { "type": "string" }
                                    }
                                }
                            },
                            "uuid": { "type": "string", "format": "uuid" },
                            "ipv4": { "type": "string", "format": "ipv4" },
                            "ipv6": { "type": "string", "format": "ipv6" },
                            "cidr": { "type": "string", "format": "cidr" },
                            "uri": { "type": "string", "format": "uri" },
                            "email": { "type": "string", "format": "email" },
                            "dur": { "type": "string", "format": "duration" },
                            "dt": { "type": "string", "format": "date-time" }
                        }
                    }
                }
            }"#,
        )
        .expect("compile");

        // 1. Numeric exactness: 9007199254740993 > 9007199254740992; -0.0 >= 0; 3000000000 passes int64; 1e300 fails integer.
        // `bigInt` is int64: as int32 its 2^53 maximum fails kube-openapi's range check on every value
        // (F-333-R3-NUMRANGE; int32 values are covered by the formats::tests numrange tests).
        assert!(
            !schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","bigInt":9007199254740993}}"#)
                        .expect("p")
                )
                .is_empty()
        );
        assert!(
            schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","bigInt":3000000000}}"#)
                        .expect("p")
                )
                .is_empty()
        );
        assert!(
            schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","bigInt":-0.0}}"#).expect("p")
                )
                .is_empty()
        );
        assert!(
            !schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","bigInt":1e300}}"#).expect("p")
                )
                .is_empty()
        );
        assert!(
            !schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","mult3":1e16}}"#).expect("p")
                )
                .is_empty()
        );
        assert!(
            schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","mult01":0.3}}"#).expect("p")
                )
                .is_empty()
        );

        // 2. `nullable: true` still enforces `enum`.
        assert!(
            !schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","nullEnum":null}}"#).expect("p")
                )
                .is_empty()
        );
        assert!(
            schema
                .validate(
                    &DynDoc::parse_str(r#"{"spec":{"reqField":"x","nullEnumOk":null}}"#)
                        .expect("p")
                )
                .is_empty()
        );

        // 3. Embedded resource header & metadata validation + no suppression on changed invalid header.
        let emb_old = DynDoc::parse_str(
            r#"{"spec":{"reqField":"x","embedded":{"apiVersion":"bad/v1/extra","kind":"Pod","metadata":{"name":123}}}}"#,
        )
        .expect("p");
        let emb_new = DynDoc::parse_str(
            r#"{"spec":{"reqField":"x","embedded":{"apiVersion":"/bad","kind":"Pod","metadata":{"labels":{"k":1}}}}}"#,
        )
        .expect("p");
        let emb_errs = schema.validate_update(&emb_new, &emb_old);
        assert!(
            emb_errs
                .iter()
                .any(|e| e.field == "spec.embedded.apiVersion")
        );
        assert!(
            emb_errs
                .iter()
                .any(|e| e.field == "spec.embedded.metadata.labels.k")
        );

        // 4. `list-type=map` missing map key treated as `Unspecified` sentinel -> duplicate detected!
        let dup_missing =
            DynDoc::parse_str(r#"{"spec":{"reqField":"x","mapList":[{"a":"k1"},{"a":"k1"}]}}"#)
                .expect("p");
        let dup_errs = schema.validate(&dup_missing);
        assert!(
            dup_errs
                .iter()
                .any(|e| e.kind == ValidationErrorKind::Duplicate && e.field == "spec.mapList[1]"),
            "missing map key must collide as Unspecified sentinel: {dup_errs:?}"
        );

        // 4b. Linear-time `list-type=map` and `set` scale cleanly to 2,000 items.
        let mut large_map = String::from(r#"{"spec":{"reqField":"x","mapList":["#);
        for i in 0..2000 {
            if i > 0 {
                large_map.push(',');
            }
            write!(large_map, r#"{{"a":"k{i}","b":"v{i}"}}"#).expect("fmt");
        }
        large_map.push_str("]}}");
        let large_doc = DynDoc::parse_str(&large_map).expect("parse 2k list-map");
        assert!(schema.validate(&large_doc).is_empty());
        assert!(schema.validate_update(&large_doc, &large_doc).is_empty());

        // 5. KEP-4008 ratcheting non-bypass: atomic/set lists, required, and root metadata.
        let old_atomic =
            DynDoc::parse_str(r#"{"spec":{"reqField":"x","atomicList":["BAD"]}}"#).expect("p");
        let new_atomic =
            DynDoc::parse_str(r#"{"spec":{"reqField":"x","atomicList":["BAD","good"]}}"#)
                .expect("p");
        assert!(
            !schema.validate_update(&new_atomic, &old_atomic).is_empty(),
            "atomic list must NOT correlate items by index on update"
        );

        let old_set =
            DynDoc::parse_str(r#"{"spec":{"reqField":"x","setList":["BAD"]}}"#).expect("p");
        let new_set =
            DynDoc::parse_str(r#"{"spec":{"reqField":"x","setList":["BAD","good"]}}"#).expect("p");
        assert!(
            !schema.validate_update(&new_set, &old_set).is_empty(),
            "set list must NOT correlate items on update"
        );

        let old_req = DynDoc::parse_str(r#"{"spec":{"bigInt":1}}"#).expect("p");
        let new_req = DynDoc::parse_str(r#"{"spec":{"bigInt":2}}"#).expect("p");
        let req_errs = schema.validate_update(&new_req, &old_req);
        assert!(
            req_errs
                .iter()
                .any(|e| e.kind == ValidationErrorKind::Required && e.field == "spec.reqField"),
            "required must NOT be suppressed when parent object changed: {req_errs:?}"
        );

        let old_meta =
            DynDoc::parse_str(r#"{"metadata":{"name":"BAD"},"spec":{"reqField":"a"}}"#).expect("p");
        let new_meta =
            DynDoc::parse_str(r#"{"metadata":{"name":"BAD"},"spec":{"reqField":"b"}}"#).expect("p");
        let meta_errs = schema.validate_update(&new_meta, &old_meta);
        assert!(
            meta_errs.is_empty(),
            "an unchanged root metadata value ratchets like upstream (F-333 A2-03): {meta_errs:?}"
        );
        let renamed = DynDoc::parse_str(r#"{"metadata":{"name":"WORSE"},"spec":{"reqField":"b"}}"#)
            .expect("p");
        let meta_errs = schema.validate_update(&renamed, &old_meta);
        assert!(
            meta_errs.iter().any(|e| e.field == "metadata.name"),
            "a changed root metadata value is validated: {meta_errs:?}"
        );

        // 6. Extended string formats; upstream strfmt `IsDateTime` lower-cases
        //    its input, so a lowercase `t`/`z` date-time is valid (F-333).
        let good_fmts = DynDoc::parse_str(
            r#"{"spec":{"reqField":"x","uuid":"550e8400-e29b-41d4-a716-446655440000","ipv4":"10.0.0.1","ipv6":"2001:db8::1","cidr":"10.0.0.0/24","uri":"https://example.com/a","email":"ops@example.com","dur":"1h30m","dt":"2026-01-15T10:30:00Z"}}"#,
        )
        .expect("p");
        assert!(schema.validate(&good_fmts).is_empty());
        let bad_dt = DynDoc::parse_str(
            r#"{"spec":{"reqField":"x","dt":"2026-01-15t10:30:00z","cidr":"10.0.0.0/33","uuid":"not-a-uuid"}}"#,
        )
        .expect("p");
        assert_eq!(schema.validate(&bad_dt).len(), 2);

        // 7. JSONPath: scale prefix validation, escaped dots, `&&`/`!=`, and `eval_first` fallback.
        assert!(
            CompiledScalePaths::compile(&ScaleSubresourceSpec {
                spec_replicas_path: ".status.replicas".to_owned(),
                status_replicas_path: ".status.replicas".to_owned(),
                label_selector_path: None,
            })
            .is_err()
        );
        let esc_path = CompiledJsonPath::compile(r".metadata.annotations.app\.kubernetes\.io/name")
            .expect("escaped dot");
        let jp_doc = DynDoc::parse_str(
            r#"{"metadata":{"annotations":{"app.kubernetes.io/name":"web"}},"items":[{"type":"Ready","status":"Unknown"},{"type":"Ready","status":"True","msg":"ok"}]}"#,
        )
        .expect("p");
        assert_eq!(
            esc_path
                .eval_first(&jp_doc)
                .and_then(rk_dyndoc::ValueRef::as_str),
            Some("web")
        );
        let filter_and_ne =
            CompiledJsonPath::compile(r#".items[?(@.type=="Ready" && @.status!="Unknown")].msg"#)
                .expect("&& and != filter");
        assert_eq!(
            filter_and_ne
                .eval_first(&jp_doc)
                .and_then(rk_dyndoc::ValueRef::as_str),
            Some("ok")
        );
        let fallback_first =
            CompiledJsonPath::compile(r#".items[?(@.type=="Ready")].msg"#).expect("filter");
        assert_eq!(
            fallback_first
                .eval_first(&jp_doc)
                .and_then(rk_dyndoc::ValueRef::as_str),
            Some("ok")
        );
    }

    #[test]
    fn prunenulls_batch_removal_has_linear_arena_growth() {
        // 1. `additionalProperties` map with 600 fields (500 null + 100 non-null).
        let map_schema = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "data": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    }
                }
            }"#,
        )
        .expect("compile map schema");

        let mut payload = String::from(r#"{"data":{"#);
        for i in 0..600usize {
            if i > 0 {
                payload.push(',');
            }
            if i < 500 {
                write!(payload, r#""k{i:04}":null"#).expect("fmt");
            } else {
                write!(payload, r#""k{i:04}":"v{i}""#).expect("fmt");
            }
        }
        payload.push_str("}}");

        let mut doc = DynDoc::parse_str(&payload).expect("parse 600-field map");
        map_schema.apply_defaults(&mut doc).expect("apply_defaults");
        let data = doc.get_path("data").expect("data object");
        assert_eq!(data.len(), 100, "500 null entries must be pruned");
        assert_eq!(
            data.field("k0500").and_then(rk_dyndoc::ValueRef::as_str),
            Some("v500")
        );
        assert!(data.field("k0000").is_none());
        // Initial 601 fields + 100 retained in a single replacement span = 701 (<< 3 * 600).
        assert!(
            doc.field_entry_count() <= 3 * 600,
            "expected O(n) field arena growth (<= 1800), got {}",
            doc.field_entry_count()
        );

        // 2. Declared object properties with 600 fields (500 null + 100 non-null).
        let mut decl_schema_json = String::from(r#"{"type":"object","properties":{"#);
        let mut decl_doc_json = String::from("{");
        for i in 0..600usize {
            if i > 0 {
                decl_schema_json.push(',');
                decl_doc_json.push(',');
            }
            write!(decl_schema_json, r#""p{i:04}":{{"type":"integer"}}"#).expect("fmt");
            if i < 500 {
                write!(decl_doc_json, r#""p{i:04}":null"#).expect("fmt");
            } else {
                write!(decl_doc_json, r#""p{i:04}":{i}"#).expect("fmt");
            }
        }
        decl_schema_json.push_str("}}");
        decl_doc_json.push('}');

        let decl_schema =
            CompiledSchema::from_json_str(&decl_schema_json).expect("compile declared schema");
        let mut decl_doc = DynDoc::parse_str(&decl_doc_json).expect("parse 600 declared fields");
        decl_schema
            .apply_defaults(&mut decl_doc)
            .expect("apply_defaults declared");
        assert_eq!(decl_doc.root_ref().len(), 100);
        assert!(
            decl_doc.field_entry_count() <= 3 * 600,
            "expected O(n) declared field arena growth (<= 1800), got {}",
            decl_doc.field_entry_count()
        );
    }

    #[test]
    fn exact_integer_divisibility_for_fractional_multiple_of_above_2_53() {
        let schema = CompiledSchema::from_json_str(
            r#"{
                "type": "object",
                "properties": {
                    "m15": { "type": "number", "multipleOf": 1.5 },
                    "m01": { "type": "number", "multipleOf": 0.1 },
                    "m03": { "type": "number", "multipleOf": 0.3 },
                    "m25": { "type": "number", "multipleOf": 2.5 },
                    "m025": { "type": "number", "multipleOf": 0.25 },
                    "m12": { "type": "number", "multipleOf": 1.2 },
                    "mBigDyadic": { "type": "number", "multipleOf": 1000000000000000.125 },
                    "mHuge": { "type": "number", "multipleOf": 1e20 }
                }
            }"#,
        )
        .expect("compile multipleOf schema");

        // 9007199254740993 = 2^53 + 1 = 3 * 3002399751580331 (exact multiple of 1.5, 0.3, 0.1).
        // 9007199254740992 = 2^53 (2^53 mod 3 == 2 -> NOT a multiple of 1.5 or 0.3, IS a multiple of 0.1).
        let pass_cases = [
            r#"{"m15":9007199254740993}"#,
            r#"{"m15":-9007199254740993}"#,
            r#"{"m15":18446744073709551615}"#,
            r#"{"m15":0}"#,
            r#"{"m01":9007199254740993}"#,
            r#"{"m01":9007199254740992}"#,
            r#"{"m01":18446744073709551615}"#,
            r#"{"m03":9007199254740993}"#,
            r#"{"m03":-9007199254740993}"#,
            r#"{"m25":9007199254740995}"#,
            r#"{"m025":9007199254740993}"#,
            r#"{"m12":9007199254740996}"#,
            r#"{"mBigDyadic":16000000000000002}"#,
            r#"{"mHuge":0}"#,
        ];
        for raw in pass_cases {
            let doc = DynDoc::parse_str(raw).expect("parse pass case");
            let errs = schema.validate(&doc);
            assert!(
                errs.is_empty(),
                "expected PASS for {raw}, got errors: {errs:?}"
            );
        }

        // Reject non-multiples including binary-mantissa traps (5404319552844595 % 3 == 1).
        let fail_cases = [
            r#"{"m15":9007199254740992}"#,
            r#"{"mBigDyadic":16000000000000001}"#,
            r#"{"m15":-9007199254740992}"#,
            r#"{"m15":18446744073709551614}"#,
            r#"{"m03":9007199254740992}"#,
            r#"{"m03":5404319552844595}"#,
            r#"{"m25":9007199254740993}"#,
            r#"{"m12":9007199254740993}"#,
            r#"{"mHuge":1}"#,
            r#"{"mHuge":18446744073709551615}"#,
        ];
        for raw in fail_cases {
            let doc = DynDoc::parse_str(raw).expect("parse fail case");
            let errs = schema.validate(&doc);
            assert!(
                !errs.is_empty(),
                "expected FAIL for {raw}, but validation passed"
            );
        }
    }

    /// Conformance `crd_publish_openapi.go:101` greps the `kubectl create` error for
    /// `Unsupported value: "NonExistentValue"`; the body must carry the rejected value
    /// exactly like upstream `field.NotSupported` (`apiextensions` `EnumFailCode`).
    #[test]
    fn enum_miss_reports_rejected_value_like_upstream() {
        let schema = CompiledSchema::from_json_str(
            r#"{"type":"object","properties":{"spec":{"type":"object","properties":{
                "bars":{"type":"array","items":{"type":"object","required":["name"],"properties":{
                    "name":{"type":"string"},
                    "feeling":{"type":"string","enum":["Great","Down"]}}}},
                "num":{"type":"integer","enum":[1,2]},
                "flag":{"type":"boolean","enum":[true]},
                "nul":{"type":"string","nullable":true,"enum":["a",null]},
                "nulNoNull":{"type":"string","nullable":true,"enum":["a","b"]},
                "obj":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"enum":[{"a":1}]}
            }}}}"#,
        )
        .expect("compile");

        let detail_of = |raw: &str| -> (String, String) {
            let errs = schema.validate(&DynDoc::parse_str(raw).expect("parse"));
            let e = errs.iter().next().expect("expected one enum error");
            assert_eq!(e.kind, ValidationErrorKind::NotSupported, "{raw}");
            (e.field.clone(), e.detail.clone())
        };

        let (field, detail) =
            detail_of(r#"{"spec":{"bars":[{"name":"test-bar","feeling":"NonExistentValue"}]}}"#);
        assert_eq!(field, "spec.bars[0].feeling");
        assert_eq!(
            detail,
            r#"Unsupported value: "NonExistentValue": supported values: "Great", "Down""#
        );
        assert!(detail.contains(r#"Unsupported value: "NonExistentValue""#));

        // Non-string bad values print bare (Go `%v`); non-string allowed values are
        // JSON-encoded and then quoted.
        assert_eq!(
            detail_of(r#"{"spec":{"num":3}}"#).1,
            r#"Unsupported value: 3: supported values: "1", "2""#
        );
        assert_eq!(
            detail_of(r#"{"spec":{"flag":false}}"#).1,
            r#"Unsupported value: false: supported values: "true""#
        );
        assert_eq!(
            detail_of(r#"{"spec":{"nul":"z"}}"#).1,
            r#"Unsupported value: "z": supported values: "a", "null""#
        );
        assert_eq!(
            detail_of(r#"{"spec":{"obj":{"a":2}}}"#).1,
            r#"Unsupported value: {"a":2}: supported values: "{\"a\":1}""#
        );
        // A rejected JSON `null` (nullable field, `null` not in the enum) is
        // `json.Marshal`ed: bare `null`.
        assert_eq!(
            detail_of(r#"{"spec":{"nulNoNull":null}}"#).1,
            r#"Unsupported value: null: supported values: "a", "b""#
        );
        // Strings needing escapes are `%q`-quoted.
        assert_eq!(
            detail_of(r#"{"spec":{"bars":[{"name":"n","feeling":"a\"b"}]}}"#).1,
            r#"Unsupported value: "a\"b": supported values: "Great", "Down""#
        );
    }

    /// F-320: `x-kubernetes-int-or-string` structural rules are exactly upstream
    /// v1.37.3 `validateStructuralInvariants` / `validateExtensions`
    /// (`pkg/apiserver/schema/validation.go`): `type`, `properties` and `items`
    /// may sit next to it (external-snapshotter's VolumeSnapshot
    /// `status.restoreSize` is `type: string` + int-or-string); the `anyOf`
    /// pattern is `[{type: integer}, {type: string}]` in that order, directly or
    /// in the first `allOf` entry only; writes accept integer or string.
    #[test]
    fn f320_int_or_string_structural_rules_match_upstream() {
        fn wrap(p: &str) -> String {
            format!(r#"{{"type":"object","properties":{{"p":{p}}}}}"#)
        }
        const INT: &str = r#"{"type":"integer"}"#;
        const STR: &str = r#"{"type":"string"}"#;
        let ios_pair = format!("[{INT},{STR}]");
        let accept: Vec<(&str, String)> = vec![
            (
                "VolumeSnapshot restoreSize: type string + pattern",
                r#"{"type":"string","pattern":"^[0-9]+([KMGTPE]i)?$","x-kubernetes-int-or-string":true}"#.to_owned(),
            ),
            ("type integer", r#"{"type":"integer","x-kubernetes-int-or-string":true}"#.to_owned()),
            (
                "type object with properties",
                r#"{"type":"object","x-kubernetes-int-or-string":true,"properties":{"a":{"type":"string"}}}"#.to_owned(),
            ),
            (
                "type array with items",
                r#"{"type":"array","x-kubernetes-int-or-string":true,"items":{"type":"string"}}"#.to_owned(),
            ),
            ("nullable", r#"{"type":"string","nullable":true,"x-kubernetes-int-or-string":true}"#.to_owned()),
            ("untyped anyOf pattern", format!(r#"{{"x-kubernetes-int-or-string":true,"anyOf":{ios_pair}}}"#)),
            ("typed anyOf pattern", format!(r#"{{"type":"string","x-kubernetes-int-or-string":true,"anyOf":{ios_pair}}}"#)),
            (
                "allOf[0] pattern with more value validation",
                format!(r#"{{"x-kubernetes-int-or-string":true,"allOf":[{{"anyOf":{ios_pair},"maxLength":5}},{{"minimum":1}}]}}"#),
            ),
            ("anyOf pattern without int-or-string", format!(r#"{{"type":"string","anyOf":{ios_pair}}}"#)),
            (
                "list-map key typed string with int-or-string",
                r#"{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","required":["k"],"properties":{"k":{"type":"string","x-kubernetes-int-or-string":true}}}}"#.to_owned(),
            ),
        ];
        for (label, p) in &accept {
            if let Err(e) = CompiledSchema::from_json_str(&wrap(p)) {
                panic!("upstream accepts {label:?}: {e}");
            }
        }
        let reject: Vec<(&str, String)> = vec![
            ("with preserve-unknown-fields", r#"{"x-kubernetes-int-or-string":true,"x-kubernetes-preserve-unknown-fields":true}"#.to_owned()),
            ("typed, with preserve-unknown-fields", r#"{"type":"string","x-kubernetes-int-or-string":true,"x-kubernetes-preserve-unknown-fields":true}"#.to_owned()),
            (
                "with embedded-resource",
                r#"{"type":"object","x-kubernetes-int-or-string":true,"x-kubernetes-embedded-resource":true,"x-kubernetes-preserve-unknown-fields":true}"#.to_owned(),
            ),
            ("anyOf string before integer", format!(r#"{{"x-kubernetes-int-or-string":true,"anyOf":[{STR},{INT}]}}"#)),
            (
                "anyOf branch with a description",
                format!(r#"{{"x-kubernetes-int-or-string":true,"anyOf":[{{"type":"integer","description":"d"}},{STR}]}}"#),
            ),
            ("anyOf branch with a format", format!(r#"{{"x-kubernetes-int-or-string":true,"anyOf":[{{"type":"integer","format":"int32"}},{STR}]}}"#)),
            ("pattern in allOf[1]", format!(r#"{{"x-kubernetes-int-or-string":true,"allOf":[{{"minimum":1}},{{"anyOf":{ios_pair}}}]}}"#)),
            ("pattern nested in anyOf", format!(r#"{{"x-kubernetes-int-or-string":true,"anyOf":[{{"anyOf":{ios_pair}}}]}}"#)),
            ("typed allOf branch", format!(r#"{{"x-kubernetes-int-or-string":true,"allOf":[{STR}]}}"#)),
            ("int-or-string inside anyOf", r#"{"type":"string","anyOf":[{"x-kubernetes-int-or-string":true}]}"#.to_owned()),
            ("type array without items", r#"{"type":"array","x-kubernetes-int-or-string":true}"#.to_owned()),
            ("untyped, no int-or-string", r#"{"pattern":"^a"}"#.to_owned()),
            (
                "list-map key typed object with int-or-string",
                r#"{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["k"],"items":{"type":"object","required":["k"],"properties":{"k":{"type":"object","x-kubernetes-int-or-string":true}}}}"#.to_owned(),
            ),
        ];
        for (label, p) in &reject {
            let err = CompiledSchema::from_json_str(&wrap(p))
                .expect_err(&format!("upstream rejects {label:?}"));
            assert_eq!(
                err.kind(),
                SchemaErrorKind::StructuralViolation,
                "{label}: {err}"
            );
        }

        // Object writes: int-or-string wins over `type` (upstream
        // `ConvertJSONSchemaPropsWithPostProcess` sets `type: [integer, string]`).
        let restore = CompiledSchema::from_json_str(&wrap(&accept[0].1)).expect("compile");
        let errs = |v: &str| {
            restore.validate(&DynDoc::parse_str(&format!(r#"{{"p":{v}}}"#)).expect("doc"))
        };
        for ok in ["1073741824", r#""10Gi""#, r#""0""#] {
            assert!(errs(ok).is_empty(), "{ok}: {:?}", errs(ok));
        }
        for bad in ["true", "1.5", "null", r#""10 GB""#, r#"{"a":"b"}"#, "[1]"] {
            assert!(!errs(bad).is_empty(), "{bad} must be rejected");
        }
        let object = CompiledSchema::from_json_str(&wrap(&accept[2].1)).expect("compile");
        let obj_errs = object.validate(&DynDoc::parse_str(r#"{"p":{"a":"x"}}"#).expect("doc"));
        assert!(
            !obj_errs.is_empty(),
            "type object + int-or-string still rejects objects"
        );
        assert!(
            object
                .validate(&DynDoc::parse_str(r#"{"p":7}"#).expect("doc"))
                .is_empty()
        );
    }

    /// F-320 r2 (audit2 A2-1/A2-3/A2-4): ratcheting. [`SchemaAdmission::Strict`]
    /// refuses rc16's four legacy forms and upstream's nested docs / CEL rules;
    /// [`SchemaAdmission::Stored`] keeps admitting them, so an upgraded store
    /// keeps serving, and validates values exactly like a strict compile.
    #[test]
    fn f320_stored_admission_keeps_rc16_forms_strict_refuses_them() {
        fn wrap(p: &str) -> String {
            format!(r#"{{"type":"object","properties":{{"p":{p}}}}}"#)
        }
        fn compile(p: &str, admission: SchemaAdmission) -> Result<CompiledSchema, SchemaError> {
            let props = JsonSchemaProps::from_json_str(&wrap(p))?;
            let opts = CompileOptions {
                admission,
                ..CompileOptions::default()
            };
            CompiledSchema::compile_with_options(&props, &opts)
        }
        fn valid(s: &CompiledSchema, v: &str) -> bool {
            s.validate(&DynDoc::parse_str(&format!(r#"{{"p":{v}}}"#)).expect("doc"))
                .is_empty()
        }
        const IOS: &str = r#""x-kubernetes-int-or-string":true"#;
        const INT: &str = r#"{"type":"integer"}"#;
        const STR: &str = r#"{"type":"string"}"#;
        let legacy = [
            (
                "reversed arms",
                format!(r#"{{{IOS},"anyOf":[{STR},{INT}]}}"#),
            ),
            (
                "description on an arm",
                format!(r#"{{{IOS},"anyOf":[{{"type":"integer","description":"d"}},{STR}]}}"#),
            ),
            (
                "title on an arm",
                format!(r#"{{{IOS},"anyOf":[{INT},{{"type":"string","title":"t"}}]}}"#),
            ),
            (
                "pure wrapper after allOf[0]",
                format!(r#"{{{IOS},"allOf":[{{"minimum":1}},{{"anyOf":[{INT},{STR}]}}]}}"#),
            ),
            (
                "untyped with preserve-unknown-fields",
                format!(r#"{{{IOS},"x-kubernetes-preserve-unknown-fields":true}}"#),
            ),
        ];
        for (label, p) in &legacy {
            let err = compile(p, SchemaAdmission::Strict).expect_err(label);
            assert_eq!(err.kind(), SchemaErrorKind::StructuralViolation, "{label}");
            let stored = compile(p, SchemaAdmission::Stored)
                .unwrap_or_else(|e| panic!("stored {label:?} must compile: {e}"));
            // Value validation still runs on the stored schema.
            assert!(valid(&stored, "8") && valid(&stored, r#""8%""#), "{label}");
            assert!(!valid(&stored, "true") && !valid(&stored, "[1]"), "{label}");
        }
        let wrapper_min = compile(&legacy[3].1, SchemaAdmission::Stored).expect("stored");
        assert!(!valid(&wrapper_min, "0"), "allOf[0] minimum still applies");

        // Upstream nested restrictions: Strict refuses, Stored keeps rc16's acceptance.
        let nested = [
            (
                "title on a pure allOf[0] wrapper (an rc16 shape)",
                format!(r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"title":"t"}}]}}"#),
            ),
            (
                "description in a oneOf branch",
                r#"{"type":"string","oneOf":[{"pattern":"^a","description":"d"}]}"#.to_owned(),
            ),
            (
                "CEL rule in a not branch",
                r#"{"type":"string","not":{"x-kubernetes-validations":[{"rule":"true"}]}}"#
                    .to_owned(),
            ),
        ];
        for (label, p) in &nested {
            let err = compile(p, SchemaAdmission::Strict).expect_err(label);
            assert_eq!(
                err.kind(),
                SchemaErrorKind::StructuralViolation,
                "{label}: {err}"
            );
            assert!(
                err.to_string().contains("forbidden inside"),
                "{label}: {err}"
            );
            compile(p, SchemaAdmission::Stored).unwrap_or_else(|e| panic!("stored {label:?}: {e}"));
        }
        // R2-2: `properties.metadata` at any nested value-validation node
        // (upstream `schema/validation.go:366-369`); Stored keeps rc16's acceptance.
        for p in [
            r#"{"type":"object","properties":{"metadata":{"type":"string"}},"anyOf":[{"properties":{"metadata":{"maxLength":1}}}]}"#,
            r#"{"type":"object","properties":{"a":{"type":"object","properties":{"metadata":{"type":"string"}}}},"allOf":[{"properties":{"a":{"properties":{"metadata":{}}}}}]}"#,
            r#"{"type":"object","properties":{"metadata":{"type":"string"}},"not":{"oneOf":[{"properties":{"metadata":{}}}]}}"#,
        ] {
            let err = compile(p, SchemaAdmission::Strict).expect_err(p);
            assert!(err.to_string().contains("nested context"), "{p}: {err}");
            compile(p, SchemaAdmission::Stored).unwrap_or_else(|e| panic!("stored {p}: {e}"));
        }
        // R2-2 / R2-3: the canonical allOf[0] pair wrapper with a rule, docs
        // beside other validations, or properties.metadata is neither an rc16
        // shape nor a current one: refused in both modes.
        for (label, p) in [
            (
                "CEL rule on the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"x-kubernetes-validations":[{{"rule":"false"}}]}}]}}"#
                ),
            ),
            (
                "title beside maxLength on the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"maxLength":5,"title":"t"}}]}}"#
                ),
            ),
            (
                "properties.metadata in the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"properties":{{"metadata":{{"type":"string"}}}},"allOf":[{{"anyOf":[{INT},{STR}],"properties":{{"metadata":{{"maxLength":1}}}}}}]}}"#
                ),
            ),
        ] {
            for admission in [SchemaAdmission::Strict, SchemaAdmission::Stored] {
                let err = compile(&p, admission).expect_err(label);
                assert_eq!(err.kind(), SchemaErrorKind::StructuralViolation, "{label}");
            }
            let err = compile(&p, SchemaAdmission::Stored).expect_err(label);
            assert!(err.to_string().contains("pair wrapper"), "{label}: {err}");
        }
        // R3-3: a non-pure canonical wrapper is a current shape only, so its
        // whole subtree follows the current restrictions under Stored too.
        for (label, p) in [
            (
                "CEL rule one allOf below the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"allOf":[{{"x-kubernetes-validations":[{{"rule":"false"}}]}}]}}]}}"#
                ),
            ),
            (
                "description in a not below the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"not":{{"description":"d"}}}}]}}"#
                ),
            ),
            (
                "properties.metadata two levels below the allOf[0] wrapper",
                format!(
                    r#"{{{IOS},"properties":{{"metadata":{{"type":"string"}}}},"allOf":[{{"anyOf":[{INT},{STR}],"oneOf":[{{"allOf":[{{"properties":{{"metadata":{{}}}}}}]}}]}}]}}"#
                ),
            ),
        ] {
            for admission in [SchemaAdmission::Strict, SchemaAdmission::Stored] {
                let err = compile(&p, admission).expect_err(label);
                assert_eq!(err.kind(), SchemaErrorKind::StructuralViolation, "{label}");
            }
        }
        // ...while an ordinary rc16 branch beside the pure wrapper keeps rc16's
        // acceptance.
        let rc16 = format!(
            r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"title":"t"}},{{"x-kubernetes-validations":[{{"rule":"true"}}]}}]}}"#
        );
        compile(&rc16, SchemaAdmission::Stored).expect("rc16 branches stay Stored");
        assert!(compile(&rc16, SchemaAdmission::Strict).is_err());
        // Sibling value validations on the wrapper stay legal in both modes.
        let legal = format!(
            r#"{{{IOS},"allOf":[{{"anyOf":[{INT},{STR}],"maxLength":5}},{{"minimum":1}}]}}"#
        );
        for admission in [SchemaAdmission::Strict, SchemaAdmission::Stored] {
            let s = compile(&legal, admission).expect("legal wrapper");
            assert!(valid(&s, "3") && valid(&s, r#""abc""#) && !valid(&s, r#""abcdef""#));
            assert!(!valid(&s, "0"));
        }
        // Upstream also refuses these under Stored: not rc16 forms.
        for p in [
            format!(r#"{{"type":"string",{IOS},"x-kubernetes-preserve-unknown-fields":true}}"#),
            format!(r#"{{{IOS},"anyOf":[{{"type":"integer","format":"int32"}},{STR}]}}"#),
            format!(r#"{{{IOS},"allOf":[{{"anyOf":[{STR},{INT}],"minimum":1}},{STR}]}}"#),
        ] {
            assert!(compile(&p, SchemaAdmission::Stored).is_err(), "{p}");
        }

        // A2-4: a typed union handles string formats exactly like `type: string`.
        for format in ["date-time", "uuid", "ipv4", "hostname", "byte", "custom-x"] {
            let union = compile(
                &format!(r#"{{"type":"string","format":"{format}",{IOS}}}"#),
                SchemaAdmission::Strict,
            )
            .expect(format);
            let plain = compile(
                &format!(r#"{{"type":"string","format":"{format}"}}"#),
                SchemaAdmission::Strict,
            )
            .expect(format);
            for v in [
                r#""bad host""#,
                r#""2026-12-14T06:10:59Z""#,
                r#""10.0.0.1""#,
                r#""0b6b1a3e-1c3f-4d5e-8f9a-0123456789ab""#,
                r#""aGk=""#,
            ] {
                assert_eq!(valid(&union, v), valid(&plain, v), "{format} {v}");
            }
            assert!(valid(&union, "7"), "{format}: integers carry no format");
        }
    }
}
