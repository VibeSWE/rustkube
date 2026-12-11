//! Property-based tests for `rk-schema`:
//! - Defaulting idempotence: `apply_defaults(apply_defaults(doc)) == apply_defaults(doc)`.
//! - Pruning idempotence: `prune_doc(prune_doc(doc)) == prune_doc(doc)` and wire/in-memory
//!   pruning equivalence.
//! - `x-kubernetes-preserve-unknown-fields`, `x-kubernetes-embedded-resource`, and
//!   `x-kubernetes-int-or-string` invariants.
//! - KEP-4008 ratcheting invariant: `validate_update(doc, doc)` ALWAYS passes even for
//!   arbitrary invalid documents.

#[path = "proptest_schema/oracle.rs"]
mod oracle;

use proptest::prelude::*;
use rk_dyndoc::{DynDoc, ValueRef};
use rk_schema::{CompiledSchema, FieldValidation};

const RICH_SCHEMA_JSON: &str = r#"{
    "type": "object",
    "required": ["spec"],
    "properties": {
        "spec": {
            "type": "object",
            "properties": {
                "replicas": { "type": "integer", "minimum": 1, "maximum": 10, "default": 3 },
                "mode": { "type": "string", "enum": ["fast", "safe"], "default": "safe" },
                "port": { "x-kubernetes-int-or-string": true },
                "nested": {
                    "type": "object",
                    "default": {},
                    "properties": {
                        "enabled": { "type": "boolean", "default": true },
                        "label": { "type": "string", "minLength": 2, "maxLength": 8, "default": "ok" }
                    }
                },
                "freeform": {
                    "type": "object",
                    "x-kubernetes-preserve-unknown-fields": true
                },
                "embedded": {
                    "type": "object",
                    "x-kubernetes-embedded-resource": true,
                    "x-kubernetes-preserve-unknown-fields": true
                },
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "k": { "type": "string", "default": "def" },
                            "n": { "type": "integer", "minimum": 0, "default": 1 }
                        }
                    }
                }
            }
        }
    }
}"#;

fn arb_small_json_val() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("null".to_owned()),
        any::<bool>().prop_map(|b| b.to_string()),
        (-50i64..50i64).prop_map(|n| n.to_string()),
        "[a-zA-Z0-9_]{0,12}".prop_map(|s| format!("\"{s}\"")),
        Just("{}".to_owned()),
        Just("[]".to_owned()),
    ]
}

fn arb_cr_json() -> impl Strategy<Value = String> {
    (
        prop::option::of(arb_small_json_val()),
        prop::option::of(arb_small_json_val()),
        prop::option::of(arb_small_json_val()),
        prop::option::of(arb_small_json_val()),
        prop::option::of(arb_small_json_val()),
        "[a-z]{1,6}",
        arb_small_json_val(),
        prop::collection::vec(prop::option::of(arb_small_json_val()), 0..4),
    )
        .prop_map(
            |(replicas, mode, port, nested, unknown_val, free_key, free_val, items)| {
                let mut spec_fields = Vec::new();
                if let Some(v) = replicas {
                    spec_fields.push(format!("\"replicas\":{v}"));
                }
                if let Some(v) = mode {
                    spec_fields.push(format!("\"mode\":{v}"));
                }
                if let Some(v) = port {
                    spec_fields.push(format!("\"port\":{v}"));
                }
                if let Some(v) = nested {
                    spec_fields.push(format!("\"nested\":{v}"));
                }
                if let Some(v) = unknown_val {
                    spec_fields.push(format!("\"unknownExtra\":{v}"));
                }
                spec_fields.push(format!("\"freeform\":{{\"{free_key}\":{free_val}}}"));
                let item_strs: Vec<String> = items
                    .into_iter()
                    .map(|opt| match opt {
                        None => "{}".to_owned(),
                        Some(v) => format!("{{\"n\":{v},\"bogusItemField\":1}}"),
                    })
                    .collect();
                spec_fields.push(format!("\"items\":[{}]", item_strs.join(",")));

                format!(
                    "{{\"apiVersion\":\"test.io/v1\",\"kind\":\"Thing\",\"metadata\":{{\"name\":\"t1\",\"bogusMeta\":1}},\"spec\":{{{}}}}}",
                    spec_fields.join(",")
                )
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn defaulting_is_strictly_idempotent(raw in arb_cr_json()) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let mut doc1 = schema
            .decode_and_prune(raw.as_bytes(), FieldValidation::Ignore)
            .expect("decode")
            .doc;
        schema.apply_defaults(&mut doc1).expect("defaults 1");
        let mut doc2 = doc1.clone();
        schema.apply_defaults(&mut doc2).expect("defaults 2");
        prop_assert_eq!(doc1.to_canonical_json(), doc2.to_canonical_json());
        prop_assert_eq!(doc1, doc2);
    }

    #[test]
    fn pruning_is_idempotent_and_matches_wire_decode(raw in arb_cr_json()) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let wire_pruned = schema
            .decode_and_prune(raw.as_bytes(), FieldValidation::Ignore)
            .expect("decode")
            .doc;

        // Wire-pruned document must strip unknown spec fields while preserving root `metadata` wholesale.
        prop_assert!(wire_pruned.get_path("spec.unknownExtra").is_none());
        prop_assert_eq!(
            wire_pruned
                .get_path("metadata.bogusMeta")
                .and_then(ValueRef::as_i64),
            Some(1)
        );

        // In-memory prune of raw DynDoc must equal wire-pruned DynDoc.
        let unpruned = DynDoc::parse_str(&raw).expect("raw parse");
        let mem_pruned = schema.prune_doc(&unpruned).expect("prune_doc");
        prop_assert_eq!(wire_pruned.to_canonical_json(), mem_pruned.to_canonical_json());

        // Second prune is a strict no-op.
        let pruned_twice = schema.prune_doc(&mem_pruned).expect("prune_doc 2");
        prop_assert_eq!(mem_pruned, pruned_twice);
    }

    #[test]
    fn preserve_unknown_fields_keeps_arbitrary_keys(
        k in "[a-z]{1,8}",
        v in -1000i64..1000i64,
    ) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let raw = format!(
            r#"{{"apiVersion":"test.io/v1","kind":"Thing","metadata":{{"name":"t"}},"spec":{{"freeform":{{"{k}":{v}}}}}}}"#
        );
        let res = schema
            .decode_and_prune(raw.as_bytes(), FieldValidation::Strict)
            .expect("strict decode must accept keys inside preserve-unknown-fields");
        prop_assert_eq!(
            res.doc
                .get_path(&format!("spec.freeform.{k}"))
                .and_then(ValueRef::as_i64),
            Some(v)
        );
    }

    #[test]
    fn embedded_resource_preserves_gvk_and_metadata_wholesale(
        name in "[a-z]{1,8}",
        extra_key in "[a-z]{1,8}",
    ) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let raw = format!(
            r#"{{"apiVersion":"test.io/v1","kind":"Thing","metadata":{{"name":"parent"}},"spec":{{"embedded":{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"{name}","bogusMeta":1}},"data":{{"{extra_key}":"v"}}}}}}}}"#
        );
        let res = schema
            .decode_and_prune(raw.as_bytes(), FieldValidation::Ignore)
            .expect("decode");
        prop_assert_eq!(
            res.doc
                .get_path("spec.embedded.metadata.name")
                .and_then(ValueRef::as_str),
            Some(name.as_str())
        );
        prop_assert_eq!(
            res.doc
                .get_path("spec.embedded.metadata.bogusMeta")
                .and_then(ValueRef::as_i64),
            Some(1)
        );
        prop_assert_eq!(
            res.doc
                .get_path(&format!("spec.embedded.data.{extra_key}"))
                .and_then(ValueRef::as_str),
            Some("v")
        );
        prop_assert!(schema.validate(&res.doc).is_empty());
    }

    #[test]
    fn int_or_string_accepts_any_int_or_string_and_rejects_bools(
        n in -10_000i64..10_000i64,
        s in "[a-z0-9-]{0,16}",
        b in any::<bool>(),
    ) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let doc_int = DynDoc::parse_str(&format!(r#"{{"spec":{{"port":{n}}}}}"#)).expect("p");
        let doc_str = DynDoc::parse_str(&format!(r#"{{"spec":{{"port":"{s}"}}}}"#)).expect("p");
        let doc_bool = DynDoc::parse_str(&format!(r#"{{"spec":{{"port":{b}}}}}"#)).expect("p");

        prop_assert!(schema.validate(&doc_int).is_empty());
        prop_assert!(schema.validate(&doc_str).is_empty());
        prop_assert!(!schema.validate(&doc_bool).is_empty());
    }

    #[test]
    fn ratcheting_always_passes_for_identical_documents(raw in arb_cr_json()) {
        let schema = CompiledSchema::from_json_str(RICH_SCHEMA_JSON).expect("compile");
        let doc = DynDoc::parse_str(&raw).expect("parse");
        let errs = schema.validate_update(&doc, &doc);
        prop_assert!(
            errs.is_empty(),
            "validate_update(doc, doc) must always pass; got {:?}",
            errs.as_slice()
        );
    }
}
