//! Integration and golden-vector suite for `kctl-patch`.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, ScratchBuf, encode_json, parse_json};
use kctl_patch::{
    LAST_APPLIED_ANNOTATION, MergeRule, PatchErrorKind, PatchOp, PatchType, SmpFieldStrategy,
    SmpOverrides, SmpResolver, SmpSchemaLookup, apply_json_patch, apply_merge_patch,
    apply_strategic_merge_patch, apply_three_way_merge, classify_patch_op, compute_three_way_patch,
    diff_fields_v1, extract_fields_v1, parse_pointer, unescape_pointer_token_into,
};

const GOLDEN_CASES: &str = include_str!("../../../tests/golden/patch/cases.json");

fn parse(input: &str) -> DynDoc {
    parse_json(input.as_bytes(), ParseLimits::default()).expect("valid JSON input")
}

fn subdoc(doc: &DynDoc, object_id: NodeId, field: &str) -> DynDoc {
    let value_id = doc
        .get_field(object_id, field)
        .unwrap_or_else(|| panic!("missing field `{field}`"));
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = builder.copy_subtree(doc, value_id);
        builder.set_root(root);
    }
    out
}

fn doc_text(doc: &DynDoc) -> String {
    let mut out = ScratchBuf::new();
    encode_json(doc, &mut out).expect("encode document");
    out.as_str().to_owned()
}

fn assert_doc_eq(actual: &DynDoc, expected: &DynDoc, context: &str) {
    assert!(
        actual.doc_eq(expected),
        "{context}\nactual:   {}\nexpected: {}",
        doc_text(actual),
        doc_text(expected)
    );
}

#[test]
fn golden_patch_vectors_all_pass() {
    let cases_doc = parse(GOLDEN_CASES);
    let cases = cases_doc
        .get_field(cases_doc.root(), "cases")
        .and_then(|id| cases_doc.array(id))
        .expect("golden cases array");
    assert_eq!(cases.len(), 8, "golden vector count");
    assert_eq!(
        LAST_APPLIED_ANNOTATION,
        "kubectl.kubernetes.io/last-applied-configuration"
    );
    for &case_id in cases {
        let name = cases_doc
            .get_field(case_id, "name")
            .and_then(|id| cases_doc.as_str(id))
            .expect("case name");
        let kind = cases_doc
            .get_field(case_id, "kind")
            .and_then(|id| cases_doc.as_str(id))
            .expect("case kind");
        let expected = subdoc(&cases_doc, case_id, "expected");
        let lookup = SmpSchemaLookup::new();
        let actual = match kind {
            "rfc6902" => {
                let input = subdoc(&cases_doc, case_id, "input");
                let patch = subdoc(&cases_doc, case_id, "patch");
                apply_json_patch(&input, &patch)
            }
            "rfc7386" => {
                let input = subdoc(&cases_doc, case_id, "input");
                let patch = subdoc(&cases_doc, case_id, "patch");
                apply_merge_patch(&input, &patch)
            }
            "strategic-merge" => {
                let input = subdoc(&cases_doc, case_id, "input");
                let patch = subdoc(&cases_doc, case_id, "patch");
                apply_strategic_merge_patch(&input, &patch, &lookup)
            }
            "three-way-merge" => {
                let last_applied = subdoc(&cases_doc, case_id, "last_applied");
                let current = subdoc(&cases_doc, case_id, "current");
                let modified = subdoc(&cases_doc, case_id, "modified");
                let merged = apply_three_way_merge(&last_applied, &modified, &current, &lookup)
                    .unwrap_or_else(|err| panic!("case {name}: {err}"));
                let delta = compute_three_way_patch(&last_applied, &modified, &current, &lookup)
                    .unwrap_or_else(|err| panic!("case {name} patch: {err}"));
                let replayed = apply_strategic_merge_patch(&current, &delta, &lookup)
                    .unwrap_or_else(|err| panic!("case {name} replay: {err}"));
                assert_doc_eq(&replayed, &merged, &format!("case {name} delta replay"));
                Ok(merged)
            }
            other => panic!("case {name}: unsupported golden kind `{other}`"),
        }
        .unwrap_or_else(|err| panic!("case {name} failed: {err}"));
        assert_doc_eq(&actual, &expected, &format!("case {name} ({kind})"));
    }
}

#[test]
fn json_patch_is_atomic_on_failed_test() {
    let target = parse(r#"{"a":1,"nested":{"b":2}}"#);
    let patch = parse(
        r#"[{"op":"add","path":"/c","value":3},{"op":"test","path":"/a","value":99},{"op":"add","path":"/d","value":4}]"#,
    );
    let err = apply_json_patch(&target, &patch).expect_err("test should fail");
    assert_eq!(err.kind(), PatchErrorKind::TestFailed);
    let original = parse(r#"{"a":1,"nested":{"b":2}}"#);
    assert_doc_eq(&target, &original, "target must remain untouched");
}

#[test]
fn json_patch_pointer_escaping_and_array_bounds() {
    let target = parse(r#"{"a/b":{"c~d":1},"arr":[1,2]}"#);
    let patch = parse(
        r#"[
            {"op":"replace","path":"/a~1b/c~0d","value":10},
            {"op":"add","path":"/arr/-","value":3},
            {"op":"add","path":"/arr/0","value":0},
            {"op":"remove","path":"/arr/2"}
        ]"#,
    );
    let result = apply_json_patch(&target, &patch).expect("apply json patch");
    let expected = parse(r#"{"a/b":{"c~d":10},"arr":[0,1,3]}"#);
    assert_doc_eq(&result, &expected, "escaped pointer and array ops");

    let bad = parse(r#"[{"op":"add","path":"/arr/9","value":1}]"#);
    let err = apply_json_patch(&target, &bad).expect_err("out of bounds add");
    assert_eq!(err.kind(), PatchErrorKind::IndexOutOfBounds);

    let move_child = parse(r#"[{"op":"move","from":"/a~1b","path":"/a~1b/child"}]"#);
    let err = apply_json_patch(&target, &move_child).expect_err("move into child");
    assert_eq!(err.kind(), PatchErrorKind::InvalidOperation);
}

#[test]
fn pointer_parser_and_scratch_decoder() {
    let tokens = parse_pointer("/metadata/labels/golden.example.io~1owner/tilde~0key")
        .expect("valid pointer")
        .map(|segment| segment.expect("valid token").into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        tokens,
        vec![
            "metadata".to_owned(),
            "labels".to_owned(),
            "golden.example.io/owner".to_owned(),
            "tilde~key".to_owned()
        ]
    );
    assert!(parse_pointer("metadata").is_err());
    assert!(parse_pointer("/bad~2escape").is_err());
    let mut buf = ScratchBuf::new();
    unescape_pointer_token_into("a~1b~0c", &mut buf).expect("decode token");
    assert_eq!(buf.as_str(), "a/b~c");
    assert_eq!(classify_patch_op("test").ok(), Some(PatchOp::Test));
    assert!(classify_patch_op("merge").is_err());
    assert_eq!(PatchType::Json.as_str(), "json");
    assert_eq!(PatchType::Merge.as_str(), "merge");
    assert_eq!(PatchType::StrategicMerge.as_str(), "strategic");
    assert_eq!(PatchType::Apply.as_str(), "apply");
}

#[test]
fn merge_patch_replaces_non_object_targets() {
    let target = parse(r#"{"a":1}"#);
    let patch = parse(r#"[1,2]"#);
    let result = apply_merge_patch(&target, &patch).expect("merge array patch");
    assert_doc_eq(&result, &patch, "array patch replaces object");
    let scalar_patch = parse(r#"42"#);
    let result = apply_merge_patch(&target, &scalar_patch).expect("merge scalar patch");
    assert_doc_eq(&result, &scalar_patch, "scalar patch replaces object");
    let nested = parse(r#"{"spec":{"template":{"spec":{"containers":[]}}}}"#);
    let patch = parse(r#"{"spec":{"template":{"spec":{"containers":[{"name":"app"}]}}}}"#);
    let result = apply_merge_patch(&nested, &patch).expect("merge nested");
    assert_doc_eq(&result, &patch, "merge patch replaces arrays wholesale");
}

#[test]
fn smp_apply_retain_keys_clears_unlisted_target_keys() {
    let target = parse(
        r#"{
            "spec":{
                "strategy":{
                    "type":"RollingUpdate",
                    "rollingUpdate":{"maxSurge":"25%","maxUnavailable":"25%"}
                },
                "template":{"spec":{"volumes":[{"name":"test-volume","emptyDir":{}}]}}
            }
        }"#,
    );
    let patch = parse(
        r#"{
            "spec":{
                "strategy":{"$retainKeys":["type"],"type":"Recreate"},
                "template":{"spec":{"volumes":[
                    {
                        "name":"test-volume",
                        "$retainKeys":["hostPath","name"],
                        "hostPath":{"path":"/data"}
                    }
                ]}}
            }
        }"#,
    );
    let result = apply_strategic_merge_patch(&target, &patch, &SmpSchemaLookup::new())
        .expect("apply $retainKeys");
    let expected = parse(
        r#"{
            "spec":{
                "strategy":{"type":"Recreate"},
                "template":{"spec":{"volumes":[
                    {"name":"test-volume","hostPath":{"path":"/data"}}
                ]}}
            }
        }"#,
    );
    assert_doc_eq(
        &result,
        &expected,
        "$retainKeys drops emptyDir and rollingUpdate",
    );

    // Null fields are valid deletions and need not appear in `$retainKeys`.
    let with_null = parse(
        r#"{
            "spec":{
                "strategy":{
                    "$retainKeys":["type"],
                    "type":"Recreate",
                    "rollingUpdate":null
                }
            }
        }"#,
    );
    let null_result = apply_strategic_merge_patch(&target, &with_null, &SmpSchemaLookup::new())
        .expect("apply $retainKeys with null deletion");
    let null_expected = parse(
        r#"{
            "spec":{
                "strategy":{"type":"Recreate"},
                "template":{"spec":{"volumes":[{"name":"test-volume","emptyDir":{}}]}}
            }
        }"#,
    );
    assert_doc_eq(
        &null_result,
        &null_expected,
        "null deletion with retainKeys",
    );

    let bad_shape = parse(r#"{"spec":{"strategy":{"$retainKeys":"type"}}}"#);
    let err = apply_strategic_merge_patch(&target, &bad_shape, &SmpSchemaLookup::new())
        .expect_err("$retainKeys must be an array");
    assert_eq!(err.kind(), PatchErrorKind::InvalidDirective);

    let missing_key =
        parse(r#"{"spec":{"strategy":{"$retainKeys":["type"],"rollingUpdate":{"maxSurge":"1"}}}}"#);
    let err = apply_strategic_merge_patch(&target, &missing_key, &SmpSchemaLookup::new())
        .expect_err("patch keys must be listed by $retainKeys");
    assert_eq!(err.kind(), PatchErrorKind::InvalidDirective);
}

#[test]
fn three_way_retain_keys_switches_deployment_strategy_and_volume_type() {
    let original = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"test-deployment-retainkeys","labels":{"app":"nginx"}},
            "spec":{
                "replicas":1,
                "selector":{"matchLabels":{"app":"nginx"}},
                "template":{
                    "metadata":{"labels":{"app":"nginx"}},
                    "spec":{
                        "containers":[{"name":"nginx","image":"nginx","ports":[{"containerPort":80}]}],
                        "volumes":[{"name":"test-volume"}]
                    }
                }
            }
        }"#,
    );
    let modified = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"test-deployment-retainkeys","labels":{"app":"nginx"}},
            "spec":{
                "strategy":{"type":"Recreate"},
                "replicas":1,
                "selector":{"matchLabels":{"app":"nginx"}},
                "template":{
                    "metadata":{"labels":{"app":"nginx"}},
                    "spec":{
                        "containers":[{"name":"nginx","image":"nginx","ports":[{"containerPort":80}]}],
                        "volumes":[{"name":"test-volume","hostPath":{"path":"/data"}}]
                    }
                }
            }
        }"#,
    );
    let current = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"test-deployment-retainkeys","labels":{"app":"nginx"}},
            "spec":{
                "strategy":{
                    "type":"RollingUpdate",
                    "rollingUpdate":{"maxSurge":"25%","maxUnavailable":"25%"}
                },
                "replicas":1,
                "selector":{"matchLabels":{"app":"nginx"}},
                "template":{
                    "metadata":{"labels":{"app":"nginx"}},
                    "spec":{
                        "containers":[{"name":"nginx","image":"nginx","ports":[{"containerPort":80}]}],
                        "volumes":[{"name":"test-volume","emptyDir":{}}]
                    }
                }
            }
        }"#,
    );
    let lookup = SmpSchemaLookup::new();
    let delta = compute_three_way_patch(&original, &modified, &current, &lookup)
        .expect("compute three-way retainKeys patch");
    let delta_text = doc_text(&delta);
    assert!(
        delta_text.contains(r#""$retainKeys":["type"]"#),
        "strategy directive missing: {delta_text}"
    );
    assert!(
        delta_text.contains(r#""$retainKeys":["hostPath","name"]"#),
        "volume item directive missing: {delta_text}"
    );
    let strategy = delta
        .get_field(delta.root(), "spec")
        .and_then(|spec| delta.get_field(spec, "strategy"))
        .expect("delta spec.strategy");
    assert!(
        delta.get_field(strategy, "rollingUpdate").is_none(),
        "strategy patch should not carry rollingUpdate"
    );

    let expected = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"test-deployment-retainkeys","labels":{"app":"nginx"}},
            "spec":{
                "strategy":{"type":"Recreate"},
                "replicas":1,
                "selector":{"matchLabels":{"app":"nginx"}},
                "template":{
                    "metadata":{"labels":{"app":"nginx"}},
                    "spec":{
                        "containers":[{"name":"nginx","image":"nginx","ports":[{"containerPort":80}]}],
                        "volumes":[{"name":"test-volume","hostPath":{"path":"/data"}}]
                    }
                }
            }
        }"#,
    );
    let applied = apply_strategic_merge_patch(&current, &delta, &lookup)
        .expect("apply three-way retainKeys delta");
    assert_doc_eq(&applied, &expected, "retainKeys delta clears live defaults");
    let merged = apply_three_way_merge(&original, &modified, &current, &lookup)
        .expect("three-way merge with retainKeys");
    assert_doc_eq(&merged, &expected, "three-way merge clears live defaults");
}

#[test]
fn three_way_retain_keys_switches_volume_source_types() {
    let original = parse(
        r#"{
            "apiVersion":"v1",
            "kind":"Pod",
            "metadata":{"name":"volumes"},
            "spec":{"volumes":[{"name":"data","hostPath":{"path":"/data"}}]}
        }"#,
    );
    let modified = parse(
        r#"{
            "apiVersion":"v1",
            "kind":"Pod",
            "metadata":{"name":"volumes"},
            "spec":{"volumes":[{"name":"data","configMap":{"name":"cfg"}}]}
        }"#,
    );
    let current = parse(
        r#"{
            "apiVersion":"v1",
            "kind":"Pod",
            "metadata":{"name":"volumes"},
            "spec":{"volumes":[{"name":"data","hostPath":{"path":"/data"}}]}
        }"#,
    );
    let lookup = SmpSchemaLookup::new();
    let delta = compute_three_way_patch(&original, &modified, &current, &lookup)
        .expect("compute volume source switch patch");
    let delta_text = doc_text(&delta);
    assert!(
        delta_text.contains(r#""$retainKeys":["configMap","name"]"#),
        "configMap switch directive missing: {delta_text}"
    );
    let expected = parse(
        r#"{
            "apiVersion":"v1",
            "kind":"Pod",
            "metadata":{"name":"volumes"},
            "spec":{"volumes":[{"name":"data","configMap":{"name":"cfg"}}]}
        }"#,
    );
    let merged = apply_three_way_merge(&original, &modified, &current, &lookup)
        .expect("three-way volume source switch");
    assert_doc_eq(&merged, &expected, "hostPath cleared for configMap");
}

#[test]
fn three_way_retain_keys_clears_extra_live_keys_when_field_unchanged() {
    let original = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"retained"},
            "spec":{
                "replicas":1,
                "strategy":{"type":"Recreate"},
                "template":{"spec":{
                    "containers":[{"name":"app","image":"app:1"}],
                    "volumes":[{"name":"data"}]
                }}
            }
        }"#,
    );
    let modified = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"retained"},
            "spec":{
                "replicas":2,
                "strategy":{"type":"Recreate"},
                "template":{"spec":{
                    "containers":[{"name":"app","image":"app:2"}],
                    "volumes":[{"name":"data"}]
                }}
            }
        }"#,
    );
    let current = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"retained"},
            "spec":{
                "replicas":1,
                "strategy":{"type":"Recreate","rollingUpdate":{"maxSurge":1}},
                "template":{"spec":{
                    "containers":[{"name":"app","image":"app:1"}],
                    "volumes":[{"name":"data","emptyDir":{}}]
                }}
            }
        }"#,
    );
    let lookup = SmpSchemaLookup::new();
    let delta = compute_three_way_patch(&original, &modified, &current, &lookup)
        .expect("compute retainKeys cleanup patch");
    let delta_text = doc_text(&delta);
    assert!(
        delta_text.contains(r#""strategy":{"$retainKeys":["type"]}"#),
        "strategy cleanup directive missing: {delta_text}"
    );
    assert!(
        delta_text.contains(r#""$retainKeys":["name"]"#),
        "volume cleanup directive missing: {delta_text}"
    );
    let expected = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"retained"},
            "spec":{
                "replicas":2,
                "strategy":{"type":"Recreate"},
                "template":{"spec":{
                    "containers":[{"name":"app","image":"app:2"}],
                    "volumes":[{"name":"data"}]
                }}
            }
        }"#,
    );
    let merged = apply_three_way_merge(&original, &modified, &current, &lookup)
        .expect("three-way cleanup merge");
    assert_doc_eq(&merged, &expected, "extra live retainKeys fields cleared");
}

struct SchemaForwardingResolver;

impl SmpResolver for SchemaForwardingResolver {
    fn field_strategy(&self, field: &str, path: &[&str]) -> SmpFieldStrategy {
        match field {
            "strategy" if path.last().copied() == Some("spec") => SmpFieldStrategy::Merge,
            "volumes" => SmpFieldStrategy::MergeByKey("name"),
            _ => SmpSchemaLookup::new().field_strategy(field, path),
        }
    }
}

#[test]
fn three_way_retain_keys_default_resolver_compatibility() {
    let original = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"compat"},
            "spec":{"volumes":[{"name":"data"}]}
        }"#,
    );
    let modified = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"compat"},
            "spec":{
                "strategy":{"type":"Recreate"},
                "volumes":[{"name":"data","configMap":{"name":"cfg"}}]
            }
        }"#,
    );
    let current = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"compat"},
            "spec":{
                "strategy":{
                    "type":"RollingUpdate",
                    "rollingUpdate":{"maxSurge":"25%","maxUnavailable":"25%"}
                },
                "volumes":[{"name":"data","emptyDir":{}}]
            }
        }"#,
    );
    let delta = compute_three_way_patch(&original, &modified, &current, &SchemaForwardingResolver)
        .expect("compute patch with legacy resolver");
    let text = doc_text(&delta);
    assert!(text.contains(r#""$retainKeys":["type"]"#), "{text}");
    assert!(
        text.contains(r#""$retainKeys":["configMap","name"]"#),
        "{text}"
    );
    let expected = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"compat"},
            "spec":{
                "strategy":{"type":"Recreate"},
                "volumes":[{"name":"data","configMap":{"name":"cfg"}}]
            }
        }"#,
    );
    let merged = apply_three_way_merge(&original, &modified, &current, &SchemaForwardingResolver)
        .expect("three-way merge with legacy resolver");
    assert_doc_eq(
        &merged,
        &expected,
        "default retainKeys resolution survives resolver",
    );
}

#[test]
fn smp_patch_delete_container_and_patch_replace_map() {
    let target = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"demo","labels":{"app":"demo","legacy":"yes"}},
            "spec":{"template":{"spec":{"containers":[
                {"name":"app","image":"app:1"},
                {"name":"sidecar","image":"sidecar:1"}
            ]}}}
        }"#,
    );
    let patch = parse(
        r#"{
            "metadata":{"labels":{"$patch":"replace","app":"demo","tier":"golden"}},
            "spec":{"template":{"spec":{"containers":[
                {"name":"sidecar","$patch":"delete"}
            ]}}}
        }"#,
    );
    let result = apply_strategic_merge_patch(&target, &patch, &SmpSchemaLookup::new())
        .expect("apply smp directives");
    let expected = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"demo","labels":{"app":"demo","tier":"golden"}},
            "spec":{"template":{"spec":{"containers":[{"name":"app","image":"app:1"}]}}}
        }"#,
    );
    assert_doc_eq(&result, &expected, "smp delete item and replace map");
}

#[test]
fn smp_primitive_list_delete_set_order_and_ports_merge_keys() {
    let target = parse(
        r#"{
            "args":["a","b","c"],
            "containers":[
                {"name":"app","image":"app:1","ports":[{"containerPort":80,"name":"http"}]},
                {"name":"sidecar","image":"sidecar:1"}
            ]
        }"#,
    );
    let patch = parse(
        r#"{
            "$deleteFromPrimitiveList/args":["b"],
            "containers":[
                {"name":"sidecar"},
                {"name":"app","ports":[{"containerPort":80,"protocol":"TCP"},{"containerPort":443,"name":"https"}]}
            ],
            "$setElementOrder/containers":[{"name":"sidecar"},{"name":"app"}]
        }"#,
    );
    let result = apply_strategic_merge_patch(&target, &patch, &SmpSchemaLookup::new())
        .expect("apply smp directives");
    let expected = parse(
        r#"{
            "args":["a","c"],
            "containers":[
                {"name":"sidecar","image":"sidecar:1"},
                {"name":"app","image":"app:1","ports":[
                    {"containerPort":80,"name":"http","protocol":"TCP"},
                    {"containerPort":443,"name":"https"}
                ]}
            ]
        }"#,
    );
    assert_doc_eq(
        &result,
        &expected,
        "smp primitive delete, set order, ports merge",
    );

    let service = parse(r#"{"spec":{"ports":[{"port":80,"targetPort":8080}]}}"#);
    let service_patch = parse(r#"{"spec":{"ports":[{"port":80,"protocol":"TCP"}]}}"#);
    let merged = apply_strategic_merge_patch(&service, &service_patch, &SmpSchemaLookup::new())
        .expect("service ports merge");
    let expected_service =
        parse(r#"{"spec":{"ports":[{"port":80,"targetPort":8080,"protocol":"TCP"}]}}"#);
    assert_doc_eq(&merged, &expected_service, "service ports merge by port");
}

#[test]
fn smp_custom_override_resolver() {
    let rules = [MergeRule {
        field: "items",
        strategy: SmpFieldStrategy::MergeByKey("id"),
    }];
    let lookup = SmpOverrides::new(&rules);
    let target = parse(r#"{"items":[{"id":1,"a":"x"},{"id":2,"a":"y"}]}"#);
    let patch = parse(r#"{"items":[{"id":1,"b":"z"}]}"#);
    let result = apply_strategic_merge_patch(&target, &patch, &lookup).expect("override merge");
    let expected = parse(r#"{"items":[{"id":1,"a":"x","b":"z"},{"id":2,"a":"y"}]}"#);
    assert_doc_eq(&result, &expected, "custom merge-key override");
}

#[test]
fn three_way_preserves_external_live_fields_and_reconciles_drift() {
    let original = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"demo","labels":{"app":"demo","remove":"yes"}},
            "spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"app:1"}]}}}
        }"#,
    );
    let modified = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{"name":"demo","labels":{"app":"demo"}},
            "spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"app:2"}]}}}
        }"#,
    );
    let current = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{
                "name":"demo",
                "labels":{"app":"demo","remove":"yes","live-only":"keep"},
                "annotations":{"deployment.kubernetes.io/revision":"7"}
            },
            "spec":{"replicas":5,"template":{"spec":{"containers":[{"name":"app","image":"app:1"}]}}},
            "status":{"readyReplicas":5}
        }"#,
    );
    let result = apply_three_way_merge(&original, &modified, &current, &SmpSchemaLookup::new())
        .expect("three-way merge");
    let expected = parse(
        r#"{
            "apiVersion":"apps/v1",
            "kind":"Deployment",
            "metadata":{
                "name":"demo",
                "labels":{"app":"demo","live-only":"keep"},
                "annotations":{"deployment.kubernetes.io/revision":"7"}
            },
            "spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"app:2"}]}}},
            "status":{"readyReplicas":5}
        }"#,
    );
    assert_doc_eq(
        &result,
        &expected,
        "external live-only fields preserved and drifted replicas reconciled to manifest",
    );
}

#[test]
fn ssa_fields_v1_extract_and_diff() {
    let doc = parse(
        r#"{
            "apiVersion":"apps/v1",
            "metadata":{"name":"demo","labels":{"app":"demo"}},
            "spec":{"containers":[{"name":"app","image":"app:1"}]}
        }"#,
    );
    let fields = extract_fields_v1(&doc).expect("extract fields");
    let root = fields.root();
    let spec = fields.get_field(root, "f:spec").expect("f:spec");
    assert!(fields.get_field(spec, "f:containers").is_some());
    let containers = fields
        .get_field(spec, "f:containers")
        .expect("f:containers");
    let app = fields
        .get_field(containers, "k:{\"name\":\"app\"}")
        .expect("k:name key");
    assert!(fields.get_field(app, ".").is_some());
    assert!(fields.get_field(app, "f:image").is_some());
    assert!(
        fields
            .get_field(
                fields.get_field(root, "f:metadata").expect("metadata"),
                "f:labels"
            )
            .and_then(|labels| fields.get_field(labels, "f:app"))
            .is_some()
    );

    let next_doc = parse(
        r#"{
            "apiVersion":"apps/v1",
            "metadata":{"name":"demo","labels":{"app":"demo","tier":"gold"}},
            "spec":{"containers":[{"name":"app","image":"app:2"}]}
        }"#,
    );
    let next_fields = extract_fields_v1(&next_doc).expect("extract next fields");
    let diff = diff_fields_v1(&fields, &next_fields).expect("diff fields");
    assert!(!diff.is_empty());
    let changed = parse(
        r#"{
            "apiVersion":"apps/v1",
            "metadata":{"name":"demo","labels":{"app":"demo"}},
            "spec":{"containers":[{"name":"app","image":"app:1"}]}
        }"#,
    );
    let changed_fields = extract_fields_v1(&changed).expect("extract same fields");
    let empty_diff = diff_fields_v1(&fields, &changed_fields).expect("diff same");
    assert!(empty_diff.is_empty());
}

#[test]
fn error_and_smp_outcome_edge_cases() {
    let target = parse(r#"{"a":1}"#);
    let bad_patch = parse(r#"{"op":"add"}"#);
    let err = apply_json_patch(&target, &bad_patch).expect_err("not an array");
    assert_eq!(err.kind(), PatchErrorKind::InvalidPatch);
    let remove_root = parse(r#"[{"op":"remove","path":""}]"#);
    let err = apply_json_patch(&target, &remove_root).expect_err("remove root");
    assert_eq!(err.kind(), PatchErrorKind::InvalidOperation);
    let delete_root_patch = parse(r#"{"$patch":"delete"}"#);
    let deleted = kctl_patch::apply_strategic_merge_patch_outcome(
        &target,
        &delete_root_patch,
        &SmpSchemaLookup::new(),
    )
    .expect("root delete outcome");
    assert!(matches!(deleted, kctl_patch::SmpOutcome::Deleted));
    assert!(err.detail().contains("root"));
}
