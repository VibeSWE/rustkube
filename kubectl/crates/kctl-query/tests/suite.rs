//! Golden query case verification (`jsonpath`, `custom-columns`, `sort-by`) and edge cases.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::Path;

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ParseLimits, ScratchBuf, encode_node_json, parse_json};
use kctl_query::{
    CustomColumns, JsonPath, QueryErrorKind, QueryScratch, parse_quantity_millis, sort_list_indices,
};

fn cases_doc() -> DynDoc {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/query/cases.json");
    let text = fs::read_to_string(&path).expect("read query golden cases.json");
    parse_json(text.as_bytes(), ParseLimits::default()).expect("parse cases.json")
}

fn load_fixture(cases: &DynDoc, name: &str) -> DynDoc {
    let root = cases.root();
    let fixtures = cases.get_field(root, "fixtures").expect("fixtures field");
    let fixture_id = cases
        .get_field(fixtures, name)
        .unwrap_or_else(|| panic!("missing fixture {name}"));
    let mut buffer = ScratchBuf::new();
    encode_node_json(cases, fixture_id, &mut buffer).expect("encode fixture JSON");
    parse_json(buffer.as_slice(), ParseLimits::default()).expect("parse fixture JSON")
}

fn pods() -> DynDoc {
    let cases = cases_doc();
    load_fixture(&cases, "pods")
}

fn pod() -> DynDoc {
    let cases = cases_doc();
    load_fixture(&cases, "pod")
}

fn eval(doc: &DynDoc, expr: &str) -> String {
    let path = JsonPath::compile(expr).unwrap_or_else(|err| panic!("compile `{expr}`: {err}"));
    let mut scratch = QueryScratch::new();
    let mut out = ScratchBuf::new();
    path.eval(doc, &mut scratch, &mut out)
        .unwrap_or_else(|err| panic!("eval `{expr}`: {err}"));
    out.as_str().to_owned()
}

fn reorder_list_items(doc: &mut DynDoc, order: &[usize]) {
    let root = doc.root();
    let items_id = doc.get_field(root, "items").expect("items field");
    let Some(DynNode::Array { start, len }) = doc.node(items_id).copied() else {
        panic!("items is not an array");
    };
    let start = usize::try_from(start).expect("array start");
    let len = usize::try_from(len).expect("array len");
    let end = start.checked_add(len).expect("array end");
    let original: Vec<NodeId> = doc.items.get(start..end).expect("items slice").to_vec();
    let reordered: Vec<NodeId> = order
        .iter()
        .map(|&index| {
            original
                .get(index)
                .copied()
                .expect("sorted index in bounds")
        })
        .collect();
    let slice = doc.items.get_mut(start..end).expect("items slice mut");
    slice.copy_from_slice(&reordered);
}

#[test]
fn golden_query_cases_all_match() {
    let cases = cases_doc();
    let root = cases.root();
    let cases_id = cases.get_field(root, "cases").expect("cases field");
    let case_ids = cases.array(cases_id).expect("cases array");
    assert!(!case_ids.is_empty(), "golden cases must not be empty");

    let mut verified = 0usize;
    for &case_id in case_ids {
        let name = cases
            .get_field(case_id, "name")
            .and_then(|id| cases.as_str(id))
            .expect("case name");
        let mode = cases
            .get_field(case_id, "mode")
            .and_then(|id| cases.as_str(id))
            .expect("case mode");
        if mode == "go-template" {
            continue;
        }
        let fixture_name = cases
            .get_field(case_id, "fixture")
            .and_then(|id| cases.as_str(id))
            .expect("case fixture");
        let expected = cases
            .get_field(case_id, "expected")
            .and_then(|id| cases.as_str(id))
            .expect("case expected");
        let mut doc = load_fixture(&cases, fixture_name);
        match mode {
            "jsonpath" => {
                if let Some(sort_by_id) = cases.get_field(case_id, "sort_by") {
                    let sort_by = cases.as_str(sort_by_id).expect("sort_by string");
                    let items_node = doc.get_field(doc.root(), "items").expect("items field");
                    let order = sort_list_indices(&doc, items_node, sort_by)
                        .unwrap_or_else(|err| panic!("case {name}: sort failed: {err}"));
                    reorder_list_items(&mut doc, &order);
                }
                let expression = cases
                    .get_field(case_id, "expression")
                    .and_then(|id| cases.as_str(id))
                    .expect("jsonpath expression");
                let path = JsonPath::compile(expression)
                    .unwrap_or_else(|err| panic!("case {name}: compile failed: {err}"));
                let mut scratch = QueryScratch::new();
                let mut out = ScratchBuf::new();
                path.eval(&doc, &mut scratch, &mut out)
                    .unwrap_or_else(|err| panic!("case {name}: eval failed: {err}"));
                assert_eq!(out.as_str(), expected, "case {name}");
                verified += 1;
            }
            "custom-columns" => {
                let columns = cases
                    .get_field(case_id, "columns")
                    .and_then(|id| cases.as_str(id))
                    .expect("custom-columns spec");
                let no_headers = cases
                    .get_field(case_id, "no_headers")
                    .and_then(|id| cases.as_bool(id))
                    .unwrap_or(false);
                let printer = CustomColumns::parse(columns)
                    .unwrap_or_else(|err| panic!("case {name}: parse columns failed: {err}"));
                let mut scratch = QueryScratch::new();
                let mut out = ScratchBuf::new();
                printer
                    .format(&doc, &mut scratch, &mut out, no_headers)
                    .unwrap_or_else(|err| panic!("case {name}: format failed: {err}"));
                assert_eq!(out.as_str(), expected, "case {name}");
                verified += 1;
            }
            other => panic!("case {name}: unexpected query mode `{other}`"),
        }
    }
    assert_eq!(
        verified, 10,
        "expected 10 non-go-template golden query cases"
    );
}

#[test]
fn paths_support_escaped_keys_brackets_indexes_slices_and_wildcards() {
    let pods = pods();
    assert_eq!(eval(&pods, "{.items[0].metadata.name}"), "pod-b");
    assert_eq!(eval(&pods, "{.items[-1].metadata.name}"), "pod-a");
    assert_eq!(eval(&pods, "{.items[0:2].metadata.name}"), "pod-b pod-c");
    assert_eq!(eval(&pods, "{.items[1:].metadata.name}"), "pod-c pod-a");
    assert_eq!(
        eval(&pods, "{.items[*].metadata.name}"),
        "pod-b pod-c pod-a"
    );
    assert_eq!(eval(&pods, "{.items[9].metadata.name}"), "");

    let pod = pod();
    assert_eq!(eval(&pod, "{.spec.containers[*].name}"), "web sidecar");
    assert_eq!(eval(&pod, "{.spec.containers[0:1].name}"), "web");
    assert_eq!(eval(&pod, "{.spec.containers[-1].name}"), "sidecar");
    assert_eq!(eval(&pod, "{.spec.containers[5].name}"), "");
    assert_eq!(eval(&pod, "{.spec.containers[5:10].name}"), "");
    assert_eq!(
        eval(&pod, "{.metadata.annotations['app.kubernetes.io/name']}"),
        "web-frontend"
    );
    assert_eq!(
        eval(&pod, "{.metadata.annotations[\"golden.example.io/owner\"]}"),
        "kctl"
    );
    assert_eq!(eval(&pod, "{.metadata.labels.*}"), "web frontend");
    assert_eq!(
        eval(&pod, "{.metadata.annotations.app\\.kubernetes\\.io/name}"),
        "web-frontend"
    );
}

#[test]
fn templates_support_literals_escapes_root_and_relative_context() {
    let pod = pod();
    assert_eq!(
        eval(&pod, "prefix{\"\\t\"}{.metadata.name}{\"\\n\"}suffix"),
        "prefix\tpod-a\nsuffix"
    );
    assert_eq!(eval(&pod, "{.metadata.name}{'|'}{.kind}"), "pod-a|Pod");
    assert_eq!(eval(&pod, "{$.metadata.name}"), "pod-a");

    let pods = pods();
    assert_eq!(
        eval(&pods, "{range .items[*]}{.metadata.name}:{$.kind};{end}"),
        "pod-b:List;pod-c:List;pod-a:List;"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{range .items[*]}{range .spec.containers[*]}{.name}{","}{end}{";"}{end}"#
        ),
        "api,;job,;web,sidecar,;"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{range .items[?(@.spec.nodeName=="node-a")]}{.metadata.name}{" "}{end}"#
        ),
        "pod-c pod-a "
    );
    assert_eq!(
        eval(&pods, "{range .items[0:2]}{.metadata.name}{end}"),
        "pod-bpod-c"
    );
    assert_eq!(
        eval(&pods, "{range $i, $v := .items[*]}{.metadata.name}{end}"),
        "pod-bpod-cpod-a"
    );
}

#[test]
fn filters_distinguish_presence_from_value_and_respect_missing_keys() {
    let doc = parse_json(
        br#"{"items":[{"v":false,"name":"a"},{"v":null,"name":"b"},{"v":0,"name":"c"},{"v":"","name":"d"},{"name":"e"}]}"#,
        ParseLimits::default(),
    ).unwrap();
    let exists = "{.items[?(@.v)].name}";
    assert_eq!(eval(&doc, exists), "a b c d");
    assert_eq!(eval(&doc, "{.items[?(@.absent!=1)].name}"), "");
    let mut scratch = QueryScratch::new();
    let mut out = ScratchBuf::new();
    JsonPath::compile(exists)
        .unwrap()
        .eval_with_missing_keys(&doc, &mut scratch, &mut out, false)
        .unwrap();
    let err = JsonPath::compile("{.items[?(@.missing==1)].name}")
        .unwrap()
        .eval_with_missing_keys(&doc, &mut scratch, &mut out, false)
        .unwrap_err();
    assert_eq!(err.kind(), QueryErrorKind::MissingKey);
    assert_eq!(err.detail(), "missing is not found");
}

#[test]
fn filters_support_operators_existence_and_grouping() {
    let pods = pods();
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(@.status.phase=="Running")].metadata.name}"#
        ),
        "pod-a"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(@.status.phase=='Running')].metadata.name}"#
        ),
        "pod-a"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(@.status.phase!="Running")].metadata.name}"#
        ),
        "pod-b pod-c"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(@.spec.nodeName=="node-a" && @.status.phase=="Running")].metadata.name}"#
        ),
        "pod-a"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(@.status.phase=="Pending" || @.status.phase=="Succeeded")].metadata.name}"#
        ),
        "pod-b pod-c"
    );
    assert_eq!(
        eval(
            &pods,
            r#"{.items[?(!(@.status.phase=="Running"))].metadata.name}"#
        ),
        "pod-b pod-c"
    );
    assert_eq!(
        eval(&pods, "{.items[?(@.status.podIP)].metadata.name}"),
        "pod-b pod-c pod-a"
    );
    assert_eq!(
        eval(&pods, "{.items[?(@.status.missing)].metadata.name}"),
        ""
    );
    let pod = pod();
    assert_eq!(
        eval(&pod, r#"{.spec.containers[?(@.name=="sidecar")].image}"#),
        "registry.golden.invalid/sidecar:2.0.0"
    );

    let numbers = parse_json(
        br#"{"items":[
            {"name":"a","n":1,"flag":true,"tag":"x","score":1.5},
            {"name":"b","n":2,"flag":false,"tag":"y","score":2.5},
            {"name":"c","n":3,"flag":true,"tag":"z","score":3.5},
            {"name":"d","n":4,"flag":false,"tag":"w","score":4.5}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse numeric filter doc");
    assert_eq!(eval(&numbers, "{.items[?(@.n>=2 && @.n<4)].name}"), "b c");
    assert_eq!(eval(&numbers, "{.items[?(@.n<2 || @.n>3)].name}"), "a d");
    assert_eq!(eval(&numbers, "{.items[?(!@.flag)].name}"), "b d");
    assert_eq!(eval(&numbers, "{.items[?(@.flag)].name}"), "a b c d");
    assert_eq!(eval(&numbers, "{.items[?(@.flag==true)].name}"), "a c");
    assert_eq!(eval(&numbers, "{.items[?(@.n!=2 && @.n<=3)].name}"), "a c");
    assert_eq!(
        eval(&numbers, r#"{.items[?(@.tag>="y" && @.tag<="z")].name}"#),
        "b c"
    );
    assert_eq!(eval(&numbers, "{.items[?(@.score>2.5)].name}"), "c d");
    assert_eq!(eval(&numbers, "{.items[?(@.n==2.0)].name}"), "b");
    assert_eq!(eval(&numbers, "{.items[?(@.missing)].name}"), "");
}

#[test]
fn renders_scalar_values_and_missing_fields() {
    let doc = parse_json(
        br#"{"a":1,"b":-2,"c":1.5,"d":true,"e":false,"f":null,"g":"hi","empty":"","obj":{"b":2,"a":1},"arr":[1,2]}"#,
        ParseLimits::default(),
    )
    .expect("parse scalar doc");
    assert_eq!(
        eval(&doc, "{.a}{\",\"}{.b}{\",\"}{.c}{\",\"}{.d}{\",\"}{.e}"),
        "1,-2,1.5,true,false"
    );
    assert_eq!(eval(&doc, "{.f}"), "");
    assert_eq!(eval(&doc, "{.g}"), "hi");
    assert_eq!(eval(&doc, "{.missing}"), "");
    assert_eq!(eval(&doc, "{.obj}"), r#"{"a":1,"b":2}"#);
    assert_eq!(eval(&doc, "{.arr}"), "[1,2]");
    let pod = pod();
    assert_eq!(eval(&pod, "{.metadata.name}{\" \"}{.kind}"), "pod-a Pod");
    assert_eq!(eval(&pod, "{.metadata.name}"), "pod-a");

    // Strict missing-key mode matches client-go/util/jsonpath semantics.
    let mut scratch = QueryScratch::new();
    let mut out = ScratchBuf::new();
    let literal_missing = JsonPath::compile("name={.missing}").expect("compile literal+missing");
    let err = literal_missing
        .eval_with_missing_keys(&doc, &mut scratch, &mut out, false)
        .expect_err("literal+missing must error when missing keys disallowed");
    assert_eq!(err.kind(), QueryErrorKind::MissingKey);
    assert_eq!(err.detail(), "missing is not found");

    out.reset();
    let nested_missing = JsonPath::compile("{.nope.bar}").expect("compile nested missing");
    let err = nested_missing
        .eval_with_missing_keys(&doc, &mut scratch, &mut out, false)
        .expect_err("nested missing must report first missing key");
    assert_eq!(err.kind(), QueryErrorKind::MissingKey);
    assert_eq!(err.detail(), "nope is not found");

    out.reset();
    let empty_val = JsonPath::compile("{.empty}").expect("compile empty scalar");
    empty_val
        .eval_with_missing_keys(&doc, &mut scratch, &mut out, false)
        .expect("present empty string must not error");
    assert_eq!(out.as_str(), "");

    let empty_list = parse_json(br#"{"items":[]}"#, ParseLimits::default()).expect("empty list");
    out.reset();
    let wildcard_empty = JsonPath::compile("{.items[*].metadata.name}").expect("compile wildcard");
    wildcard_empty
        .eval_with_missing_keys(&empty_list, &mut scratch, &mut out, false)
        .expect("empty list wildcard must not error");
    assert_eq!(out.as_str(), "");

    let mut nodes = Vec::new();
    let err = nested_missing
        .eval_nodes_with_missing_keys(&doc, doc.root(), &mut nodes, false)
        .expect_err("eval_nodes strict missing key must error");
    assert_eq!(err.kind(), QueryErrorKind::MissingKey);
    assert_eq!(err.detail(), "nope is not found");
}

#[test]
fn compile_errors_report_kinds_and_offsets() {
    let cases = [
        ("{", QueryErrorKind::UnterminatedAction),
        (
            "{range .items[*]}{.metadata.name}",
            QueryErrorKind::UnterminatedRange,
        ),
        ("{end}", QueryErrorKind::UnexpectedEnd),
        ("{range }", QueryErrorKind::UnexpectedEof),
        ("{.items[?(@.a==)]}", QueryErrorKind::InvalidFilter),
        ("{.items[abc]}", QueryErrorKind::InvalidIndex),
        ("{.items[0:2:0]}", QueryErrorKind::InvalidSlice),
        ("{}", QueryErrorKind::UnexpectedToken),
        ("{.items[0}", QueryErrorKind::UnexpectedEof),
        (
            "{.metadata.name} trailing {",
            QueryErrorKind::UnterminatedAction,
        ),
        ("{.bad path}", QueryErrorKind::UnexpectedToken),
    ];
    for (expr, expected_kind) in cases {
        let Err(err) = JsonPath::compile(expr) else {
            panic!("expr `{expr}` should fail");
        };
        assert_eq!(err.kind(), expected_kind, "expr `{expr}`: {err}");
        assert!(!err.detail().is_empty(), "expr `{expr}` has empty detail");
        assert!(
            err.to_string().contains("byte"),
            "display should carry offset: {err}"
        );
    }
}

#[test]
fn eval_nodes_returns_selected_nodes_from_current_context() {
    let doc = pods();
    let items_node = doc.get_field(doc.root(), "items").expect("items field");
    let items = doc.array(items_node).expect("items array");
    let path = JsonPath::compile(".metadata.name").expect("compile path");
    let mut out = Vec::new();
    let mut names = Vec::new();
    for &item in items {
        path.eval_nodes(&doc, item, &mut out)
            .expect("eval nodes from item");
        assert_eq!(out.len(), 1);
        names.push(doc.as_str(out[0]).expect("name string").to_owned());
    }
    assert_eq!(names, vec!["pod-b", "pod-c", "pod-a"]);

    path.eval_nodes(&doc, doc.root(), &mut out)
        .expect("eval nodes from root");
    assert!(out.is_empty());
}

#[test]
fn custom_columns_handle_missing_values_single_objects_and_files() {
    let pods = pods();
    let printer = CustomColumns::parse("NAME:.metadata.name,GPU:.spec.gpu").expect("parse columns");
    let mut scratch = QueryScratch::new();
    let mut out = ScratchBuf::new();
    printer
        .format(&pods, &mut scratch, &mut out, false)
        .expect("format missing values");
    assert_eq!(
        out.as_str(),
        "NAME    GPU\npod-b   <none>\npod-c   <none>\npod-a   <none>\n"
    );

    let file_spec =
        "# columns for pods\nNAME:.metadata.name, NODE:.spec.nodeName # node\n# trailing\n";
    let printer = CustomColumns::parse_file(file_spec).expect("parse columns file");
    let normalized = CustomColumns::parse_file_to_spec(file_spec).expect("normalize columns file");
    assert_eq!(normalized, "NAME:.metadata.name,NODE:.spec.nodeName");
    let roundtrip = CustomColumns::parse(&normalized).expect("parse normalized spec");
    out.reset();
    printer
        .format(&pods, &mut scratch, &mut out, true)
        .expect("format no headers");
    assert_eq!(
        out.as_str(),
        "pod-b   node-b\npod-c   node-a\npod-a   node-a\n"
    );
    let mut roundtrip_out = ScratchBuf::new();
    roundtrip
        .format(&pods, &mut scratch, &mut roundtrip_out, true)
        .expect("format normalized roundtrip");
    assert_eq!(roundtrip_out.as_str(), out.as_str());

    let multiline_file =
        "# header\r\nNAME:.metadata.name\r\nLABEL:.metadata.labels['a,b#c'] # inline\r\n";
    let multiline_norm =
        CustomColumns::parse_file_to_spec(multiline_file).expect("normalize multiline file");
    assert_eq!(
        multiline_norm,
        "NAME:.metadata.name,LABEL:.metadata.labels['a,b#c']"
    );
    CustomColumns::parse(&multiline_norm).expect("parse normalized multiline spec");

    let pod = pod();
    let printer = CustomColumns::parse("NAME:.metadata.name,CONTAINERS:.spec.containers[*].name")
        .expect("parse single object columns");
    out.reset();
    printer
        .format(&pod, &mut scratch, &mut out, false)
        .expect("format single object");
    assert_eq!(out.as_str(), "NAME    CONTAINERS\npod-a   web,sidecar\n");

    let printer = CustomColumns::parse("VERYLONGHEADER:.metadata.name").expect("parse lone column");
    out.reset();
    printer
        .format(&pod, &mut scratch, &mut out, true)
        .expect("format no headers lone");
    assert_eq!(out.as_str(), "pod-a\n");
    out.reset();
    printer
        .format(&pod, &mut scratch, &mut out, false)
        .expect("format headers lone");
    assert_eq!(out.as_str(), "VERYLONGHEADER\npod-a\n");

    out.reset();
    printer.print(&pod, &mut out, false).expect("print helper");
    assert_eq!(out.as_str(), "VERYLONGHEADER\npod-a\n");
}

#[test]
fn custom_columns_reject_malformed_specs() {
    for spec in ["", "NAME", ":.metadata.name", "NAME:"] {
        let Err(err) = CustomColumns::parse(spec) else {
            panic!("spec `{spec}` should fail");
        };
        assert_eq!(err.kind(), QueryErrorKind::InvalidColumns, "spec `{spec}`");
    }
}

#[test]
fn sort_list_indices_handles_numbers_missing_values_and_ties() {
    let doc = parse_json(
        br#"{"items":[
            {"name":"a","rank":2,"score":1.5},
            {"name":"b","rank":10,"score":0.5},
            {"name":"c"},
            {"name":"d","rank":2,"score":2.5},
            {"name":"e","rank":10,"score":0.5},
            {"name":"f","rank":-1,"score":-1.0}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse sort doc");
    let root = doc.root();
    assert_eq!(
        sort_list_indices(&doc, root, ".rank").expect("sort by rank"),
        vec![2, 5, 0, 3, 1, 4]
    );
    assert_eq!(
        sort_list_indices(&doc, root, ".score").expect("sort by score"),
        vec![2, 5, 1, 4, 0, 3]
    );
    assert_eq!(
        sort_list_indices(&doc, root, "{.name}").expect("sort braced path"),
        vec![0, 1, 2, 3, 4, 5]
    );
    let items_node = doc.get_field(root, "items").expect("items field");
    assert_eq!(
        sort_list_indices(&doc, items_node, ".rank").expect("sort by array node"),
        vec![2, 5, 0, 3, 1, 4]
    );
    let err = sort_list_indices(&doc, doc.get_field(root, "items").expect("items"), ".bad[")
        .expect_err("invalid sort path");
    assert_eq!(err.kind(), QueryErrorKind::UnexpectedEof);
}

#[test]
fn sort_list_indices_accepts_paths_without_leading_dot() {
    let doc = pods();
    let items_node = doc.get_field(doc.root(), "items").expect("items field");
    for expr in [
        "metadata.name",
        "{metadata.name}",
        ".metadata.name",
        "{.metadata.name}",
    ] {
        assert_eq!(
            sort_list_indices(&doc, items_node, expr).expect("sort by metadata.name"),
            vec![2, 0, 1],
            "expr `{expr}`"
        );
    }
}

#[test]
fn sort_list_indices_orders_missing_resources_first_and_quantities_numerically() {
    let doc = parse_json(
        br#"{"items":[
            {
                "metadata":{"name":"sorted-pod1"},
                "resources":{
                    "limits":{"cpu":"250m","memory":"64Mi"},
                    "requests":{"cpu":"500m","memory":"128Mi"}
                }
            },
            {
                "metadata":{"name":"sorted-pod2"},
                "resources":{
                    "limits":{"cpu":"0.5","memory":"1G"},
                    "requests":{"cpu":"1","memory":"2G"}
                }
            },
            {"metadata":{"name":"sorted-pod3"}}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse sorted pods doc");
    let root = doc.root();
    let items_node = doc.get_field(root, "items").expect("items field");
    // Upstream kubectl sorter.go `isLess` compares two strings that both parse as
    // `resource.Quantity` with `Quantity.Cmp`: 250m < 0.5, 64Mi < 1G, 500m < 1, 128Mi < 2G.
    // Byte-wise order reverses the first three pairs ("128Mi" < "2G" holds either way, since
    // '1' < '2'); stock kubectl and K3s confirm the numeric order.
    for expr in [
        ".resources.limits.cpu",
        ".resources.limits.memory",
        ".resources.requests.cpu",
        ".resources.requests.memory",
    ] {
        let order = sort_list_indices(&doc, items_node, expr).expect("sort by resource quantity");
        let names: Vec<&str> = order
            .iter()
            .map(|&index| {
                doc.get_field(items_node_by_index(&doc, items_node, index), "metadata")
                    .and_then(|metadata| doc.get_field(metadata, "name"))
                    .and_then(|name| doc.as_str(name))
                    .expect("pod name")
            })
            .collect();
        assert_eq!(
            names,
            vec!["sorted-pod3", "sorted-pod1", "sorted-pod2"],
            "expr `{expr}`"
        );
    }
}

#[test]
fn sort_list_indices_preserves_original_order_for_equal_quantities() {
    let doc = parse_json(
        br#"{"items":[
            {"name":"first","q":"1000m"},
            {"name":"second","q":"1"},
            {"name":"third","q":"1.0"}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse equal quantity doc");
    assert_eq!(
        sort_list_indices(&doc, doc.root(), ".q").expect("sort equal quantities"),
        vec![0, 1, 2]
    );
}

#[test]
fn sort_list_indices_compares_quantities_at_nano_precision() {
    // Upstream Quantity.Cmp is exact down to nano; milli truncation would tie these.
    let doc = parse_json(
        br#"{"items":[{"q":"3n"},{"q":"1n"},{"q":"2u"},{"q":"0.0000000001"},{"q":"0"}]}"#,
        ParseLimits::default(),
    )
    .expect("parse nano quantity doc");
    // 0.0000000001 rounds up to 1n (upstream inf.RoundUp), tying with "1n" in input order.
    assert_eq!(
        sort_list_indices(&doc, doc.root(), ".q").expect("sort nano quantities"),
        vec![4, 1, 3, 0, 2]
    );
}

fn items_node_by_index(doc: &DynDoc, items_node: NodeId, index: usize) -> NodeId {
    doc.array(items_node).expect("items array")[index]
}

#[test]
fn parse_quantity_millis_handles_kubernetes_quantities() {
    let left = parse_quantity_millis("64Mi").expect("64Mi");
    let right = parse_quantity_millis("1G").expect("1G");
    assert!(left < right, "64Mi < 1G");

    let left = parse_quantity_millis("250m").expect("250m");
    let right = parse_quantity_millis("0.5").expect("0.5");
    assert!(left < right, "250m < 0.5");

    let left = parse_quantity_millis("128Mi").expect("128Mi");
    let right = parse_quantity_millis("2G").expect("2G");
    assert!(left < right, "128Mi < 2G");

    let left = parse_quantity_millis("500m").expect("500m");
    let right = parse_quantity_millis("1").expect("1");
    assert!(left < right, "500m < 1");

    assert_eq!(parse_quantity_millis("1000m"), parse_quantity_millis("1"));
    assert_eq!(
        parse_quantity_millis("1024Ki"),
        parse_quantity_millis("1Mi")
    );
    assert_eq!(parse_quantity_millis("1e3"), parse_quantity_millis("1k"));
    assert_eq!(parse_quantity_millis("1E-3"), parse_quantity_millis("1m"));
    assert_eq!(
        parse_quantity_millis("-2Mi"),
        Some(-(2_i128 * 1024 * 1024 * 1000))
    );
    assert_eq!(parse_quantity_millis("+1.5"), Some(1500));

    for invalid in [
        "sorted-pod1",
        "1.2.3",
        "",
        " ",
        "2026-01-01",
        "1Gx",
        "1e",
        ".5.1",
        ".",
        "+",
    ] {
        assert_eq!(
            parse_quantity_millis(invalid),
            None,
            "`{invalid}` must not parse as a quantity"
        );
    }
}

#[test]
fn sort_list_indices_is_strict_total_order_for_mixed_strings_and_large_ints() {
    // Upstream's mixed rule forms the 3-cycle "2" < "10" < "15a" < "2" (quantity compare for
    // the first pair, byte-wise for the others). Quantities sort before non-quantity strings so
    // the order is total: "2" < "10" (numeric) < "15a" < "abc" < "zeta" (byte-wise).
    let doc = parse_json(
        br#"{"items":[
            {"name":"a","k":"2"},
            {"name":"b","k":"15a"},
            {"name":"c","k":"10"},
            {"name":"d","k":"zeta"},
            {"name":"e","k":"abc"},
            {"name":"f","k":" 1"}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse mixed string doc");
    // " 1" is not an upstream quantity (no whitespace allowed) and sorts byte-wise first.
    assert_eq!(
        sort_list_indices(&doc, doc.root(), ".k").expect("sort mixed strings"),
        vec![0, 2, 5, 1, 4, 3]
    );
    let shuffled = parse_json(
        br#"{"items":[{"k":"abc"},{"k":"15a"},{"k":"10"},{"k":"zeta"},{"k":" 1"},{"k":"2"}]}"#,
        ParseLimits::default(),
    )
    .expect("parse shuffled mixed doc");
    assert_eq!(
        sort_list_indices(&shuffled, shuffled.root(), ".k").expect("sort shuffled strings"),
        vec![5, 2, 4, 1, 0, 3]
    );

    // Empty string sorts before quantities (including negative/zero) and after absent/null.
    let empty_vs_qty = parse_json(
        br#"{"items":[
            {"k":"10"},
            {"k":""},
            {"k":"2"},
            {},
            {"k":"-1"},
            {"k":"abc"}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse empty vs quantity doc");
    assert_eq!(
        sort_list_indices(&empty_vs_qty, empty_vs_qty.root(), ".k")
            .expect("sort empty vs quantities"),
        vec![3, 1, 4, 2, 0, 5]
    );

    // Exact i64 vs f64 comparison avoids 2^53 rounding ties.
    let num_doc = parse_json(
        br#"{"items":[
            {"v":9007199254740993},
            {"v":9007199254740992.0},
            {"v":9007199254740992}
        ]}"#,
        ParseLimits::default(),
    )
    .expect("parse large int/float doc");
    assert_eq!(
        sort_list_indices(&num_doc, num_doc.root(), ".v").expect("sort large numbers"),
        vec![1, 2, 0]
    );
}

#[test]
fn sort_list_indices_handles_empty_lists_and_non_lists() {
    let empty = parse_json(br#"{"items":[]}"#, ParseLimits::default()).expect("parse empty list");
    let order = sort_list_indices(&empty, empty.root(), ".metadata.name").expect("sort empty");
    assert!(order.is_empty());

    let not_list = parse_json(br#"{"kind":"Pod"}"#, ParseLimits::default()).expect("parse object");
    let err = sort_list_indices(&not_list, not_list.root(), ".metadata.name")
        .expect_err("non-list should fail");
    assert_eq!(err.kind(), QueryErrorKind::InvalidNode);
}

#[test]
fn custom_columns_file_accepts_kubectl_header_and_field_rows() {
    let file = "NAME\t  NODE\r\nmetadata.name    {.spec.nodeName}\r\n";
    let normalized = CustomColumns::parse_file_to_spec(file).unwrap();
    assert_eq!(normalized, "NAME:.metadata.name,NODE:.spec.nodeName");
    for printer in [
        CustomColumns::parse_file(file).unwrap(),
        CustomColumns::parse(&normalized).unwrap(),
    ] {
        let mut out = ScratchBuf::new();
        printer
            .format(&pods(), &mut QueryScratch::new(), &mut out, false)
            .unwrap();
        assert_eq!(
            out.as_str(),
            "NAME    NODE\npod-b   node-b\npod-c   node-a\npod-a   node-a\n"
        );
    }
    for invalid in [
        "NAME\n",
        "NAME\n{}\n",
        "NAME\n{.metadata.name\n",
        "NAME\n.metadata.name}\n",
        "NAME NODE\n.metadata.name\n",
        "NAME\n.metadata.name .metadata.uid\n",
    ] {
        assert!(CustomColumns::parse_file(invalid).is_err());
        assert!(CustomColumns::parse_file_to_spec(invalid).is_err());
    }
}
