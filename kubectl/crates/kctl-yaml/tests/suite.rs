//! Golden YAML case verification, kustomize expected.yaml round-trips, and feature coverage.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::Path;

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ScratchBuf, parse_json};
use kctl_yaml::{
    YamlErrorKind, YamlLimits, encode_yaml, encode_yaml_stream, parse_yaml, parse_yaml_stream,
};

fn cases_doc() -> DynDoc {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/yaml/cases.json");
    let text = fs::read_to_string(&path).expect("read yaml golden cases.json");
    parse_json(text.as_bytes(), kctl_dyndoc::ParseLimits::default()).expect("parse cases.json")
}

fn usize_field(doc: &DynDoc, node: NodeId, field: &str) -> Option<usize> {
    let value = doc.get_field(node, field)?;
    let raw = doc.as_i64(value)?;
    usize::try_from(raw).ok()
}

fn limits_from_case(case: NodeId, doc: &DynDoc) -> YamlLimits {
    let mut limits = YamlLimits::default();
    if let Some(limits_node) = doc.get_field(case, "limits") {
        if let Some(value) = usize_field(doc, limits_node, "max_aliases") {
            limits.max_aliases = value;
        }
        if let Some(value) = usize_field(doc, limits_node, "max_depth") {
            limits.max_depth = value;
        }
        if let Some(value) = usize_field(doc, limits_node, "max_document_bytes") {
            limits.max_bytes = value;
        }
        if let Some(value) = usize_field(doc, limits_node, "max_alias_expansions") {
            limits.max_alias_expansions = value;
        }
        if let Some(value) = usize_field(doc, limits_node, "max_nodes") {
            limits.max_nodes = value;
        }
        if let Some(value) = usize_field(doc, limits_node, "max_docs") {
            limits.max_docs = value;
        }
        if let Some(value) = doc.get_field(limits_node, "reject_duplicate_keys") {
            if let Some(flag) = doc.as_bool(value) {
                limits.reject_duplicate_keys = flag;
            }
        }
    }
    limits
}

fn yaml_matches_json(yaml: &DynDoc, y_node: NodeId, json: &DynDoc, j_node: NodeId) -> bool {
    let (Some(y), Some(j)) = (yaml.node(y_node).copied(), json.node(j_node).copied()) else {
        return false;
    };
    match (y, j) {
        (DynNode::Null, DynNode::Null) => true,
        (DynNode::Bool(a), DynNode::Bool(b)) => a == b,
        (DynNode::Int(a), DynNode::Int(b)) => a == b,
        (DynNode::Float(a), DynNode::Float(b)) => a.to_bits() == b.to_bits(),
        (DynNode::Str(_), DynNode::Str(_)) => yaml.as_str(y_node) == json.as_str(j_node),
        (DynNode::Array { .. }, DynNode::Array { .. }) => {
            let (Some(ys), Some(js)) = (yaml.array(y_node), json.array(j_node)) else {
                return false;
            };
            if ys.len() != js.len() {
                return false;
            }
            ys.iter()
                .zip(js.iter())
                .all(|(&y_child, &j_child)| yaml_matches_json(yaml, y_child, json, j_child))
        }
        (DynNode::Object { .. }, DynNode::Object { .. }) => {
            let (Some(ys), Some(js)) = (yaml.object(y_node), json.object(j_node)) else {
                return false;
            };
            if ys.len() != js.len() {
                return false;
            }
            ys.iter().zip(js.iter()).all(|(y_entry, j_entry)| {
                yaml.entry_key(y_entry) == json.entry_key(j_entry)
                    && yaml_matches_json(yaml, y_entry.val, json, j_entry.val)
            })
        }
        _ => false,
    }
}

#[test]
fn golden_yaml_cases_all_match() {
    let doc = cases_doc();
    let root = doc.root();
    let cases = doc.get_field(root, "cases").expect("cases array field");
    let cases = doc.array(cases).expect("cases is array");
    assert!(!cases.is_empty(), "golden cases must not be empty");

    for &case_id in cases {
        let name = doc
            .get_field(case_id, "name")
            .and_then(|id| doc.as_str(id))
            .expect("case name");
        let yaml = doc
            .get_field(case_id, "yaml")
            .and_then(|id| doc.as_str(id))
            .expect("case yaml");
        let expect_error = doc
            .get_field(case_id, "expect_error")
            .and_then(|id| doc.as_bool(id))
            .expect("case expect_error");
        let limits = limits_from_case(case_id, &doc);

        if expect_error {
            let err =
                parse_yaml_stream(yaml, limits).expect_err("golden negative case must be rejected");
            assert!(
                matches!(
                    err.kind(),
                    YamlErrorKind::MaxAliasesExceeded
                        | YamlErrorKind::MaxAliasExpansionsExceeded
                        | YamlErrorKind::MaxNodesExceeded
                ),
                "case {name}: unexpected error kind {:?}: {err}",
                err.kind()
            );
            assert!(err.line() > 0, "case {name}: error should carry a line");
            continue;
        }

        let docs = parse_yaml_stream(yaml, limits).expect("golden yaml parses");
        let expected_id = doc
            .get_field(case_id, "expected_documents")
            .expect("expected_documents field");
        let expected = doc.array(expected_id).expect("expected_documents is array");
        assert_eq!(
            docs.len(),
            expected.len(),
            "case {name}: document count mismatch"
        );
        for (parsed_doc, &expected_id) in docs.iter().zip(expected.iter()) {
            assert!(
                yaml_matches_json(parsed_doc, parsed_doc.root(), &doc, expected_id),
                "case {name}: parsed YAML document does not match expected JSON"
            );
        }
    }
}

fn collect_expected_yaml_files() -> Vec<std::path::PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kustomize");
    let mut files = Vec::new();
    for entry in fs::read_dir(&root).expect("read kustomize golden dir") {
        let entry = entry.expect("kustomize entry");
        let path = entry.path().join("expected.yaml");
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files
}

#[test]
fn kustomize_expected_yaml_roundtrips() {
    let files = collect_expected_yaml_files();
    assert!(
        files.len() >= 5,
        "expected at least 5 positive kustomize golden files, found {}",
        files.len()
    );
    for path in files {
        let original = fs::read_to_string(&path).expect("read expected.yaml");
        let docs = parse_yaml_stream(&original, YamlLimits::default())
            .unwrap_or_else(|err| panic!("parse {} failed: {err}", path.display()));
        assert!(!docs.is_empty(), "{} produced no documents", path.display());

        let mut encoded = ScratchBuf::new();
        encode_yaml_stream(&docs, &mut encoded)
            .unwrap_or_else(|err| panic!("encode {} failed: {err}", path.display()));
        assert_eq!(
            encoded.as_str(),
            original,
            "canonical emitter differs from golden {}",
            path.display()
        );

        let reparsed = parse_yaml_stream(encoded.as_str(), YamlLimits::default())
            .unwrap_or_else(|err| panic!("reparse {} failed: {err}", path.display()));
        assert_eq!(
            docs.len(),
            reparsed.len(),
            "{}: reparse doc count",
            path.display()
        );
        for (left, right) in docs.iter().zip(reparsed.iter()) {
            assert!(
                left.doc_eq(right),
                "{}: reparse changed document structure",
                path.display()
            );
        }

        let mut encoded_again = ScratchBuf::new();
        encode_yaml_stream(&reparsed, &mut encoded_again).expect("re-encode");
        assert_eq!(
            encoded.as_str(),
            encoded_again.as_str(),
            "{}: emitter is not idempotent",
            path.display()
        );
    }
}

fn parse_ok(input: &str) -> DynDoc {
    parse_yaml(input, YamlLimits::default())
        .unwrap_or_else(|err| panic!("expected valid YAML: {err}\ninput:\n{input}"))
}

fn field(doc: &DynDoc, key: &str) -> NodeId {
    doc.get_field(doc.root(), key)
        .unwrap_or_else(|| panic!("missing field {key}"))
}

fn str_field<'a>(doc: &'a DynDoc, key: &str) -> &'a str {
    let id = field(doc, key);
    doc.as_str(id)
        .unwrap_or_else(|| panic!("field {key} is not a string"))
}

#[test]
fn parses_flow_collections_quotes_and_tags() {
    let doc = parse_ok(
        "flow_map: {a: 1, b: [2, 3, \"x\"], c: {d: true}}\n\
         single: 'it''s fine'\n\
         double: \"line\\n\\t\\u0041\\u00e9\\uD83D\\uDE00\"\n\
         hex: 0x10\n\
         octal: 0o17\n\
         legacy: 0123\n\
         binary: 0b101\n\
         str_tag: !!str 123\n\
         int_tag: !!int \"42\"\n\
         float_tag: !!float 3\n\
         bool_tag: !!bool yes\n\
         null_tag: !!null value\n\
         empty_map: {}\n\
         empty_list: []\n",
    );
    let flow = field(&doc, "flow_map");
    assert_eq!(
        doc.get_field(flow, "a").and_then(|id| doc.as_i64(id)),
        Some(1)
    );
    let list = doc
        .get_field(flow, "b")
        .and_then(|id| doc.array(id))
        .expect("flow list");
    assert_eq!(list.len(), 3);
    assert_eq!(doc.as_i64(list[0]), Some(2));
    assert_eq!(doc.as_str(list[2]), Some("x"));
    assert_eq!(str_field(&doc, "single"), "it's fine");
    assert_eq!(str_field(&doc, "double"), "line\n\tAé😀");
    assert_eq!(doc.as_i64(field(&doc, "hex")), Some(16));
    assert_eq!(doc.as_i64(field(&doc, "octal")), Some(15));
    assert_eq!(doc.as_i64(field(&doc, "legacy")), Some(83));
    assert_eq!(doc.as_i64(field(&doc, "binary")), Some(5));
    assert_eq!(str_field(&doc, "str_tag"), "123");
    assert_eq!(doc.as_i64(field(&doc, "int_tag")), Some(42));
    assert_eq!(doc.as_f64(field(&doc, "float_tag")), Some(3.0));
    assert_eq!(doc.as_bool(field(&doc, "bool_tag")), Some(true));
    assert!(doc.is_null(field(&doc, "null_tag")));
    assert_eq!(
        doc.object(field(&doc, "empty_map"))
            .map(<[kctl_dyndoc::ObjectEntry]>::len),
        Some(0)
    );
    assert_eq!(
        doc.array(field(&doc, "empty_list")).map(<[NodeId]>::len),
        Some(0)
    );
}

#[test]
fn parses_block_scalars_with_chomping_folding_and_indentation() {
    let doc = parse_ok(
        "literal: |\n  line1\n  line2\n\
         strip: |-\n  line1\n  line2\n\
         keep: |+\n  line1\n\n\
         folded: >\n  hello\n  world\n\n  next\n\
         folded_strip: >-\n  hello\n  world\n\
         explicit: |2\n    indented\n",
    );
    assert_eq!(str_field(&doc, "literal"), "line1\nline2\n");
    assert_eq!(str_field(&doc, "strip"), "line1\nline2");
    assert_eq!(str_field(&doc, "keep"), "line1\n\n");
    assert_eq!(str_field(&doc, "folded"), "hello world\nnext\n");
    assert_eq!(str_field(&doc, "folded_strip"), "hello world");
    assert_eq!(str_field(&doc, "explicit"), "  indented\n");
}

#[test]
fn merge_keys_resolve_with_explicit_override_and_order() {
    let doc = parse_yaml(
        "base: &base\n  a: 1\n  b: 2\n\
         left: &left\n  b: from-left\n  c: from-left\n\
         right: &right\n  c: from-right\n  d: from-right\n\
         merged:\n  <<: [*left, *right]\n  a: explicit\n",
        YamlLimits::default(),
    )
    .expect("merge yaml");
    let merged = doc.get_field(doc.root(), "merged").expect("merged");
    assert_eq!(
        doc.get_field(merged, "a").and_then(|id| doc.as_str(id)),
        Some("explicit")
    );
    assert_eq!(
        doc.get_field(merged, "b").and_then(|id| doc.as_str(id)),
        Some("from-left")
    );
    assert_eq!(
        doc.get_field(merged, "c").and_then(|id| doc.as_str(id)),
        Some("from-left")
    );
    assert_eq!(
        doc.get_field(merged, "d").and_then(|id| doc.as_str(id)),
        Some("from-right")
    );
}

#[test]
fn multi_doc_skips_empty_documents_and_single_rejects_multiple() {
    let docs = parse_yaml_stream(
        "---\n---\na: 1\n---\n# comment only\n...\n---\n- b\n",
        YamlLimits::default(),
    )
    .expect("multi-doc stream");
    assert_eq!(docs.len(), 2);
    assert_eq!(
        docs[0]
            .get_field(docs[0].root(), "a")
            .and_then(|id| docs[0].as_i64(id)),
        Some(1)
    );
    assert_eq!(docs[1].array(docs[1].root()).map(<[NodeId]>::len), Some(1));

    let err = parse_yaml("a: 1\n---\nb: 2\n", YamlLimits::default()).expect_err("two docs");
    assert_eq!(err.kind(), YamlErrorKind::MultipleDocuments);
    let empty = parse_yaml("", YamlLimits::default()).expect("empty");
    assert!(empty.is_null(empty.root()));
}

#[test]
fn limits_and_duplicate_keys_are_enforced() {
    let err = parse_yaml(
        "a: 1\na: 2\n",
        YamlLimits {
            reject_duplicate_keys: true,
            ..YamlLimits::default()
        },
    )
    .expect_err("duplicate key");
    assert_eq!(err.kind(), YamlErrorKind::DuplicateKey);

    let err = parse_yaml(
        "a: 1\nb: 2\n",
        YamlLimits {
            max_nodes: 2,
            ..YamlLimits::default()
        },
    )
    .expect_err("node limit");
    assert_eq!(err.kind(), YamlErrorKind::MaxNodesExceeded);

    let err = parse_yaml(
        "a: [1, 2]\n",
        YamlLimits {
            max_bytes: 4,
            ..YamlLimits::default()
        },
    )
    .expect_err("byte limit");
    assert_eq!(err.kind(), YamlErrorKind::MaxBytesExceeded);

    let err = parse_yaml(
        "a:\n  b:\n    c: 1\n",
        YamlLimits {
            max_depth: 2,
            ..YamlLimits::default()
        },
    )
    .expect_err("depth limit");
    assert_eq!(err.kind(), YamlErrorKind::MaxDepthExceeded);

    let err = parse_yaml("a: *missing\n", YamlLimits::default()).expect_err("undefined alias");
    assert_eq!(err.kind(), YamlErrorKind::UndefinedAlias);

    let err = parse_yaml_stream(
        "a: 1\n---\nb: 2\n---\nc: 3\n",
        YamlLimits {
            max_docs: 2,
            ..YamlLimits::default()
        },
    )
    .expect_err("doc limit");
    assert_eq!(err.kind(), YamlErrorKind::MaxDocsExceeded);
}

#[test]
fn parses_numeric_edges_and_empty_anchors() {
    let doc = parse_ok(
        "leading_dot: .5\n\
         trailing_dot: 5.\n\
         exp: 1e3\n\
         neg_hex: -0x10\n\
         underscores: 1_000_000\n\
         empty_anchor: &empty\n\
         copy_empty: *empty\n\
         nested:\n\
         - - a\n  - b\n",
    );
    assert_eq!(doc.as_f64(field(&doc, "leading_dot")), Some(0.5));
    assert_eq!(doc.as_f64(field(&doc, "trailing_dot")), Some(5.0));
    assert_eq!(doc.as_f64(field(&doc, "exp")), Some(1000.0));
    assert_eq!(doc.as_i64(field(&doc, "neg_hex")), Some(-16));
    assert_eq!(doc.as_i64(field(&doc, "underscores")), Some(1_000_000));
    assert!(doc.is_null(field(&doc, "empty_anchor")));
    assert!(doc.is_null(field(&doc, "copy_empty")));
    let nested = field(&doc, "nested");
    let outer = doc.array(nested).expect("outer seq");
    assert_eq!(outer.len(), 1);
    let inner = doc.array(outer[0]).expect("inner seq");
    assert_eq!(inner.len(), 2);
    assert_eq!(doc.as_str(inner[0]), Some("a"));
    assert_eq!(doc.as_str(inner[1]), Some("b"));
}

#[test]
fn emitter_quotes_ambiguous_strings_and_roundtrips_multiline() {
    let yaml = "strings:\n\
      bool: \"true\"\n\
      nullv: \"null\"\n\
      yesv: \"yes\"\n\
      no_v: \"no\"\n\
      onv: \"on\"\n\
      offv: \"off\"\n\
      octal: \"0123\"\n\
      number: \"42\"\n\
      colon: \"a: b\"\n\
      hash: \"a # b\"\n\
      space: \" padded \"\n\
      # intentionally quoted hash-only value\n\
      hash_only: \"#tag\"\n\
      empty: \"\"\n\
      multi: \"line1\\nline2\\n\"\n\
      multi_strip: \"line1\\nline2\"\n\
      plain_ip: 203.0.113.10\n\
      plain_colon: nginx:1.27.0\n";
    let doc = parse_ok(yaml);
    let mut out = ScratchBuf::new();
    encode_yaml(&doc, &mut out).expect("encode");
    let text = out.as_str();
    for needle in [
        "bool: \"true\"",
        "nullv: \"null\"",
        "yesv: \"yes\"",
        "no_v: \"no\"",
        "onv: \"on\"",
        "offv: \"off\"",
        "octal: \"0123\"",
        "number: \"42\"",
        "colon: 'a: b'",
        "hash: 'a # b'",
        "space: ' padded '",
        "hash_only: '#tag'",
        "empty: \"\"",
        "multi: |",
        "multi_strip: |-",
        "plain_ip: 203.0.113.10",
        "plain_colon: nginx:1.27.0",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    let reparsed = parse_yaml_stream(text, YamlLimits::default()).expect("reparse");
    assert_eq!(reparsed.len(), 1);
    assert!(doc.doc_eq(&reparsed[0]));
}

#[test]
fn concatenated_json_objects_parse_as_separate_documents() {
    let stream = "{\n  \"apiVersion\": \"v1\",\n  \"kind\": \"ConfigMap\",\n  \"metadata\": {\"name\": \"one\"}\n}\n{\n  \"apiVersion\": \"v1\",\n  \"kind\": \"ConfigMap\",\n  \"metadata\": {\"name\": \"two\"}\n}\n";
    let docs = parse_yaml_stream(stream, YamlLimits::default()).expect("concatenated JSON stream");
    assert_eq!(docs.len(), 2);
    let first = docs[0]
        .get_field(docs[0].root(), "metadata")
        .and_then(|id| docs[0].get_field(id, "name"))
        .and_then(|id| docs[0].as_str(id));
    let second = docs[1]
        .get_field(docs[1].root(), "metadata")
        .and_then(|id| docs[1].get_field(id, "name"))
        .and_then(|id| docs[1].as_str(id));
    assert_eq!(first, Some("one"));
    assert_eq!(second, Some("two"));
    let err = parse_yaml(stream, YamlLimits::default()).expect_err("multiple JSON docs");
    assert_eq!(err.kind(), YamlErrorKind::MultipleDocuments);
}

#[test]
fn emitter_quotes_yaml_1_1_markers_sexagesimals_timestamps_and_line_breaks() {
    let yaml = "\
markers:\n\
  doc_start: \"---\"\n\
  doc_end: \"...\"\n\
  value_key: \"=\"\n\
  sexa_hm: \"1:20\"\n\
  sexa_hms: \"12:34:56.5\"\n\
  date_only: \"2026-01-01\"\n\
  timestamp: \"2026-01-01T00:00:00Z\"\n\
  line_sep: \"a\\u2028b\"\n\
  safe_image: nginx:1.27.0\n";
    let doc = parse_ok(yaml);
    let mut out = ScratchBuf::new();
    encode_yaml(&doc, &mut out).expect("encode yaml 1.1 strings");
    let text = out.as_str();
    for needle in [
        "doc_start: '---'",
        "doc_end: '...'",
        "value_key: =\n",
        "sexa_hm: \"1:20\"",
        "sexa_hms: \"12:34:56.5\"",
        "date_only: \"2026-01-01\"",
        "timestamp: \"2026-01-01T00:00:00Z\"",
        "line_sep: \"a\\Lb\"",
        "safe_image: nginx:1.27.0",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    let reparsed = parse_ok(text);
    assert!(doc.doc_eq(&reparsed));
}

/// Expected text is what kubectl v1.37.3 prints for a ConfigMap with these values.
#[test]
fn emitter_matches_upstream_styles_folding_and_key_order() {
    let words = "word ".repeat(18);
    let quotes = "it's ".repeat(17);
    let cases: &[(&str, &str)] = &[
        ("'x", "'''x'"),
        ("it's", "it's"),
        ("\"q\"", "'\"q\"'"),
        ("trail ", "'trail '"),
        ("x:", "'x:'"),
        ("a:b", "a:b"),
        ("x#y", "x#y"),
        ("-x", "-x"),
        ("-", "'-'"),
        ("<<", "<<"),
        ("08", "\"08\""),
        ("1e3", "\"1e3\""),
        ("y", "\"y\""),
        ("", "\"\""),
        ("tab\tin", "\"tab\\tin\""),
        ("emoji 😀", "\"emoji \\U0001F600\""),
        ("é ü 日本", "é ü 日本"),
        ("\u{1}\u{1b}\u{85}", "\"\\x01\\e\\N\""),
        ("2026-01-01 it broke", "2026-01-01 it broke"),
        ("2026-02-30", "2026-02-30"),
        ("2026-1-2 3:4:5", "\"2026-1-2 3:4:5\""),
        ("2026-1-2T3:4:5", "2026-1-2T3:4:5"),
        ("2026-1-2T3:4:5+07:00", "\"2026-1-2T3:4:5+07:00\""),
        ("a\nb", "|-\n    a\n    b"),
        ("a\r\nb", "\"a\\r\\nb\""),
        ("a \nb", "\"a \\nb\""),
        ("a\n  b\n", "|\n    a\n      b"),
        ("  a\nb", "|2-\n      a\n    b"),
        ("\n", "|2+\n"),
        (
            words.trim_end(),
            "word word word word word word word word word word word word word word word\n    word word word",
        ),
        (
            &quotes,
            "'it''s it''s it''s it''s it''s it''s it''s it''s it''s it''s it''s it''s it''s\n    it''s it''s it''s it''s '",
        ),
    ];
    for (value, expected) in cases {
        let mut doc = DynDoc::new_null();
        {
            let mut builder = doc.builder();
            let text = builder.push_str(value);
            let data = builder.push_object(&[("k001", text)]).expect("data");
            let root = builder.push_object(&[("data", data)]).expect("root");
            builder.set_root(root);
        }
        let mut out = ScratchBuf::new();
        encode_yaml(&doc, &mut out).expect("encode");
        assert_eq!(
            out.as_str(),
            format!("data:\n  k001: {expected}\n"),
            "for {value:?}"
        );
        let reparsed = parse_ok(out.as_str());
        assert!(doc.doc_eq(&reparsed), "{value:?} changed on the way back");
    }

    let doc = parse_ok("{v10: 1.5, v2: 1.0, _: 1e7, aB: 1234567.5, a.b: 0.00001, z: 1e30}");
    let mut out = ScratchBuf::new();
    encode_yaml(&doc, &mut out).expect("encode");
    assert_eq!(
        out.as_str(),
        "_: 10000000\na.b: 1e-05\naB: 1.2345675e+06\nv2: 1\nv10: 1.5\nz: 1e+30\n"
    );
}
