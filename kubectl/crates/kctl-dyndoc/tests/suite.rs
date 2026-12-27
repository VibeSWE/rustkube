//! Focused unit/integration coverage for the `kctl-dyndoc` JSON, DOM, builder, and encoder kernel.

use kctl_dyndoc::{
    DocBuilder, DynDoc, DynNode, ErrorKind, NodeId, ParseLimits, ParseScratch, PathSegment,
    ScratchBuf, encode_json, encode_json_kubectl, encode_json_pretty, encode_node_json, parse_json,
    parse_json_into,
};

#[allow(clippy::expect_used)]
fn parse_ok(input: &str) -> DynDoc {
    parse_json(input.as_bytes(), ParseLimits::default()).expect("valid JSON")
}

#[allow(clippy::expect_used)]
fn parse_kind(input: &[u8]) -> ErrorKind {
    parse_json(input, ParseLimits::default())
        .expect_err("invalid JSON")
        .kind()
}

#[allow(clippy::expect_used)]
fn encode_compact(doc: &DynDoc) -> String {
    let mut out = ScratchBuf::new();
    encode_json(doc, &mut out).expect("encode succeeds");
    out.as_str().to_owned()
}

#[test]
fn parses_all_scalar_types() {
    let doc = parse_ok(
        r#"{"null":null,"t":true,"f":false,"i":-42,"big":9223372036854775807,
            "float":1.5,"exp":1e3,"negzero":-0.0,"str":"hello"}"#,
    );
    let root = doc.root();
    let field = |name: &str| doc.get_field(root, name).expect("field exists");
    assert!(doc.is_null(field("null")));
    assert_eq!(doc.as_bool(field("t")), Some(true));
    assert_eq!(doc.as_bool(field("f")), Some(false));
    assert_eq!(doc.as_i64(field("i")), Some(-42));
    assert_eq!(doc.as_i64(field("big")), Some(i64::MAX));
    let float = doc.as_f64(field("float")).expect("float");
    assert!((float - 1.5).abs() < 1e-12);
    assert_eq!(
        doc.as_f64(field("exp")).map(f64::to_bits),
        Some(1000.0_f64.to_bits())
    );
    assert_eq!(doc.as_str(field("str")), Some("hello"));
    assert_eq!(doc.as_i64(field("float")), None);
    assert_eq!(doc.as_str(field("i")), None);
}

#[test]
fn parses_escapes_and_unicode_surrogate_pairs() {
    let doc = parse_ok(r#"["\"\\\/\b\f\n\r\t","\u0041\u00e9","\uD83D\uDE00","é😀"]"#);
    let items = doc.array(doc.root()).expect("array");
    assert_eq!(doc.as_str(items[0]), Some("\"\\/\u{8}\u{c}\n\r\t"));
    assert_eq!(doc.as_str(items[1]), Some("Aé"));
    assert_eq!(doc.as_str(items[2]), Some("😀"));
    assert_eq!(doc.as_str(items[3]), Some("é😀"));
}

#[test]
fn rejects_malformed_numbers() {
    for input in ["01", "-01", "1.", "1e", "1e+", "-", "1x", "0x10", "1e999"] {
        assert_eq!(
            parse_kind(input.as_bytes()),
            ErrorKind::InvalidNumber,
            "input {input}"
        );
    }
    for input in [".1", "+1", "NaN", "Infinity", "undefined"] {
        assert_eq!(
            parse_kind(input.as_bytes()),
            ErrorKind::UnexpectedByte,
            "input {input}"
        );
    }
    let huge = "9".repeat(400);
    assert_eq!(parse_kind(huge.as_bytes()), ErrorKind::InvalidNumber);
}

#[test]
fn rejects_trailing_garbage_and_bad_containers() {
    assert_eq!(parse_kind(b"1 2"), ErrorKind::TrailingCharacters);
    assert_eq!(parse_kind(b"true false"), ErrorKind::TrailingCharacters);
    assert_eq!(parse_kind(b"null x"), ErrorKind::TrailingCharacters);
    assert_eq!(parse_kind(b"[1,]"), ErrorKind::UnexpectedByte);
    assert_eq!(parse_kind(b"{\"a\":1,}"), ErrorKind::UnexpectedByte);
    assert_eq!(parse_kind(b"{a:1}"), ErrorKind::UnexpectedByte);
    assert_eq!(parse_kind(b"[1 2]"), ErrorKind::UnexpectedByte);
    assert_eq!(parse_kind(b"{\"a\" 1}"), ErrorKind::UnexpectedByte);
    assert_eq!(parse_kind(b""), ErrorKind::UnexpectedEof);
    assert_eq!(parse_kind(b"["), ErrorKind::UnexpectedEof);
    assert_eq!(parse_kind(b"tru"), ErrorKind::UnexpectedByte);
}

#[test]
fn rejects_invalid_escapes_unicode_and_control_bytes() {
    assert_eq!(parse_kind(b"\"\\x\""), ErrorKind::InvalidEscape);
    assert_eq!(parse_kind(br#""\u12""#), ErrorKind::InvalidUnicode);
    assert_eq!(parse_kind(br#""\uD800""#), ErrorKind::InvalidUnicode);
    assert_eq!(parse_kind(br#""\uDC00""#), ErrorKind::InvalidUnicode);
    assert_eq!(parse_kind(br#""\uD800\u0041""#), ErrorKind::InvalidUnicode);
    assert_eq!(
        parse_kind(b"\"line\nbreak\""),
        ErrorKind::InvalidControlChar
    );
    assert_eq!(parse_kind(b"\"\x1f\""), ErrorKind::InvalidControlChar);
    assert_eq!(parse_kind(b"\"\xff\""), ErrorKind::InvalidUtf8);
}

#[test]
fn enforces_limits() {
    let limits = ParseLimits {
        max_bytes: 5,
        ..ParseLimits::default()
    };
    let err = parse_json(b"123456", limits).expect_err("too many bytes");
    assert_eq!(err.kind(), ErrorKind::MaxBytesExceeded);
    assert!(parse_json(b"12345", limits).is_ok());

    let depth_limits = ParseLimits {
        max_depth: 2,
        ..ParseLimits::default()
    };
    assert!(parse_json(b"[[1]]", depth_limits).is_ok());
    let err = parse_json(b"[[[1]]]", depth_limits).expect_err("too deep");
    assert_eq!(err.kind(), ErrorKind::MaxDepthExceeded);

    let node_limits = ParseLimits {
        max_nodes: 3,
        ..ParseLimits::default()
    };
    assert!(parse_json(b"[1,2]", node_limits).is_ok());
    let err = parse_json(b"[1,2,3]", node_limits).expect_err("too many nodes");
    assert_eq!(err.kind(), ErrorKind::MaxNodesExceeded);

    let zero_depth = ParseLimits {
        max_depth: 0,
        ..ParseLimits::default()
    };
    assert!(parse_json(b"1", zero_depth).is_ok());
    assert_eq!(
        parse_json(b"[]", zero_depth)
            .expect_err("no containers")
            .kind(),
        ErrorKind::MaxDepthExceeded
    );
}

#[test]
fn duplicate_keys_keep_last_or_reject() {
    let doc = parse_ok(r#"{"a":1,"b":2,"a":3}"#);
    assert_eq!(doc.object(doc.root()).expect("object").len(), 2);
    assert_eq!(
        doc.as_i64(doc.get_field(doc.root(), "a").expect("a")),
        Some(3)
    );

    let limits = ParseLimits {
        reject_duplicate_keys: true,
        ..ParseLimits::default()
    };
    let err = parse_json(br#"{"a":1,"a":2}"#, limits).expect_err("duplicate rejected");
    assert_eq!(err.kind(), ErrorKind::DuplicateKey);
}

#[test]
fn canonical_compact_encoding_sorts_keys_and_escapes() {
    let doc = parse_ok("{\"b\":[1,2],\"a\":\"x\\n\\\"y\\\"\",\"c\":{\"z\":null,\"y\":true}}");
    assert_eq!(
        encode_compact(&doc),
        r#"{"a":"x\n\"y\"","b":[1,2],"c":{"y":true,"z":null}}"#
    );
    let entries = doc.object(doc.root()).expect("object");
    assert_eq!(doc.entry_key(&entries[0]), "a");
    assert_eq!(doc.entry_key(&entries[1]), "b");
    assert_eq!(doc.entry_key(&entries[2]), "c");

    let control = parse_ok("\"\\u0000\\u0001\\u001f\\b\\f\\r\\t\"");
    assert_eq!(
        encode_compact(&control),
        "\"\\u0000\\u0001\\u001f\\b\\f\\r\\t\""
    );
}

#[test]
fn pretty_encoding_uses_two_space_indentation() {
    let doc = parse_ok(r#"{"b":[1,{"z":true,"a":null}],"a":"x"}"#);
    let mut out = ScratchBuf::new();
    encode_json_pretty(&doc, &mut out).expect("pretty encode");
    let expected = "{\n  \"a\": \"x\",\n  \"b\": [\n    1,\n    {\n      \"a\": null,\n      \"z\": true\n    }\n  ]\n}";
    assert_eq!(out.as_str(), expected);
}

#[test]
fn empty_containers_and_node_encoding() {
    let doc = parse_ok(r#"{"a":[],"b":{},"c":[[],{}]}"#);
    assert_eq!(encode_compact(&doc), r#"{"a":[],"b":{},"c":[[],{}]}"#);

    let mut out = ScratchBuf::new();
    encode_json_pretty(&doc, &mut out).expect("pretty empty");
    assert_eq!(
        out.as_str(),
        "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    [],\n    {}\n  ]\n}"
    );

    let array = doc.get_field(doc.root(), "c").expect("c");
    let mut node_out = ScratchBuf::new();
    encode_node_json(&doc, array, &mut node_out).expect("node encode");
    assert_eq!(node_out.as_str(), "[[],{}]");
}

#[test]
fn floats_roundtrip_and_non_finite_rejected() {
    let doc = parse_ok("[1.25,-0.0,1e-7,1e20]");
    assert_eq!(encode_compact(&doc), "[1.25,-0.0,1e-7,1e20]");

    let mut built = DynDoc::new_null();
    let mut builder = DocBuilder::new(&mut built);
    let nan = builder.push_f64(f64::NAN);
    let inf = builder.push_f64(f64::INFINITY);
    builder.set_root(nan);
    let mut out = ScratchBuf::new();
    assert_eq!(
        encode_json(&built, &mut out).expect_err("nan").kind(),
        ErrorKind::NonFiniteFloat
    );
    built.root = inf;
    assert_eq!(
        encode_json(&built, &mut out).expect_err("inf").kind(),
        ErrorKind::NonFiniteFloat
    );
}

#[test]
fn builder_api_sorts_dedups_arrays_and_paths() {
    let mut doc = DynDoc::new_null();
    let mut builder = DocBuilder::new(&mut doc);
    let one = builder.push_i64(1);
    let two = builder.push_i64(2);
    let text = builder.push_str("value");
    let flag = builder.push_bool(true);
    let nil = builder.push_null();
    let array = builder.push_array(&[one, text, flag, nil]);
    let object = builder
        .push_object(&[("z", two), ("a", array), ("z", one)])
        .expect("object");
    builder.set_root(object);

    assert_eq!(encode_compact(&doc), r#"{"a":[1,"value",true,null],"z":1}"#);
    assert_eq!(
        doc.get_path(
            doc.root(),
            &[PathSegment::Field("a"), PathSegment::Index(1),]
        )
        .and_then(|id| doc.as_str(id)),
        Some("value")
    );
    assert_eq!(
        doc.get_path(
            doc.root(),
            &[PathSegment::Field("a"), PathSegment::Index(4),]
        ),
        None
    );
    assert_eq!(
        doc.get_path(doc.root(), &[PathSegment::Field("missing")]),
        None
    );
}

#[test]
fn builder_rejects_duplicate_keys_before_mutating() {
    let mut doc = DynDoc::new_null();
    let mut builder = DocBuilder::with_reject_duplicate_keys(&mut doc, true);
    let one = builder.push_i64(1);
    let entries_before = builder.doc().entries.len();
    let err = builder
        .push_object(&[("a", one), ("a", one)])
        .expect_err("duplicate rejected");
    assert_eq!(err.kind(), ErrorKind::DuplicateKey);
    assert_eq!(builder.doc().entries.len(), entries_before);

    builder.set_reject_duplicate_keys(false);
    let obj = builder
        .push_object(&[("a", one), ("a", one)])
        .expect("last wins allowed");
    builder.set_root(obj);
    assert_eq!(encode_compact(&doc), r#"{"a":1}"#);
}

#[test]
fn copy_subtree_is_iterative_and_preserves_structure() {
    let src = parse_ok(r#"{"kind":"Pod","nested":{"arr":[1,{"k":"v"},true,null],"n":2}}"#);
    let mut dest = DynDoc::new_null();
    let mut builder = DocBuilder::new(&mut dest);
    let copied = builder.copy_subtree(&src, src.root());
    builder.set_root(copied);
    let invalid = builder.copy_subtree(&src, NodeId::new(9999));

    assert!(src.node_eq(src.root(), &dest, dest.root()));
    assert!(dest.is_null(invalid));
    assert_eq!(encode_compact(&dest), encode_compact(&src));
    assert_eq!(
        dest.get_path(
            dest.root(),
            &[
                PathSegment::Field("nested"),
                PathSegment::Field("arr"),
                PathSegment::Index(1),
                PathSegment::Field("k"),
            ]
        )
        .and_then(|id| dest.as_str(id)),
        Some("v")
    );
}

#[test]
fn doc_equality_detects_differences() {
    let a = parse_ok(r#"{"a":[1,2],"b":"x"}"#);
    let b = parse_ok(r#"{"b":"x","a":[1,2]}"#);
    let c = parse_ok(r#"{"a":[1,3],"b":"x"}"#);
    assert!(a.doc_eq(&b));
    assert!(!a.doc_eq(&c));
    let a_items = a
        .array(a.get_field(a.root(), "a").expect("a"))
        .expect("array");
    let c_items = c
        .array(c.get_field(c.root(), "a").expect("a"))
        .expect("array");
    assert!(a.node_eq(a_items[0], &c, c_items[0]));
    assert!(!a.node_eq(a_items[1], &c, c_items[1]));
    assert!(!a.node_eq(a.root(), &c, NodeId::new(999)));
}

#[test]
fn clear_retains_small_capacity_and_shrinks_oversized() {
    let doc = parse_ok(r#"{"a":[1,2,3],"b":{"c":"d"}}"#);
    let node_cap = doc.nodes.capacity();
    let small = doc.entries.capacity();

    let mut reused = doc;
    reused.clear();
    assert!(reused.is_null(reused.root()));
    assert_eq!(reused.nodes.capacity(), node_cap);
    assert_eq!(reused.entries.capacity(), small);
    assert_eq!(encode_compact(&reused), "null");

    let mut huge = DynDoc::new_null();
    huge.nodes.reserve(10_000);
    huge.entries.reserve(10_000);
    huge.items.reserve(100_000);
    huge.strings.reserve(100_000);
    huge.clear();
    assert!(huge.nodes.capacity() < 32);
    assert_eq!(huge.entries.capacity(), 0);
    assert_eq!(huge.items.capacity(), 0);
    assert_eq!(huge.strings.capacity(), 0);
}

#[test]
fn scratch_buf_operations_and_reset_shrink() {
    let mut buf = ScratchBuf::with_capacity(128 * 1024);
    buf.push_byte(b'{');
    buf.push_str("\"a\":");
    buf.push_bytes(b"1}");
    assert_eq!(buf.as_slice(), b"{\"a\":1}");
    assert_eq!(buf.as_str(), "{\"a\":1}");
    assert_eq!(buf.len(), 7);
    assert!(!buf.is_empty());
    buf.reset();
    assert_eq!(buf.as_mut_vec().capacity(), 0);
    assert!(buf.is_empty());

    let mut small = ScratchBuf::new();
    small.push_str("abc");
    small.reset();
    assert!(small.as_mut_vec().capacity() >= 3);
    assert_eq!(small.as_str(), "");
}

#[test]
fn parse_json_into_reuses_doc_and_scratch_across_documents() {
    let limits = ParseLimits::default();
    let mut doc = DynDoc::new_null();
    let mut scratch = ParseScratch::new();
    parse_json_into(br#"{"a":1}"#, limits, &mut doc, &mut scratch).expect("first");
    assert_eq!(encode_compact(&doc), r#"{"a":1}"#);

    parse_json_into(
        br#"{"z":[true,null],"a":"longer string"}"#,
        limits,
        &mut doc,
        &mut scratch,
    )
    .expect("second");
    assert_eq!(
        encode_compact(&doc),
        r#"{"a":"longer string","z":[true,null]}"#
    );

    let err = parse_json_into(b"[1,", limits, &mut doc, &mut scratch).expect_err("bad");
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    parse_json_into(b"42", limits, &mut doc, &mut scratch).expect("after error");
    assert_eq!(doc.as_i64(doc.root()), Some(42));
}

#[test]
fn deep_nesting_is_iterative_and_roundtrips() {
    const DEPTH: usize = 10_000;
    let mut input = String::with_capacity(DEPTH * 2);
    for _ in 0..DEPTH {
        input.push('[');
    }
    for _ in 0..DEPTH {
        input.push(']');
    }
    let limits = ParseLimits {
        max_depth: DEPTH + 1,
        max_bytes: DEPTH * 2 + 16,
        max_nodes: DEPTH + 1,
        reject_duplicate_keys: false,
    };
    let doc = parse_json(input.as_bytes(), limits).expect("deep parse");
    let mut out = ScratchBuf::new();
    encode_json(&doc, &mut out).expect("deep encode");
    assert_eq!(out.len(), DEPTH * 2);
    assert_eq!(out.as_slice(), input.as_bytes());

    let deep_obj = format!("{}1{}", "{\"a\":".repeat(2_000), "}".repeat(2_000));
    let limits = ParseLimits {
        max_depth: 2_001,
        max_bytes: deep_obj.len() + 8,
        max_nodes: 4_100,
        reject_duplicate_keys: false,
    };
    let doc = parse_json(deep_obj.as_bytes(), limits).expect("deep object parse");
    let mut out = ScratchBuf::new();
    encode_json(&doc, &mut out).expect("deep object encode");
    assert_eq!(out.as_str(), deep_obj);
}

#[test]
fn integer_boundaries_and_overflow_fallback() {
    let doc = parse_ok("[-9223372036854775808,9223372036854775807,9223372036854775808]");
    let items = doc.array(doc.root()).expect("array");
    assert_eq!(doc.as_i64(items[0]), Some(i64::MIN));
    assert_eq!(doc.as_i64(items[1]), Some(i64::MAX));
    assert_eq!(doc.as_i64(items[2]), None);
    let float = doc.as_f64(items[2]).expect("fallback f64");
    assert!(float > 9.223e18);
    assert_eq!(
        encode_compact(&doc),
        "[-9223372036854775808,9223372036854775807,9.223372036854776e18]"
    );
}

#[test]
fn string_spans_and_error_display() {
    let doc = parse_ok(r#"{"key":"value"}"#);
    let entry = &doc.object(doc.root()).expect("object")[0];
    assert_eq!(doc.str_span(entry.key), "key");
    assert_eq!(doc.entry_key(entry), "key");
    assert_eq!(doc.try_str_span(entry.key), Some("key"));
    assert_eq!(doc.try_str_span(doc_span(999, 99)), None);
    assert_eq!(doc.str_span(doc_span(999, 99)), "");

    let err = parse_json(b"tru", ParseLimits::default()).expect_err("bad token");
    assert_eq!(err.kind(), ErrorKind::UnexpectedByte);
    let text = err.to_string();
    assert!(text.contains("at byte"));
    assert!(text.contains(err.detail()));
    assert!(!err.detail().is_empty());
}

fn doc_span(start: u32, len: u32) -> kctl_dyndoc::StrSpan {
    kctl_dyndoc::StrSpan { start, len }
}

#[test]
fn encode_rejects_invalid_node_and_span() {
    let mut doc = DynDoc::new_null();
    doc.root = NodeId::new(77);
    let mut out = ScratchBuf::new();
    assert_eq!(
        encode_json(&doc, &mut out).expect_err("bad root").kind(),
        ErrorKind::InvalidNode
    );

    let mut broken = DynDoc::new_null();
    broken.nodes[0] = DynNode::Str(kctl_dyndoc::StrSpan { start: 100, len: 3 });
    assert_eq!(
        encode_json(&broken, &mut out).expect_err("bad span").kind(),
        ErrorKind::InvalidSpan
    );
}

#[test]
fn whitespace_and_raw_utf8_parse() {
    let doc = parse_ok(" \t\r\n [ 1 , 2 ] \n ");
    let items = doc.array(doc.root()).expect("array");
    assert_eq!(doc.as_i64(items[0]), Some(1));
    assert_eq!(doc.as_i64(items[1]), Some(2));
    let unicode = parse_ok("{\"ключ\":\"значение\"}");
    assert_eq!(
        unicode
            .get_field(unicode.root(), "ключ")
            .and_then(|id| unicode.as_str(id)),
        Some("значение")
    );
}

#[test]
fn kubectl_json_is_indented_escaped_and_numbered_like_go() {
    let doc = parse_json(
        br#"{"a":[],"b":{},"c":[1,{"d":"<x>&\u2028\u2029\u20ac\u0001\"\\\n\u007f"}],"f":[1.0,2.5,1e30,1e20,1e-6,-2.5e-7,-0.0]}"#,
        ParseLimits::default(),
    )
    .expect("parse");
    let mut out = ScratchBuf::new();
    encode_json_kubectl(&doc, &mut out).expect("encode");
    assert_eq!(
        out.as_str(),
        concat!(
            r#"{
    "a": [],
    "b": {},
    "c": [
        1,
        {
            "d": "\u003cx\u003e\u0026\u2028\u2029€\u0001\"\\\n"#,
            "\u{7f}\"\n        }\n    ],\n    \"f\": [\n        1,\n        2.5,\n        1e+30,\n        100000000000000000000,\n        0.000001,\n        -2.5e-7,\n        -0\n    ]\n}"
        )
    );
}
