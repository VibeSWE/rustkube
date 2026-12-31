//! Comprehensive formatter tests for `kctl-table`.

use kctl_dyndoc::{ParseLimits, ScratchBuf, parse_json};
use kctl_table::{
    TableErrorKind, TableFormatOptions, TableScratch, format_duration_human,
    format_duration_human_signed, format_name_list, format_quantity, format_table, parse_quantity,
};
use kctl_wire::{
    ObjectMeta, PartialObjectMetadata, Table, TableCell, TableColumnDefinition, TableObject,
    TableRow, decode_table_json,
};

fn column(name: &str, format: &str, priority: i32) -> TableColumnDefinition {
    TableColumnDefinition {
        name: name.to_owned(),
        type_: "string".to_owned(),
        format: format.to_owned(),
        description: String::new(),
        priority,
    }
}

fn object(kind: &str, name: &str, namespace: &str, labels: &[(&str, &str)]) -> TableObject {
    let mut metadata = ObjectMeta {
        name: name.to_owned(),
        namespace: namespace.to_owned(),
        ..ObjectMeta::default()
    };
    metadata.labels = labels
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    TableObject {
        raw: String::new(),
        metadata: PartialObjectMetadata {
            api_version: "v1".to_owned(),
            kind: kind.to_owned(),
            metadata,
        },
    }
}

fn pod_table() -> Table {
    Table {
        api_version: "meta.k8s.io/v1".to_owned(),
        kind: "Table".to_owned(),
        resource_version: String::new(),
        continue_token: None,
        column_definitions: vec![
            column("Name", "name", 0),
            column("Ready", "", 0),
            column("Status", "", 0),
            column("Restarts", "", 0),
            column("Age", "", 0),
            column("Node", "", 1),
        ],
        rows: vec![
            TableRow {
                cells: vec![
                    TableCell::Str("web-0".to_owned()),
                    TableCell::Str("1/1".to_owned()),
                    TableCell::Str("Running".to_owned()),
                    TableCell::Str("0".to_owned()),
                    TableCell::Str("5m".to_owned()),
                    TableCell::Str("node-1".to_owned()),
                ],
                object: Some(object(
                    "Pod",
                    "web-0",
                    "default",
                    &[("z", "last"), ("app", "web")],
                )),
            },
            TableRow {
                cells: vec![
                    TableCell::Str("web-1".to_owned()),
                    TableCell::Str("0/1".to_owned()),
                    TableCell::Str("Pending".to_owned()),
                    TableCell::Str("2".to_owned()),
                    TableCell::Str("2d".to_owned()),
                    TableCell::Str("node-2".to_owned()),
                ],
                object: Some(object("Pod", "web-1", "prod", &[])),
            },
        ],
    }
}

fn format(table: &Table, opts: TableFormatOptions<'_>) -> String {
    let mut scratch = TableScratch::new();
    let mut out = ScratchBuf::new();
    if format_table(table, opts, &mut scratch, &mut out).is_err() {
        return String::new();
    }
    out.as_str().to_owned()
}

#[test]
fn standard_and_wide_respect_column_priority_and_padding() {
    let table = pod_table();
    let standard = format(&table, TableFormatOptions::default());
    assert_eq!(
        standard,
        "NAME    READY   STATUS    RESTARTS   AGE\n\
         web-0   1/1     Running   0          5m\n\
         web-1   0/1     Pending   2          2d\n"
    );
    for line in standard.lines() {
        assert_eq!(line, line.trim_end(), "line has trailing whitespace");
    }

    let wide = format(
        &table,
        TableFormatOptions {
            wide: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        wide,
        "NAME    READY   STATUS    RESTARTS   AGE   NODE\n\
         web-0   1/1     Running   0          5m    node-1\n\
         web-1   0/1     Pending   2          2d    node-2\n"
    );

    let no_headers = format(
        &table,
        TableFormatOptions {
            no_headers: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        no_headers,
        "web-0   1/1   Running   0   5m\n\
         web-1   0/1   Pending   2   2d\n"
    );
    assert!(!no_headers.contains("NAME"));
}

#[test]
fn show_labels_sorts_pairs_and_prints_none() {
    let mut table = pod_table();
    table.column_definitions.truncate(1);
    for row in &mut table.rows {
        row.cells.truncate(1);
    }
    let rendered = format(
        &table,
        TableFormatOptions {
            show_labels: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        rendered,
        "NAME    LABELS\n\
         web-0   app=web,z=last\n\
         web-1   <none>\n"
    );
}

#[test]
fn all_namespaces_prepends_namespace_column() {
    let rendered = format(
        &pod_table(),
        TableFormatOptions {
            all_namespaces: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        rendered,
        "NAMESPACE   NAME    READY   STATUS    RESTARTS   AGE\n\
         default     web-0   1/1     Running   0          5m\n\
         prod        web-1   0/1     Pending   2          2d\n"
    );
}

#[test]
fn show_kind_prefixes_name_column_with_explicit_or_derived_resource() {
    let mut table = pod_table();
    table.column_definitions.truncate(1);
    for row in &mut table.rows {
        row.cells.truncate(1);
    }

    let explicit = format(
        &table,
        TableFormatOptions {
            show_kind: true,
            kind_prefix: Some("pod"),
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(explicit, "NAME\npod/web-0\npod/web-1\n");

    let derived = format(
        &table,
        TableFormatOptions {
            show_kind: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(derived, "NAME\npod/web-0\npod/web-1\n");

    let namespaced = format(
        &table,
        TableFormatOptions {
            all_namespaces: true,
            show_kind: true,
            kind_prefix: Some("pod"),
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        namespaced,
        "NAMESPACE   NAME\n\
         default     pod/web-0\n\
         prod        pod/web-1\n"
    );
}

#[test]
fn cell_variants_render_without_allocating_or_panicking() {
    let table = Table {
        column_definitions: vec![
            column("Bool", "", 0),
            column("Int", "", 0),
            column("Float", "", 0),
            column("Null", "", 0),
            column("Json", "", 0),
        ],
        rows: vec![TableRow {
            cells: vec![
                TableCell::Bool(true),
                TableCell::Int(-42),
                TableCell::Float(1.5),
                TableCell::Null,
                TableCell::Json("{\"a\":1}".to_owned()),
            ],
            object: None,
        }],
        ..Table::default()
    };
    let rendered = format(&table, TableFormatOptions::default());
    assert_eq!(
        rendered,
        "BOOL   INT   FLOAT   NULL   JSON\n\
         true   -42   1.5            {\"a\":1}\n"
    );
}

#[test]
fn decoded_wire_table_formats_like_kubectl() {
    let json = br#"{
      "apiVersion":"meta.k8s.io/v1",
      "kind":"Table",
      "columnDefinitions":[
        {"name":"Name","type":"string","format":"name","priority":0},
        {"name":"Ready","type":"string","priority":0},
        {"name":"Node","type":"string","priority":1}
      ],
      "rows":[{
        "cells":["web-0","1/1","node-1"],
        "object":{"apiVersion":"v1","kind":"Pod","metadata":{
          "name":"web-0","namespace":"default","labels":{"app":"web"}
        }}
      }]
    }"#;
    let table = decode_table_json(json).expect("decode table");
    let rendered = format(
        &table,
        TableFormatOptions {
            all_namespaces: true,
            show_labels: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(
        rendered,
        "NAMESPACE   NAME    READY   LABELS\n\
         default     web-0   1/1     app=web\n"
    );
    let wide = format(
        &table,
        TableFormatOptions {
            wide: true,
            ..TableFormatOptions::default()
        },
    );
    assert_eq!(wide, "NAME    READY   NODE\nweb-0   1/1     node-1\n");
}

#[test]
fn format_name_list_emits_resource_slash_name_lines() {
    let doc_a = parse_json(
        br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-0"}}"#,
        ParseLimits::default(),
    )
    .expect("parse doc a");
    let doc_b = parse_json(br#"{"metadata":{"name":"web-1"}}"#, ParseLimits::default())
        .expect("parse doc b");
    let docs = [doc_a, doc_b];
    let mut out = ScratchBuf::new();
    format_name_list(&docs, "pod", &mut out);
    assert_eq!(out.as_str(), "pod/web-0\npod/web-1\n");

    out.reset();
    format_name_list(&docs, "", &mut out);
    assert_eq!(out.as_str(), "web-0\nweb-1\n");
}

#[test]
fn human_duration_matches_upstream_thresholds() {
    // Exact k8s.io/apimachinery/pkg/util/duration.HumanDuration cutoffs.
    let cases: &[(u64, &str)] = &[
        (0, "0s"),
        (1, "1s"),
        (45, "45s"),
        (59, "59s"),
        (60, "60s"),
        (119, "119s"),
        (120, "2m"),
        (121, "2m1s"),
        (192, "3m12s"),
        (599, "9m59s"),
        (600, "10m"),
        (605, "10m"),
        (3599, "59m"),
        (3600, "60m"),
        (7200, "120m"),
        (10_799, "179m"),
        (10_800, "3h"),
        (11_100, "3h5m"),
        (28_799, "7h59m"),
        (28_800, "8h"),
        (30_600, "8h"),
        (86_399, "23h"),
        (86_400, "24h"),
        (172_799, "47h"),
        (172_800, "2d"),
        (356_400, "4d3h"),
        (691_200, "8d"),
        (709_200, "8d"),
        (1_036_800, "12d"),
        (62_985_600, "729d"),
        (63_072_000, "2y"),
        (65_664_000, "2y30d"),
        (94_608_000, "3y"),
        (252_288_000, "8y"),
        (253_152_000, "8y"),
    ];
    let mut out = ScratchBuf::new();
    for &(seconds, expected) in cases {
        out.reset();
        format_duration_human(seconds, &mut out);
        assert_eq!(out.as_str(), expected, "seconds={seconds}");
    }
    for &(signed, expected) in &[
        (-100, "<invalid>"),
        (-2, "<invalid>"),
        (-1, "0s"),
        (0, "0s"),
    ] {
        out.reset();
        format_duration_human_signed(signed, &mut out);
        assert_eq!(out.as_str(), expected, "signed={signed}");
    }
}

#[test]
fn quantity_parse_and_format_round_trip() {
    let cases: &[(&str, &str)] = &[
        ("0", "0"),
        ("0.0", "0"),
        ("+0", "0"),
        ("0Ki", "0"),
        ("1", "1"),
        ("+5", "5"),
        ("1.0", "1"),
        ("1.50", "1500m"),
        ("1.5", "1500m"),
        ("0.5", "500m"),
        ("100m", "100m"),
        ("1000m", "1"),
        ("1500m", "1500m"),
        ("250m", "250m"),
        ("0.1", "100m"),
        ("0.0001", "100u"),
        ("0.000001", "1u"),
        ("0.000000001", "1n"),
        ("1000", "1k"),
        ("1k", "1k"),
        ("1500", "1500"),
        ("10000", "10k"),
        ("1000000", "1M"),
        ("1M", "1M"),
        ("1000000000", "1G"),
        ("1000000000000", "1T"),
        ("1000000000000000", "1P"),
        ("1000000000000000000", "1E"),
        ("1Ki", "1Ki"),
        ("1024", "1024"),
        ("1024Ki", "1Mi"),
        ("1Mi", "1Mi"),
        ("1.5Gi", "1536Mi"),
        ("0.5Ki", "512"),
        ("1.5Ki", "1536"),
        ("1536Ki", "1536Ki"),
    ];
    let mut out = ScratchBuf::new();
    for &(input, expected) in cases {
        out.reset();
        let quantity = parse_quantity(input).expect("valid quantity");
        format_quantity(quantity, &mut out);
        assert_eq!(out.as_str(), expected, "input={input}");
    }
}

#[test]
fn quantity_comparison_is_numeric_across_formats() {
    let q = |input: &str| parse_quantity(input).expect("valid quantity");
    assert_eq!(q("1k"), q("1000"));
    assert_eq!(q("1000m"), q("1"));
    assert_eq!(q("1Ki"), q("1024"));
    assert_eq!(q("1.5Gi"), q("1536Mi"));
    assert_eq!(q("0"), q("0Ki"));
    assert!(q("1m") < q("1"));
    assert!(q("1") < q("1k"));
    assert!(q("1k") < q("1Ki"));
    assert!(q("1E") < q("1Ei"));
    assert!(q("2") > q("1999m"));
    assert!(q("1n") < q("1u"));
    assert!(q("0").is_zero());
}

#[test]
fn quantity_rejects_invalid_and_overflowing_input() {
    let invalid = [
        "", "-1", "-0.5", "abc", "1abc", "1e3", "1KiB", "1.2.3", ".", "+",
    ];
    for input in invalid {
        let err = parse_quantity(input).expect_err("must reject invalid quantity");
        assert_eq!(err.kind(), TableErrorKind::InvalidQuantity, "input={input}");
    }
    let err = parse_quantity("0.0000000001").expect_err("too much precision");
    assert_eq!(err.kind(), TableErrorKind::InvalidQuantity);
    let err = parse_quantity("0.1Ki").expect_err("fractional bytes");
    assert_eq!(err.kind(), TableErrorKind::InvalidQuantity);

    let overflow = ["8Ei", "10E", "9223372036854775808"];
    for input in overflow {
        let err = parse_quantity(input).expect_err("must overflow");
        assert_eq!(
            err.kind(),
            TableErrorKind::QuantityOverflow,
            "input={input}"
        );
    }
}

#[test]
fn compact_type_size_guards_hold() {
    assert!(core::mem::size_of::<kctl_table::TableError>() <= 24);
    assert!(core::mem::size_of::<kctl_table::Quantity>() <= 16);
    assert!(core::mem::size_of::<TableFormatOptions<'static>>() <= 32);
}

#[test]
fn label_columns_render_headers_case_sensitive_values_and_match_doc_fast_path() {
    let raw = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "name", "priority": 0},
            {"name": "Status", "type": "string", "format": "", "priority": 0}
        ],
        "rows": [
            {
                "cells": ["pod-a", "Running"],
                "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-a", "namespace": "default", "labels": {"app": "web", "app.kubernetes.io/name": "nginx", "Tier": "front"}}}
            },
            {
                "cells": ["pod-b", "Pending"],
                "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-b", "namespace": "default", "labels": {"app": "api"}}}
            }
        ]
    }"#;
    let doc = parse_json(raw, ParseLimits::default()).expect("parse table doc");
    let table = Table::from_doc(&doc).expect("decode table");
    let label_columns = vec![
        "app".to_owned(),
        "app.kubernetes.io/name".to_owned(),
        "Tier".to_owned(),
        "tier".to_owned(),
    ];
    let opts = TableFormatOptions {
        show_labels: true,
        label_columns: Some(&label_columns),
        ..TableFormatOptions::default()
    };

    let owned = format(&table, opts);
    let mut scratch = TableScratch::new();
    let mut fast_buf = ScratchBuf::new();
    kctl_table::format_table_doc(&doc, opts, &mut scratch, &mut fast_buf)
        .expect("format_table_doc");
    assert_eq!(owned, fast_buf.as_str());

    let lines: Vec<&str> = owned.lines().collect();
    assert_eq!(lines.len(), 3, "{owned}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        vec!["NAME", "STATUS", "APP", "NAME", "TIER", "TIER", "LABELS"]
    );
    // Row 1: app=web, app.kubernetes.io/name=nginx, Tier=front, tier="" (case-sensitive miss), LABELS last.
    assert!(
        lines[1].contains("web") && lines[1].contains("nginx") && lines[1].contains("front"),
        "{owned}"
    );
    assert!(
        lines[1].ends_with("Tier=front,app.kubernetes.io/name=nginx,app=web"),
        "{owned}"
    );
    // Row 2: app=api, Tier="", tier="", LABELS=app=api.
    assert!(lines[2].contains("api"), "{owned}");
    assert!(lines[2].ends_with("app=api"), "{owned}");
}

#[test]
fn show_kind_matches_upstream_decorate_table_for_non_first_and_multiple_name_columns() {
    let assert_both = |raw: &[u8], opts: TableFormatOptions<'_>, expected: &str| {
        let doc = parse_json(raw, ParseLimits::default()).expect("parse table doc");
        let table = Table::from_doc(&doc).expect("decode table");
        let owned = format(&table, opts);
        let mut scratch = TableScratch::new();
        let mut fast_buf = ScratchBuf::new();
        kctl_table::format_table_doc(&doc, opts, &mut scratch, &mut fast_buf)
            .expect("format_table_doc");
        assert_eq!(owned, fast_buf.as_str(), "doc fast path diverged");
        assert_eq!(owned, expected);
    };

    let show = TableFormatOptions {
        show_kind: true,
        kind_prefix: Some("pod"),
        ..TableFormatOptions::default()
    };
    let show_wide = TableFormatOptions { wide: true, ..show };
    let show_all_ns = TableFormatOptions {
        all_namespaces: true,
        ..show
    };

    // 1. Non-first visible format:"name" after Name (format:""), format:"NAME", integer/empty type.
    let non_first = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "", "priority": 0},
            {"name": "Upper", "type": "string", "format": "NAME", "priority": 0},
            {"name": "IntName", "type": "integer", "format": "name", "priority": 0},
            {"name": "EmptyType", "type": "", "format": "name", "priority": 0},
            {"name": "Actual", "type": "string", "format": "name", "priority": 0}
        ],
        "rows": [{
            "cells": ["c0", "u", 42, "e", "pod-a"],
            "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-a", "namespace": "default"}}
        }]
    }"#;
    assert_both(
        non_first,
        show,
        "NAME   UPPER   INTNAME   EMPTYTYPE   ACTUAL\n\
         c0     u       42        e           pod/pod-a\n",
    );
    assert_both(
        non_first,
        show_all_ns,
        "NAMESPACE   NAME   UPPER   INTNAME   EMPTYTYPE   ACTUAL\n\
         default     c0     u       42        e           pod/pod-a\n",
    );

    // 2. Multiple visible format:"name" columns (non-first): only the first is prefixed.
    let multi = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Status", "type": "string", "format": "", "priority": 0},
            {"name": "First", "type": "string", "format": "name", "priority": 0},
            {"name": "Second", "type": "string", "format": "name", "priority": 0}
        ],
        "rows": [{
            "cells": ["Ready", "one", "two"],
            "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "one", "namespace": "default"}}
        }]
    }"#;
    assert_both(
        multi,
        show,
        "STATUS   FIRST     SECOND\n\
         Ready    pod/one   two\n",
    );

    // 3. Hidden priority:1 format:"name" before visible priority:0 format:"name":
    //    upstream decorateTable selects the first matching column across all columnDefinitions,
    //    so default output prefixes neither and -o wide prefixes only the first.
    let hidden_first = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Status", "type": "string", "format": "", "priority": 0},
            {"name": "HiddenName", "type": "string", "format": "name", "priority": 1},
            {"name": "VisibleName", "type": "string", "format": "name", "priority": 0}
        ],
        "rows": [{
            "cells": ["Running", "hid", "vis"],
            "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "vis", "namespace": "default"}}
        }]
    }"#;
    assert_both(
        hidden_first,
        show,
        "STATUS    VISIBLENAME\n\
         Running   vis\n",
    );
    assert_both(
        hidden_first,
        show_wide,
        "STATUS    HIDDENNAME   VISIBLENAME\n\
         Running   pod/hid      vis\n",
    );

    // 4. No format:"name" + type:"string" column at all: never falls back to Name or column 0.
    let no_match = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "", "priority": 0},
            {"name": "OmittedType", "format": "name", "priority": 0}
        ],
        "rows": [{
            "cells": ["pod-a", "pod-b"],
            "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-a", "namespace": "default"}}
        }]
    }"#;
    assert_both(
        no_match,
        show,
        "NAME    OMITTEDTYPE\n\
         pod-a   pod-b\n",
    );
}

#[test]
fn show_labels_pair_order_and_missing_row_object_match_upstream() {
    let raw = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "name", "priority": 0},
            {"name": "Status", "type": "string", "format": "", "priority": 0}
        ],
        "rows": [
            {
                "cells": ["pod-a", "Running"],
                "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-a", "namespace": "default", "labels": {"app": "web", "app-v2": "1", "app.kubernetes.io/name": "nginx", "app_ext": "2", "empty": ""}}}
            },
            {
                "cells": ["pod-b", "Pending"],
                "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-b", "namespace": "default"}}
            },
            {
                "cells": ["pod-c", "Failed"],
                "object": null
            }
        ]
    }"#;
    let doc = parse_json(raw, ParseLimits::default()).expect("parse table doc");
    let table = Table::from_doc(&doc).expect("decode table");
    let label_columns = vec![
        "app.kubernetes.io/name".to_owned(),
        "a/b/c".to_owned(),
        "missing".to_owned(),
    ];
    let opts = TableFormatOptions {
        show_labels: true,
        label_columns: Some(&label_columns),
        ..TableFormatOptions::default()
    };

    let owned = format(&table, opts);
    let mut scratch = TableScratch::new();
    let mut fast_buf = ScratchBuf::new();
    kctl_table::format_table_doc(&doc, opts, &mut scratch, &mut fast_buf)
        .expect("format_table_doc");
    assert_eq!(owned, fast_buf.as_str(), "doc fast path diverged");
    assert_eq!(
        owned,
        "NAME    STATUS    NAME    C   MISSING   LABELS\n\
         pod-a   Running   nginx                 app-v2=1,app.kubernetes.io/name=nginx,app=web,app_ext=2,empty=\n\
         pod-b   Pending                         <none>\n\
         pod-c   Failed\n"
    );
}
