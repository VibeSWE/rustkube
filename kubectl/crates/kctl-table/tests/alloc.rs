//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::{ParseLimits, ScratchBuf, parse_json};
use kctl_table::{
    TableFormatOptions, TableScratch, format_duration_human, format_quantity, format_table,
    format_table_doc, parse_quantity,
};
use kctl_wire::{
    ObjectMeta, PartialObjectMetadata, Table, TableCell, TableColumnDefinition, TableObject,
    TableRow,
};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while incrementing an atomic counter.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Forwards `layout` unchanged to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwards the pointer/layout obtained from `System::alloc` to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn assert_zero_allocs(f: impl FnOnce()) {
    let before = ALLOCS.load(Ordering::SeqCst);
    f();
    let after = ALLOCS.load(Ordering::SeqCst);
    assert_eq!(
        after, before,
        "unexpected heap allocations on steady-state path"
    );
}

fn column(name: &str, format: &str, priority: i32) -> TableColumnDefinition {
    TableColumnDefinition {
        name: name.to_owned(),
        type_: "string".to_owned(),
        format: format.to_owned(),
        description: String::new(),
        priority,
    }
}

fn table_fixture() -> Table {
    let object = TableObject {
        raw: String::new(),
        metadata: PartialObjectMetadata {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            metadata: ObjectMeta {
                name: "web-0".to_owned(),
                namespace: "default".to_owned(),
                labels: vec![
                    ("app".to_owned(), "web".to_owned()),
                    ("tier".to_owned(), "frontend".to_owned()),
                ],
                ..ObjectMeta::default()
            },
        },
    };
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
                    TableCell::Int(0),
                    TableCell::Float(1.5),
                    TableCell::Str("node-1".to_owned()),
                ],
                object: Some(object),
            },
            TableRow {
                cells: vec![
                    TableCell::Str("web-1".to_owned()),
                    TableCell::Str("0/1".to_owned()),
                    TableCell::Str("Pending".to_owned()),
                    TableCell::Bool(false),
                    TableCell::Str("2d".to_owned()),
                    TableCell::Str("node-2".to_owned()),
                ],
                object: None,
            },
        ],
    }
}

#[test]
fn warmed_format_and_quantity_paths_are_zero_alloc() {
    let table = table_fixture();
    let label_columns = vec!["app".to_owned(), "tier".to_owned()];
    let wide = TableFormatOptions {
        wide: true,
        show_labels: true,
        show_kind: true,
        all_namespaces: true,
        kind_prefix: Some("pod"),
        label_columns: Some(&label_columns),
        no_headers: false,
    };
    let standard = TableFormatOptions {
        wide: false,
        no_headers: true,
        show_labels: false,
        show_kind: false,
        all_namespaces: false,
        kind_prefix: None,
        label_columns: None,
    };
    let fractional = parse_quantity("1500m").expect("parse fractional quantity");
    let binary = parse_quantity("1.5Gi").expect("parse binary quantity");

    let doc_json = br#"{
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "columnDefinitions": [
            {"name": "Name", "type": "string", "format": "name", "priority": 0},
            {"name": "Ready", "type": "string", "format": "", "priority": 0},
            {"name": "Status", "type": "string", "format": "", "priority": 0},
            {"name": "Restarts", "type": "integer", "format": "", "priority": 0},
            {"name": "Age", "type": "string", "format": "", "priority": 0},
            {"name": "Node", "type": "string", "format": "", "priority": 1}
        ],
        "rows": [
            {
                "cells": ["web-0", "1/1", "Running", 0, 1.5, "node-1"],
                "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-0", "namespace": "default", "labels": {"app": "web", "tier": "frontend"}}}
            },
            {
                "cells": ["web-1", "0/1", "Pending", false, "2d", "node-2"]
            }
        ]
    }"#;
    let table_doc = parse_json(doc_json, ParseLimits::default()).expect("parse table doc");

    let mut scratch = TableScratch::new();
    let mut out = ScratchBuf::with_capacity(1024);
    let mut expected = ScratchBuf::with_capacity(1024);

    // Warm up capacities for table planning, widths, label ordering, and output.
    format_table(&table, wide, &mut scratch, &mut expected).expect("warm wide table");
    format_table_doc(&table_doc, wide, &mut scratch, &mut out).expect("warm wide doc table");
    assert_eq!(
        out.as_str(),
        expected.as_str(),
        "format_table_doc must match format_table byte-for-byte"
    );
    out.reset();
    format_table(&table, standard, &mut scratch, &mut out).expect("warm standard table");
    out.reset();
    format_table_doc(&table_doc, standard, &mut scratch, &mut out)
        .expect("warm standard doc table");
    out.reset();
    format_duration_human(65_664_000, &mut out);
    out.reset();
    format_quantity(fractional, &mut out);
    out.reset();
    format_quantity(binary, &mut out);

    assert_zero_allocs(|| {
        out.reset();
        format_table(&table, wide, &mut scratch, &mut out).expect("steady wide table");
        out.reset();
        format_table_doc(&table_doc, wide, &mut scratch, &mut out).expect("steady wide doc table");
        out.reset();
        format_table(&table, standard, &mut scratch, &mut out).expect("steady standard table");
        out.reset();
        format_table_doc(&table_doc, standard, &mut scratch, &mut out)
            .expect("steady standard doc table");
        out.reset();
        format_duration_human(3_564_000, &mut out);
        out.reset();
        format_quantity(fractional, &mut out);
        out.reset();
        format_quantity(binary, &mut out);
    });
}
