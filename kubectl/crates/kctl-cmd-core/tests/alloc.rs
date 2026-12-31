//! Allocation regression tests for `kctl get` table and query output rendering (`CountingAlloc`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_cmd_core::{OutputFormat, OutputOptions, render_output_list};
use kctl_dyndoc::{DynDoc, ParseLimits, parse_json};
use kctl_wire::Table;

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

fn count_allocs(f: impl FnOnce()) -> usize {
    let before = ALLOCS.load(Ordering::SeqCst);
    f();
    ALLOCS.load(Ordering::SeqCst).saturating_sub(before)
}

fn pod_table(rows: usize) -> Table {
    let mut j = String::from(
        r#"{"apiVersion":"meta.k8s.io/v1","kind":"Table","columnDefinitions":[{"name":"Name","format":"name","priority":0},{"name":"Status","priority":0},{"name":"Node","priority":1}],"rows":["#,
    );
    for i in 0..rows {
        if i > 0 {
            j.push(',');
        }
        write!(
            j,
            r#"{{"cells":["pod-{i:05}","Running","node-{:02}"],"object":{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"pod-{i:05}","namespace":"default","labels":{{"app":"web"}}}}}}}}"#,
            i % 64
        )
        .expect("write row");
    }
    j.push_str("]}");
    let doc = parse_json(j.as_bytes(), ParseLimits::default()).expect("parse table");
    Table::from_doc(&doc).expect("decode table")
}

fn pod_doc(annotations: usize) -> DynDoc {
    let mut j = String::from(
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-0","annotations":{"#,
    );
    for i in 0..annotations {
        if i > 0 {
            j.push(',');
        }
        write!(j, r#""k{i:03}":"val-{i:03}""#).expect("write annotation");
    }
    j.push_str(r#"}},"status":{"phase":"Running"}}"#);
    parse_json(j.as_bytes(), ParseLimits::default()).expect("parse pod")
}

#[test]
fn render_table_and_single_doc_avoid_redundant_clones() {
    let table_opts = OutputOptions {
        format: OutputFormat::Wide,
        show_labels: true,
        ..OutputOptions::default()
    };
    let render_tbl = |t: &Table| {
        count_allocs(|| {
            let mut sink = io::sink();
            render_output_list(&[], Some(t), "pod", true, true, &table_opts, &mut sink)
                .expect("table");
        })
    };
    let (small_tbl, large_tbl) = (pod_table(16), pod_table(512));
    assert_eq!(render_tbl(&large_tbl), render_tbl(&small_tbl));

    let jp_opts = OutputOptions {
        format: OutputFormat::JsonPath("{.metadata.name}".to_owned()),
        ..OutputOptions::default()
    };
    let render_jp = |d: &DynDoc| {
        count_allocs(|| {
            let mut sink = io::sink();
            render_output_list(
                std::slice::from_ref(d),
                None,
                "pod",
                false,
                false,
                &jp_opts,
                &mut sink,
            )
            .expect("jsonpath");
        })
    };
    let (small_doc, large_doc) = (pod_doc(1), pod_doc(128));
    assert_eq!(render_jp(&large_doc), render_jp(&small_doc));
}
