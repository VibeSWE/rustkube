//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, parse_json};
use kctl_query::{JsonPath, QueryScratch};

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

const PODS_JSON: &str = r#"{
  "apiVersion": "v1",
  "kind": "List",
  "metadata": {"resourceVersion": "1"},
  "items": [
    {
      "apiVersion": "v1",
      "kind": "Pod",
      "metadata": {
        "name": "pod-b",
        "namespace": "default",
        "labels": {"app": "api", "tier": "backend"},
        "annotations": {"app.kubernetes.io/name": "api-backend"}
      },
      "spec": {
        "nodeName": "node-b",
        "containers": [{"name": "api", "image": "registry.golden.invalid/api:1.2.0"}]
      },
      "status": {"phase": "Pending", "podIP": "203.0.113.12"}
    },
    {
      "apiVersion": "v1",
      "kind": "Pod",
      "metadata": {
        "name": "pod-a",
        "namespace": "default",
        "labels": {"app": "web", "tier": "frontend"},
        "annotations": {"app.kubernetes.io/name": "web-frontend"}
      },
      "spec": {
        "nodeName": "node-a",
        "containers": [
          {"name": "web", "image": "registry.golden.invalid/web:1.0.0"},
          {"name": "sidecar", "image": "registry.golden.invalid/sidecar:2.0.0"}
        ]
      },
      "status": {"phase": "Running", "podIP": "203.0.113.11"}
    }
  ]
}"#;

fn pods_doc() -> DynDoc {
    parse_json(PODS_JSON.as_bytes(), ParseLimits::default()).expect("parse pods JSON")
}

fn check_zero_alloc_expr(doc: &DynDoc, expr: &str, expected: &str) {
    let path = JsonPath::compile(expr).expect("compile jsonpath");
    let mut scratch = QueryScratch::new();
    let mut out = ScratchBuf::with_capacity(4096);

    for _ in 0..2 {
        out.reset();
        path.eval(doc, &mut scratch, &mut out)
            .expect("warm evaluation");
        assert_eq!(out.as_str(), expected);
    }

    assert_zero_allocs(|| {
        out.reset();
        scratch.reset();
        path.eval(doc, &mut scratch, &mut out)
            .expect("steady evaluation");
    });
    assert_eq!(out.as_str(), expected);
}

#[test]
fn warmed_eval_over_pod_list_is_zero_alloc() {
    let doc = pods_doc();
    check_zero_alloc_expr(
        &doc,
        r#"{range .items[*]}{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}"#,
        "pod-b\tPending\npod-a\tRunning\n",
    );
    check_zero_alloc_expr(
        &doc,
        r#"{.items[?(@.spec.nodeName=="node-a")].metadata.name}"#,
        "pod-a",
    );
    check_zero_alloc_expr(
        &doc,
        "{..image}",
        "registry.golden.invalid/api:1.2.0 registry.golden.invalid/web:1.0.0 registry.golden.invalid/sidecar:2.0.0",
    );
    check_zero_alloc_expr(
        &doc,
        r#"{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}"#,
        "registry.golden.invalid/api:1.2.0\nregistry.golden.invalid/web:1.0.0\nregistry.golden.invalid/sidecar:2.0.0\n",
    );
}
