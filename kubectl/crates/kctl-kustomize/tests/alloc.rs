//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

#![allow(clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::ScratchBuf;
use kctl_kustomize::encode_hash_into;
use kctl_yaml::{YamlLimits, encode_yaml, parse_yaml};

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

const DOC_YAML: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  labels:\n    app: web\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.27.0\n          ports:\n            - containerPort: 8080\n              name: http\n";

#[test]
fn warmed_encode_hash_into_is_zero_alloc() {
    let mut out = String::with_capacity(16);
    for _ in 0..2 {
        encode_hash_into("0a3e1234567890", &mut out);
    }
    assert_eq!(out, "gmkth2k456");
    assert_zero_allocs(|| {
        encode_hash_into("0a3e1234567890", &mut out);
    });
    assert_eq!(out, "gmkth2k456");
}

#[test]
fn warmed_scratchbuf_yaml_emit_is_zero_alloc() {
    let doc = parse_yaml(DOC_YAML, YamlLimits::default()).expect("parse warm doc");
    let mut out = ScratchBuf::with_capacity(4096);
    for _ in 0..2 {
        out.reset();
        encode_yaml(&doc, &mut out).expect("warm encode");
    }
    assert!(out.as_str().contains("kind: Deployment"));
    assert_zero_allocs(|| {
        out.reset();
        encode_yaml(&doc, &mut out).expect("steady encode");
    });
    assert!(out.as_str().contains("name: web"));
}
