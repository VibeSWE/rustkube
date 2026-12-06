//! Zero-allocation steady state of the request-routing lookup
//! ([`rk_crd::TypeRegistry::lookup`]) over a published snapshot.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rk_api_apiextensions::CustomResourceDefinition;
use rk_crd::CrdRegistry;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// `CountingAlloc`, counted per thread (libtest's other threads never
/// pollute the measurement).
struct CountingAlloc;

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording
// per-thread allocation counts via re-entrancy-safe TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn allocs_of(f: impl FnOnce()) -> usize {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
    f();
    COUNTING.with(|on| on.set(false));
    ALLOCS.with(Cell::get)
}

fn assert_zero_allocs(f: impl FnOnce()) {
    assert_eq!(allocs_of(f), 0);
}

fn established_crd() -> CustomResourceDefinition {
    let raw = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com", "uid": "u1", "generation": 1},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object"}}
            }]
        },
        "status": {
            "acceptedNames": {"plural": "widgets", "singular": "widget", "kind": "Widget",
                "listKind": "WidgetList"},
            "conditions": [
                {"type": "NamesAccepted", "status": "True", "reason": "NoConflicts"},
                {"type": "Established", "status": "True", "reason": "InitialNamesAccepted"}
            ]
        }
    });
    let bytes = serde_json::to_vec(&raw).unwrap();
    let mut warnings = Vec::new();
    rk_wire::decode_json(&bytes, &rk_wire::DecodeOptions::default(), &mut warnings).unwrap()
}

#[test]
fn registry_lookup_is_allocation_free() {
    let reg = CrdRegistry::default();
    let compiled = rk_crd::compile_crd(&established_crd()).unwrap();
    reg.apply(vec![compiled], &[]);
    let snap = reg.load();
    // The counter works.
    assert!(allocs_of(|| drop(std::hint::black_box(vec![1u8; 64]))) >= 1);
    assert!(snap.lookup("example.com", "v1", "widgets").is_some());
    assert_zero_allocs(|| {
        for _ in 0..1000 {
            let hit = snap.lookup("example.com", "v1", "widgets");
            assert!(hit.is_some_and(|(c, v)| c.established && v.served));
            assert!(snap.lookup("example.com", "v2", "widgets").is_none());
            assert!(snap.lookup("other.io", "v1", "widgets").is_none());
            let again = reg.load();
            assert!(again.lookup("example.com", "v1", "widgets").is_some());
        }
    });
}
