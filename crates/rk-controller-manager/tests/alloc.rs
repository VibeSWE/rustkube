//! Deterministic allocation-count evidence for the controller-manager hot
//! helpers (`CountingAlloc`, the rk-wal pattern). One test per binary keeps
//! the counter free of cross-test noise: the harness runs these sequentially
//! in a single process.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_api_core::PodTemplateSpec;
use rk_wire::{DecodeOptions, FieldValidation};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
// SAFETY: forwards every call unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the counter is a relaxed atomic side effect.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from this allocator (`System`).
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `p` came from this allocator with `l`, `new` is the new size.
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn decode(template: &serde_json::Value) -> PodTemplateSpec {
    let raw = serde_json::to_vec(template).expect("template JSON");
    let opts = DecodeOptions {
        validation: FieldValidation::Strict,
        ..DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    let t = rk_wire::decode_json::<PodTemplateSpec>(&raw, &opts, &mut warnings)
        .unwrap_or_else(|e| panic!("decode {template}: {e:?}"));
    assert!(warnings.is_empty(), "{warnings:?}");
    t
}

/// The checked-in hash corpus (nil vs empty lists, quantities, int-or-string,
/// realistic nginx / coredns / multi-container pods) plus one managedFields
/// template so the `FieldsV1` raw-byte path is counted too.
fn templates() -> Vec<PodTemplateSpec> {
    let corpus: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../src/template_hash/testdata/corpus.json"))
            .expect("corpus JSON");
    let mut out: Vec<PodTemplateSpec> = corpus.iter().map(|c| decode(&c["template"])).collect();
    let managed = serde_json::json!({
        "metadata": {
            "labels": {"app": "web", "tier": "frontend"},
            "annotations": {"kubectl.kubernetes.io/restartedAt": "2024-01-01T00:00:00Z"},
            "managedFields": [{
                "manager": "kubectl-client-side-apply",
                "operation": "Update",
                "apiVersion": "v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {
                    "f:metadata": {"f:labels": {".:{}": {}, "f:app": {}, "f:tier": {}}},
                    "f:spec": {"f:containers": {"k:{\"name\":\"c\"}": {".:{}": {}, "f:image": {}, "f:ports": {".:{}": {}, "k:{\"containerPort\":8080,\"protocol\":\"TCP\"}": {".:{}": {}, "f:containerPort": {}, "f:protocol": {}}}}}}
                }
            }]
        },
        "spec": {
            "containers": [{
                "name": "c",
                "image": "nginx:1.27",
                "ports": [{"containerPort": 8080, "protocol": "TCP", "name": "http"}],
                "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}, "requests": {"cpu": "100m", "memory": "64Mi"}}
            }]
        }
    });
    out.push(decode(&managed));
    out
}

#[test]
fn compute_hash_allocation_budget() {
    // Decode and settle every allocation before the snapshot.
    let ts = templates();
    let before = ALLOCS.load(Ordering::SeqCst);
    let mut sink = 0usize;
    for t in &ts {
        for cc in [None, Some(0), Some(7)] {
            sink = sink.wrapping_add(rk_controller_manager::util::compute_hash(t, cc).len());
        }
    }
    let n = ALLOCS.load(Ordering::SeqCst) - before;
    std::hint::black_box(sink);
    eprintln!("compute_hash allocs={n}");
    // TEMP baseline probe; tightened once measured.
    assert!(n < 1_000_000, "allocs={n}");
}
