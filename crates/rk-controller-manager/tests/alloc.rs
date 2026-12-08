//! Deterministic allocation-count evidence for the controller-manager hot
//! helpers (`CountingAlloc`, the rk-wal pattern). One test keeps the counter
//! free of cross-test noise under both `cargo test` (threads) and nextest
//! (process per test).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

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

fn allocs() -> usize {
    ALLOCS.load(Ordering::SeqCst)
}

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

/// Allocations charged to one `compute_hash` call.
fn hash_allocs(template: &PodTemplateSpec, collision_count: Option<i32>) -> usize {
    let before = allocs();
    let hash = rk_controller_manager::util::compute_hash(template, collision_count);
    let n = allocs() - before;
    std::hint::black_box(hash);
    n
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

/// A pod template whose `managedFields[0].fieldsV1` carries a string of
/// `raw_len` bytes: the raw `[]uint8` dump grows while everything else stays
/// constant.
fn fields_v1_template(raw_len: usize) -> PodTemplateSpec {
    decode(&serde_json::json!({
        "metadata": {
            "managedFields": [{
                "manager": "kubectl",
                "operation": "Update",
                "apiVersion": "v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {"f:x": "y".repeat(raw_len)}
            }]
        },
        "spec": {"containers": [{"name": "c", "image": "nginx"}]}
    }))
}

#[test]
fn hash_allocation_budgets() {
    let ts = templates();
    // Warm every code path (string growth, caches) before counting.
    for t in &ts {
        for cc in [None, Some(0), Some(7)] {
            std::hint::black_box(rk_controller_manager::util::compute_hash(t, cc));
        }
    }
    let mut total = 0;
    for t in &ts {
        for cc in [None, Some(0), Some(7)] {
            total += hash_allocs(t, cc);
        }
    }
    eprintln!("compute_hash corpus allocs={total}");
    // Baseline probe; tighten once measured.
    assert!(total < 1_000_000, "allocs={total}");

    // One `to_string()` per `[]uint8` element used to allocate once per raw
    // FieldsV1 byte, so a 4 KiB raw added ~4 K allocations. Everything else
    // (JSON value tree, output growth) stays within a small constant.
    let short = fields_v1_template(1);
    let long = fields_v1_template(4096);
    std::hint::black_box(hash_allocs(&short, None)); // warm the dump buffer
    std::hint::black_box(hash_allocs(&long, None));
    let short_n = hash_allocs(&short, None);
    let long_n = hash_allocs(&long, None);
    assert!(
        long_n < short_n + 64,
        "per-byte FieldsV1 formatting allocates: short={short_n} long={long_n}"
    );
}
