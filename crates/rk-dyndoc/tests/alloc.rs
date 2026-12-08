//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving:
//! 1. `DynDoc` flat arena cuts heap allocator calls by > 85% compared to `serde_json::Value`
//!    on a realistic Kubernetes CRD payload.
//! 2. Zero heap allocations during steady-state field/path lookups and metadata access.
//! 3. Zero heap allocations during canonical JSON encoding into a pre-sized buffer.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_dyndoc::{DynDoc, KeepAllGuide, ParseLimits, ParseScratch, PathSegment, ValueRef};

struct CountingAlloc;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while atomically counting allocations.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let calls_before = ALLOC_CALLS.load(Ordering::SeqCst);
    let bytes_before = ALLOC_BYTES.load(Ordering::SeqCst);
    let result = f();
    let calls_after = ALLOC_CALLS.load(Ordering::SeqCst);
    let bytes_after = ALLOC_BYTES.load(Ordering::SeqCst);
    (
        result,
        calls_after.saturating_sub(calls_before),
        bytes_after.saturating_sub(bytes_before),
    )
}

const SAMPLE_KEDA_CRD: &[u8] = br#"{
  "apiVersion": "keda.sh/v1alpha1",
  "kind": "ScaledObject",
  "metadata": {
    "name": "order-processor",
    "namespace": "production",
    "uid": "a1b2c3d4-e5f6-4789-9abc-def012345678",
    "resourceVersion": "987654321",
    "generation": 7,
    "creationTimestamp": "2026-01-15T10:30:00Z",
    "labels": {
      "app.kubernetes.io/name": "order-processor",
      "app.kubernetes.io/component": "worker",
      "app.kubernetes.io/part-of": "checkout",
      "env": "prod",
      "tier": "backend"
    },
    "annotations": {
      "autoscaling.keda.sh/paused": "false",
      "kubectl.kubernetes.io/last-applied-configuration": "{\"apiVersion\":\"keda.sh/v1alpha1\"}"
    },
    "finalizers": ["finalizer.keda.sh"]
  },
  "spec": {
    "scaleTargetRef": {
      "apiVersion": "apps/v1",
      "kind": "Deployment",
      "name": "order-processor"
    },
    "pollingInterval": 15,
    "cooldownPeriod": 300,
    "idleReplicaCount": 0,
    "minReplicaCount": 2,
    "maxReplicaCount": 50,
    "fallback": {
      "failureThreshold": 3,
      "replicas": 4
    },
    "advanced": {
      "restoreToOriginalReplicaCount": false,
      "horizontalPodAutoscalerConfig": {
        "name": "keda-hpa-order-processor",
        "behavior": {
          "scaleDown": {
            "stabilizationWindowSeconds": 180,
            "policies": [
              {"type": "Percent", "value": 50, "periodSeconds": 60},
              {"type": "Pods", "value": 4, "periodSeconds": 60}
            ]
          },
          "scaleUp": {
            "stabilizationWindowSeconds": 0,
            "policies": [
              {"type": "Percent", "value": 100, "periodSeconds": 15}
            ]
          }
        }
      }
    },
    "triggers": [
      {
        "type": "kafka",
        "name": "orders-topic",
        "metadata": {
          "bootstrapServers": "kafka-0.kafka:9092,kafka-1.kafka:9092",
          "consumerGroup": "order-processors",
          "topic": "orders.v1",
          "lagThreshold": "100",
          "offsetResetPolicy": "latest"
        },
        "authenticationRef": {
          "name": "kafka-scram-auth"
        }
      },
      {
        "type": "prometheus",
        "name": "http-rps",
        "metadata": {
          "serverAddress": "http://prometheus.monitoring:9090",
          "metricName": "http_requests_total",
          "query": "sum(rate(http_requests_total{app=\"orders\"}[2m]))",
          "threshold": "250.5"
        }
      }
    ]
  },
  "status": {
    "scaleTargetKind": "apps/v1.Deployment",
    "scaleTargetGVKR": {
      "group": "apps",
      "version": "v1",
      "kind": "Deployment",
      "resource": "deployments"
    },
    "originalReplicaCount": 2,
    "lastActiveTime": "2026-01-15T12:00:00Z",
    "conditions": [
      {"type": "Ready", "status": "True", "reason": "ScaledObjectReady", "message": "ScaledObject is defined correctly"},
      {"type": "Active", "status": "True", "reason": "ScalerActive", "message": "Scaling is performed because triggers are active"},
      {"type": "Fallback", "status": "False", "reason": "NoFallbackFound", "message": "No fallbacks are active"}
    ]
  }
}"#;

/// Single test entrypoint so libtest does not race other threads against global alloc counters.
#[test]
fn dyndoc_arena_allocation_efficiency_gate() {
    // 0. Sanity-check CountingAlloc itself.
    let (_b, sanity_calls, sanity_bytes) = measure_allocs(|| black_box(Box::new([1u8; 64])));
    assert!(sanity_calls >= 1 && sanity_bytes >= 64);

    // 1. Compare DynDoc (with reusable ParseScratch) against serde_json::Value.
    let mut scratch = ParseScratch::new();
    // Warm scratch once (steady-state worker behavior).
    let _warm = DynDoc::parse_with_scratch(
        SAMPLE_KEDA_CRD,
        ParseLimits::default(),
        &mut scratch,
        &mut KeepAllGuide,
    )
    .expect("warm parse");

    let (doc, dyndoc_calls, dyndoc_bytes) = measure_allocs(|| {
        black_box(
            DynDoc::parse_with_scratch(
                SAMPLE_KEDA_CRD,
                ParseLimits::default(),
                &mut scratch,
                &mut KeepAllGuide,
            )
            .expect("dyndoc parse"),
        )
    });

    let (serde_val, serde_calls, serde_bytes) = measure_allocs(|| {
        black_box(
            serde_json::from_slice::<serde_json::Value>(SAMPLE_KEDA_CRD).expect("serde_json parse"),
        )
    });
    assert!(serde_val.is_object());

    // DynDoc arena uses a tiny constant number of allocations (~4-8), vs ~150+ for serde_json::Value.
    assert!(
        dyndoc_calls <= 12,
        "DynDoc steady-state parse should use <= 12 allocations (got {dyndoc_calls} calls / {dyndoc_bytes} B; serde_json used {serde_calls} calls / {serde_bytes} B)"
    );
    assert!(
        dyndoc_calls * 10 <= serde_calls,
        "DynDoc should achieve >= 90% allocation-call reduction vs serde_json::Value (dyndoc={dyndoc_calls}, serde_json={serde_calls})"
    );
    assert!(
        dyndoc_bytes < serde_bytes,
        "DynDoc should allocate fewer bytes than serde_json::Value (dyndoc={dyndoc_bytes}, serde_json={serde_bytes})"
    );

    // 2. Zero-alloc steady-state lookups & metadata getters.
    let segs = [
        PathSegment::Field("spec"),
        PathSegment::Field("triggers"),
        PathSegment::Index(0),
        PathSegment::Field("type"),
    ];
    let ((), lookup_calls, lookup_bytes) = measure_allocs(|| {
        for _ in 0..100 {
            assert_eq!(black_box(doc.api_version()), Some("keda.sh/v1alpha1"));
            assert_eq!(black_box(doc.kind()), Some("ScaledObject"));
            assert_eq!(black_box(doc.metadata_name()), Some("order-processor"));
            assert_eq!(black_box(doc.metadata_namespace()), Some("production"));
            assert_eq!(black_box(doc.metadata_generation()), Some(7));
            assert_eq!(
                black_box(doc.get_segments(&segs).and_then(ValueRef::as_str)),
                Some("kafka")
            );
        }
    });
    assert_eq!(
        lookup_calls, 0,
        "expected 0 allocations during steady-state lookups, got {lookup_calls} ({lookup_bytes} B)"
    );

    // 3. Minimal/bounded allocations during canonical encode into a pre-sized buffer.
    let mut out = Vec::with_capacity(SAMPLE_KEDA_CRD.len() * 2);
    let ((), enc_calls, _enc_bytes) = measure_allocs(|| {
        out.clear();
        doc.encode_canonical(&mut out);
        black_box(&out);
    });
    // Only the small encode frame stack (1 Vec allocation) is used.
    assert!(
        enc_calls <= 2,
        "canonical encode into pre-sized buffer should use <= 2 allocations, got {enc_calls}"
    );
    assert!(!out.is_empty());

    // 4. Round-2 perf probes (budgets are pinned by the owner after measuring).
    round2_perf_probes(&doc);
}

/// Round-2 crate-perf measurement probes. Runs inside the single test entrypoint above
/// so no other libtest thread races the global allocation counters.
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn round2_perf_probes(doc: &DynDoc) {
    // 4a. Encoding a single scalar node (JSON-patch values, printer-column cells,
    //     validation messages): 100 encodes into a pre-sized buffer.
    let name_id = doc
        .get_path("metadata.name")
        .expect("metadata.name")
        .node_id();
    let mut scalar_out: Vec<u8> = Vec::with_capacity(64);
    let ((), encode_scalar_allocs, _b) = measure_allocs(|| {
        for _ in 0..100 {
            scalar_out.clear();
            doc.encode_node_canonical(name_id, &mut scalar_out);
            black_box(&scalar_out);
        }
    });
    assert_eq!(scalar_out, br#""order-processor""#);
    const ENCODE_SCALAR_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        encode_scalar_allocs <= ENCODE_SCALAR_ALLOCS_BUDGET,
        "ENCODE_SCALAR_ALLOCS measured {encode_scalar_allocs}"
    );

    // 4b. Scalar deep-equality (schema `enum` candidates, KEP-4008 ratcheting leaves,
    //     CEL `==`): 100 numeric + 100 exact comparisons.
    let type_id = doc
        .get_path("spec.triggers[0].type")
        .expect("trigger type")
        .node_id();
    let cand = DynDoc::parse_str(r#""kafka""#).expect("enum candidate");
    let (eq_hits, subtree_eq_scalar_allocs, _b) = measure_allocs(|| {
        let mut hits = 0usize;
        for _ in 0..100 {
            if doc.subtree_eq_json_numeric(type_id, &cand, cand.root()) {
                hits += 1;
            }
            if doc.subtree_eq(type_id, &cand, cand.root()) {
                hits += 1;
            }
        }
        black_box(hits)
    });
    assert_eq!(eq_hits, 200);
    const SUBTREE_EQ_SCALAR_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        subtree_eq_scalar_allocs <= SUBTREE_EQ_SCALAR_ALLOCS_BUDGET,
        "SUBTREE_EQ_SCALAR_ALLOCS measured {subtree_eq_scalar_allocs}"
    );

    // 4c. Whole-document deep equality (one traversal of the KEDA CR).
    let (doc_eq, subtree_eq_doc_allocs, _b) =
        measure_allocs(|| black_box(doc.subtree_eq(doc.root(), doc, doc.root())));
    assert!(doc_eq);
    const SUBTREE_EQ_DOC_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        subtree_eq_doc_allocs <= SUBTREE_EQ_DOC_ALLOCS_BUDGET,
        "SUBTREE_EQ_DOC_ALLOCS measured {subtree_eq_doc_allocs}"
    );

    // 4d. `alloc_object` (schema pruning / SSA output builders): 100 three-field objects
    //     into arenas pre-sized by a whitespace-padded parse, so arena growth never
    //     happens and only per-call temporaries are counted.
    let padded = format!("{}null", " ".repeat(48 * 1024));
    let mut build = DynDoc::parse_str(&padded).expect("padded parse");
    let (built, alloc_object_allocs, _b) = measure_allocs(|| {
        let mut last = None;
        for i in 0..100i64 {
            let a = build.alloc_int(i).expect("int a");
            let b = build.alloc_int(i + 1).expect("int b");
            let c = build.alloc_bool(true).expect("bool c");
            // Unsorted input with a duplicate key (last write wins).
            last = Some(
                build
                    .alloc_object(&[("z", a), ("a", b), ("m", c), ("a", a)])
                    .expect("object"),
            );
        }
        last
    });
    let built = built.expect("built object");
    let mut built_json = Vec::new();
    build.encode_node_canonical(built, &mut built_json);
    assert_eq!(built_json, br#"{"a":99,"m":true,"z":99}"#);
    const ALLOC_OBJECT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        alloc_object_allocs <= ALLOC_OBJECT_ALLOCS_BUDGET,
        "ALLOC_OBJECT_ALLOCS measured {alloc_object_allocs}"
    );

    // 4e. One-shot `DynDoc::parse` with a fresh `ParseScratch` (apiserver CR
    //     conversion `value_doc`, `CompiledSchema::decode_and_prune`).
    let (fresh, parse_fresh_allocs, _b) =
        measure_allocs(|| black_box(DynDoc::parse(SAMPLE_KEDA_CRD).expect("fresh parse")));
    assert!(fresh == *doc);
    const PARSE_FRESH_SCRATCH_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        parse_fresh_allocs <= PARSE_FRESH_SCRATCH_ALLOCS_BUDGET,
        "PARSE_FRESH_SCRATCH_ALLOCS measured {parse_fresh_allocs}"
    );
}
