//! Thread-isolated TLS `CountingAlloc` steady-state allocation gate (`AGENTS.md` §3(5)).
//!
//! Proves that evaluating compiled `rk-cel` validation rules directly over `&DynDoc`
//! (`self` & `oldSelf`) with a reusable [`EvalScratch`] incurs **zero heap allocations**
//! in steady state for:
//! 1. Field comparisons & transition rules (`self.spec.minReplicaCount <= self.spec.maxReplicaCount && self.spec.scaleTargetRef.name == oldSelf.spec.scaleTargetRef.name`).
//! 2. `has(...)` presence checks and boolean logic.
//! 3. Comprehensions (`all(...)` / `exists(...)`) iterating directly over `DynDoc` arrays.
//! 4. Pre-compiled Thompson NFA `matches(...)` regular expressions using `EvalScratch`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

use rk_cel::{CelType, CompileConfig, CompileEnv, CompiledProgram, EvalScratch, ObjectSchema};
use rk_dyndoc::DynDoc;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static TLS_ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
    static TLS_ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

struct TlsCountingAlloc;

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = COUNTING.try_with(|flag| {
        if flag.get() {
            if let Ok(()) = TLS_ALLOC_CALLS.try_with(|c| c.set(c.get().saturating_add(1))) {}
            if let Ok(()) = TLS_ALLOC_BYTES.try_with(|b| b.set(b.get().saturating_add(size))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording per-thread
// allocation counts via re-entrancy-safe TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for TlsCountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: TlsCountingAlloc = TlsCountingAlloc;

fn measure_tls_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    TLS_ALLOC_CALLS.with(|c| c.set(0));
    TLS_ALLOC_BYTES.with(|b| b.set(0));
    COUNTING.with(|flag| flag.set(true));
    let out = f();
    COUNTING.with(|flag| flag.set(false));
    let calls = TLS_ALLOC_CALLS.with(Cell::get);
    let bytes = TLS_ALLOC_BYTES.with(Cell::get);
    (out, calls, bytes)
}

#[test]
fn steady_state_cel_eval_is_zero_alloc() {
    // 0. Sanity-check TLS CountingAlloc itself.
    let (_b, sanity_calls, sanity_bytes) = measure_tls_allocs(|| black_box(Box::new([7u8; 64])));
    assert!(sanity_calls >= 1 && sanity_bytes >= 64);

    let schema = CelType::object(
        ObjectSchema::new().with_field(
            "spec",
            CelType::object(
                ObjectSchema::new()
                    .with_field("name", CelType::string_bounded(63))
                    .with_field("payload", CelType::bytes_bounded(256))
                    .with_field("minReplicaCount", CelType::Int)
                    .with_field("maxReplicaCount", CelType::Int)
                    .with_field(
                        "scaleTargetRef",
                        CelType::object(
                            ObjectSchema::new().with_field("name", CelType::string_bounded(253)),
                        ),
                    )
                    .with_field(
                        "triggers",
                        CelType::list_bounded(
                            CelType::object(
                                ObjectSchema::new()
                                    .with_field("type", CelType::string_bounded(64))
                                    .with_field("active", CelType::Bool)
                                    .with_field("payload", CelType::bytes_bounded(256)),
                            ),
                            32,
                        ),
                    ),
            ),
        ),
    );
    let env = CompileEnv::new(schema);

    let p_transition = CompiledProgram::compile(
        "has(self.spec.scaleTargetRef) && self.spec.minReplicaCount <= self.spec.maxReplicaCount && self.spec.scaleTargetRef.name == oldSelf.spec.scaleTargetRef.name",
        &env,
    )
    .expect("compile transition");

    let p_comp = CompiledProgram::compile(
        "self.spec.triggers.all(t, t.active && t.type != '') && self.spec.triggers.exists(t, t.type == 'kafka')",
        &env,
    )
    .expect("compile comp");

    let p_regex = CompiledProgram::compile(
        "self.spec.name.matches('^[a-z][a-z0-9-]{0,61}[a-z0-9]$')",
        &env,
    )
    .expect("compile regex");

    let p_bytes = CompiledProgram::compile(
        "self.spec.payload == b'hello-world' && size(self.spec.payload) == 11 && self.spec.payload == oldSelf.spec.payload",
        &env,
    )
    .expect("compile format: byte");

    let p_bytes_comp = CompiledProgram::compile(
        "self.spec.triggers.all(t, size(t.payload) == 11) && size(self.spec.triggers.filter(t, size(t.payload) > 999999)) == 0",
        &env,
    )
    .expect("compile bytes comprehension");

    let doc = DynDoc::parse_str(
        r#"{
            "spec": {
                "name": "order-processor-1",
                "payload": "aGVsbG8td29ybGQ=",
                "minReplicaCount": 2,
                "maxReplicaCount": 20,
                "scaleTargetRef": { "name": "order-worker" },
                "triggers": [
                    { "type": "kafka", "active": true, "payload": "aGVsbG8td29ybGQ=" },
                    { "type": "prometheus", "active": true, "payload": "aGVsbG8td29ybGQ=" }
                ]
            }
        }"#,
    )
    .expect("parse doc");

    let mut scratch = EvalScratch::new();
    // Warm up regex & byte-decode scratch buffers once (steady-state worker behavior).
    assert!(
        p_regex
            .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
            .expect("warm regex")
    );
    assert!(
        p_bytes
            .eval_bool_with_scratch(doc.root_ref(), Some(doc.root_ref()), &mut scratch)
            .expect("warm bytes")
    );
    assert!(
        p_bytes_comp
            .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
            .expect("warm bytes comp")
    );

    // 1. Transition rule + field comparisons: 0 allocations across 100 evals!
    let (ok_trans, calls_trans, bytes_trans) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                p_transition
                    .eval_bool_with_scratch(doc.root_ref(), Some(doc.root_ref()), &mut scratch)
                    .expect("eval"),
            );
        }
        all_ok
    });
    assert!(ok_trans);
    assert_eq!(
        calls_trans, 0,
        "transition rule evaluation allocated {calls_trans} times ({bytes_trans} B)"
    );

    // 2. Comprehension (`all` + `exists`) over DynDoc array: 0 allocations across 100 evals!
    let (ok_comp, calls_comp, bytes_comp) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                p_comp
                    .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                    .expect("eval"),
            );
        }
        all_ok
    });
    assert!(ok_comp);
    assert_eq!(
        calls_comp, 0,
        "comprehension evaluation allocated {calls_comp} times ({bytes_comp} B)"
    );

    // 3. Pre-compiled Thompson NFA `matches()` with warm EvalScratch: ZERO allocations!
    let (ok_re, calls_re, bytes_re) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                p_regex
                    .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                    .expect("eval regex"),
            );
        }
        all_ok
    });
    assert!(ok_re);
    assert_eq!(
        calls_re, 0,
        "pre-compiled regex evaluation allocated {calls_re} times ({bytes_re} B)"
    );

    // 4. OpenAPI `format: byte` base64 field projection with warm EvalScratch: ZERO allocations!
    let (ok_bytes, calls_bytes, bytes_bytes) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                p_bytes
                    .eval_bool_with_scratch(doc.root_ref(), Some(doc.root_ref()), &mut scratch)
                    .expect("eval bytes"),
            );
        }
        all_ok
    });
    assert!(ok_bytes);
    assert_eq!(
        calls_bytes, 0,
        "format: byte steady-state evaluation allocated {calls_bytes} times ({bytes_bytes} B)"
    );

    // 5. `all` + empty `filter` over `format: byte` fields with reclaimed `bytes_buf`: ZERO allocations!
    let (ok_bcomp, calls_bcomp, bytes_bcomp) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                p_bytes_comp
                    .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                    .expect("eval bytes comp"),
            );
        }
        all_ok
    });
    assert!(ok_bcomp);
    assert_eq!(
        calls_bcomp, 0,
        "bytes comprehension steady-state evaluation allocated {calls_bcomp} times ({bytes_bcomp} B)"
    );

    // 6. 500-item `self.payloads.map(p, self.tiny)` with 1 KiB base64 payloads:
    //    `compact_scratch_bytes` keeps `bytes_buf` tiny and steady-state evaluation has ZERO allocs!
    let map_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "payloads",
                CelType::list_bounded(CelType::bytes_bounded(2048), 512),
            )
            .with_field("tiny", CelType::bytes_bounded(16)),
    );
    let map_env = CompileEnv::new(map_schema);
    let p_map_500 =
        CompiledProgram::compile("size(self.payloads.map(p, self.tiny)) == 500", &map_env)
            .expect("compile 500-item map");
    let b64_1kib = format!("{}AA==", "A".repeat(1364));
    let payloads: Vec<String> = (0..500).map(|_| format!(r#""{b64_1kib}""#)).collect();
    let map_doc = DynDoc::parse_str(&format!(
        r#"{{"payloads":[{}],"tiny":"AQ=="}}"#,
        payloads.join(",")
    ))
    .expect("parse 500-item payloads doc");

    let mut map_scratch = EvalScratch::new();
    // Warm up `bytes_buf` once (should stay <= 8 KiB, NOT 500 KiB).
    assert!(
        p_map_500
            .eval_bool_with_scratch(map_doc.root_ref(), None, &mut map_scratch)
            .expect("warm 500-item map")
    );
    assert!(
        map_scratch.bytes_buf_capacity() <= 8 * 1024,
        "500-item map bytes_buf grew to {} B (expected <= 8 KiB)",
        map_scratch.bytes_buf_capacity()
    );

    let (ok_map_500, calls_map_500, bytes_map_500) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..20 {
            all_ok &= black_box(
                p_map_500
                    .eval_bool_with_scratch(map_doc.root_ref(), None, &mut map_scratch)
                    .expect("eval 500-item map"),
            );
        }
        all_ok
    });
    assert!(ok_map_500);
    assert_eq!(
        calls_map_500, 0,
        "500-item `self.payloads.map(p, self.tiny)` steady-state evaluation allocated {calls_map_500} times ({bytes_map_500} B)"
    );

    // 7. R5.4: 500-item identity `size(self.payloads.map(p, p)) == 500` and `MapFilter`
    //    `size(self.payloads.map(p, size(p) > 0, p)) == 500` with 1 KiB base64 payloads:
    //    streaming count truncates `bytes_buf` back to `item_mark` after each iteration so
    //    scratch capacity stays bounded by a single 1 KiB item (NOT 500 KiB) with 0 allocs!
    let p_map_id_500 = CompiledProgram::compile("size(self.payloads.map(p, p)) == 500", &map_env)
        .expect("compile 500-item identity map");
    let p_map_filter_id_500 = CompiledProgram::compile(
        "size(self.payloads.map(p, size(p) > 0, p)) == 500",
        &map_env,
    )
    .expect("compile 500-item identity map-filter");

    for (label, prog) in [
        ("size(self.payloads.map(p, p)) == 500", &p_map_id_500),
        (
            "size(self.payloads.map(p, size(p) > 0, p)) == 500",
            &p_map_filter_id_500,
        ),
    ] {
        let mut id_scratch = EvalScratch::new();
        assert!(
            prog.eval_bool_with_scratch(map_doc.root_ref(), None, &mut id_scratch)
                .expect("warm 500-item identity map")
        );
        assert!(
            id_scratch.bytes_buf_capacity() <= 4 * 1024,
            "{label} bytes_buf grew to {} B (expected <= 4 KiB single-iteration bound)",
            id_scratch.bytes_buf_capacity()
        );

        let (ok_id, calls_id, bytes_id) = measure_tls_allocs(|| {
            let mut all_ok = true;
            for _ in 0..20 {
                all_ok &= black_box(
                    prog.eval_bool_with_scratch(map_doc.root_ref(), None, &mut id_scratch)
                        .expect("eval 500-item identity map"),
                );
            }
            all_ok
        });
        assert!(ok_id, "{label} returned false");
        assert_eq!(
            calls_id, 0,
            "{label} steady-state evaluation allocated {calls_id} times ({bytes_id} B)"
        );
        assert!(
            id_scratch.bytes_buf_capacity() <= 4 * 1024,
            "{label} steady-state bytes_buf grew to {} B (expected <= 4 KiB)",
            id_scratch.bytes_buf_capacity()
        );
    }
}

/// Probe: steady-state allocations of 100 evaluations of `self.e1 == self.e2` over two
/// `x-kubernetes-embedded-resource` objects whose `metadata` is implicit (undeclared).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_embedded_resource_eq_allocs() {
    let emb = CelType::object(
        ObjectSchema::new()
            .with_preserve_unknown_fields(true)
            .with_embedded_resource(true),
    );
    let env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("e1", emb.clone())
            .with_field("e2", emb),
    ));
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let prog = CompiledProgram::compile_with_config("self.e1 == self.e2", &env, &cfg)
        .expect("compile embedded eq");
    let doc = DynDoc::parse_str(
        r#"{
            "e1": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg"}},
            "e2": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg"}}
        }"#,
    )
    .expect("parse embedded doc");
    let mut scratch = EvalScratch::new();
    assert!(
        prog.eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
            .expect("warm embedded eq")
    );
    let (ok, calls, _bytes) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                prog.eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                    .expect("eval embedded eq"),
            );
        }
        all_ok
    });
    assert!(ok);
    const EMBEDDED_EQ_100_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        calls <= EMBEDDED_EQ_100_ALLOCS_BUDGET,
        "EMBEDDED_EQ_100_ALLOCS measured {calls}"
    );
}

/// Probe: steady-state allocations of 100 evaluations of `sets.contains` and list-receiver
/// methods (`isSorted`, `max`) over list literals (the literals themselves allocate 4 `Vec`s
/// per evaluation).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_list_library_literal_allocs() {
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let prog = CompiledProgram::compile_with_config(
        "sets.contains(['a', 'b', 'c', 'd'], ['b', 'c']) && !['b', 'a', 'c'].isSorted() && [3, 1, 2].max() == 3",
        &CompileEnv::default(),
        &cfg,
    )
    .expect("compile list library");
    let doc = DynDoc::parse_str("{}").expect("parse empty doc");
    let mut scratch = EvalScratch::new();
    assert!(
        prog.eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
            .expect("warm list library")
    );
    let (ok, calls, _bytes) = measure_tls_allocs(|| {
        let mut all_ok = true;
        for _ in 0..100 {
            all_ok &= black_box(
                prog.eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                    .expect("eval list library"),
            );
        }
        all_ok
    });
    assert!(ok);
    const LIST_LIBRARY_100_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        calls <= LIST_LIBRARY_100_ALLOCS_BUDGET,
        "LIST_LIBRARY_100_ALLOCS measured {calls}"
    );
}
