//! Allocation profile of the built-in request path (its own binary: it
//! installs a counting global allocator).
//!
//! A built-in request is dispatched inline — `handle` → `resource` →
//! `dispatch_kind` → `resource_kind::<K>` → the read handler — so a warm
//! `GET` / `LIST` never heap-allocates a future: every allocation it makes
//! is a small buffer (decoded strings, the encoded body), far below the
//! size of any request-dispatch future.

#![allow(clippy::unwrap_used, missing_docs, unreachable_pub)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;

/// Counts this thread's allocations (thread-local: other test threads do
/// not interfere).
struct CountingAlloc;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize) {
    // `try_with`: allocations during thread teardown are not counted.
    if ARMED.try_with(Cell::get) != Ok(true) {
        return;
    }
    if let Ok(n) = COUNT.try_with(Cell::get) {
        COUNT.set(n + 1);
    }
    if let Ok(l) = LARGEST.try_with(Cell::get) {
        LARGEST.set(l.max(size));
    }
}

#[allow(unsafe_code)]
// SAFETY: forwards every call to `System` unchanged; only counts.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record(l.size());
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        record(new);
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// `(allocations, largest allocation)` of running `f` on this thread.
fn profile(f: impl FnOnce()) -> (usize, usize) {
    COUNT.with(|c| c.set(0));
    LARGEST.with(|l| l.set(0));
    ARMED.with(|a| a.set(true));
    f();
    ARMED.with(|a| a.set(false));
    (COUNT.with(Cell::get), LARGEST.with(Cell::get))
}

fn request(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
) -> u16 {
    let reply = block_on(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type: "application/json",
        body,
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    match reply {
        RestReply::Response(r) => r.code,
        _ => 0,
    }
}

/// Allocations of a warm built-in `GET` of one small ConfigMap (request
/// parsing, the decoded object including `managedFields[0].manager = "unknown"`,
/// the encoded body, plus 2 for `Vary: Accept-Encoding`):
/// an inline dispatch adds none, a boxed dispatch future would add one > 4 KiB each.
const MAX_GET_ALLOCS: usize = 21;
/// Allocations of a warm built-in `LIST` of one small ConfigMap.
const MAX_LIST_ALLOCS: usize = 28;
/// Maximum single allocation size on a small ConfigMap read (any boxed
/// `resource_kind` / `try_auth_review` dispatch future exceeds 4 KiB).
const MAX_SINGLE_ALLOC_BYTES: usize = 4096;

#[test]
fn built_in_reads_allocate_no_dispatch_future() {
    let id = Identity::new("system:admin").with_group("system:masters");
    let mut seen = Vec::new();
    for api in [
        ApiPipeline::new(MvccCacher::new()),
        ApiPipeline::new(MvccCacher::new()).with_crds(),
        // Aggregation enabled with no remote `APIService`: after the first
        // (lazy) route load, built-in reads pay one atomic load — never a
        // boxed readiness / routing future.
        ApiPipeline::new(MvccCacher::new())
            .with_aggregation(rk_apiserver::AggregationConfig::generate("").unwrap()),
    ] {
        let cm =
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":"v"}}"#;
        let cms = "/api/v1/namespaces/default/configmaps";
        assert_eq!(request(&api, &id, Method::Post, cms, cm), 201);
        let one = "/api/v1/namespaces/default/configmaps/c";
        // Warm-up (lazy CRD load, lazy aggregation route load, caches).
        assert_eq!(request(&api, &id, Method::Get, one, &[]), 200);
        assert_eq!(request(&api, &id, Method::Get, cms, &[]), 200);
        for (target, max) in [(one, MAX_GET_ALLOCS), (cms, MAX_LIST_ALLOCS)] {
            let (n, largest) = profile(|| {
                assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
            });
            seen.push((target, n, largest, max));
        }
    }
    for &(target, n, largest, max) in &seen {
        assert!(
            n <= max && largest < MAX_SINGLE_ALLOC_BYTES,
            "GET {target}: {n} allocations (largest {largest} B) > ({max}, {MAX_SINGLE_ALLOC_BYTES} B) — a boxed dispatch future? {seen:?}"
        );
    }
}

/// Built-in discovery with the aggregation layer enabled (and no remote
/// `APIService`) allocates exactly what it does without the layer: once
/// routes are loaded, the readiness check is one atomic load — no boxed
/// readiness future per request.
#[test]
fn aggregation_adds_no_allocation_to_built_in_discovery() {
    let id = Identity::new("system:admin").with_group("system:masters");
    let mut counts = Vec::new();
    for api in [
        ApiPipeline::new(MvccCacher::new()),
        ApiPipeline::new(MvccCacher::new())
            .with_aggregation(rk_apiserver::AggregationConfig::generate("").unwrap()),
    ] {
        let target = "/apis/apps/v1";
        // Warm-up (lazy route load, rendered discovery caches).
        assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        let (n, largest) = profile(|| {
            assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        });
        counts.push((n, largest));
    }
    assert!(
        counts[1].0 <= counts[0].0,
        "aggregation-enabled discovery allocates more than built-in: {counts:?}"
    );
}

/// Empty (and Kubernetes-whitespace-only) selectors allocate 0 bytes on the
/// hot unfiltered LIST / WATCH path, and a valid non-empty label selector is
/// parsed once (no double parse through `label_parse_error`).
#[test]
fn empty_selector_parse_zero_allocs() {
    for raw in ["", "   ", "\t\r\n"] {
        let (n, largest) = profile(|| {
            let sel = rk_apiserver::selector::Selectors::parse::<rk_api_core::Pod>(raw, "")
                .expect("empty selector must parse");
            assert!(sel.is_everything());
        });
        assert_eq!(
            (n, largest),
            (0, 0),
            "Selectors::parse({raw:?}, \"\") allocated {n} times (largest {largest} B)"
        );
        let (n2, largest2) = profile(|| {
            assert!(rk_meta_soa::label_parse_error(raw).is_none());
        });
        assert_eq!(
            (n2, largest2),
            (0, 0),
            "label_parse_error({raw:?}) allocated {n2} times (largest {largest2} B)"
        );
    }
    // Valid non-empty selector is parsed once: total allocations must match
    // `LabelSelector::parse` alone (not `label_parse_error` + `LabelSelector::parse`).
    let (single_n, _) = profile(|| {
        let _ = rk_meta_soa::LabelSelector::parse("app=web,env in (prod,qa)").unwrap();
    });
    let (api_n, _) = profile(|| {
        let sel = rk_apiserver::selector::Selectors::parse::<rk_api_core::Pod>(
            "app=web,env in (prod,qa)",
            "",
        )
        .unwrap();
        assert!(!sel.is_everything());
    });
    assert!(
        api_n <= single_n,
        "Selectors::parse allocated {api_n} times vs single LabelSelector::parse {single_n} (double parse?)"
    );
}
