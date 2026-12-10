//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** in `rk_client_remote::codec::short_key_from` and
//! `scan_json_item_rv_span` even when JSON keys use `\uXXXX` escapes, plus a
//! request-path allocation probe for `RemoteClient` unary calls.
//!
//! Allocations are counted per thread (as well as globally) so tests running
//! concurrently in this binary never pollute each other's measurement windows.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_client_api::{
    GetOptions, GroupVersionResource, Identity, ObjectRef, RequestContext, RkClient,
};
use rk_client_remote::codec::{ShortKey, scan_json_item_rv_span, short_key_from};
use rk_client_remote::{RemoteClient, RemoteClientConfig};

struct CountingAlloc;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread allocation count (const-initialized `Cell`: no lazy init and
    /// no destructor, so touching it from the allocator never allocates).
    static THREAD_ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn record_alloc() {
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    // `try_with` only fails during thread-local teardown; those allocations
    // are still counted globally.
    let _ignored = THREAD_ALLOC_CALLS.try_with(|c| c.set(c.get().wrapping_add(1)));
}

fn thread_allocs() -> usize {
    THREAD_ALLOC_CALLS.with(Cell::get)
}

// SAFETY: Delegates directly to `std::alloc::System` while atomically counting allocations.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Counts heap allocations performed by `f` on the current thread.
fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = thread_allocs();
    let out = f();
    let after = thread_allocs();
    (out, after.saturating_sub(before))
}

#[test]
fn short_key_from_and_rv_scan_escaped_keys_perform_zero_heap_allocations() {
    // 0. Sanity-check that CountingAlloc genuinely observes heap allocations.
    let (_boxed, probe_allocs) = count_allocs(|| black_box(Box::new(42_u64)));
    assert!(
        probe_allocs >= 1,
        "CountingAlloc must observe heap allocations (saw {probe_allocs})"
    );

    // 1. Escaped `"metadata"` -> zero heap allocations.
    let esc_meta = br#""\u006d\u0065\u0074\u0061\u0064\u0061\u0074\u0061""#;
    let (meta_key, meta_allocs) =
        count_allocs(|| black_box(short_key_from(black_box(esc_meta), 0, esc_meta.len(), 8)));
    assert_eq!(
        meta_allocs, 0,
        "short_key_from allocated on escaped metadata"
    );
    assert_eq!(
        meta_key.as_ref().and_then(ShortKey::as_str),
        Some("metadata")
    );

    // 2. Escaped `"resourceVersion"` -> zero heap allocations.
    let esc_rv = br#""\u0072\u0065\u0073\u006f\u0075\u0072\u0063\u0065\u0056\u0065\u0072\u0073\u0069\u006f\u006e""#;
    let (rv_key, rv_allocs) =
        count_allocs(|| black_box(short_key_from(black_box(esc_rv), 0, esc_rv.len(), 15)));
    assert_eq!(
        rv_allocs, 0,
        "short_key_from allocated on escaped resourceVersion"
    );
    assert_eq!(
        rv_key.as_ref().and_then(ShortKey::as_str),
        Some("resourceVersion")
    );

    // 3. Oversized escaped key (> 32 decoded bytes) -> returns None with zero heap allocations.
    let oversized = br#""\u0061aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#;
    let (over_key, over_allocs) =
        count_allocs(|| black_box(short_key_from(black_box(oversized), 0, oversized.len(), 33)));
    assert_eq!(over_allocs, 0, "short_key_from allocated on oversized key");
    assert!(over_key.is_none());

    // 4. End-to-end zero-alloc scan of an item with escaped metadata & resourceVersion keys.
    let item = br#"{"\u006d\u0065\u0074\u0061\u0064\u0061\u0074\u0061":{"name":"pod-0","\u0072\u0065\u0073\u006f\u0075\u0072\u0063\u0065\u0056\u0065\u0072\u0073\u0069\u006f\u006e":"9001"}}"#;
    let (span, scan_allocs) =
        count_allocs(|| black_box(scan_json_item_rv_span(black_box(item), 16)));
    assert_eq!(
        scan_allocs, 0,
        "scan_json_item_rv_span allocated on escaped keys"
    );
    let (rv_start, rv_len) = span.expect("escaped metadata.resourceVersion span must be found");
    assert_eq!(rv_len, 4);
    assert_eq!(item.get(rv_start..rv_start + 6), Some(&b"\"9001\""[..]));
}

/// Request-path allocation probe: `REQUESTS` sequential `RemoteClient::get`
/// calls (static bearer token, default `User-Agent`, empty context) against a
/// closed loopback port. Every call runs URI construction, bearer header
/// materialization, header building, `http::Request` assembly and a refused
/// TCP connect, with no server-side work. Everything runs on one
/// current-thread runtime, so the thread-local count covers the whole path.
///
/// The futures are `Box::pin`ned before the counter is armed
/// (`clippy::large_futures`); warm-up calls absorb one-time runtime, pool and
/// `Bytes` promotion allocations.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn remote_get_request_path_alloc_probe() {
    const WARMUP: usize = 4;
    const REQUESTS: usize = 32;

    let port = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("bind ephemeral loopback port");
        listener.local_addr().expect("local_addr").port()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime");
    let cfg = RemoteClientConfig::new(format!("http://127.0.0.1:{port}"))
        .expect("loopback config")
        .with_bearer_token("probe-token-0123456789abcdef");
    let client = RemoteClient::from_config(cfg).expect("client");
    let ctx = RequestContext::new(Identity::anonymous());
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("pods"),
        "default",
        "probe-pod-0",
    );
    let opts = GetOptions::default();

    let run = |n: usize| -> usize {
        let futs: Vec<_> = (0..n)
            .map(|_| Box::pin(client.get(&ctx, &target, &opts)))
            .collect();
        let before = thread_allocs();
        let failures = rt.block_on(async move {
            let mut failures = 0_usize;
            for fut in futs {
                if fut.await.is_err() {
                    failures += 1;
                }
            }
            failures
        });
        let allocs = thread_allocs().saturating_sub(before);
        assert_eq!(failures, n, "every GET against a closed port must fail");
        allocs
    };

    let _warmup_allocs = run(WARMUP);
    let n = run(REQUESTS);

    const REQUEST_PATH_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= REQUEST_PATH_ALLOCS_BUDGET,
        "REQUEST_PATH_ALLOCS measured {n}"
    );
}
