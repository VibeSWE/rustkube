//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** in `rk_client_remote::codec::short_key_from` and
//! `scan_json_item_rv_span` even when JSON keys use `\uXXXX` escapes.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_client_remote::codec::{ShortKey, scan_json_item_rv_span, short_key_from};

struct CountingAlloc;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while atomically counting allocations.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = ALLOC_CALLS.load(Ordering::SeqCst);
    let out = f();
    let after = ALLOC_CALLS.load(Ordering::SeqCst);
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
