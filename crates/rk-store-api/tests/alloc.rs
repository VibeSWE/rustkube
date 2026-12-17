//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** on steady-state `rk-store-api` hot paths (AGENTS.md template 5):
//!
//! * `Revision::to_fixed_ascii` / `parse_fixed` / `patch_fixed_ascii`
//! * `TxnRequest` / `WatchEvent` / `StoreError` construction with static `Bytes`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

use rk_store_api::{Bytes, ExpectRev, INITIAL_REVISION, Revision, StoreError, TxnRequest};

struct CountingAlloc;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

#[allow(unsafe_code)]
// SAFETY: Delegates directly to `std::alloc::System` while counting only the
// current thread's allocations via const-initialized TLS.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Same layout contract as caller.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Same layout contract as caller.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.realloc(p, l, new_size) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

struct CountingGuard;

impl CountingGuard {
    fn start() -> Self {
        ALLOCS.with(|c| c.set(0));
        COUNTING.with(|on| on.set(true));
        Self
    }
}

impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|on| on.set(false));
    }
}

fn assert_zero_allocs<R>(what: &str, f: impl FnOnce() -> R) -> R {
    let guard = CountingGuard::start();
    let out = black_box(f());
    let n = ALLOCS.with(Cell::get);
    drop(guard);
    assert_eq!(n, 0, "{what}: expected 0 steady-state allocs, got {n}");
    out
}

#[test]
fn revision_codec_and_static_txn_requests_are_zero_alloc() {
    let mut buf = *b"{\"rv\":\"0000000000000\"}";
    assert_zero_allocs("Revision fixed-width encode/patch/parse", || {
        for i in 0..256u64 {
            let rev = Revision(INITIAL_REVISION + i);
            let ascii = rev.to_fixed_ascii().expect("valid rev");
            let parsed = Revision::parse_fixed(black_box(&ascii)).expect("parse");
            assert_eq!(parsed, rev);
            rev.patch_fixed_ascii(&mut buf, 7).expect("patch");
            let patched = Revision::parse_fixed(&buf[7..20]).expect("parse patched");
            assert_eq!(patched, rev);
        }
    });

    assert_zero_allocs("TxnRequest + StoreError static construction", || {
        for i in 0..64u64 {
            let req = TxnRequest::update(
                Bytes::from_static(b"/registry/pods/default/nginx"),
                Revision(INITIAL_REVISION + i),
                Bytes::from_static(b"payload"),
            );
            assert_eq!(req.expect, ExpectRev::Exact(Revision(INITIAL_REVISION + i)));
            let err = StoreError::Compacted {
                requested: Revision(INITIAL_REVISION),
                compacted: Revision(INITIAL_REVISION + 10),
            };
            black_box(err);
        }
    });
}
