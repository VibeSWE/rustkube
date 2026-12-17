//! Steady-state heap-allocation gate for watch delivery (AGENTS.md template 5).
//!
//! * The counter is **per thread**, so the other tests of this binary that run
//!   in parallel do not pollute a measurement.
//! * Live delivery and catch-up batches (F-165: charged to the watch-buffer
//!   budget with one atomic per batch) must not allocate once warm; a WatchList
//!   initial batch allocates at most its B-tree iterator stack (one `Vec`).
//! * Compare identical commits with and without watch subscribers, after
//!   the queues and scratch buffers have reached steady state.
//! * Values are `'static` so cloning them into events never allocates; keys
//!   are shared at commit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rk_mvcc_cacher::{MvccCacher, MvccConfig, MvccWatch};
use rk_store_api::{KvStore, TxnRequest, WatchCursor, WatchEvent};

struct CountingAlloc;

thread_local! {
    static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn bump() {
    // `try_with` fails only while this thread's TLS is being torn down; such
    // allocations belong to no probe.
    let _ignored = THREAD_ALLOCS.try_with(|c| c.set(c.get().wrapping_add(1)));
}

#[allow(unsafe_code)]
// SAFETY: every method forwards unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only extra work is bumping a `const`-initialised
// thread-local `Cell` without destructor (no allocation, no reentrancy).
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        bump();
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.realloc(p, l, new_size) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// Heap allocations (`alloc`, `alloc_zeroed`, `realloc`) `f` makes on this
/// thread, and its result.
fn allocs_of<R>(f: impl FnOnce() -> R) -> (usize, R) {
    let before = THREAD_ALLOCS.with(Cell::get);
    let out = std::hint::black_box(f());
    let after = THREAD_ALLOCS.with(Cell::get);
    (after.wrapping_sub(before), out)
}

/// A store whose watch-buffer budget is on (production-like), so every batch
/// takes the F-165 reservation path.
fn budgeted() -> MvccCacher {
    MvccCacher::with_config(MvccConfig {
        watch_buffer_max_bytes: 1 << 20,
        ..MvccConfig::default()
    })
}

/// Deliver events until the cursor is pending; the count, or panic on error.
fn drain(w: &mut MvccWatch, max: usize) -> usize {
    let mut n = 0;
    while n < max {
        match w.try_next().unwrap() {
            Some(_) => n += 1,
            None => break,
        }
    }
    n
}

#[test]
fn live_delivery_does_not_allocate_once_warm() {
    let s = budgeted();
    let mut w = s.subscribe(b"/a/", s.current_revision()).unwrap();
    for _ in 0..8 {
        s.txn_sync(TxnRequest::put("/a/k", "v")).unwrap();
        assert_eq!(drain(&mut w, usize::MAX), 1);
    }
    for _ in 0..256 {
        s.txn_sync(TxnRequest::put("/a/k", "v")).unwrap();
        let (n, ev) = allocs_of(|| w.try_next());
        assert!(
            matches!(ev, Ok(Some(WatchEvent::Modified { .. }))),
            "{ev:?}"
        );
        assert_eq!(n, 0, "live delivery allocated");
    }
}

#[test]
fn catch_up_batches_do_not_allocate_once_warm() {
    let s = budgeted();
    let from = s.current_revision();
    for _ in 0..1000 {
        s.txn_sync(TxnRequest::put("/c/k", "v")).unwrap();
    }
    let mut w = s.subscribe(b"/c/", from).unwrap();
    // Warm-up: two 64-delta batches size the cursor's batch buffer.
    assert_eq!(drain(&mut w, 128), 128);
    let (n, delivered) = allocs_of(|| drain(&mut w, usize::MAX));
    assert_eq!(delivered, 1000 - 128);
    assert_eq!(n, 0, "catch-up batches allocated");
    assert_eq!(
        s.stats().watch_buffer_bytes,
        0,
        "every batch's charge returned"
    );
}

#[test]
fn watch_list_initial_batches_allocate_at_most_their_iterator_stack() {
    let s = budgeted();
    for i in 0..1000 {
        s.txn_sync(TxnRequest::put(format!("/w/{i:04}"), "v"))
            .unwrap();
    }
    let mut w = s.watch_list(b"/w/").unwrap();
    assert_eq!(drain(&mut w, 128), 128);
    // 872 entries + the end bookmark in 64-entry batches.
    let (n, delivered) = allocs_of(|| drain(&mut w, usize::MAX));
    assert_eq!(delivered, 1000 - 128 + 1);
    let batches = (1000 - 128usize).div_ceil(64) + 1;
    assert!(n <= batches, "{n} allocations for {batches} batches");
    assert_eq!(
        s.stats().watch_buffer_bytes,
        0,
        "every batch's charge returned"
    );
}

/// Subtract the identical tree, history and result work of a store without
/// watchers. The extra cost of matching and enqueuing a warm batch must be zero.
#[test]
fn live_batch_fanout_does_not_allocate_once_warm() {
    use rk_store_api::{BatchOp, BatchTxnRequest};
    let bare = budgeted();
    let watched = budgeted();
    let mut watchers: Vec<_> = (0..32)
        .map(|i| {
            if i % 2 == 0 {
                watched.subscribe(b"/", watched.current_revision()).unwrap()
            } else {
                watched
                    .subscribe_prefixes(&[b"/a/", b"/b/"], watched.current_revision())
                    .unwrap()
            }
        })
        .collect();
    let request = BatchTxnRequest::new(
        (0..32)
            .map(|i| BatchOp::put(format!("/{}/{i}", if i % 2 == 0 { "a" } else { "b" }), "v"))
            .collect(),
    );
    for round in 0..16 {
        let (base, _) = allocs_of(|| bare.batch_txn_sync(request.clone()).unwrap());
        let (with_fanout, _) = allocs_of(|| watched.batch_txn_sync(request.clone()).unwrap());
        for w in &mut watchers {
            assert_eq!(drain(w, usize::MAX), request.ops.len());
        }
        assert_eq!(watched.stats().watch_buffer_bytes, 0);
        if round >= 2 {
            assert_eq!(with_fanout, base, "extra allocations in round {round}");
        }
    }
}

#[test]
fn decode_continue_steady_state_alloc_gate() {
    use rk_mvcc_cacher::{decode_continue, encode_continue};
    use rk_store_api::Revision;
    let empty_tok = encode_continue(Revision(Revision::INITIAL.get() + 42), b"").unwrap();
    for _ in 0..16 {
        let (n, res) = allocs_of(|| decode_continue(&empty_tok));
        let (rev, key) = res.unwrap();
        assert_eq!(rev, Revision(Revision::INITIAL.get() + 42));
        assert!(key.is_empty());
        assert_eq!(n, 0, "empty-key decode_continue must not allocate");
    }
    let key_tok =
        encode_continue(Revision(Revision::INITIAL.get() + 99), b"/pods/default/a").unwrap();
    let (n, res) = allocs_of(|| decode_continue(&key_tok));
    let (rev, key) = res.unwrap();
    assert_eq!(rev, Revision(Revision::INITIAL.get() + 99));
    assert_eq!(key.as_ref(), b"/pods/default/a");
    assert!(
        n <= 1,
        "decode_continue allocated {n} times (expected <= 1)"
    );
}

/// Run explicitly in an optimized build with `--ignored --nocapture`.
/// Time only the writer. Drain and validate every subscriber between commits.
#[test]
#[ignore = "manual watch fan-out timing"]
#[allow(clippy::print_stderr)]
fn measure_live_batch_fanout() {
    use rk_store_api::{BatchOp, BatchTxnRequest};
    use std::time::Instant;
    for (subscribers, keys) in [(1, 32), (64, 1), (64, 32), (256, 32)] {
        let store = MvccCacher::new();
        let mut watches: Vec<_> = (0..subscribers)
            .map(|_| {
                store
                    .subscribe(b"/pods/", store.current_revision())
                    .unwrap()
            })
            .collect();
        let request = BatchTxnRequest::new(
            (0..keys)
                .map(|i| BatchOp::put(format!("/pods/{i}"), "v"))
                .collect(),
        );
        let mut samples = Vec::with_capacity(501);
        for i in 0..521 {
            let req = request.clone();
            let start = Instant::now();
            let _response = store.batch_txn_sync(req).unwrap();
            let elapsed = start.elapsed();
            if i >= 20 {
                samples.push(elapsed.as_nanos());
            }
            for w in &mut watches {
                assert_eq!(drain(w, usize::MAX), keys);
            }
        }
        assert_eq!(store.stats().watch_buffer_bytes, 0);
        samples.sort_unstable();
        eprintln!(
            "subscribers={subscribers} keys={keys} writer_p50_ns={} writer_p99_ns={}",
            samples.get(250).unwrap(),
            samples.get(495).unwrap()
        );
    }
}
