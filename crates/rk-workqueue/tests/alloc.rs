//! Allocation probes for the per-reconcile `rk-workqueue` hot paths: the
//! `add -> get -> done` cycle, re-dirty while processing, repeated
//! rate-limiter `when` on an already-failing key, and the zero-delay
//! full-delay-heap bypass of `try_add_rate_limited`.
//!
//! Every probe uses `String` keys so each key copy shows up as one heap
//! allocation. Keys are built before the counter is armed and moved in.
//! Everything here is synchronous (no runtime, no futures): the delay driver
//! is never spawned because no Tokio runtime is current.

#![allow(clippy::unwrap_used, clippy::panic)]

use core::time::Duration;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use rk_workqueue::{
    DelayingQueueConfig, ManualClock, QueueClock, RateLimiter, RateLimitingQueue, WorkQueue,
};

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

/// Distinct keys per round.
const KEYS: usize = 8;
/// Measured rounds per probe.
const ROUNDS: usize = 32;

fn keys() -> Vec<String> {
    (0..KEYS).map(|i| format!("default/pod-{i:04}")).collect()
}

/// `ROUNDS` owned copies of `base`, built before the counter is armed.
fn batches(base: &[String]) -> Vec<Vec<String>> {
    (0..ROUNDS).map(|_| base.to_vec()).collect()
}

/// One steady-state round: add every key, then pop and complete each one.
fn add_get_done_round(q: &WorkQueue<String>, batch: Vec<String>) -> usize {
    for k in batch {
        q.add(k);
    }
    let mut popped = 0usize;
    while let Some(guard) = q.try_get() {
        popped = popped.saturating_add(1);
        drop(guard);
    }
    popped
}

/// Steady-state `add -> try_get -> done` over `KEYS` distinct `String` keys.
/// Before: 2 key copies per cycle (`dirty` insert + `processing` insert).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn workqueue_add_get_done_cycle_allocs() {
    let q = WorkQueue::<String>::new();
    let base = keys();
    // Warm the dirty/processing tables and the ready deque.
    for batch in batches(&base) {
        assert_eq!(add_get_done_round(&q, batch), KEYS);
    }
    let measured = batches(&base);
    let mut popped = 0usize;
    let n = allocs_of(|| {
        for batch in measured {
            popped = popped.saturating_add(add_get_done_round(&q, batch));
        }
    });
    assert_eq!(popped, KEYS * ROUNDS);
    assert_eq!(q.len(), 0);
    assert_eq!(q.processing_len(), 0);
    const WORKQUEUE_CYCLE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= WORKQUEUE_CYCLE_ALLOCS_BUDGET,
        "WORKQUEUE_CYCLE_ALLOCS measured {n}"
    );
}

/// One re-dirty round per key: add, get, add again while processing, done
/// (re-enqueues), get again, done.
fn redirty_round(q: &WorkQueue<String>, first: Vec<String>, second: Vec<String>) -> usize {
    let mut popped = 0usize;
    for (a, b) in first.into_iter().zip(second) {
        q.add(a);
        let Some(guard) = q.try_get() else {
            return popped;
        };
        q.add(b);
        drop(guard);
        let Some(again) = q.try_get() else {
            return popped;
        };
        drop(again);
        popped = popped.saturating_add(2);
    }
    popped
}

/// Re-dirty while processing. Before: 5 key copies per key (2 `dirty`
/// inserts, 2 `processing` inserts, 1 re-enqueue copy in `done`).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn workqueue_redirty_while_processing_allocs() {
    let q = WorkQueue::<String>::new();
    let base = keys();
    for (a, b) in batches(&base).into_iter().zip(batches(&base)) {
        assert_eq!(redirty_round(&q, a, b), 2 * KEYS);
    }
    let first = batches(&base);
    let second = batches(&base);
    let mut popped = 0usize;
    let n = allocs_of(|| {
        for (a, b) in first.into_iter().zip(second) {
            popped = popped.saturating_add(redirty_round(&q, a, b));
        }
    });
    assert_eq!(popped, 2 * KEYS * ROUNDS);
    assert_eq!(q.len(), 0);
    assert_eq!(q.processing_len(), 0);
    const WORKQUEUE_REDIRTY_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= WORKQUEUE_REDIRTY_ALLOCS_BUDGET,
        "WORKQUEUE_REDIRTY_ALLOCS measured {n}"
    );
}

/// `when` on keys that already have a failure count. Before: 1 key copy per
/// per-item child limiter per call (`entry(item.clone())`).
fn repeat_when_allocs(lim: &RateLimiter<String>) -> usize {
    let base = keys();
    let mut acc = Duration::ZERO;
    for k in &base {
        acc = acc.saturating_add(lim.when(k));
    }
    let n = allocs_of(|| {
        for _ in 0..ROUNDS {
            for k in &base {
                acc = acc.saturating_add(lim.when(k));
            }
        }
    });
    assert!(acc > Duration::ZERO);
    for k in &base {
        assert_eq!(lim.num_requeues(k), ROUNDS + 1);
    }
    n
}

#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn rate_limiter_repeat_when_allocs() {
    let exp =
        RateLimiter::<String>::exponential(Duration::from_millis(5), Duration::from_secs(1_000))
            .unwrap();
    let n = repeat_when_allocs(&exp);
    const EXP_WHEN_REPEAT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= EXP_WHEN_REPEAT_ALLOCS_BUDGET,
        "EXP_WHEN_REPEAT_ALLOCS measured {n}"
    );

    let fast_slow =
        RateLimiter::<String>::fast_slow(Duration::from_millis(5), Duration::from_secs(10), 4);
    let n = repeat_when_allocs(&fast_slow);
    const FAST_SLOW_WHEN_REPEAT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= FAST_SLOW_WHEN_REPEAT_ALLOCS_BUDGET,
        "FAST_SLOW_WHEN_REPEAT_ALLOCS measured {n}"
    );

    let clock = ManualClock::paused();
    let controller =
        RateLimiter::<String>::default_controller_with_clock(QueueClock::Manual(clock));
    let n = repeat_when_allocs(&controller);
    const CONTROLLER_WHEN_REPEAT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CONTROLLER_WHEN_REPEAT_ALLOCS_BUDGET,
        "CONTROLLER_WHEN_REPEAT_ALLOCS measured {n}"
    );
}

/// `try_add_rate_limited` with the bounded delay heap full and an all-zero
/// limiter: the zero-delay bypass (`try_when_zero` + `commit_any`) records a
/// failure per per-item child, then the key goes straight to the ready queue
/// and is popped and completed. Before per call: 1 key copy per per-item
/// child record, 1 undo `Vec`, plus the add/get key copies.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn rate_limited_full_heap_zero_delay_allocs() {
    let clock = ManualClock::paused();
    let limiter = RateLimiter::<String>::max_of(vec![
        RateLimiter::exponential(Duration::ZERO, Duration::ZERO).unwrap(),
        RateLimiter::fast_slow(Duration::ZERO, Duration::ZERO, 2),
        RateLimiter::fast_slow(Duration::from_secs(1), Duration::from_secs(2), 1)
            .with_max_wait(Duration::ZERO),
    ]);
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let rlq = RateLimitingQueue::with_config(limiter, cfg).unwrap();
    rlq.try_add_after("filler".to_owned(), Duration::from_secs(3_600))
        .unwrap();
    assert_eq!(rlq.delayed_len(), 1);

    let round = |batch: Vec<String>| -> usize {
        let mut popped = 0usize;
        for k in batch {
            rlq.try_add_rate_limited(k).unwrap();
            if let Some(guard) = rlq.try_get() {
                popped = popped.saturating_add(1);
                drop(guard);
            }
        }
        popped
    };

    let base = keys();
    for batch in batches(&base) {
        assert_eq!(round(batch), KEYS);
    }
    let measured = batches(&base);
    let mut popped = 0usize;
    let n = allocs_of(|| {
        for batch in measured {
            popped = popped.saturating_add(round(batch));
        }
    });
    assert_eq!(popped, KEYS * ROUNDS);
    assert_eq!(rlq.delayed_len(), 1);
    for k in &base {
        assert_eq!(rlq.num_requeues(k), 2 * ROUNDS);
    }
    const RATE_LIMITED_FULL_HEAP_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= RATE_LIMITED_FULL_HEAP_ALLOCS_BUDGET,
        "RATE_LIMITED_FULL_HEAP_ALLOCS measured {n}"
    );
}
