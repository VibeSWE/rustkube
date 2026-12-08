//! Deterministic allocation budget for a full `410 Gone` relist.
//!
//! A relist of `N` objects must not materialize extra flat `BTreeMap` copies
//! of the whole cache: the previous state is read from the existing namespace
//! buckets and the next state is the namespace map that is committed anyway.
//! Counted per thread (`CountingAlloc`), so libtest's other threads never
//! pollute the measurement; the test runs on Tokio's current-thread runtime so
//! the reflector task is polled on the measuring thread.

#![allow(clippy::unwrap_used, clippy::panic)]

use core::time::Duration;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use rk_api_meta::Status;
use rk_client_api::ClientWatchEvent;
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_informer::{
    BackoffConfig, IndexDef, InformerClock, InformerConfig, InformerEvent, ManualClock,
    OverflowPolicy, SharedIndexInformer, ShutdownController, SubscriptionConfig,
};

use crate::support::TestPod;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

struct CountingAlloc;

#[inline]
fn record(bytes: usize) {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        if let Ok(()) = BYTES.try_with(|c| c.set(c.get().saturating_add(bytes))) {}
    }
}

// SAFETY: every method forwards unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only extra work is per-thread counter updates.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record(l.size());
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record(l.size());
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record(new_size.saturating_sub(l.size()));
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn counting_start() {
    ALLOCS.with(|c| c.set(0));
    BYTES.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
}

fn counting_stop() -> (usize, usize) {
    COUNTING.with(|on| on.set(false));
    (ALLOCS.with(Cell::get), BYTES.with(Cell::get))
}

fn pod(i: usize, rv: usize, phase: &str) -> TestPod {
    let ns = if i % 2 == 0 { "default" } else { "kube-system" };
    TestPod::new(ns, &format!("pod-{i:04}"), &rv.to_string())
        .with_label("app", "web")
        .with_owner("rs-1")
        .with_phase(phase)
}

#[tokio::test]
async fn relist_allocation_budget() {
    const N: usize = 1000;
    // Measured for N=1000: 3_002_762 B before, 2_813_850 B after (no extra flat
    // B-tree copies of the cache). The budget sits between the two.
    const BUDGET: usize = 2_900_000;
    let mock = MockClient::new();
    for i in 0..N {
        pod(i, i + 1, "Pending").seed_into(&mock);
    }
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);

    let clock = ManualClock::instant();
    let cfg = InformerConfig::new()
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(1),
            max: Duration::from_millis(4),
            multiplier_x100: 200,
            jitter_percent: 0,
            seed: 7,
        });
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    informer.add_index(IndexDef::by_owner_uid()).unwrap();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(N + 8).with_overflow_policy(OverflowPolicy::Wait))
        .unwrap();

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.unwrap();
    for _ in 0..N {
        let _ = sub.recv().await.unwrap();
    }

    // Every object changes, so the relist classifies each one as `Modified`.
    for i in 0..N {
        pod(i, N + i + 10, "Running").seed_into(&mock);
    }
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w2_rx);

    counting_start();
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("compacted RV")));
    let mut modified = 0;
    while modified < N {
        if matches!(sub.recv().await.unwrap(), InformerEvent::Modified { .. }) {
            modified += 1;
        }
    }
    let (allocs, bytes) = counting_stop();
    // Budget: two extra flat B-tree copies of the cache would blow this.
    assert!(
        bytes <= BUDGET,
        "relist N={N}: allocs={allocs} bytes={bytes}"
    );

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w2_tx);
}

#[tokio::test]
async fn resync_allocation_budget() {
    const N: usize = 1000;
    // Measured for N=1000: 37_824 B before (intermediate `Vec<Arc<T>>` plus
    // `Vec<InformerEvent<T>>`), 29_824 B after (one event vector only).
    const BUDGET: usize = 31_000;
    let mock = MockClient::new();
    for i in 0..N {
        pod(i, i + 1, "Pending").seed_into(&mock);
    }
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let clock = ManualClock::paused();
    let cfg = InformerConfig::new()
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_resync_period(Some(Duration::from_secs(10)));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let mut sub = informer
        .subscribe(SubscriptionConfig::new(N + 8).with_overflow_policy(OverflowPolicy::Wait))
        .unwrap();

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.unwrap();
    for _ in 0..N {
        let _ = sub.recv().await.unwrap();
    }

    counting_start();
    clock.advance(Duration::from_secs(10));
    let mut resynced = 0;
    while resynced < N {
        if matches!(sub.recv().await.unwrap(), InformerEvent::Resync(_)) {
            resynced += 1;
        }
    }
    let (allocs, bytes) = counting_stop();
    assert!(
        bytes <= BUDGET,
        "resync N={N}: allocs={allocs} bytes={bytes}"
    );

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w_tx);
}
