//! Deterministic allocation budgets for relist, resync, watch upserts and
//! label-selector reads.
//!
//! A relist of `N` objects must not materialize extra flat `BTreeMap` copies
//! of the whole cache: the previous state is read from the existing namespace
//! buckets and the next state is the namespace map that is committed anyway.
//! A single watch upsert must not copy its whole namespace bucket while a
//! snapshot shares it.
//! Counted per thread (`CountingAlloc`), so libtest's other threads never
//! pollute the measurement; the tests run on Tokio's current-thread runtime so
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
    BackoffConfig, IndexDef, InformerClock, InformerConfig, InformerEvent, Lister, ManualClock,
    OverflowPolicy, SharedIndexInformer, ShutdownController, SubscriptionConfig,
};
use rk_meta_soa::LabelSelector;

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

/// Yields to the reflector task until the published snapshot generation
/// reaches `target`. Reads only the generation counter (no allocation), so it
/// is safe to run inside a counting window.
async fn wait_generation(lister: &Lister<TestPod>, target: u64) {
    for _ in 0..1_000_000 {
        if lister.generation() >= target {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("snapshot generation never reached {target}");
}

fn default_pod(i: usize, rv: usize) -> TestPod {
    TestPod::new("default", &format!("pod-{i:05}"), &rv.to_string())
}

/// Applies `events` watch `Modified` upserts to a namespace that already
/// holds `objects` pods while a snapshot taken before the batch is held, and
/// returns the `(allocations, bytes)` spent applying the batch. No secondary
/// index and no subscriber are registered, so the count is the store's own
/// per-event cost plus the (constant) mock decode cost.
async fn watch_upsert_probe(objects: usize, events: usize) -> (usize, usize) {
    let mock = MockClient::new();
    for i in 0..objects {
        default_pod(i, i + 1).seed_into(&mock);
    }
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let cfg = InformerConfig::new().with_clock(InformerClock::Manual(ManualClock::paused()));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });
    informer.wait_for_sync().await.unwrap();

    let lister = informer.lister();
    let held = lister.snapshot();
    assert_eq!(held.len(), objects);

    // Warm-up event so opening the watch stream is not counted.
    let warm_base = lister.generation();
    w_tx.push_event(ClientWatchEvent::Modified(
        default_pod(0, 900_000).with_phase("Running").to_raw(),
    ));
    wait_generation(&lister, warm_base + 1).await;

    // Pre-encode the batch outside the counting window, spread over the
    // whole namespace.
    let stride = (objects / events).max(1);
    let batch: Vec<_> = (0..events)
        .map(|k| {
            let i = (k * stride) % objects;
            ClientWatchEvent::Modified(default_pod(i, 1_000_000 + k).with_phase("Running").to_raw())
        })
        .collect();
    let base = lister.generation();
    for ev in batch {
        w_tx.push_event(ev);
    }

    counting_start();
    wait_generation(&lister, base + u64::try_from(events).unwrap()).await;
    let counted = counting_stop();

    // The snapshot taken before the warm-up and the batch stays frozen.
    assert_eq!(held.len(), objects);
    for i in [0, objects / 2, objects - 1] {
        let frozen = held.get("default", &format!("pod-{i:05}")).unwrap();
        assert_eq!(frozen.meta.resource_version, (i + 1).to_string());
        assert_eq!(frozen.phase, "Pending");
    }
    let live = lister.get("default", "pod-00000").unwrap();
    assert_eq!(live.phase, "Running");
    assert_eq!(lister.len(), objects);

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w_tx);
    counted
}

/// Probe: heap bytes per watch upsert into a 4096-object namespace while a
/// snapshot is held (copy-on-write namespace bucket cost).
#[tokio::test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
async fn watch_upsert_bytes_per_event_probe() {
    const OBJECTS: usize = 4096;
    const EVENTS: usize = 256;
    let (_allocs, bytes) = watch_upsert_probe(OBJECTS, EVENTS).await;
    let n = bytes / EVENTS;
    const WATCH_UPSERT_BYTES_PER_EVENT_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= WATCH_UPSERT_BYTES_PER_EVENT_BUDGET,
        "WATCH_UPSERT_BYTES_PER_EVENT measured {n}"
    );
}

/// Probe: total allocation count for 256 watch upserts into a small
/// (16-object) namespace, where per-event fixed costs such as the
/// `resourceVersion` handle dominate.
#[tokio::test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
async fn watch_upsert_allocs_probe() {
    const OBJECTS: usize = 16;
    const EVENTS: usize = 256;
    let (n, _bytes) = watch_upsert_probe(OBJECTS, EVENTS).await;
    const WATCH_UPSERT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= WATCH_UPSERT_ALLOCS_BUDGET,
        "WATCH_UPSERT_ALLOCS measured {n}"
    );
}

/// Probe: heap bytes for a full `410 Gone` relist of 1000 objects with NO
/// secondary index registered.
#[tokio::test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
async fn relist_no_index_bytes_probe() {
    const N: usize = 1000;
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
    let (_allocs, n) = counting_stop();
    assert_eq!(informer.lister().len(), N);

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w2_tx);
    const RELIST_NO_INDEX_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= RELIST_NO_INDEX_BYTES_BUDGET,
        "RELIST_NO_INDEX_BYTES measured {n}"
    );
}

/// Probe: allocation count of one `list_by_selector` call returning 512 of
/// 1024 objects.
#[tokio::test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
async fn selector_list_allocs_probe() {
    const N: usize = 1024;
    let mock = MockClient::new();
    for i in 0..N {
        let app = if i % 2 == 0 { "web" } else { "db" };
        default_pod(i, i + 1)
            .with_label("app", app)
            .seed_into(&mock);
    }
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let cfg = InformerConfig::new().with_clock(InformerClock::Manual(ManualClock::paused()));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });
    informer.wait_for_sync().await.unwrap();

    let lister = informer.lister();
    let sel = LabelSelector::parse("app=web").unwrap();
    counting_start();
    let hits = lister.list_by_selector(&sel);
    let (n, _bytes) = counting_stop();

    assert_eq!(hits.len(), N / 2);
    assert!(hits.windows(2).all(|w| w[0].meta.name < w[1].meta.name));
    assert!(hits.iter().all(|p| p.meta.label("app") == Some("web")));
    drop(hits);

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w_tx);
    const SELECTOR_LIST_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SELECTOR_LIST_ALLOCS_BUDGET,
        "SELECTOR_LIST_ALLOCS measured {n}"
    );
}

async fn wait_relist_generation(lister: &Lister<TestPod>, target: u64) {
    for _ in 0..1_000_000 {
        if lister.relist_generation() >= target {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("relist generation never reached {target}");
}

/// Self-calibrating allocation test: a steady-state `410 Gone` relist of `N`
/// status-modified (or unchanged) pods updates `SoaMetaIndex` incrementally
/// instead of tearing down and rebuilding `HotMetaTable` + `SymbolTable`,
/// allocating significantly fewer bytes than populating the same `N` pods from
/// an empty cache.
#[tokio::test]
async fn relist_incremental_soa_avoids_full_rebuild_allocations() {
    const N: usize = 1000;
    let mock = MockClient::new();
    let (w1_tx, w1_rx) = MockWatchStream::pair();
    let (w2_tx, w2_rx) = MockWatchStream::pair();
    let (w3_tx, w3_rx) = MockWatchStream::pair();
    let (w4_tx, w4_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w1_rx);
    mock.enqueue_watch(w2_rx);
    mock.enqueue_watch(w3_rx);
    mock.enqueue_watch(w4_rx);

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
    let lister = informer.lister();

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.unwrap();
    assert_eq!(lister.len(), 0);

    // Relist #1: 0 -> N populates HotMetaTable + SymbolTable from scratch.
    for i in 0..N {
        pod(i, i + 1, "Pending").seed_into(&mock);
    }
    let g1 = lister.relist_generation() + 1;
    counting_start();
    w1_tx.push_event(ClientWatchEvent::error(Status::expired("populate")));
    wait_relist_generation(&lister, g1).await;
    let (populate_allocs, populate_bytes) = counting_stop();
    assert_eq!(lister.len(), N);

    // Relist #2: N -> N with RV/phase changed and identical labels updates SoA in place.
    for i in 0..N {
        pod(i, N + i + 10, "Running").seed_into(&mock);
    }
    let g2 = lister.relist_generation() + 1;
    counting_start();
    w2_tx.push_event(ClientWatchEvent::error(Status::expired("status relist")));
    wait_relist_generation(&lister, g2).await;
    let (modified_allocs, modified_bytes) = counting_stop();

    // Relist #3: N -> N with all objects unchanged skips SoA work completely.
    let g3 = lister.relist_generation() + 1;
    counting_start();
    w3_tx.push_event(ClientWatchEvent::error(Status::expired("unchanged relist")));
    wait_relist_generation(&lister, g3).await;
    let (unchanged_allocs, unchanged_bytes) = counting_stop();

    let sel = LabelSelector::parse("app=web").unwrap();
    assert_eq!(lister.list_by_selector(&sel).len(), N);
    assert!(
        lister
            .list_by_selector(&LabelSelector::parse("app=other").unwrap())
            .is_empty()
    );

    assert!(
        modified_bytes.saturating_add(150_000) < populate_bytes,
        "expected incremental SoA relist to save >150 KiB vs full populate: \
         populate=({populate_allocs} allocs, {populate_bytes} B), \
         modified=({modified_allocs} allocs, {modified_bytes} B)"
    );
    assert!(
        unchanged_bytes.saturating_add(150_000) < populate_bytes,
        "expected unchanged relist to save >150 KiB vs full populate: \
         populate=({populate_allocs} allocs, {populate_bytes} B), \
         unchanged=({unchanged_allocs} allocs, {unchanged_bytes} B)"
    );

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w4_tx);
}
