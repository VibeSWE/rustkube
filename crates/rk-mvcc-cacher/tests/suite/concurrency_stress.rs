//! Real-thread concurrency stress for `MvccCacher` (no simulator):
//!
//! * N writer threads run client-go-style CAS increments on hot counters;
//! * paginating readers continuously verify that every chunked `LIST` is an atomic
//!   snapshot (pinned revision, no duplicates/gaps, exact `remaining_item_count`)
//!   while writes race underneath;
//! * fast watchers parked on real thread wakers must see every event exactly once
//!   with strictly increasing revisions and a consistent `prev` chain;
//! * a deliberately slow watcher with a tiny queue must get a deterministic
//!   `410 Gone` after a gap-free prefix — and writers must never stall on it.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use rk_mvcc_cacher::{MvccCacher, MvccConfig, MvccWatch, WatchOptions};
use rk_store_api::{
    Bytes, KvEntry, KvStore, Revision, StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};

const WRITERS: usize = 4;
const OPS_PER_WRITER: usize = 400;
const COUNTERS: usize = 6;
const PREFIX: &[u8] = b"/registry/stress/";

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn key(i: usize) -> String {
    format!("/registry/stress/c{i}")
}

fn parse(e: &KvEntry) -> u64 {
    std::str::from_utf8(&e.value).unwrap().parse().unwrap()
}

/// Blocking next-event on a real thread waker; `None` once `stop` is set and idle.
fn next_blocking(w: &mut MvccWatch, stop: &AtomicBool) -> Option<Result<WatchEvent, StoreError>> {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match w.poll_event(&mut cx) {
            Poll::Ready(r) => return Some(r),
            Poll::Pending if stop.load(Ordering::SeqCst) => return None,
            Poll::Pending => thread::park_timeout(Duration::from_millis(20)),
        }
    }
}

#[test]
fn concurrent_cas_pagination_and_watch() {
    let total_ops = WRITERS * OPS_PER_WRITER;
    let store = MvccCacher::with_config(MvccConfig {
        // A reader can be descheduled between pages while the other leases
        // every new revision. Keep the initial snapshot and every commit so
        // this test exercises atomic pagination. proptest_mvcc covers eviction.
        pin_capacity: total_ops + 1,
        watch_queue_capacity: 1 << 16,
        ..MvccConfig::default()
    });
    for i in 0..COUNTERS {
        store.txn_sync(TxnRequest::create(key(i), "0")).unwrap();
    }
    // Filler keys so pagination spans many pages.
    for i in 0..40 {
        store
            .txn_sync(TxnRequest::create(format!("/registry/stress/f{i:02}"), "x"))
            .unwrap();
    }
    let start = store.current_revision();
    let final_rev = Revision(start.get() + total_ops as u64);
    let writers_done = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(WRITERS + 6));

    thread::scope(|s| {
        // Fast watchers.
        let mut watchers = Vec::new();
        for _ in 0..2 {
            let mut w = store
                .subscribe_with(
                    PREFIX,
                    start,
                    WatchOptions {
                        queue_capacity: 1 << 16,
                        bookmarks: false,
                    },
                )
                .unwrap();
            let (b, done) = (barrier.clone(), writers_done.clone());
            watchers.push(s.spawn(move || {
                b.wait();
                let mut last = start;
                let mut state: BTreeMap<Bytes, u64> = BTreeMap::new();
                let mut n = 0usize;
                while last < final_rev {
                    match next_blocking(&mut w, &done) {
                        Some(Ok(WatchEvent::Modified { entry, prev })) => {
                            assert_eq!(
                                entry.mod_rev.get(),
                                last.get() + 1,
                                "dense, in order, exactly once"
                            );
                            assert_eq!(parse(&entry), parse(&prev) + 1, "prev chain");
                            if let Some(seen) = state.get(&entry.key) {
                                assert_eq!(
                                    *seen,
                                    prev.mod_rev.get(),
                                    "prev matches last seen version"
                                );
                            }
                            state.insert(entry.key.clone(), entry.mod_rev.get());
                            last = entry.mod_rev;
                            n += 1;
                        }
                        Some(other) => panic!("unexpected {other:?}"),
                        None => panic!("watcher idle before final revision ({last} < {final_rev})"),
                    }
                }
                n
            }));
        }

        // Slow watcher with a tiny queue: gap-free prefix then 410.
        {
            let mut w = store
                .subscribe_with(
                    PREFIX,
                    start,
                    WatchOptions {
                        queue_capacity: 4,
                        bookmarks: false,
                    },
                )
                .unwrap();
            let b = barrier.clone();
            s.spawn(move || {
                b.wait();
                let mut last = start;
                thread::sleep(Duration::from_millis(30));
                loop {
                    match w.try_next() {
                        Ok(Some(ev)) => {
                            assert_eq!(ev.rev().get(), last.get() + 1, "gap-free before overflow");
                            last = ev.rev();
                            thread::sleep(Duration::from_millis(2));
                        }
                        Ok(None) if last >= final_rev => return,
                        Ok(None) => thread::sleep(Duration::from_millis(1)),
                        Err(StoreError::Transient(why))
                            if why == rk_store_api::WATCH_OVERFLOWED =>
                        {
                            assert_eq!(w.position(), last, "overflow keeps last delivered RV");
                            return;
                        }
                        Err(StoreError::Compacted {
                            requested,
                            compacted,
                        }) => {
                            assert_eq!(requested, last, "410 names the last delivered RV");
                            assert!(compacted > requested);
                            return;
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }

        // Paginating readers.
        for r in 0..2 {
            let (store, b, done) = (store.clone(), barrier.clone(), writers_done.clone());
            s.spawn(move || {
                b.wait();
                let mut lists = 0;
                while !done.load(Ordering::SeqCst) || lists < 5 {
                    let first = store.list_page_counted(PREFIX, None, 3 + r, None).unwrap();
                    let rev = first.page.rev;
                    let expected_total =
                        first.page.entries.len() as u64 + first.remaining_item_count;
                    let mut got: Vec<KvEntry> = first.page.entries.clone();
                    let mut after = first.page.continue_after;
                    while let Some(a) = after {
                        let p = store
                            .list_page_counted(PREFIX, Some(&a), 3 + r, Some(rev))
                            .unwrap();
                        assert_eq!(p.page.rev, rev);
                        assert_eq!(
                            got.len() as u64 + p.page.entries.len() as u64 + p.remaining_item_count,
                            expected_total
                        );
                        got.extend(p.page.entries);
                        after = p.page.continue_after;
                    }
                    assert_eq!(got.len() as u64, expected_total);
                    assert!(
                        got.windows(2).all(|w| w[0].key < w[1].key),
                        "sorted, no duplicates"
                    );
                    assert!(
                        got.iter().all(|e| e.mod_rev <= rev),
                        "nothing newer than the snapshot"
                    );
                    // The one-shot list at the same revision is identical (atomicity).
                    let whole = store.list_page_counted(PREFIX, None, 0, Some(rev)).unwrap();
                    assert_eq!(whole.page.entries, got);
                    lists += 1;
                }
            });
        }

        // Writers: CAS increments with RetryOnConflict.
        let mut writer_handles = Vec::new();
        for wi in 0..WRITERS {
            let (store, b) = (store.clone(), barrier.clone());
            writer_handles.push(s.spawn(move || {
                b.wait();
                let t0 = Instant::now();
                let mut conflicts = 0u64;
                for op in 0..OPS_PER_WRITER {
                    let k = key((wi * 7 + op) % COUNTERS);
                    loop {
                        let (cur, _) = store.get_sync(k.as_bytes(), None).unwrap();
                        let cur = cur.unwrap();
                        let req = TxnRequest::update(
                            k.clone(),
                            cur.mod_rev,
                            (parse(&cur) + 1).to_string(),
                        );
                        match store.txn_sync(req).unwrap() {
                            TxnOutcome::Committed { .. } => break,
                            TxnOutcome::Conflict { .. } => conflicts += 1,
                        }
                    }
                }
                (t0.elapsed(), conflicts)
            }));
        }
        barrier.wait();
        let mut conflicts = 0;
        for h in writer_handles {
            let (elapsed, c) = h.join().unwrap();
            conflicts += c;
            assert!(
                elapsed < Duration::from_secs(20),
                "writers never stall on slow watchers ({elapsed:?})"
            );
        }
        writers_done.store(true, Ordering::SeqCst);
        for h in watchers {
            assert_eq!(h.join().unwrap(), total_ops);
        }
        println!("stress: {total_ops} commits, {conflicts} CAS conflicts retried");
    });

    let sum: u64 = (0..COUNTERS)
        .map(|i| parse(&store.get_sync(key(i).as_bytes(), None).unwrap().0.unwrap()))
        .sum();
    assert_eq!(sum, total_ops as u64, "zero lost updates");
    assert_eq!(store.current_revision(), final_rev, "dense revisions");
    let stats = store.stats();
    assert_eq!(stats.lease_capacity_evictions, 0);
    assert!(stats.watch_overflows >= 1, "slow watcher overflowed");
    assert_eq!(stats.watchers, 0, "all cursors deregistered");
    assert!(
        stats.pin_hits > 0,
        "continuations served from pinned snapshots"
    );
}

/// Latest reads (`at = None`) capture an immutable head snapshot and must never fail
/// with `410 Gone`, no matter how aggressively explicit compaction and implicit ring
/// eviction advance the floor underneath them.
#[test]
fn latest_reads_never_see_spurious_410_under_compaction() {
    const READERS: usize = 6;
    const KEYS: usize = 32;
    let store = MvccCacher::with_config(MvccConfig {
        ring_max_events: 16,
        ..MvccConfig::default()
    });
    for i in 0..KEYS {
        store
            .txn_sync(TxnRequest::create(format!("/registry/latest/k{i:02}"), "0"))
            .unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(READERS + 2));
    let spurious = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reads = Arc::new(std::sync::atomic::AtomicU64::new(0));
    thread::scope(|s| {
        for r in 0..READERS {
            let (store, b, stop, spurious, reads) = (
                store.clone(),
                barrier.clone(),
                stop.clone(),
                spurious.clone(),
                reads.clone(),
            );
            s.spawn(move || {
                b.wait();
                let mut i = r;
                while !stop.load(Ordering::Relaxed) {
                    i += 1;
                    let k = format!("/registry/latest/k{:02}", i % KEYS);
                    match store.get_sync(k.as_bytes(), None) {
                        Ok((e, at)) => assert!(e.unwrap().mod_rev <= at),
                        Err(StoreError::Compacted { .. }) => {
                            spurious.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("{e}"),
                    }
                    let start_after =
                        (i % 3 == 0).then(|| format!("/registry/latest/k{:02}", i % KEYS));
                    match store.list_page_counted(
                        b"/registry/latest/",
                        start_after.as_deref().map(str::as_bytes),
                        1 + i % 7,
                        None,
                    ) {
                        Ok(p) => assert!(p.page.entries.iter().all(|e| e.mod_rev <= p.page.rev)),
                        Err(StoreError::Compacted { .. }) => {
                            spurious.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("{e}"),
                    }
                    reads.fetch_add(2, Ordering::Relaxed);
                }
            });
        }
        // Compactor: chase the head continuously.
        {
            let (store, b, stop) = (store.clone(), barrier.clone(), stop.clone());
            s.spawn(move || {
                b.wait();
                while !stop.load(Ordering::Relaxed) {
                    store.compact_sync(store.current_revision());
                    thread::yield_now();
                }
            });
        }
        // Writer (main scope thread).
        barrier.wait();
        let t0 = Instant::now();
        let mut n = 0u64;
        while t0.elapsed() < Duration::from_millis(1500) || n < 5_000 {
            let k = format!("/registry/latest/k{:02}", n as usize % KEYS);
            store.txn_sync(TxnRequest::put(k, n.to_string())).unwrap();
            n += 1;
        }
        stop.store(true, Ordering::SeqCst);
    });
    let reads = reads.load(Ordering::SeqCst);
    assert!(reads > 0, "readers made progress");
    assert_eq!(
        spurious.load(Ordering::SeqCst),
        0,
        "spurious 410s on latest reads ({reads} reads)"
    );
    assert!(
        store.compacted_revision() > Revision::INITIAL,
        "floor advanced during the run"
    );
}
