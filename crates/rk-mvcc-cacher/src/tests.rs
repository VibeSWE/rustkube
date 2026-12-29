//! Unit tests: MVCC semantics, historical reads, pagination, watch hub, overflow.

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll, Wake};

use rk_store_api::{TxnReturnFlags, WatchCursor, WatchEvent};

use super::*;

/// Every `KvStore` future completes on first poll.
fn now<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("MvccCacher futures must be ready on first poll"),
    }
}

fn put(s: &MvccCacher, k: &str, v: &str) -> Revision {
    s.txn_sync(TxnRequest::put(k.to_owned(), v.to_owned()))
        .unwrap()
        .committed_rev()
        .unwrap()
}

fn del(s: &MvccCacher, k: &str) -> Revision {
    s.txn_sync(TxnRequest::delete(k.to_owned(), None))
        .unwrap()
        .committed_rev()
        .unwrap()
}

fn keys(entries: &[KvEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|e| String::from_utf8(e.key.to_vec()).unwrap())
        .collect()
}

fn mix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Default)]
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn watch_observer_counts_replay_and_full_queues_but_not_live_delivery_or_shared_pressure() {
    static INIT: AtomicUsize = AtomicUsize::new(0);
    static INITIAL: AtomicUsize = AtomicUsize::new(0);
    static FULL: AtomicUsize = AtomicUsize::new(0);
    const PREFIX: &[u8] = b"/observer/";
    fn record(prefixes: &[Bytes], activity: WatchActivity) {
        match activity {
            WatchActivity::Initialized if prefixes.is_empty() => {
                INIT.fetch_add(1, Ordering::Relaxed);
            }
            WatchActivity::InitialEvents(n)
                if prefixes.first().is_some_and(|p| p.as_ref() == PREFIX) =>
            {
                INITIAL.fetch_add(n, Ordering::Relaxed);
            }
            WatchActivity::QueueFull if prefixes.first().is_some_and(|p| p.as_ref() == PREFIX) => {
                FULL.fetch_add(1, Ordering::Relaxed);
            }
            WatchActivity::Initialized
            | WatchActivity::InitialEvents(_)
            | WatchActivity::QueueFull => {}
        }
    }
    assert!(set_watch_observer(record));
    let s = MvccCacher::new();
    assert_eq!(INIT.load(Ordering::Relaxed), 0);
    s.record_initialized();
    assert_eq!(INIT.load(Ordering::Relaxed), 1);
    let before = s.current_revision();
    for i in 0..70 {
        put(&s, &format!("/observer/{i}"), "v");
    }
    let mut initial = s.watch_list(PREFIX).unwrap();
    let mut replay = s.subscribe(PREFIX, before).unwrap();
    for _ in 0..70 {
        assert!(initial.try_next().unwrap().is_some());
        assert!(replay.try_next().unwrap().is_some());
    }
    assert_eq!(INITIAL.load(Ordering::Relaxed), 140);
    let opts = WatchOptions {
        queue_capacity: 1,
        bookmarks: false,
    };
    let slow = s
        .subscribe_with(PREFIX, s.current_revision(), opts)
        .unwrap();
    put(&s, "/observer/a", "v");
    put(&s, "/observer/b", "v");
    assert!(slow.probe().is_dead());
    assert!(replay.try_next().unwrap().is_some());
    assert_eq!(INITIAL.load(Ordering::Relaxed), 140);
    assert_eq!(FULL.load(Ordering::Relaxed), 1);

    let limited = MvccCacher::builder()
        .config(MvccConfig {
            watch_buffer_max_bytes: 1,
            ..MvccConfig::default()
        })
        .build();
    let cursor = limited
        .subscribe(PREFIX, limited.current_revision())
        .unwrap();
    put(&limited, "/observer/a", "v");
    assert!(cursor.probe().is_dead());
    assert_eq!(FULL.load(Ordering::Relaxed), 1);
    assert_eq!(INIT.load(Ordering::Relaxed), 1);
    limited.record_initialized();
    assert_eq!(INIT.load(Ordering::Relaxed), 2);
}

#[test]
fn prefix_storage_estimate_is_bounded_to_the_snapshot_range() {
    let s = MvccCacher::new();
    put(&s, "/before", "excluded");
    put(&s, "/z", "also excluded");
    assert_eq!(s.snapshot().prefix_storage_estimate(b"/r/"), (0, 0));
    for i in 0..32 {
        put(&s, &format!("/r/{i:04}"), &"v".repeat(i + 1));
    }
    let small = s.snapshot();
    assert_eq!(small.prefix_storage_estimate(b"/r/"), (32, 528));
    for i in 0..2049 {
        put(&s, &format!("/r/{i:04}"), "three");
    }
    let large = s.snapshot();
    assert_eq!(large.prefix_storage_estimate(b"/r/"), (2049, 2049 * 5));
    for i in 0..2024 {
        del(&s, &format!("/r/{i:04}"));
    }
    assert_eq!(s.snapshot().prefix_storage_estimate(b"/r/"), (25, 125));
    assert_eq!(small.prefix_storage_estimate(b"/r/"), (32, 528));
    assert_eq!(large.prefix_storage_estimate(b"/r/"), (2049, 2049 * 5));
}

#[test]
fn cas_semantics_match_kubernetes() {
    let s = MvccCacher::new();
    assert_eq!(s.current_revision(), Revision::INITIAL);
    let c = s.txn_sync(TxnRequest::create("/r/a", "v1")).unwrap();
    let r1 = c.committed_rev().unwrap();
    assert_eq!(r1.get(), INITIAL_REVISION + 1);
    assert!(r1.is_fixed_width());
    match s.txn_sync(TxnRequest::create("/r/a", "dup")).unwrap() {
        TxnOutcome::Conflict { rev, current } => {
            assert_eq!(rev, r1);
            assert_eq!(current.unwrap().value, Bytes::from_static(b"v1"));
        }
        other => panic!("{other:?}"),
    }
    let r2 = s
        .txn_sync(TxnRequest::update("/r/a", r1, "v2"))
        .unwrap()
        .committed_rev()
        .unwrap();
    assert!(matches!(
        s.txn_sync(TxnRequest::update("/r/a", r1, "v3")).unwrap(),
        TxnOutcome::Conflict { .. }
    ));
    let (e, at) = s.get_sync(b"/r/a", None).unwrap();
    let e = e.unwrap();
    assert_eq!((e.create_rev, e.mod_rev, e.version, at), (r1, r2, 2, r2));
    assert_eq!(
        s.txn_sync(TxnRequest::delete("/r/zz", None)),
        Err(StoreError::NotFound)
    );
    assert!(matches!(
        s.txn_sync(TxnRequest::delete("/r/a", Some(r1))).unwrap(),
        TxnOutcome::Conflict { .. }
    ));
    // Return flags skip materialization.
    let out = s
        .txn_sync(
            TxnRequest::update("/r/a", r2, "v4").with_return_flags(TxnReturnFlags {
                return_prev: false,
                return_current: false,
            }),
        )
        .unwrap();
    assert!(matches!(
        out,
        TxnOutcome::Committed {
            prev: None,
            current: None,
            ..
        }
    ));
    // Recreate after delete resets create_rev/version.
    let rd = del(&s, "/r/a");
    let rc = put(&s, "/r/a", "again");
    let e = s.get_sync(b"/r/a", None).unwrap().0.unwrap();
    assert_eq!((e.create_rev, e.version), (rc, 1));
    assert_eq!(rc.get(), rd.get() + 1);
    // Fixed-width in-place RV stamping.
    let body = b"{\"rv\":\"0000000000000\"}".to_vec();
    let req = TxnRequest::put("/r/rv", body).with_rv_offset(7);
    let rev = s.txn_sync(req).unwrap().committed_rev().unwrap();
    let v = s.get_sync(b"/r/rv", None).unwrap().0.unwrap().value;
    assert_eq!(&v[7..20], rev.to_string().as_bytes());
    let bad = TxnRequest::put("/r/rv2", "short").with_rv_offset(3);
    assert_eq!(
        s.txn_sync(bad),
        Err(StoreError::Transient("invalid rv_offset"))
    );
    // Futures are ready immediately (runtime agnostic).
    assert_eq!(now(s.read_index()).unwrap(), s.current_revision());
    assert_eq!(
        now(s.get(b"/r/rv", Some(Revision(INITIAL_REVISION))))
            .unwrap()
            .0,
        None
    );
    assert!(matches!(
        now(s.get(b"/r/rv", Some(Revision(u64::MAX / 2)))),
        Err(StoreError::Transient(_))
    ));
}

/// Randomized differential test of historical `get` and `list_page` against a full
/// version-chain model, with compaction and pin/overlay paths.
#[test]
fn historical_reads_match_version_model() {
    for seed in 0..6u64 {
        let mut rng = seed;
        // Even seeds: a single lease slot, so historical continuations are served by
        // the overlay path under an overlay-backed lease.
        let cfg = MvccConfig {
            pin_capacity: if seed % 2 == 0 { 1 } else { 8 },
            ..MvccConfig::default()
        };
        let s = MvccCacher::with_config(cfg);
        // key -> [(rev, value-or-tombstone)]
        let mut model: BTreeMap<String, Vec<(u64, Option<String>)>> = BTreeMap::new();
        let at_model = |m: &BTreeMap<String, Vec<(u64, Option<String>)>>,
                        at: u64|
         -> BTreeMap<String, String> {
            m.iter()
                .filter_map(|(k, chain)| {
                    let i = chain.partition_point(|(r, _)| *r <= at);
                    if i == 0 {
                        None
                    } else {
                        chain[i - 1].1.clone().map(|v| (k.clone(), v))
                    }
                })
                .collect()
        };
        for step in 0..600u64 {
            let k = format!(
                "/p/{}/{:03}",
                ["a", "b"][(mix(&mut rng) % 2) as usize],
                mix(&mut rng) % 60
            );
            let exists = model
                .get(&k)
                .and_then(|c| c.last())
                .is_some_and(|(_, v)| v.is_some());
            let rev = if exists && mix(&mut rng).is_multiple_of(3) {
                (del(&s, &k).get(), None)
            } else {
                let v = format!("v{step}");
                (put(&s, &k, &v).get(), Some(v))
            };
            model.entry(k).or_default().push(rev);
            if step % 150 == 149 {
                let head = s.current_revision().get();
                s.compact_sync(Revision(head - 50 - mix(&mut rng) % 50));
            }
            if step % 7 == 0 {
                let head = s.current_revision().get();
                let floor = s.compacted_revision().get();
                let at = if mix(&mut rng).is_multiple_of(4) {
                    head
                } else {
                    floor + mix(&mut rng) % (head - floor + 1)
                };
                let want = at_model(&model, at);
                // Point reads.
                for probe in ["/p/a/001", "/p/b/017", "/p/a/059", "/p/b/000"] {
                    let got = s
                        .get_sync(probe.as_bytes(), Some(Revision(at)))
                        .unwrap()
                        .0
                        .map(|e| String::from_utf8(e.value.to_vec()).unwrap());
                    assert_eq!(
                        got.as_ref(),
                        want.get(probe),
                        "seed {seed} step {step} get {probe}@{at}"
                    );
                }
                // Paginated list at `at` with exact remaining counts.
                for prefix in ["/p/", "/p/a/", "/p/b/"] {
                    let want_keys: Vec<String> = want
                        .keys()
                        .filter(|k| k.starts_with(prefix))
                        .cloned()
                        .collect();
                    let mut got = Vec::new();
                    let mut after: Option<Bytes> = None;
                    loop {
                        let page = s
                            .list_page_counted(
                                prefix.as_bytes(),
                                after.as_deref(),
                                7,
                                Some(Revision(at)),
                            )
                            .unwrap();
                        assert_eq!(page.page.rev.get(), at);
                        got.extend(keys(&page.page.entries));
                        assert_eq!(
                            page.remaining_item_count as usize,
                            want_keys.len() - got.len(),
                            "seed {seed} remaining"
                        );
                        match page.page.continue_after {
                            Some(c) => after = Some(c),
                            None => break,
                        }
                    }
                    assert_eq!(got, want_keys, "seed {seed} step {step} list {prefix}@{at}");
                }
                // Below the floor: deterministic 410.
                if floor > INITIAL_REVISION {
                    assert!(matches!(
                        s.get_sync(b"/p/a/001", Some(Revision(floor - 1))),
                        Err(StoreError::Compacted { .. })
                    ));
                    assert!(matches!(
                        s.list_page_counted(b"/p/", None, 0, Some(Revision(floor - 1))),
                        Err(StoreError::Compacted { .. })
                    ));
                }
            }
        }
        let st = s.stats();
        assert!(st.overlay_reads > 0);
        if seed % 2 == 1 {
            assert!(st.pin_hits > 0, "continuations hit pinned snapshots");
        }
    }
}

#[test]
fn pagination_is_snapshot_consistent_under_writes() {
    let s = MvccCacher::new();
    for i in 0..50 {
        put(&s, &format!("/ns/{i:02}"), "x");
    }
    let p1 = s.list_page_counted(b"/ns/", None, 10, None).unwrap();
    assert_eq!((p1.page.entries.len(), p1.remaining_item_count), (10, 40));
    let snap_rev = p1.page.rev;
    // Concurrent churn: deletes inside and after the cursor, new keys everywhere.
    for i in 0..50 {
        if i % 3 == 0 {
            del(&s, &format!("/ns/{i:02}"));
        }
        put(&s, &format!("/ns/{i:02}x"), "late");
    }
    let mut all = keys(&p1.page.entries);
    let mut after = p1.page.continue_after;
    let mut expected_remaining = 40;
    while let Some(a) = after {
        let p = s
            .list_page_counted(b"/ns/", Some(&a), 10, Some(snap_rev))
            .unwrap();
        assert_eq!(
            p.page.rev, snap_rev,
            "continue stays on the pinned revision"
        );
        expected_remaining -= p.page.entries.len() as u64;
        assert_eq!(p.remaining_item_count, expected_remaining);
        all.extend(keys(&p.page.entries));
        after = p.page.continue_after;
    }
    let want: Vec<String> = (0..50).map(|i| format!("/ns/{i:02}")).collect();
    assert_eq!(all, want);
    assert!(s.stats().pin_hits >= 4);
    // Token helpers round-trip.
    let tok = encode_continue(snap_rev, b"/ns/09").unwrap();
    assert_eq!(
        decode_continue(&tok).unwrap(),
        (snap_rev, Bytes::from_static(b"/ns/09"))
    );
    assert!(decode_continue(b"123").is_err());
    // The empty storage key at a page boundary round-trips (token == bare RV).
    let tok = encode_continue(snap_rev, b"").unwrap();
    assert_eq!(tok.len(), REVISION_DIGITS);
    assert_eq!(decode_continue(&tok).unwrap(), (snap_rev, Bytes::new()));
    // Head listing reflects the churn.
    let head = s.list_page_counted(b"/ns/", None, 0, None).unwrap();
    assert_eq!(head.page.entries.len(), 50 - 17 + 50);
    assert_eq!(head.remaining_item_count, 0);
    // Compaction past a pinned page expires it deterministically.
    s.compact_sync(s.current_revision());
    assert!(matches!(
        s.list_page_counted(b"/ns/", Some(b"/ns/10"), 10, Some(snap_rev)),
        Err(StoreError::Compacted { .. })
    ));
    assert_eq!(s.stats().pins, 0);
}

struct Manual(AtomicU64);

impl Clock for Manual {
    fn now_monotonic_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_wall_ns(&self) -> u64 {
        0
    }
}

fn manual_store(cfg: MvccConfig) -> (MvccCacher, Arc<Manual>) {
    let clock = Arc::new(Manual(AtomicU64::new(0)));
    (
        MvccCacher::builder()
            .config(cfg)
            .clock(clock.clone())
            .build(),
        clock,
    )
}

#[allow(clippy::needless_pass_by_value)]
fn is_410(r: Result<CountedPage, StoreError>) -> bool {
    matches!(r, Err(StoreError::Compacted { .. }))
}

#[test]
fn pin_table_ttl_and_capacity() {
    let (s, clock) = manual_store(MvccConfig {
        pin_capacity: 2,
        pin_ttl_ns: 100,
        ..MvccConfig::default()
    });
    for i in 0..5 {
        put(&s, &format!("/k/{i}"), "v");
    }
    let mut revs = Vec::new();
    for _ in 0..3 {
        revs.push(s.list_page_counted(b"/k/", None, 2, None).unwrap().page.rev);
        put(&s, "/other", "bump");
    }
    assert_eq!(s.stats().pins, 2, "capacity bound");
    // Capacity-evicted lease (oldest): deterministic 410 although revs[0] is still
    // in the ring and above the floor.
    assert!(s.compacted_revision() < revs[0]);
    assert!(is_410(s.list_page_counted(
        b"/k/",
        Some(b"/k/1"),
        2,
        Some(revs[0])
    )));
    // Live leases serve continuations.
    let p = s
        .list_page_counted(b"/k/", Some(b"/k/1"), 2, Some(revs[2]))
        .unwrap();
    assert_eq!(keys(&p.page.entries), ["/k/2", "/k/3"]);
    clock.0.store(250, Ordering::SeqCst);
    // TTL-expired lease: deterministic 410 (no silent overlay fallback).
    let err = s
        .list_page_counted(b"/k/", Some(b"/k/3"), 2, Some(revs[2]))
        .unwrap_err();
    match err {
        StoreError::Compacted {
            requested,
            compacted,
        } => {
            assert_eq!(requested, revs[2]);
            assert!(
                compacted > requested,
                "410 names a revision past the expired one"
            );
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(s.stats().pins, 0);
    // A fresh (non-continuation) list at the same historical revision still works.
    let fresh = s.list_page_counted(b"/k/", None, 0, Some(revs[2])).unwrap();
    assert_eq!(fresh.page.entries.len(), 5);
    s.unpin(revs[0]);
}

#[test]
fn expired_continuation_is_410_at_head_and_older_revisions() {
    let (s, clock) = manual_store(MvccConfig {
        pin_capacity: 8,
        pin_ttl_ns: 100,
        ..MvccConfig::default()
    });
    for i in 0..6 {
        put(&s, &format!("/t/{i}"), "v");
    }
    // Older revision: lease a historical page (overlay-backed lease).
    let old = s.current_revision();
    put(&s, "/t/9", "later");
    let p_old = s.list_page_counted(b"/t/", None, 2, Some(old)).unwrap();
    assert_eq!(p_old.page.rev, old);
    // Head revision: lease a head page (snapshot-backed lease); the head stays put.
    let p_head = s.list_page_counted(b"/t/", None, 2, None).unwrap();
    let head = p_head.page.rev;
    assert_eq!(head, s.current_revision());
    // Both continuations work while the leases are live (and renew them).
    clock.0.store(60, Ordering::SeqCst);
    let c_old = p_old.page.continue_after.unwrap();
    let c_head = p_head.page.continue_after.unwrap();
    assert_eq!(
        keys(
            &s.list_page_counted(b"/t/", Some(&c_old), 2, Some(old))
                .unwrap()
                .page
                .entries
        ),
        ["/t/2", "/t/3"]
    );
    assert_eq!(
        keys(
            &s.list_page_counted(b"/t/", Some(&c_head), 2, Some(head))
                .unwrap()
                .page
                .entries
        ),
        ["/t/2", "/t/3"]
    );
    // TTL elapses (relative to the renewal at t=60).
    clock.0.store(161, Ordering::SeqCst);
    assert_eq!(s.current_revision(), head, "head unchanged");
    assert!(
        s.compacted_revision() < old,
        "older revision still in the ring"
    );
    assert!(
        is_410(s.list_page_counted(b"/t/", Some(&c_head), 2, Some(head))),
        "expired at head"
    );
    assert!(
        is_410(s.list_page_counted(b"/t/", Some(&c_old), 2, Some(old))),
        "expired at older revision"
    );
    // Explicit unpin behaves like expiry.
    let p = s.list_page_counted(b"/t/", None, 2, None).unwrap();
    s.unpin(p.page.rev);
    assert!(is_410(s.list_page_counted(
        b"/t/",
        p.page.continue_after.as_deref(),
        2,
        Some(p.page.rev)
    )));
}

#[test]
fn capacity_evicted_continuation_is_410_at_head_and_older_revisions() {
    let (s, _clock) = manual_store(MvccConfig {
        pin_capacity: 1,
        ..MvccConfig::default()
    });
    for i in 0..6 {
        put(&s, &format!("/e/{i}"), "v");
    }
    let old = s.current_revision();
    put(&s, "/e/9", "later");
    let head = s.current_revision();
    // Head lease, then an older-revision lease evicts it (capacity 1).
    let p_head = s.list_page_counted(b"/e/", None, 2, None).unwrap();
    let p_old = s.list_page_counted(b"/e/", None, 2, Some(old)).unwrap();
    assert_eq!(s.stats().pins, 1);
    assert!(
        is_410(s.list_page_counted(b"/e/", p_head.page.continue_after.as_deref(), 2, Some(head))),
        "evicted at head"
    );
    // And vice versa: a new head lease evicts the older-revision lease.
    let p_head2 = s.list_page_counted(b"/e/", None, 2, None).unwrap();
    assert!(
        is_410(s.list_page_counted(b"/e/", p_old.page.continue_after.as_deref(), 2, Some(old))),
        "evicted at older revision"
    );
    assert!(
        s.list_page_counted(
            b"/e/",
            p_head2.page.continue_after.as_deref(),
            2,
            Some(head)
        )
        .is_ok()
    );
    // Zero capacity: no continuation can ever be served.
    let (z, _c) = manual_store(MvccConfig {
        pin_capacity: 0,
        ..MvccConfig::default()
    });
    for i in 0..4 {
        put(&z, &format!("/e/{i}"), "v");
    }
    let p = z.list_page_counted(b"/e/", None, 2, None).unwrap();
    assert!(is_410(z.list_page_counted(
        b"/e/",
        p.page.continue_after.as_deref(),
        2,
        Some(p.page.rev)
    )));
}

#[test]
fn budget_eviction_keeps_snapshot_leases_and_prunes_overlay_ones() {
    let (s, _clock) = manual_store(MvccConfig {
        ring_max_events: 4,
        pin_capacity: 3,
        ..MvccConfig::default()
    });
    for i in 0..4 {
        put(&s, &format!("/i/{i}"), "v");
    }
    // A fresh (head) page leases its own snapshot; a historical page an overlay.
    let snap = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    let mid = put(&s, "/other", "x");
    put(&s, "/other", "x");
    let overlay = s.list_page_counted(b"/i/", None, 1, Some(mid)).unwrap();
    assert_eq!(s.stats().pins, 2);
    // Budget eviction pushes the floor past both leased revisions (F-075).
    for _ in 0..8 {
        put(&s, "/other", "x");
    }
    assert!(s.compacted_revision() > snap.page.rev);
    assert_eq!(s.stats().pins, 1, "only the dead overlay lease is pruned");
    let next = |p: &CountedPage| {
        s.list_page_counted(
            b"/i/",
            p.page.continue_after.as_deref(),
            1,
            Some(p.page.rev),
        )
    };
    let page2 = next(&snap).unwrap();
    assert_eq!(page2.page.rev, snap.page.rev);
    assert_eq!(
        page2.page.entries.first().map(|e| e.key.as_ref()),
        Some(&b"/i/1"[..])
    );
    assert!(is_410(next(&overlay)));
    // An explicit compaction still ends every lease below it.
    s.compact_sync(s.current_revision());
    assert!(is_410(next(&page2)));
    assert_eq!(s.stats().lease_capacity_evictions, 0);
}

#[test]
fn lease_capacity_evictions_are_counted() {
    let (s, _clock) = manual_store(MvccConfig {
        pin_capacity: 1,
        ..MvccConfig::default()
    });
    for i in 0..4 {
        put(&s, &format!("/c/{i}"), "v");
    }
    let first = s.list_page_counted(b"/c/", None, 1, None).unwrap();
    put(&s, "/other", "x");
    s.list_page_counted(b"/c/", None, 1, None).unwrap();
    assert_eq!(s.stats().lease_capacity_evictions, 1);
    assert!(is_410(s.list_page_counted(
        b"/c/",
        first.page.continue_after.as_deref(),
        1,
        Some(first.page.rev)
    )));
}

/// F-075: the shipped budget with a 2 MiB soft cap. ~3 MiB of overwrites within the
/// minimum age keep a fresh revision watchable; once it is older, the soft cap
/// evicts it (no forced eviction); past the hard cap young history goes, counted.
#[test]
fn f075_min_age_keeps_a_fresh_rv_watchable_until_it_ages() {
    static HOOKED: AtomicU64 = AtomicU64::new(0);
    fn hook(o: Overflow) {
        if let Overflow::RingForced { revisions, .. } = o {
            HOOKED.fetch_add(revisions, Ordering::SeqCst);
        }
    }
    let _ = crate::set_overflow_hook(hook);
    let cfg = MvccConfig {
        ring_max_bytes: 2 << 20,
        ring_hard_max_bytes: 8 << 20,
        ..MvccConfig::production()
    };
    let (s, clock) = manual_store(cfg);
    let big = "x".repeat(256 << 10);
    let rv = put(&s, "/registry/configmaps/default/watched", "v0");
    for i in 0..12 {
        put(&s, "/registry/crds/big", &format!("{i}{big}"));
    }
    assert!(s.compacted_revision() <= rv);
    assert!(s.subscribe(b"/", rv).is_ok());
    assert!(
        s.get_sync(b"/registry/configmaps/default/watched", Some(rv))
            .is_ok()
    );
    // 76 s later the next write may evict it under the soft cap.
    clock.0.fetch_add(76_000_000_000, Ordering::SeqCst);
    let young = put(&s, "/registry/crds/big", &big);
    assert!(s.compacted_revision() > rv);
    assert!(s.subscribe(b"/", rv).is_err());
    assert_eq!(s.stats().ring_forced_evictions, 0);
    // Past the 8 MiB hard cap even young history is evicted, and reported.
    for i in 0..40 {
        put(&s, "/registry/crds/big", &format!("{i}{big}"));
    }
    assert!(s.compacted_revision() > young);
    let forced = s.stats().ring_forced_evictions;
    assert!(forced > 0);
    assert!(s.stats().ring_bytes <= 8 << 20);
    assert!(HOOKED.load(Ordering::SeqCst) >= forced);
}

/// The unmodified shipped budget: ~12 MiB of overwrites within the minimum age
/// stay retained past the 8 MiB soft cap; once they are old, one write brings
/// the ring back under it, with no forced eviction.
#[test]
fn production_budget_keeps_young_history_then_reclaims_to_the_soft_cap() {
    let cfg = MvccConfig::production();
    assert_eq!(cfg.ring_max_bytes, 8 << 20);
    assert_eq!(cfg.ring_hard_max_bytes, 512 << 20);
    assert_eq!(cfg.ring_min_age_ns, 75 * 1_000_000_000);
    let (s, clock) = manual_store(cfg);
    let big = "x".repeat(1 << 20);
    let rv = put(&s, "/registry/configmaps/default/watched", "v0");
    for i in 0..13 {
        put(&s, "/registry/crds/big", &format!("{i}{big}"));
    }
    // One nanosecond short of the minimum age nothing may go.
    clock.0.fetch_add(75_000_000_000 - 1, Ordering::SeqCst);
    put(&s, "/other", "x");
    assert!(s.stats().ring_bytes > cfg.ring_max_bytes);
    assert!(s.subscribe(b"/", rv).is_ok());
    clock.0.fetch_add(1, Ordering::SeqCst);
    put(&s, "/other", "y");
    let st = s.stats();
    assert!(st.ring_bytes <= cfg.ring_max_bytes, "{st:?}");
    assert!(st.ring_bytes > 0, "only the excess is reclaimed: {st:?}");
    assert_eq!(st.ring_forced_evictions, 0);
    assert!(s.subscribe(b"/", rv).is_err());
}

#[test]
fn latest_reads_never_410_after_compaction() {
    let s = MvccCacher::with_config(MvccConfig {
        ring_max_events: 2,
        ..MvccConfig::default()
    });
    for i in 0..10 {
        put(&s, &format!("/l/{i}"), "v");
    }
    s.compact_sync(s.current_revision());
    assert_eq!(s.compacted_revision(), s.current_revision());
    assert!(s.get_sync(b"/l/3", None).unwrap().0.is_some());
    assert_eq!(
        s.list_page_counted(b"/l/", None, 0, None)
            .unwrap()
            .page
            .entries
            .len(),
        10
    );
    // `start_after` without `at` is a fresh listing (no lease required).
    assert_eq!(
        s.list_page_counted(b"/l/", Some(b"/l/4"), 0, None)
            .unwrap()
            .page
            .entries
            .len(),
        5
    );
}

#[test]
fn ring_budget_advances_floor() {
    let s = MvccCacher::with_config(MvccConfig {
        ring_max_events: 8,
        ..MvccConfig::default()
    });
    let first = put(&s, "/a", "1");
    for i in 0..20 {
        put(&s, "/a", &i.to_string());
    }
    let floor = s.compacted_revision();
    assert_eq!(floor.get(), s.current_revision().get() - 8);
    assert!(matches!(
        s.get_sync(b"/a", Some(first)),
        Err(StoreError::Compacted { .. })
    ));
    assert!(matches!(
        s.subscribe(b"/", first),
        Err(StoreError::Compacted { .. })
    ));
    assert_eq!(
        s.get_sync(b"/a", Some(floor)).unwrap().0.unwrap().mod_rev,
        floor
    );
}

#[test]
fn subscribe_catch_up_then_live_with_scoped_wakeups() {
    let s = MvccCacher::new();
    let r1 = put(&s, "/registry/pods/a/x", "1");
    put(&s, "/registry/configmaps/a/y", "1");
    let r3 = put(&s, "/registry/pods/a/x", "2");
    let mut w = s.subscribe(b"/registry/pods/", Revision::INITIAL).unwrap();
    let mut other = s
        .subscribe(b"/registry/configmaps/", s.current_revision())
        .unwrap();
    assert!(
        matches!(w.try_next().unwrap(), Some(WatchEvent::Added { entry }) if entry.mod_rev == r1)
    );
    match w.try_next().unwrap() {
        Some(WatchEvent::Modified { entry, prev }) => {
            assert_eq!((entry.mod_rev, prev.mod_rev), (r3, r1));
        }
        o => panic!("{o:?}"),
    }
    let counter = Arc::new(CountingWaker::default());
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(w.poll_event(&mut cx).is_pending());
    assert_eq!(
        w.position(),
        s.current_revision(),
        "caught-up cursor tracks the head"
    );
    // Unrelated prefix: no wakeup.
    put(&s, "/registry/configmaps/a/z", "1");
    put(&s, "/registry/podsX/a/z", "1");
    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        0,
        "scoped: unrelated writes never wake"
    );
    let rd = del(&s, "/registry/pods/a/x");
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    match w.poll_event(&mut cx) {
        Poll::Ready(Ok(WatchEvent::Deleted { prev, rev })) => {
            assert_eq!((prev.mod_rev, rev), (r3, rd));
        }
        o => panic!("{o:?}"),
    }
    assert!(matches!(
        other.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert_eq!(other.try_next().unwrap(), None);
    assert_eq!(s.stats().watchers, 2);
    drop(w);
    drop(other);
    assert_eq!(s.stats().watchers, 0, "drop deregisters");
    // Future from_rev: explicit retryable error, no watcher registered.
    let head = s.current_revision();
    assert_eq!(
        s.subscribe(b"/f/", Revision(head.get() + 2)).unwrap_err(),
        StoreError::Transient("requested revision is in the future")
    );
    assert!(s.subscribe(b"/f/", Revision(u64::MAX)).is_err());
    assert_eq!(
        s.stats().watchers,
        0,
        "future subscribe never leaks a watcher"
    );
    // Revision(0) is below the floor: 410 per the KvStore contract (as SimKvStore).
    assert!(matches!(
        s.subscribe(b"/f/", Revision(0)),
        Err(StoreError::Compacted { .. })
    ));
    // from == head: live only.
    let mut live = s.subscribe(b"/f/", head).unwrap();
    let r = put(&s, "/f/1", "a");
    assert!(
        matches!(live.try_next().unwrap(), Some(WatchEvent::Added { entry }) if entry.mod_rev == r)
    );
}

#[test]
fn watch_list_initial_events_bookmark_then_live() {
    let s = MvccCacher::new();
    for i in 0..150 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    put(&s, "/x/outside", "v");
    let mut w = s.watch_list(b"/w/").unwrap();
    let snap_rev = s.current_revision();
    // Writes after registration are not part of the initial snapshot.
    let late = put(&s, "/w/999", "late");
    let mut added = Vec::new();
    loop {
        match w.try_next().unwrap().unwrap() {
            WatchEvent::Added { entry } => added.push(entry.key),
            WatchEvent::Bookmark {
                rev,
                initial_events_end: true,
            } => {
                assert_eq!(rev, snap_rev);
                break;
            }
            o => panic!("{o:?}"),
        }
    }
    assert_eq!(added.len(), 150);
    assert!(
        added.windows(2).all(|p| p[0] < p[1]),
        "initial events in key order"
    );
    assert!(
        matches!(w.try_next().unwrap(), Some(WatchEvent::Added { entry }) if entry.mod_rev == late)
    );
    assert_eq!(w.try_next().unwrap(), None);
}

#[test]
fn overflow_yields_deterministic_410_without_stalling_writers() {
    let s = MvccCacher::new();
    let mut w = s
        .subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 3,
                bookmarks: false,
            },
        )
        .unwrap();
    let mut fast = s
        .subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 1000,
                bookmarks: false,
            },
        )
        .unwrap();
    let mut revs = Vec::new();
    for i in 0..10 {
        revs.push(put(&s, &format!("/q/{i}"), "v")); // writer never blocks
    }
    assert_eq!(s.stats().watch_overflows, 1);
    assert_eq!(s.stats().watchers, 1, "overflowed watcher is deregistered");
    assert_eq!(
        w.queued(),
        0,
        "overflowed queue memory is released immediately"
    );
    let err = w.try_next().unwrap_err();
    assert_eq!(err, StoreError::Transient(rk_store_api::WATCH_OVERFLOWED));
    assert_eq!(w.try_next().unwrap_err(), err, "overflow close is sticky");
    assert!(w.is_failed());
    // No silent loss: the client resumes from its last delivered RV and receives
    // every event exactly once from history (no false 410 relist).
    let mut resumed = s.subscribe(b"/q/", w.position()).unwrap();
    let mut got = Vec::new();
    while let Some(ev) = resumed.try_next().unwrap() {
        got.push(ev.rev());
    }
    assert_eq!(got, revs);
    let mut fast_got = Vec::new();
    let n = fast.try_next_batch(&mut Vec::new(), 4).unwrap();
    assert_eq!(n, 4);
    while let Some(ev) = fast.try_next().unwrap() {
        fast_got.push(ev.rev());
    }
    assert_eq!(fast_got, revs[4..]);

    // Partially consumed queue: delivered prefix, then closed (not 410 while retained).
    let mut w2 = s
        .subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 2,
                bookmarks: false,
            },
        )
        .unwrap();
    let a = put(&s, "/q/a", "v");
    assert_eq!(w2.try_next().unwrap().unwrap().rev(), a);
    put(&s, "/q/b", "v");
    put(&s, "/q/c", "v");
    let _d = put(&s, "/q/d", "v");
    assert_eq!(
        w2.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
    // Overflow after history has actually compacted past `pos` STILL reports 410.
    let mut w3 = s
        .subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 1,
                bookmarks: false,
            },
        )
        .unwrap();
    let e = put(&s, "/q/e", "v");
    assert_eq!(w3.try_next().unwrap().unwrap().rev(), e);
    put(&s, "/q/f", "v");
    let g = put(&s, "/q/g", "v");
    let floor = s.compact_sync(g);
    assert_eq!(
        w3.try_next().unwrap_err(),
        StoreError::Compacted {
            requested: e,
            compacted: floor,
        }
    );
}

#[test]
fn live_cursor_obeys_capacity_and_emits_nothing_after_overflow() {
    let s = MvccCacher::new();
    let mut w = s
        .subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 2,
                bookmarks: false,
            },
        )
        .unwrap();
    let a = put(&s, "/q/a", "v");
    put(&s, "/q/b", "v");
    // One delivered; at most `capacity` (2) undelivered at any time.
    assert_eq!(w.try_next().unwrap().unwrap().rev(), a);
    assert_eq!(w.queued(), 1);
    put(&s, "/q/c", "v");
    assert_eq!(w.queued(), 2);
    assert_eq!(s.stats().watch_overflows, 0);
    // Third undelivered event overflows (a capacity-2 cursor never holds 3).
    let _d = put(&s, "/q/d", "v");
    assert_eq!(s.stats().watch_overflows, 1);
    assert_eq!(w.queued(), 0);
    // Sticky close *before* anything else: no ADDED for b/c after the overflow.
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
    put(&s, "/q/e", "v");
    assert!(w.try_next().is_err());
}

#[test]
fn watch_list_emits_no_added_after_overflow() {
    let s = MvccCacher::new();
    for i in 0..200 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    let mut w = s
        .watch_list_with(
            b"/w/",
            WatchOptions {
                queue_capacity: 2,
                bookmarks: false,
            },
        )
        .unwrap();
    let _snap_rev = s.current_revision();
    // Consume a few initial events (prefetches one BATCH of the snapshot).
    for _ in 0..3 {
        assert!(matches!(
            w.try_next().unwrap(),
            Some(WatchEvent::Added { .. })
        ));
    }
    assert!(w.queued() > 2, "initial batch is buffered");
    // Three live writes while still streaming the initial snapshot: overflow.
    put(&s, "/w/x1", "v");
    put(&s, "/w/x2", "v");
    let _lost = put(&s, "/w/x3", "v");
    assert_eq!(s.stats().watch_overflows, 1);
    // Overflow is checked before the buffered initial ADDEDs: immediate close.
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
    assert!(w.is_failed());
    assert_eq!(
        s.stats().watchlist_snapshots,
        0,
        "failed WatchList releases its snapshot slot"
    );
}

#[test]
fn concurrent_watch_list_snapshots_are_bounded() {
    let s = MvccCacher::with_config(MvccConfig {
        max_watchlist_snapshots: 2,
        ..MvccConfig::default()
    });
    for i in 0..10 {
        put(&s, &format!("/b/{i}"), "v");
    }
    // Two cursors on revision R1 pin one snapshot.
    let mut a = s.watch_list(b"/b/").unwrap();
    let a2 = s.watch_list(b"/b/").unwrap();
    put(&s, "/other/1", "v");
    // A cursor on revision R2 pins a second one.
    let b = s.watch_list(b"/b/").unwrap();
    assert_eq!(s.stats().watchlist_snapshots, 3);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 2);
    put(&s, "/other/2", "v");
    // A third distinct revision exceeds the budget.
    assert_eq!(
        s.watch_list(b"/b/").unwrap_err(),
        StoreError::Transient("too many concurrent WatchList snapshots")
    );
    // Finishing one of R1's two streams keeps R1 pinned.
    loop {
        if let WatchEvent::Bookmark {
            initial_events_end: true,
            ..
        } = a.try_next().unwrap().unwrap()
        {
            break;
        }
    }
    assert_eq!(s.stats().watchlist_snapshots, 2);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 2);
    assert!(s.watch_list(b"/b/").is_err(), "R1 is still pinned by a2");
    // Dropping R1's last cursor mid-stream unpins it.
    drop(a2);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 1);
    let c = s.watch_list(b"/b/").unwrap();
    drop(b);
    drop(c);
    assert_eq!(s.stats().watchlist_snapshots, 0);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 0);
    assert!(s.watch_list(b"/b/").is_ok());
}

/// Many WatchList cursors opened at one revision share its `Arc<Snapshot>` and
/// are all admitted, even with the default (64) snapshot budget; the measured
/// regression was 100 concurrent informers failing 36 times with `503`.
#[test]
fn watch_list_cursors_sharing_one_snapshot_are_all_admitted() {
    let s = MvccCacher::with_config(MvccConfig::default());
    for i in 0..10 {
        put(&s, &format!("/s/{i}"), "v");
    }
    let mut ws: Vec<_> = (0..256).map(|_| s.watch_list(b"/s/").unwrap()).collect();
    assert_eq!(s.stats().watchlist_snapshots, 256);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 1);
    // Every cursor still streams the full initial snapshot.
    for w in &mut ws {
        let mut added = 0;
        loop {
            match w.try_next().unwrap().unwrap() {
                WatchEvent::Added { .. } => added += 1,
                WatchEvent::Bookmark {
                    initial_events_end: true,
                    ..
                } => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(added, 10);
    }
    assert_eq!(s.stats().watchlist_snapshots, 0);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 0);
}

/// Cursors pinning *distinct* revisions stay bounded: with a write between
/// each `watch_list`, only `max_watchlist_snapshots` are admitted, and the
/// failed ones hold nothing.
#[test]
fn watch_list_cursors_pinning_distinct_revisions_stay_bounded() {
    const MAX: usize = 8;
    let s = MvccCacher::with_config(MvccConfig {
        max_watchlist_snapshots: MAX,
        ..MvccConfig::default()
    });
    let mut held = Vec::new();
    let mut refused = 0;
    for i in 0..100 {
        put(&s, &format!("/d/{i}"), "v");
        match s.watch_list(b"/d/") {
            Ok(w) => held.push(w),
            Err(e) => {
                assert_eq!(
                    e,
                    StoreError::Transient("too many concurrent WatchList snapshots")
                );
                refused += 1;
            }
        }
        let st = s.stats();
        assert!(st.watchlist_snapshot_revisions <= MAX, "{st:?}");
        assert_eq!(st.watchlist_snapshots, held.len());
    }
    assert_eq!(held.len(), MAX);
    assert_eq!(refused, 100 - MAX);
    drop(held);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 0);
}

#[test]
fn catch_up_past_floor_is_410() {
    let s = MvccCacher::new();
    for i in 0..200 {
        put(&s, &format!("/c/{i:03}"), "v");
    }
    let mut w = s.subscribe(b"/c/", Revision::INITIAL).unwrap();
    assert!(w.try_next().unwrap().is_some());
    // Compaction overtakes the replay position -> mid-stream 410.
    s.compact_sync(s.current_revision());
    let mut n = 0;
    let err = loop {
        match w.try_next() {
            Ok(Some(_)) => n += 1,
            Ok(None) => panic!("expected 410"),
            Err(e) => break e,
        }
    };
    assert!(n < 64, "only already-buffered events precede the 410");
    assert!(matches!(err, StoreError::Compacted { .. }));
}

#[test]
fn progress_bookmarks_are_opt_in_and_ordered() {
    let s = MvccCacher::new();
    let mut plain = s.subscribe(b"/b/", s.current_revision()).unwrap();
    let mut bm = s
        .subscribe_with(
            b"/b/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 8,
                bookmarks: true,
            },
        )
        .unwrap();
    let r1 = put(&s, "/b/1", "v");
    put(&s, "/unrelated", "v");
    assert_eq!(s.broadcast_bookmark(), 1);
    assert_eq!(
        s.broadcast_bookmark(),
        0,
        "no duplicate bookmark at the same revision"
    );
    assert_eq!(bm.try_next().unwrap().unwrap().rev(), r1);
    assert_eq!(
        bm.try_next().unwrap(),
        Some(WatchEvent::Bookmark {
            rev: s.current_revision(),
            initial_events_end: false
        })
    );
    assert_eq!(plain.try_next().unwrap().unwrap().rev(), r1);
    assert_eq!(plain.try_next().unwrap(), None);
}

#[test]
fn secondary_index_select_is_snapshot_consistent() {
    fn labels(raw: &[u8], out: &mut Vec<(String, String)>) {
        // Test-format values: "k=v,k2=v2".
        for kv in std::str::from_utf8(raw)
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
        {
            if let Some((k, v)) = kv.split_once('=') {
                out.push((k.to_owned(), v.to_owned()));
            }
        }
    }
    let s = MvccCacher::builder()
        .index(
            vec![
                IndexSpec::namespaced("/registry/pods/"),
                IndexSpec::cluster("/registry/nodes/"),
            ],
            labels,
        )
        .build();
    put(&s, "/registry/pods/default/web-1", "app=web,tier=fe");
    put(&s, "/registry/pods/default/web-0", "app=web");
    put(&s, "/registry/pods/kube/web-9", "app=web");
    put(&s, "/registry/pods/default/db-0", "app=db");
    put(&s, "/registry/nodes/n1", "zone=a");
    put(&s, "/registry/configmaps/default/c", "app=web");
    let sel = LabelSelector::parse("app=web").unwrap();
    let r = s.select(b"/registry/pods/", Some("default"), &sel).unwrap();
    assert_eq!(
        keys(&r.entries),
        [
            "/registry/pods/default/web-0",
            "/registry/pods/default/web-1"
        ]
    );
    assert_eq!(r.rev, s.current_revision());
    assert_eq!(
        s.select(b"/registry/pods/", None, &sel)
            .unwrap()
            .entries
            .len(),
        3
    );
    // Relabel + delete keep the index in step.
    put(&s, "/registry/pods/default/web-1", "app=db");
    del(&s, "/registry/pods/default/web-0");
    assert!(
        s.select(b"/registry/pods/", Some("default"), &sel)
            .unwrap()
            .entries
            .is_empty()
    );
    let r = s
        .select(
            b"/registry/pods/",
            None,
            &LabelSelector::parse("app in (db)").unwrap(),
        )
        .unwrap();
    assert_eq!(
        keys(&r.entries),
        [
            "/registry/pods/default/db-0",
            "/registry/pods/default/web-1"
        ]
    );
    assert_eq!(
        keys(
            &s.select(
                b"/registry/nodes/",
                None,
                &LabelSelector::parse("zone=a").unwrap()
            )
            .unwrap()
            .entries
        ),
        ["/registry/nodes/n1"]
    );
    assert!(
        s.select(b"/registry/configmaps/", None, &sel).is_none(),
        "unindexed resource"
    );
    assert_eq!(s.stats().index_rows, 4);
    // Churn through the symbol sweep path.
    for i in 0..2100 {
        let k = format!("/registry/pods/churn/p{i}");
        put(&s, &k, "app=tmp");
        del(&s, &k);
    }
    assert_eq!(s.stats().index_rows, 4);
    assert_eq!(
        s.select(b"/registry/pods/", None, &sel)
            .unwrap()
            .entries
            .len(),
        1
    );
}

fn csv_labels(raw: &[u8], out: &mut Vec<(String, String)>) {
    for kv in std::str::from_utf8(raw)
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
    {
        if let Some((k, v)) = kv.split_once('=') {
            out.push((k.to_owned(), v.to_owned()));
        }
    }
}

#[test]
fn relabel_churn_on_one_live_row_sweeps_dead_symbols() {
    let s = MvccCacher::builder()
        .index(vec![IndexSpec::namespaced("/registry/pods/")], csv_labels)
        .build();
    put(&s, "/registry/pods/default/web", "app=v0");
    let baseline = s.stats().index_symbols;
    for i in 1..=4096 {
        put(&s, "/registry/pods/default/web", &format!("app=v{i}"));
    }
    let st = s.stats();
    assert_eq!(st.index_rows, 1);
    // Without update-triggered sweeps this would be baseline + 4096 dead symbols.
    assert!(
        st.index_symbols <= baseline + crate::index::SWEEP_EVERY,
        "{} live symbols retained",
        st.index_symbols
    );
    let r = s
        .select(
            b"/registry/pods/",
            None,
            &LabelSelector::parse("app=v4096").unwrap(),
        )
        .unwrap();
    assert_eq!(keys(&r.entries), ["/registry/pods/default/web"]);
    assert!(
        s.select(
            b"/registry/pods/",
            None,
            &LabelSelector::parse("app=v17").unwrap()
        )
        .unwrap()
        .entries
        .is_empty()
    );
}

#[test]
fn duplicate_index_spec_prefixes_resolve_deterministically() {
    let ix = crate::index::SecondaryIndex::new(
        vec![
            IndexSpec::namespaced("/registry/pods/"),
            IndexSpec::cluster("/registry/pods/"),
            IndexSpec::cluster("/registry/nodes/"),
        ],
        Box::new(csv_labels),
    );
    assert_eq!(
        ix.specs(),
        [
            IndexSpec::namespaced("/registry/pods/"),
            IndexSpec::cluster("/registry/nodes/")
        ],
        "first spec per prefix wins"
    );
    let s = MvccCacher::builder()
        .index(
            vec![
                IndexSpec::namespaced("/registry/pods/"),
                IndexSpec::cluster("/registry/pods/"),
                IndexSpec::namespaced("/registry/pods/"),
            ],
            csv_labels,
        )
        .build();
    put(&s, "/registry/pods/default/a", "app=web");
    put(&s, "/registry/pods/kube/b", "app=web");
    let sel = LabelSelector::parse("app=web").unwrap();
    // `apply` and `select` both use the (first, namespaced) spec.
    assert_eq!(
        keys(&s.select(b"/registry/pods/", None, &sel).unwrap().entries),
        ["/registry/pods/default/a", "/registry/pods/kube/b"]
    );
    assert_eq!(
        keys(
            &s.select(b"/registry/pods/", Some("kube"), &sel)
                .unwrap()
                .entries
        ),
        ["/registry/pods/kube/b"]
    );
    assert_eq!(s.stats().index_rows, 2);
}

#[test]
fn panicking_label_extractor_leaves_store_consistent() {
    fn boom(raw: &[u8], out: &mut Vec<(String, String)>) {
        assert!(raw != b"panic", "extractor panic");
        csv_labels(raw, out);
    }
    let s = MvccCacher::builder()
        .index(vec![IndexSpec::namespaced("/registry/pods/")], boom)
        .build();
    let r1 = put(&s, "/registry/pods/default/a", "app=web");
    let mut w = s.subscribe(b"/registry/pods/", r1).unwrap();
    let s2 = s.clone();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        s2.txn_sync(TxnRequest::put("/registry/pods/default/a", "panic"))
    }));
    assert!(res.is_err());
    // Nothing moved: ring head, snapshot, index and watchers agree on r1.
    assert_eq!(s.current_revision(), r1);
    assert_eq!(read(&s.core.ring).head(), r1.get());
    assert_eq!(s.stats().ring_events, 1);
    assert_eq!(w.try_next().unwrap(), None);
    assert_eq!(
        s.select(
            b"/registry/pods/",
            None,
            &LabelSelector::parse("app=web").unwrap()
        )
        .unwrap()
        .rev,
        r1
    );
    // The store keeps working (poisoned writer lock is recovered).
    let r2 = put(&s, "/registry/pods/default/a", "app=db");
    assert_eq!(r2.get(), r1.get() + 1);
    assert_eq!(w.try_next().unwrap().unwrap().rev(), r2);
    assert_eq!(read(&s.core.ring).head(), r2.get());
}

#[test]
fn oversized_delta_never_stays_resident_above_ring_budget() {
    let budget = 4 * 1024;
    let s = MvccCacher::with_config(MvccConfig {
        ring_max_bytes: budget,
        ..MvccConfig::default()
    });
    let big = "x".repeat(64 * 1024);
    put(&s, "/o/a", &big);
    put(&s, "/o/a", "small"); // supersedes the 64 KiB value: charged to the ring
    let st = s.stats();
    assert!(st.ring_bytes <= budget, "{} > {budget}", st.ring_bytes);
    assert_eq!(
        (st.ring_events, st.compacted),
        (0, st.rev),
        "oversized delta evicted, floor advanced to its revision"
    );
    // Latest reads are unaffected; history before it is a deterministic 410.
    assert_eq!(
        s.get_sync(b"/o/a", None).unwrap().0.unwrap().value,
        Bytes::from_static(b"small")
    );
    assert!(matches!(
        s.get_sync(b"/o/a", Some(Revision(st.rev.get() - 1))),
        Err(StoreError::Compacted { .. })
    ));
}

#[test]
fn snapshot_helpers() {
    let s = MvccCacher::new();
    for i in 0..40 {
        put(&s, &format!("/s/{i:02}"), "v");
    }
    put(&s, "/t", "v");
    let snap = s.snapshot();
    put(&s, "/s/zz", "later");
    assert_eq!(snap.count_prefix(b"/s/"), 40);
    assert_eq!(snap.iter_prefix(b"/s/").count(), 40);
    assert_eq!(snap.len(), 41);
    assert!(!snap.is_empty());
    assert!(snap.get(b"/s/zz").is_none(), "snapshots are immutable");
    assert_eq!(s.snapshot().count_prefix(b"/s/"), 41);
}

// --------------------------------------------- Astra 6.2 re-verification (r2)

/// Drain every immediately available event revision from `w`.
fn drain_revs(w: &mut MvccWatch) -> Vec<Revision> {
    let mut out = Vec::new();
    while let Some(ev) = w.try_next().unwrap() {
        out.push(ev.rev());
    }
    out
}

/// P1: an overflow that lands after the poll's pre-delivery overflow check (the
/// writer frees the queue) must not let the empty-queue branch advance
/// `position()` past the queued-then-dropped event.
#[test]
fn overflow_racing_live_poll_keeps_position_before_undelivered_event() {
    let s = MvccCacher::new();
    put(&s, "/p/seed", "v");
    let start = s.current_revision();
    let mut w = s
        .subscribe_with(
            b"/p/",
            start,
            WatchOptions {
                queue_capacity: 1,
                bookmarks: false,
            },
        )
        .unwrap();
    assert_eq!(w.try_next().unwrap(), None);
    assert_eq!(w.position(), start);
    let a = put(&s, "/p/a", "A");
    assert_eq!(w.queued(), 1, "A is queued on the capacity-1 cursor");
    let b = put(&s, "/p/b", "B");
    assert_eq!(s.stats().watch_overflows, 1, "B overflowed the cursor");
    assert_eq!(w.queued(), 0, "overflow freed the queue (A dropped)");
    // Deterministically replay the race window: the live step runs as if the
    // overflow landed after `poll_event`'s up-front `check_overflow`.
    let mut cx = Context::from_waker(Waker::noop());
    assert!(w.poll_live(&mut cx).is_none());
    assert_eq!(
        w.position(),
        start,
        "position must not advance past undelivered A"
    );
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
    assert!(w.position() < a);
    // Resuming from `position()` delivers both A and B.
    let mut again = s.subscribe(b"/p/", w.position()).unwrap();
    assert_eq!(drain_revs(&mut again), [a, b]);
}

/// P5: `queue_capacity == 0` holds zero live events: the first matching live event
/// overflows the watcher immediately (catch-up is not counted against the bound).
#[test]
fn zero_capacity_watch_overflows_on_first_live_event() {
    let s = MvccCacher::new();
    let start = s.current_revision();
    let opts = WatchOptions {
        queue_capacity: 0,
        bookmarks: true,
    };
    let mut w = s.subscribe_with(b"/z/", start, opts).unwrap();
    assert_eq!(w.try_next().unwrap(), None);
    // Unrelated prefix: no effect.
    put(&s, "/other", "v");
    // Bookmarks never fit a zero-capacity queue (and never overflow it).
    assert_eq!(s.broadcast_bookmark(), 0);
    assert_eq!(w.queued(), 0);
    assert!(!w.is_failed());
    let r = put(&s, "/z/a", "v");
    assert_eq!(w.queued(), 0, "no live event is ever buffered");
    assert_eq!(s.stats().watch_overflows, 1);
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
    assert!(w.is_failed());
    assert_eq!(w.position(), start);
    // Catch-up from history is still served at capacity 0; the next live event
    // overflows it.
    let mut c = s.subscribe_with(b"/z/", start, opts).unwrap();
    assert_eq!(drain_revs(&mut c), [r]);
    let _r2 = put(&s, "/z/b", "v");
    assert_eq!(c.queued(), 0);
    assert_eq!(
        c.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
}

/// P2: a continuation in flight when its lease is revoked (`unpin`) must not
/// resurrect it, nor renew a *newer* lease on the same revision.
#[test]
fn in_flight_continuation_cannot_resurrect_unpinned_lease() {
    let (s, clock) = manual_store(MvccConfig {
        pin_capacity: 8,
        pin_ttl_ns: 100,
        ..MvccConfig::default()
    });
    for i in 0..8 {
        put(&s, &format!("/c/{i}"), "v");
    }
    let p1 = s.list_page_counted(b"/c/", None, 2, None).unwrap();
    let rev = p1.page.rev;
    assert_eq!(s.stats().pins, 1);

    // (a) Revoked mid-page: the page is served, the lease stays revoked.
    let s2 = s.clone();
    *lock(&s.core.before_lease_renew) = Some(Box::new(move || s2.unpin(rev)));
    let p2 = s
        .list_page_counted(b"/c/", p1.page.continue_after.as_deref(), 2, Some(rev))
        .unwrap();
    *lock(&s.core.before_lease_renew) = None;
    assert_eq!(keys(&p2.page.entries), ["/c/2", "/c/3"]);
    assert_eq!(s.stats().pins, 0, "unpinned lease was resurrected");
    assert!(is_410(s.list_page_counted(
        b"/c/",
        p2.page.continue_after.as_deref(),
        2,
        Some(rev)
    )));

    // (b) Revoked and re-leased (new generation) mid-page: the stale continuation
    // must not extend the new lease's TTL.
    let p1 = s.list_page_counted(b"/c/", None, 2, Some(rev)).unwrap();
    assert_eq!(s.stats().pins, 1);
    let (s2, c2) = (s.clone(), clock.clone());
    *lock(&s.core.before_lease_renew) = Some(Box::new(move || {
        s2.unpin(rev);
        c2.0.store(10, Ordering::SeqCst);
        // A different client's fresh page re-leases `rev` (expires at 110).
        s2.list_page_counted(b"/c/", None, 2, Some(rev)).unwrap();
        c2.0.store(90, Ordering::SeqCst);
    }));
    s.list_page_counted(b"/c/", p1.page.continue_after.as_deref(), 2, Some(rev))
        .unwrap();
    *lock(&s.core.before_lease_renew) = None;
    assert_eq!(s.stats().pins, 1, "the new lease is live");
    clock.0.store(120, Ordering::SeqCst);
    assert_eq!(
        s.stats().pins,
        0,
        "stale continuation must not renew the newer lease (would expire at 190)"
    );

    // Control: an uninterrupted continuation renews its own lease.
    let p1 = s.list_page_counted(b"/c/", None, 2, None).unwrap();
    clock.0.store(200, Ordering::SeqCst);
    let p2 = s
        .list_page_counted(b"/c/", p1.page.continue_after.as_deref(), 2, Some(rev))
        .unwrap();
    clock.0.store(290, Ordering::SeqCst);
    assert!(
        s.list_page_counted(b"/c/", p2.page.continue_after.as_deref(), 2, Some(rev))
            .is_ok(),
        "renewed at t=200, still live at t=290"
    );
}

/// P3: bulk deletion of indexed rows (no symbol-table growth) still sweeps the
/// dead name symbols.
#[test]
fn bulk_delete_sweeps_dead_index_symbols() {
    let s = MvccCacher::builder()
        .index(vec![IndexSpec::namespaced("/registry/pods/")], csv_labels)
        .build();
    for i in 0..4096 {
        put(&s, &format!("/registry/pods/default/p{i}"), "app=web");
    }
    let st = s.stats();
    assert_eq!(st.index_rows, 4096);
    assert!(st.index_symbols >= 4096);
    for i in 0..4096 {
        del(&s, &format!("/registry/pods/default/p{i}"));
    }
    let st = s.stats();
    assert_eq!(st.index_rows, 0);
    assert!(
        st.index_symbols <= 3,
        "{} dead symbols retained after deleting every row",
        st.index_symbols
    );
    // The index still works after the sweeps.
    put(&s, "/registry/pods/default/again", "app=web");
    let r = s
        .select(
            b"/registry/pods/",
            None,
            &LabelSelector::parse("app=web").unwrap(),
        )
        .unwrap();
    assert_eq!(keys(&r.entries), ["/registry/pods/default/again"]);
}

/// P4: unpaginated fresh head reads never touch the pin table — they complete
/// while another thread holds the pin-table mutex, under concurrent readers and
/// active leases.
#[test]
fn unpaginated_fresh_head_reads_never_lock_pin_table() {
    use std::sync::mpsc;
    use std::time::Duration;

    let s = MvccCacher::new();
    for i in 0..64 {
        put(&s, &format!("/h/{i:02}"), "v");
    }
    // Active leases from paginated readers at several revisions.
    for i in 0..4 {
        assert!(
            s.list_page_counted(b"/h/", None, 8, None)
                .unwrap()
                .page
                .continue_after
                .is_some()
        );
        put(&s, &format!("/bump/{i}"), "v");
    }
    assert_eq!(s.stats().pins, 4);
    // Any pin-table access from a reader would now block.
    let held = lock(&s.core.pins);
    let (tx, rx) = mpsc::sync_channel(4);
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (s, tx) = (s.clone(), tx.clone());
            std::thread::spawn(move || {
                for _ in 0..2_000 {
                    let all = s.list_page_counted(b"/h/", None, 0, None).unwrap();
                    assert_eq!(all.page.entries.len(), 64);
                    assert_eq!(all.page.continue_after, None);
                    let fits = s.list_page_counted(b"/h/", None, 64, None).unwrap();
                    assert_eq!(fits.remaining_item_count, 0);
                    let tail = s
                        .list_page_counted(b"/h/", Some(b"/h/60"), 10, None)
                        .unwrap();
                    assert_eq!(tail.page.entries.len(), 3);
                    assert!(s.get_sync(b"/h/07", None).unwrap().0.is_some());
                }
                tx.send(()).unwrap();
            })
        })
        .collect();
    for _ in 0..readers.len() {
        rx.recv_timeout(Duration::from_secs(60))
            .expect("unpaginated fresh head read blocked on the pin-table mutex");
    }
    assert_eq!(held.pins.len(), 4, "no lease issued by unpaginated reads");
    drop(held);
    for r in readers {
        r.join().unwrap();
    }
    // A paginated fresh head read still issues a lease.
    let rev = s.current_revision();
    let p = s.list_page_counted(b"/h/", None, 8, None).unwrap();
    assert_eq!(p.page.rev, rev);
    assert_eq!(s.stats().pins, 5);
}

/// P6: a failed continuation never reports a compaction "floor" past the head —
/// a fresh read/list at the reported `compacted` revision must succeed (never `503`).
#[test]
fn lease_failure_reports_servable_compacted_revision() {
    let (s, clock) = manual_store(MvccConfig {
        pin_capacity: 1,
        pin_ttl_ns: 100,
        ..MvccConfig::default()
    });
    for i in 0..6 {
        put(&s, &format!("/f/{i}"), "v");
    }
    let check = |s: &MvccCacher, p: &CountedPage| {
        let err = s
            .list_page_counted(
                b"/f/",
                p.page.continue_after.as_deref(),
                2,
                Some(p.page.rev),
            )
            .unwrap_err();
        let StoreError::Compacted {
            requested,
            compacted,
        } = err
        else {
            panic!("{err:?}");
        };
        assert_eq!(requested, p.page.rev);
        assert!(compacted <= s.current_revision(), "{compacted} past head");
        assert!(compacted >= s.compacted_revision());
        let fresh = s.list_page_counted(b"/f/", None, 0, Some(compacted));
        assert!(fresh.is_ok(), "fresh list at {compacted}: {fresh:?}");
        assert!(s.get_sync(b"/f/0", Some(compacted)).is_ok());
        assert!(s.subscribe(b"/f/", compacted).is_ok());
    };
    // Unpinned lease on the head revision (formerly reported head + 1).
    let p = s.list_page_counted(b"/f/", None, 2, None).unwrap();
    assert_eq!(p.page.rev, s.current_revision());
    s.unpin(p.page.rev);
    check(&s, &p);
    // TTL-expired lease on the head revision.
    let p = s.list_page_counted(b"/f/", None, 2, None).unwrap();
    clock.0.store(500, Ordering::SeqCst);
    check(&s, &p);
    // Capacity-evicted lease on an older revision.
    let old = s.list_page_counted(b"/f/", None, 2, None).unwrap();
    put(&s, "/f/9", "v");
    s.list_page_counted(b"/f/", None, 2, None).unwrap();
    check(&s, &old);
    // Compacted lease: the floor (== head here) is reported.
    let p = s.list_page_counted(b"/f/", None, 2, None).unwrap();
    put(&s, "/f/10", "v");
    s.compact_sync(s.current_revision());
    check(&s, &p);
}

#[test]
fn batch_txn_per_op_expect_is_all_or_nothing() {
    use rk_store_api::{BatchOp, BatchTxnRequest};

    let s = MvccCacher::new();
    let r1 = match s.txn_sync(TxnRequest::put("/b/1", "v")).unwrap() {
        TxnOutcome::Committed { rev, .. } => rev,
        o => panic!("unexpected {o:?}"),
    };
    let head = s.current_revision();
    // Op 1 would succeed alone; op 2's `Absent` fails on the live `/b/1`.
    let e = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::put("/b/1", "y").with_expect(ExpectRev::Absent),
        ]))
        .unwrap_err();
    assert_eq!(e, StoreError::Conflict { current: Some(r1) });
    // Stale `Exact` aborts the batch too.
    let e = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(Revision(r1.get() + 7))),
        ]))
        .unwrap_err();
    assert_eq!(e, StoreError::Conflict { current: Some(r1) });
    // `Exact` on an absent key fails before the no-op fast path.
    let e = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::delete("/b/none").with_expect(ExpectRev::Exact(r1)),
        ]))
        .unwrap_err();
    assert_eq!(e, StoreError::Conflict { current: None });
    assert_eq!(s.current_revision(), head, "no revision advanced");
    assert!(s.get_sync(b"/b/2", None).unwrap().0.is_none());
    assert_eq!(s.get_sync(b"/b/1", None).unwrap().0.unwrap().mod_rev, r1);
    // Duplicate keys check the pre-batch snapshot, not earlier ops.
    let e = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/b/3", "x").with_expect(ExpectRev::Absent),
            BatchOp::put("/b/3", "y").with_expect(ExpectRev::Exact(Revision(head.get() + 1))),
        ]))
        .unwrap_err();
    assert_eq!(e, StoreError::Conflict { current: None });
    // All preconditions hold: commits atomically at one revision.
    let ok = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(r1)),
        ]))
        .unwrap();
    assert!(ok.mutated);
    assert_eq!(ok.rev.get(), head.get() + 1);
    assert!(s.get_sync(b"/b/1", None).unwrap().0.is_none());
    assert!(s.get_sync(b"/b/2", None).unwrap().0.is_some());
}

#[test]
fn batch_txn_check_ops_fence_without_writing() {
    use rk_store_api::{BatchOp, BatchTxnRequest, CHECK_IN_TXN, WriteOp};

    let s = MvccCacher::new();
    let fence = match s.txn_sync(TxnRequest::put("/f/crd", "v")).unwrap() {
        TxnOutcome::Committed { rev, .. } => rev,
        o => panic!("unexpected {o:?}"),
    };
    // The fence moved on: nothing commits.
    let head = s.current_revision();
    let e = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/f/obj", "x").with_expect(ExpectRev::Absent),
            BatchOp::check("/f/crd", ExpectRev::Exact(Revision(fence.get() + 1))),
        ]))
        .unwrap_err();
    assert_eq!(
        e,
        StoreError::Conflict {
            current: Some(fence)
        }
    );
    assert_eq!(s.current_revision(), head);
    assert!(s.get_sync(b"/f/obj", None).unwrap().0.is_none());
    // The fence holds: the write commits, the checked key is untouched and
    // its result is non-mutating.
    let ok = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/f/obj", "x").with_expect(ExpectRev::Absent),
            BatchOp::check("/f/crd", ExpectRev::Exact(fence)),
        ]))
        .unwrap();
    assert!(ok.mutated);
    assert_eq!(ok.results.len(), 2);
    assert!(ok.results[0].mutated && !ok.results[1].mutated);
    let crd = s.get_sync(b"/f/crd", None).unwrap().0.unwrap();
    assert_eq!((crd.mod_rev, crd.version), (fence, 1));
    // Checks alone never advance the revision.
    let head = s.current_revision();
    let only = s
        .batch_txn_sync(BatchTxnRequest::new(vec![BatchOp::check(
            "/f/crd",
            ExpectRev::Exact(fence),
        )]))
        .unwrap();
    assert!(!only.mutated);
    assert_eq!((only.rev, only.results.len()), (head, 1));
    // A single-key `Check` is refused.
    let mut t = TxnRequest::put("/f/crd", "v");
    t.op = WriteOp::Check;
    assert_eq!(s.txn_sync(t), Err(StoreError::Transient(CHECK_IN_TXN)));
    assert_eq!(s.current_revision(), head);
}

#[test]
fn batch_txn_commits_atomically_at_one_revision_with_catchup_and_rollback() {
    use rk_store_api::{BatchOp, BatchTxnRequest};

    let s = MvccCacher::new();
    let r0 = s.current_revision();

    // Empty and absent-only delete batches do not advance the revision.
    let noop = s.batch_txn_sync(BatchTxnRequest::new(vec![])).unwrap();
    assert!(!noop.mutated);
    assert_eq!(noop.rev, r0);
    let absent_del = s
        .batch_txn_sync(BatchTxnRequest::new(vec![BatchOp::delete("/missing")]))
        .unwrap();
    assert!(!absent_del.mutated);
    assert_eq!(absent_del.rev, r0);

    // Invalid rv_offset on second op rolls back the entire batch (0 keys written).
    let bad = s.batch_txn_sync(BatchTxnRequest::new(vec![
        BatchOp::put("/b/1", "ok"),
        BatchOp::put("/b/2", "short").with_rv_offset(100),
    ]));
    assert!(bad.is_err());
    assert_eq!(s.current_revision(), r0);
    assert!(s.get_sync(b"/b/1", None).unwrap().0.is_none());

    // Multi-key batch > BATCH (70 keys) commits at ONE single revision!
    let mut live_watch = s.subscribe(b"/b/", r0).unwrap();
    let ops: Vec<BatchOp> = (0..70)
        .map(|i| BatchOp::put(format!("/b/k{i:03}"), format!("v{i}")))
        .collect();
    let res = s.batch_txn_sync(BatchTxnRequest::new(ops)).unwrap();
    assert!(res.mutated);
    let r1 = res.rev;
    assert_eq!(r1.get(), r0.get() + 1);
    assert_eq!(s.stats().live_keys, 70);

    // Historical read at r0 sees 0 keys; at r1 sees all 70 keys.
    assert_eq!(
        s.list_page_counted(b"/b/", None, 0, Some(r0))
            .unwrap()
            .page
            .entries
            .len(),
        0
    );
    assert_eq!(
        s.list_page_counted(b"/b/", None, 0, Some(r1))
            .unwrap()
            .page
            .entries
            .len(),
        70
    );

    // Both live watch and historical catch-up watch deliver ALL 70 events at r1!
    let mut live_evs = Vec::new();
    while let Some(ev) = live_watch.try_next().unwrap() {
        live_evs.push(ev);
    }
    assert_eq!(live_evs.len(), 70);
    assert!(live_evs.iter().all(|e| e.rev() == r1));

    let mut catchup = s.subscribe(b"/b/", r0).unwrap();
    let mut catchup_evs = Vec::new();
    while let Some(ev) = catchup.try_next().unwrap() {
        catchup_evs.push(ev);
    }
    assert_eq!(catchup_evs.len(), 70);
    assert!(catchup_evs.iter().all(|e| e.rev() == r1));
}

#[test]
fn watch_position_does_not_advance_mid_revision_live_and_catchup() {
    use rk_store_api::{BatchOp, BatchTxnRequest};

    let s = MvccCacher::new();
    let r0 = s.current_revision();
    let mut live = s.subscribe(b"/b/", r0).unwrap();

    let res = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/b/1", "v1"),
            BatchOp::put("/b/2", "v2"),
        ]))
        .unwrap();
    let r1 = res.rev;
    assert_eq!(r1.get(), r0.get() + 1);

    // Live cursor: consuming 1 of 2 same-revision events keeps position() < r1.
    let ev1 = live.try_next().unwrap().unwrap();
    assert_eq!(ev1.rev(), r1);
    assert!(
        live.position() < r1,
        "live cursor position must stay < r1 mid-revision"
    );
    let mut resumed_live = s.subscribe(b"/b/", live.position()).unwrap();
    let mut resumed_live_evs = Vec::new();
    while let Some(ev) = resumed_live.try_next().unwrap() {
        resumed_live_evs.push(ev);
    }
    assert_eq!(resumed_live_evs.len(), 2);
    assert!(resumed_live_evs.iter().all(|e| e.rev() == r1));

    // Consuming the 2nd (last) event advances live position() to r1.
    let ev2 = live.try_next().unwrap().unwrap();
    assert_eq!(ev2.rev(), r1);
    assert_eq!(live.position(), r1);
    assert_eq!(live.try_next().unwrap(), None);

    // Catch-up cursor: consuming 1 of 2 same-revision events keeps position() < r1.
    let mut catchup = s.subscribe(b"/b/", r0).unwrap();
    let cev1 = catchup.try_next().unwrap().unwrap();
    assert_eq!(cev1.rev(), r1);
    assert!(
        catchup.position() < r1,
        "catch-up cursor position must stay < r1 mid-revision"
    );
    let mut resumed_cu = s.subscribe(b"/b/", catchup.position()).unwrap();
    let mut resumed_cu_evs = Vec::new();
    while let Some(ev) = resumed_cu.try_next().unwrap() {
        resumed_cu_evs.push(ev);
    }
    assert_eq!(resumed_cu_evs.len(), 2);
    assert!(resumed_cu_evs.iter().all(|e| e.rev() == r1));

    let cev2 = catchup.try_next().unwrap().unwrap();
    assert_eq!(cev2.rev(), r1);
    assert_eq!(catchup.position(), r1);
    assert_eq!(catchup.try_next().unwrap(), None);
}

#[test]
fn ring_max_events_counts_individual_batch_events_and_evicts_cleanly() {
    use rk_store_api::{BatchOp, BatchTxnRequest};

    let s = MvccCacher::with_config(MvccConfig {
        ring_max_events: 1,
        ..MvccConfig::default()
    });
    let r0 = s.current_revision();
    let res = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/e/1", "v1"),
            BatchOp::put("/e/2", "v2"),
        ]))
        .unwrap();
    let r1 = res.rev;
    assert_eq!(r1.get(), r0.get() + 1);
    let st = s.stats();
    assert_eq!(st.ring_events, 0, "2-event batch evicted when max_events=1");
    assert_eq!(st.compacted, r1, "floor advanced cleanly to r1");
    assert!(matches!(
        s.subscribe(b"/e/", r0),
        Err(StoreError::Compacted { compacted, .. }) if compacted == r1
    ));
}

#[test]
fn restore_rebuilds_exact_head_with_floor_at_restore_revision() {
    let src = MvccCacher::new();
    put(&src, "/r/a", "1");
    put(&src, "/r/b", "2");
    put(&src, "/r/a", "3");
    del(&src, "/r/b");
    put(&src, "/r/c", "4");
    let snap = src.snapshot();
    let entries: Vec<KvEntry> = snap.iter_prefix(b"").map(|e| KvEntry::clone(e)).collect();

    let dst = MvccCacher::builder()
        .restore(snap.revision(), entries.iter().rev().cloned())
        .unwrap();
    assert_eq!(dst.current_revision(), src.current_revision());
    assert_eq!(dst.compacted_revision(), snap.revision());
    let page = dst.list_page_counted(b"/r/", None, 10, None).unwrap().page;
    assert_eq!(page.entries, entries);
    assert!(matches!(
        dst.get_sync(b"/r/a", Some(Revision(snap.revision().get() - 1))),
        Err(StoreError::Compacted { .. })
    ));
    // Writes continue densely with exact create_rev / version.
    let a = dst
        .txn_sync(TxnRequest::update("/r/a", entries[0].mod_rev, "5"))
        .unwrap();
    let TxnOutcome::Committed { rev, current, .. } = a else {
        panic!("update must commit");
    };
    assert_eq!(rev.get(), snap.revision().get() + 1);
    let cur = current.unwrap();
    assert_eq!((cur.create_rev, cur.version), (entries[0].create_rev, 3));

    // Impossible or duplicate entries are refused.
    let mut dup = entries.clone();
    dup.push(entries[0].clone());
    assert!(MvccCacher::builder().restore(snap.revision(), dup).is_err());
    let future = KvEntry {
        mod_rev: Revision(snap.revision().get() + 1),
        ..entries[0].clone()
    };
    assert!(
        MvccCacher::builder()
            .restore(snap.revision(), [future])
            .is_err()
    );
    assert!(MvccCacher::builder().restore(Revision(7), []).is_err());
}

#[test]
fn version_overflow_fails_cleanly_and_saturated_restore_is_refused() {
    let base = Revision(INITIAL_REVISION + 10);
    let near = KvEntry {
        key: Bytes::from_static(b"/v/a"),
        value: Bytes::from_static(b"x"),
        create_rev: Revision(INITIAL_REVISION + 1),
        mod_rev: base,
        version: crate::MAX_KEY_VERSION - 2,
    };
    // A checkpoint can never smuggle in a version no write could commit.
    let saturated = KvEntry {
        version: u64::MAX,
        ..near.clone()
    };
    assert!(MvccCacher::builder().restore(base, [saturated]).is_err());

    let s = MvccCacher::builder().restore(base, [near]).unwrap();
    let TxnOutcome::Committed { current, .. } = s
        .txn_sync(TxnRequest {
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: true,
            },
            ..TxnRequest::put("/v/a", "y")
        })
        .unwrap()
    else {
        panic!("put must commit");
    };
    assert_eq!(current.unwrap().version, crate::MAX_KEY_VERSION - 1);
    put(&s, "/v/a", "z");
    let maxed = KvEntry::clone(s.snapshot().get(b"/v/a").unwrap());
    assert_eq!(maxed.version, crate::MAX_KEY_VERSION);
    let head = s.current_revision();
    // The next put would exceed the ceiling: refused with a clean 503, nothing staged.
    assert!(matches!(
        s.txn_sync(TxnRequest::put("/v/a", "w")),
        Err(StoreError::Transient(_))
    ));
    let batch = BatchTxnRequest {
        ops: vec![
            rk_store_api::BatchOp::put("/v/b", "1"),
            rk_store_api::BatchOp::put("/v/a", "2"),
        ],
        return_flags: TxnReturnFlags::default(),
        expect_head: None,
    };
    assert!(matches!(
        s.batch_txn_sync(batch),
        Err(StoreError::Transient(_))
    ));
    assert_eq!(s.current_revision(), head);
    assert!(s.snapshot().get(b"/v/b").is_none());
    // Every committed version restores: write path and restore share one ceiling.
    let again = MvccCacher::builder().restore(head, [maxed]).unwrap();
    assert_eq!(
        again.snapshot().get(b"/v/a").unwrap().version,
        crate::MAX_KEY_VERSION
    );
}

#[test]
fn close_watches_fails_parked_cursors_and_refuses_new_ones() {
    let s = MvccCacher::new();
    put(&s, "/c/a", "1");
    let mut live = s.subscribe(b"/c/", s.current_revision()).unwrap();
    let mut list = s.watch_list(b"/c/").unwrap();
    let waker = Arc::new(CountingWaker::default());
    let w = Waker::from(waker.clone());
    let mut cx = Context::from_waker(&w);
    assert!(live.poll_event(&mut cx).is_pending());
    assert_eq!(s.close_watches(), 2);
    assert!(
        waker.0.load(Ordering::SeqCst) >= 1,
        "parked cursor is woken"
    );
    assert!(matches!(
        live.poll_event(&mut cx),
        Poll::Ready(Err(StoreError::Transient(_)))
    ));
    // Even buffered WatchList initial events are not delivered once closed.
    assert!(matches!(
        list.poll_event(&mut cx),
        Poll::Ready(Err(StoreError::Transient(_)))
    ));
    assert!(matches!(
        s.subscribe(b"/c/", s.current_revision()),
        Err(StoreError::Transient(_))
    ));
    assert!(matches!(
        s.watch_list(b"/c/"),
        Err(StoreError::Transient(_))
    ));
    assert_eq!(s.stats().watchers, 0);
    assert_eq!(s.close_watches(), 0);
    // Reads are unaffected.
    assert!(s.get_sync(b"/c/a", None).unwrap().0.is_some());
    drop((live, list));
    assert_eq!(s.stats().watchers, 0);
}

#[test]
fn close_watches_preserves_resume_cursor_of_undelivered_events() {
    let s = MvccCacher::new();
    let from = s.current_revision();
    let mut live = s.subscribe(b"/r/", from).unwrap();
    let w = Waker::from(Arc::new(CountingWaker::default()));
    let mut cx = Context::from_waker(&w);
    assert!(live.poll_event(&mut cx).is_pending());
    let first = put(&s, "/r/a", "1");
    put(&s, "/r/b", "2");
    put(&s, "/r/c", "3");
    assert!(matches!(
        live.poll_event(&mut cx),
        Poll::Ready(Ok(WatchEvent::Added { .. }))
    ));
    assert_eq!(live.position(), first);
    assert_eq!(s.close_watches(), 1);
    // A poll racing the close (past the cursor's own closed check, straight into the
    // live queue) must neither deliver nor advance past the undelivered events.
    assert!(live.poll_live(&mut cx).is_none());
    assert_eq!(live.position(), first, "resume cursor never skips events");
    assert!(matches!(
        live.poll_event(&mut cx),
        Poll::Ready(Err(StoreError::Transient(_)))
    ));
    assert_eq!(live.position(), first);
}

/// A waker whose destructor closes every watch of `s` (e.g. drops the last store
/// handle, which shuts the store down).
struct CloseOnDrop(MvccCacher, Arc<AtomicUsize>, AtomicUsize);

impl Wake for CloseOnDrop {
    fn wake(self: Arc<Self>) {
        self.2.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close_watches();
        self.1.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn replaced_waker_is_dropped_outside_the_slot_mutex() {
    let s = MvccCacher::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut live = s.subscribe(b"/d/", s.current_revision()).unwrap();
    {
        let a = Waker::from(Arc::new(CloseOnDrop(
            s.clone(),
            Arc::clone(&dropped),
            AtomicUsize::new(0),
        )));
        assert!(live.poll_event(&mut Context::from_waker(&a)).is_pending());
    }
    // The slot now holds the only reference to waker A: replacing it with B drops A,
    // whose destructor locks every slot in `close_watches()` — this must not deadlock.
    let b = Waker::from(Arc::new(CountingWaker::default()));
    let mut cx = Context::from_waker(&b);
    assert!(matches!(
        live.poll_event(&mut cx),
        Poll::Ready(Err(StoreError::Transient(_)))
    ));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(s.watches_closed());
}

/// R4 P1-5: a historical point read of a key no retained revision touched (an
/// absent Event legacy companion) examines zero deltas, however much unrelated
/// history is retained; a touched key examines only its own revision's batch.
#[test]
fn historical_point_read_is_key_indexed_not_a_ring_scan() {
    use rk_store_api::BatchOp;
    const N: usize = 1024;
    let s = MvccCacher::new();
    let before = s.current_revision();
    let mut revs = Vec::with_capacity(N);
    for i in 0..N {
        revs.push(put(&s, &format!("/registry/events/ns/ev-{i:04}"), "v"));
    }
    let examined = || s.stats().history_deltas_examined;
    let base = examined();
    for (i, rev) in revs.iter().enumerate() {
        let legacy = format!("/registry/events.k8s.io/events/ns/ev-{i:04}");
        let at = Revision(rev.get() - 1);
        assert_eq!(s.get_sync(legacy.as_bytes(), Some(at)).unwrap().0, None);
    }
    assert_eq!(
        examined() - base,
        0,
        "absent-key historical reads must not scan unrelated deltas"
    );

    // A touched key resolves its exact historical value from its own revision.
    let primary = "/registry/events/ns/ev-0000";
    assert_eq!(
        s.get_sync(primary.as_bytes(), Some(before)).unwrap().0,
        None
    );
    put(&s, primary, "v2");
    let base = examined();
    let (old, _) = s
        .get_sync(primary.as_bytes(), revs.first().copied())
        .unwrap();
    assert_eq!(old.unwrap().value.as_ref(), b"v");
    assert_eq!(examined() - base, 1);

    // A batch writing one key twice is indexed once and reads back the
    // pre-batch value.
    s.batch_txn_sync(BatchTxnRequest::new(vec![
        BatchOp::put("/b/k", "x"),
        BatchOp::put("/b/k", "y"),
        BatchOp::put("/b/j", "z"),
    ]))
    .unwrap();
    let head = s.current_revision();
    assert_eq!(
        s.get_sync(b"/b/k", Some(Revision(head.get() - 1)))
            .unwrap()
            .0,
        None
    );
    assert_eq!(
        s.get_sync(b"/b/k", None).unwrap().0.unwrap().value.as_ref(),
        b"y"
    );

    // The index never outlives the ring.
    s.compact_sync(head);
    assert_eq!(read(&s.core.ring).indexed_keys(), 0);
}

/// R4 P1-3: a watcher registered on exact prefixes is never charged (nor
/// overflowed) by keys under none of them, even with `queue_capacity = 1`.
#[test]
fn multi_prefix_watch_filters_other_keys_before_charging_the_queue() {
    use rk_store_api::BatchOp;
    let s = MvccCacher::new();
    let opts = WatchOptions {
        queue_capacity: 1,
        bookmarks: false,
    };
    let prefixes: [&[u8]; 3] = [b"/ev/ns/", b"/evk/ns/", b"/ev/ns/sub/"];
    let mut w = s
        .subscribe_prefixes_with(&prefixes, s.current_revision(), opts)
        .unwrap();
    assert_eq!(w.prefixes().len(), 2, "covered prefix normalized away");
    assert_eq!(s.stats().watchers, 1);
    s.batch_txn_sync(BatchTxnRequest::new(vec![
        BatchOp::put("/ev/other/a", "1"),
        BatchOp::put("/evk/other/b", "2"),
        BatchOp::put("/ev/nsx/c", "3"),
    ]))
    .unwrap();
    put(&s, "/evk/ns/x", "legacy");
    match w.try_next() {
        Ok(Some(WatchEvent::Added { entry })) => assert_eq!(entry.key.as_ref(), b"/evk/ns/x"),
        other => panic!("expected the in-scope event, got {other:?}"),
    }
    assert!(!w.rev_has_more());
    assert_eq!(w.try_next().unwrap(), None);
    assert_eq!(s.stats().watch_overflows, 0);

    // Catch-up and WatchList honour the same exact prefixes, in key order.
    put(&s, "/ev/ns/y", "primary");
    let mut cu = s
        .subscribe_prefixes_with(
            &prefixes,
            Revision(INITIAL_REVISION),
            WatchOptions::default(),
        )
        .unwrap();
    let mut got = Vec::new();
    while let Some(ev) = cu.try_next().unwrap() {
        got.push(ev.key().cloned().unwrap());
    }
    assert_eq!(got, [Bytes::from("/evk/ns/x"), Bytes::from("/ev/ns/y")]);
    let mut wl = s
        .watch_list_prefixes_with(
            &[b"/evk/ns/".as_slice(), b"/ev/ns/".as_slice()],
            WatchOptions::default(),
        )
        .unwrap();
    let mut initial = Vec::new();
    loop {
        match wl.try_next().unwrap() {
            Some(WatchEvent::Added { entry }) => initial.push(entry.key),
            Some(WatchEvent::Bookmark {
                initial_events_end: true,
                ..
            }) => break,
            other => panic!("unexpected initial item {other:?}"),
        }
    }
    assert_eq!(initial, [Bytes::from("/ev/ns/y"), Bytes::from("/evk/ns/x")]);
    drop((w, cu, wl));
    assert_eq!(s.stats().watchers, 0);
}

/// R4 P1-1: the cursor marks every event of an atomic batch but the last with
/// `rev_has_more`, live and in catch-up.
#[test]
fn rev_has_more_marks_atomic_batch_boundaries() {
    use rk_store_api::BatchOp;
    let s = MvccCacher::new();
    let start = s.current_revision();
    let mut live = s.subscribe(b"/p/", start).unwrap();
    s.batch_txn_sync(BatchTxnRequest::new(vec![
        BatchOp::put("/p/a", "1"),
        BatchOp::put("/q/x", "skip"),
        BatchOp::put("/p/b", "2"),
        BatchOp::put("/p/a", "3"),
    ]))
    .unwrap();
    put(&s, "/p/c", "4");
    let mut catch_up = s.subscribe(b"/p/", start).unwrap();
    for w in [&mut live, &mut catch_up] {
        let mut marks = Vec::new();
        while let Some(ev) = w.try_next().unwrap() {
            marks.push((ev.rev().get() - start.get(), w.rev_has_more()));
        }
        assert_eq!(marks, [(1, true), (1, true), (1, false), (2, false)]);
    }
}

/// Regression test for etcd Watch Bookmarkable guarantee: observing
/// `watch_progress_revision() == R` MUST guarantee every watch event `<= R` is
/// already present in live watcher queues (no visibility window between snapshot
/// publish and `hub.fanout`).
#[test]
fn watch_progress_revision_never_precedes_watch_fanout() {
    use rk_store_api::BatchOp;

    let s = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 8192,
        ..MvccConfig::default()
    });
    let start = s.current_revision();
    let mut watch = s.subscribe(b"/p/", start).unwrap();
    let writer_store = s.clone();
    let total = 2000u64;

    let writer = std::thread::Builder::new()
        .name("mvcc-bookmark-writer".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            for i in 0..total {
                let key = format!("/p/{}", i % 16);
                let val = format!("v-{i}");
                writer_store
                    .batch_txn_sync(BatchTxnRequest::new(vec![BatchOp::put(key, val)]))
                    .unwrap();
            }
        })
        .unwrap();

    let mut last_event_rev = start.get();
    let mut last_bookmark_rev = start.get();
    while last_bookmark_rev < start.get() + total {
        let barrier = s.watch_progress_revision().get();
        while let Some(ev) = watch.try_next().unwrap() {
            let r = ev.rev().get();
            assert!(
                r > last_bookmark_rev,
                "event rev {r} arrived after bookmark rev {last_bookmark_rev}"
            );
            last_event_rev = r;
        }
        assert!(
            last_event_rev >= barrier,
            "watch_progress_revision()={barrier} observed before watch received rev {barrier} (last_event_rev={last_event_rev})"
        );
        last_bookmark_rev = last_bookmark_rev.max(barrier).max(last_event_rev);
    }
    writer.join().unwrap();
}

/// P1-3 (R2): deterministic interleaving inside the commit window (head snapshot
/// published, fan-out not yet run). A latest read already returns `R` there, so
/// `current_revision()` (and `read_index()`) must too — never `R - 1` — while the
/// watch-progress revision must still say `R - 1` and no watcher holds `R` yet.
#[test]
fn current_revision_is_coherent_with_latest_reads_inside_the_fanout_window() {
    use rk_store_api::BatchOp;
    use std::sync::atomic::AtomicBool;

    let s = MvccCacher::new();
    s.txn_sync(TxnRequest::put("/w/a", "0")).unwrap();
    let base = s.current_revision();
    let mut watch = s.subscribe(b"/w/", base).unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let (s2, ran2) = (s.clone(), Arc::clone(&ran));
    *lock(&s.core.before_fanout) = Some(Box::new(move || {
        let (_, got) = s2.get_sync(b"/w/a", None).unwrap();
        let head = KvStore::current_revision(&s2);
        assert_eq!(got, Revision(base.get() + 1), "the head is published");
        assert!(
            head >= got,
            "current_revision()={head} regressed below a latest read at {got}"
        );
        assert_eq!(
            s2.watch_progress_revision(),
            base,
            "progress must not advertise a revision whose events are not fanned out"
        );
        ran2.store(true, Ordering::SeqCst);
    }));
    // Both commit paths run the window check.
    s.txn_sync(TxnRequest::put("/w/a", "1")).unwrap();
    assert!(ran.swap(false, Ordering::SeqCst));
    let (_, got) = s.get_sync(b"/w/a", None).unwrap();
    *lock(&s.core.before_fanout) = Some(Box::new({
        let (s2, ran2) = (s.clone(), Arc::clone(&ran));
        move || {
            let (_, got2) = s2.get_sync(b"/w/a", None).unwrap();
            assert_eq!(KvStore::current_revision(&s2), got2);
            assert_eq!(s2.watch_progress_revision(), Revision(got2.get() - 1));
            ran2.store(true, Ordering::SeqCst);
        }
    }));
    s.batch_txn_sync(BatchTxnRequest::new(vec![BatchOp::put("/w/a", "2")]))
        .unwrap();
    assert!(ran.load(Ordering::SeqCst));
    *lock(&s.core.before_fanout) = None;
    // After the commit both revisions agree and the events are queued.
    let head = s.current_revision();
    assert_eq!(head, Revision(got.get() + 1));
    assert_eq!(s.watch_progress_revision(), head);
    let mut seen = Vec::new();
    while let Some(ev) = watch.try_next().unwrap() {
        seen.push(ev.rev());
    }
    assert_eq!(seen, vec![got, head]);
}

/// The whole-store head fence: a batch fenced on a stale head applies nothing.
#[test]
fn batch_head_fence_rejects_a_stale_snapshot() {
    use rk_store_api::BatchOp;

    let s = MvccCacher::new();
    let h0 = s.current_revision();
    s.txn_sync(TxnRequest::put("/f/x", "1")).unwrap();
    let h1 = s.current_revision();
    let stale = BatchTxnRequest::new(vec![BatchOp::put("/f/y", "1")]).with_expect_head(h0);
    assert_eq!(
        s.batch_txn_sync(stale),
        Err(StoreError::Conflict { current: Some(h1) })
    );
    assert_eq!(s.current_revision(), h1);
    assert!(s.get_sync(b"/f/y", None).unwrap().0.is_none());
    // A no-op batch is fenced as well (it would otherwise be answered at h1).
    let noop = BatchTxnRequest::new(vec![BatchOp::delete("/f/absent")]).with_expect_head(h0);
    assert!(matches!(
        s.batch_txn_sync(noop),
        Err(StoreError::Conflict { .. })
    ));
    let fresh = BatchTxnRequest::new(vec![BatchOp::put("/f/y", "1")]).with_expect_head(h1);
    assert_eq!(s.batch_txn_sync(fresh).unwrap().rev, Revision(h1.get() + 1));
}

/// `WatchProbe::last_matched` tracks only deltas under the watcher's prefixes, is
/// set before the commit returns, and ignores what the WatchList snapshot covers.
#[test]
fn watch_probe_tracks_only_matching_commits() {
    use rk_store_api::BatchOp;
    let s = MvccCacher::new();
    put(&s, "/p/seed", "0");
    let w = s.watch_list_prefixes(&[b"/p/", b"/r/"]).unwrap();
    let probe = w.probe();
    assert_eq!(
        probe.last_matched(),
        Revision(0),
        "snapshot-covered: not counted"
    );
    let r1 = put(&s, "/p/a", "1");
    assert_eq!(probe.last_matched(), r1);
    // Unrelated writes never advance it.
    put(&s, "/q/lease", "x");
    put(&s, "/q/lease", "y");
    assert_eq!(probe.last_matched(), r1);
    let r2 = del(&s, "/p/a");
    assert_eq!(probe.last_matched(), r2);
    let r3 = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/q/x", "skip"),
            BatchOp::put("/r/b", "2"),
        ]))
        .unwrap()
        .rev;
    assert_eq!(probe.last_matched(), r3);
    assert!(!probe.is_dead());
    drop(w);
}

/// P1-5: `subscribe_prefixes_from_or_future` skips writes `<= from_rev` before
/// queue accounting so an atomic batch larger than `watch_queue_capacity` below
/// the requested future revision never overflows the cursor into `410 Gone`.
#[test]
fn subscribe_from_or_future_skips_oversized_batch_below_floor() {
    use rk_store_api::BatchOp;
    let s = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 2,
        ..MvccConfig::default()
    });
    let head = s.current_revision();
    let floor = Revision(head.get() + 2);
    let mut w = s
        .subscribe_prefixes_from_or_future(&[b"/p/", b"/q/"], floor)
        .unwrap();
    // Atomic batch of 6 matching deltas (> queue_capacity = 2) strictly below `floor`.
    let r1 = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/p/0", "v"),
            BatchOp::put("/p/1", "v"),
            BatchOp::put("/p/2", "v"),
            BatchOp::put("/q/0", "v"),
            BatchOp::put("/q/1", "v"),
            BatchOp::put("/q/2", "v"),
        ]))
        .unwrap()
        .rev;
    assert_eq!(r1.get(), head.get() + 1);
    assert!(!w.is_failed());
    assert_eq!(w.try_next().unwrap(), None);
    // Commit at `floor`: still skipped before queueing.
    let r2 = put(&s, "/p/at-floor", "v");
    assert_eq!(r2, floor);
    assert_eq!(w.try_next().unwrap(), None);
    // First eligible commit `> floor` is delivered cleanly.
    let r3 = put(&s, "/q/after", "ok");
    assert_eq!(r3.get(), floor.get() + 1);
    match w.try_next().unwrap() {
        Some(WatchEvent::Added { entry }) => {
            assert_eq!(entry.key.as_ref(), b"/q/after");
            assert_eq!(entry.mod_rev, r3);
        }
        other => panic!("expected Added after floor, got {other:?}"),
    }
    assert_eq!(w.try_next().unwrap(), None);
}

/// R3 batch short-circuit: `fanout_batch` skips watchers with `rev <= skip_through`
/// before allocating matching scratch buffers, while still delivering all deltas
/// atomically to any co-registered watcher whose floor is already satisfied.
#[test]
fn fanout_batch_short_circuits_skipped_watchers_alongside_live_watchers() {
    use rk_store_api::BatchOp;
    let s = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 8,
        ..MvccConfig::default()
    });
    let head = s.current_revision();
    let future_floor = Revision(head.get() + 2);
    let mut future_w = s
        .subscribe_prefixes_from_or_future_with(
            &[b"/p/"],
            future_floor,
            WatchOptions {
                queue_capacity: 1,
                bookmarks: false,
            },
        )
        .unwrap();

    // 1. Only future watcher registered: batch below floor short-circuits before
    // matching/queueing and never overflows cap=1.
    let r1 = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/p/a", "1"),
            BatchOp::put("/p/b", "2"),
            BatchOp::put("/p/c", "3"),
        ]))
        .unwrap()
        .rev;
    assert_eq!(r1.get(), head.get() + 1);
    assert!(!future_w.is_failed());
    assert_eq!(future_w.try_next().unwrap(), None);

    // 2. Add a live watcher at `r1`: batch at `future_floor` is skipped by
    // `future_w` (cap=1, still no overflow) while delivered completely to `live_w`.
    let mut live_w = s.subscribe(b"/p/", r1).unwrap();
    let r2 = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/p/d", "4"),
            BatchOp::put("/p/e", "5"),
            BatchOp::put("/p/f", "6"),
        ]))
        .unwrap()
        .rev;
    assert_eq!(r2, future_floor);
    assert!(!future_w.is_failed());
    assert_eq!(future_w.try_next().unwrap(), None);

    let mut live_keys = Vec::new();
    while let Some(WatchEvent::Added { entry }) = live_w.try_next().unwrap() {
        live_keys.push(entry.key);
    }
    assert_eq!(
        live_keys,
        vec![
            Bytes::from_static(b"/p/d"),
            Bytes::from_static(b"/p/e"),
            Bytes::from_static(b"/p/f"),
        ]
    );
}

#[test]
fn mvcc_watch_confirmed_progress_respects_queue_phase_and_termination() {
    use rk_store_api::BatchOp;

    let s = MvccCacher::new();
    let r0 = put(&s, "/a/1", "v1");
    let mut w = s.subscribe(b"/a/", r0).unwrap();

    // Unrelated write: before polling `w`, confirmed progress stays at `r0`;
    // after `poll_live` observes an empty queue, it advances to `r1` (and
    // never exceeds either `head` or `store_progress`).
    let r1 = put(&s, "/b/1", "other");
    assert_eq!(w.confirmed_progress(r1), Some(r0));
    assert_eq!(w.try_next().unwrap(), None);
    assert_eq!(w.confirmed_progress(r1), Some(r1));
    assert_eq!(w.confirmed_progress(Revision(r1.get() + 50)), Some(r1));

    // Unpolled queued event on `/a/` must NOT be acknowledged.
    let r2 = put(&s, "/a/2", "v2");
    assert_eq!(w.confirmed_progress(r2), Some(r1));
    assert!(matches!(
        w.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert_eq!(w.confirmed_progress(r2), Some(r2));

    // Mid-batch (`rev_has_more() == true`): confirmed_progress returns `None`.
    let r3 = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/a/3", "v3"),
            BatchOp::put("/a/4", "v4"),
        ]))
        .unwrap()
        .rev;
    assert!(matches!(
        w.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert!(w.rev_has_more());
    assert_eq!(w.confirmed_progress(r3), None);
    assert!(matches!(
        w.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert!(!w.rev_has_more());
    assert_eq!(w.confirmed_progress(r3), Some(r3));
}

#[test]
fn mvcc_watch_confirmed_progress_watchlist_future_overflow_and_close() {
    let s = MvccCacher::new();
    let r0 = put(&s, "/a/1", "v1");
    let r3 = put(&s, "/a/2", "v2");
    let mut w = s.subscribe(b"/a/", r3).unwrap();
    assert_eq!(w.try_next().unwrap(), None);

    // WatchList (`Phase::Initial`) and CatchUp (`Phase::CatchUp`) return `None`
    // until they finish and enter `Phase::Live` with an empty buffer.
    let mut wl = s.watch_list(b"/a/").unwrap();
    assert_eq!(wl.confirmed_progress(r3), None);
    while let Some(ev) = wl.try_next().unwrap() {
        if matches!(
            ev,
            WatchEvent::Bookmark {
                initial_events_end: true,
                ..
            }
        ) {
            break;
        }
    }
    assert_eq!(wl.confirmed_progress(r3), Some(r3));
    let cu = s.subscribe(b"/a/", r0).unwrap();
    assert_eq!(cu.confirmed_progress(r3), None);

    // Future-RV subscribe clamps confirmed progress to `head.min(store_progress)`.
    let future = Revision(r3.get() + 10);
    let mut fw = s
        .subscribe_prefixes_from_or_future(&[b"/a/"], future)
        .unwrap();
    assert_eq!(fw.try_next().unwrap(), None);
    assert_eq!(fw.confirmed_progress(r3), Some(r3));
    assert_eq!(fw.confirmed_progress(future), Some(r3));

    // Overflowed and closed cursors must never confirm progress.
    let s_ov = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 1,
        ..MvccConfig::default()
    });
    let ov = s_ov.subscribe(b"/a/", s_ov.current_revision()).unwrap();
    put(&s_ov, "/a/x", "1");
    let r_ov = put(&s_ov, "/a/y", "2");
    assert_eq!(ov.confirmed_progress(r_ov), None);

    assert!(s.close_watches() >= 1);
    assert_eq!(w.confirmed_progress(r3), None);
}

/// R4 P0: when a watcher's queue overflows AFTER part of an atomic multi-key
/// revision has already been delivered (`rev_has_more() == true`), the cursor
/// must preserve and deliver the remaining deltas of that exposed revision
/// before closing on overflow, so a client resuming from that revision never
/// permanently skips the remainder (upstream `watch_cache_history.go:177,240`).
#[test]
fn r4_p0_batch_overflow_preserves_exposed_revision_remainder() {
    use rk_store_api::{BatchOp, BatchTxnRequest};
    let s = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 2,
        ..MvccConfig::default()
    });
    let r0 = put(&s, "/p/a", "0");
    let _ = put(&s, "/p/b", "0");
    let head = s.current_revision();
    let mut w = s.subscribe(b"/p/", head).unwrap();

    // Commit a 2-key atomic batch at `r_batch` (fills cap=2).
    let r_batch = s
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put("/p/a", "1"),
            BatchOp::put("/p/b", "1"),
        ]))
        .unwrap()
        .rev;
    assert!(r_batch > r0);

    // Deliver the first delta of `r_batch`; `b@r_batch` remains queued (`rev_has_more`).
    let first = w.try_next().unwrap().expect("first delta of r_batch");
    assert_eq!(first.rev(), r_batch);
    assert!(w.rev_has_more(), "second delta of r_batch still pending");

    // Pause consumer and commit two more matching writes -> overflows cap=2!
    let r_next1 = put(&s, "/p/c", "1");
    let r_next2 = put(&s, "/p/d", "1");
    assert_eq!(s.stats().watch_overflows, 1);

    // Must still deliver the remainder of exposed revision `r_batch` BEFORE overflow close!
    let second = w
        .try_next()
        .expect("R4 P0: remainder of exposed revision must be delivered before overflow close")
        .expect("second delta of r_batch");
    assert_eq!(second.rev(), r_batch);
    assert!(!w.rev_has_more());
    assert_eq!(w.position(), r_batch);

    // Next poll reports overflow close (not lost writes r_next1/r_next2).
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );

    // Resuming from `r_batch` delivers `r_next1` and `r_next2` with zero data loss.
    let mut resumed = s.subscribe(b"/p/", r_batch).unwrap();
    assert_eq!(drain_revs(&mut resumed), [r_next1, r_next2]);

    // Also verify CatchUp phase: when a 2-key batch is replayed from history
    // and live writes overflow the queue between its 1st and 2nd deltas, the
    // 2nd delta is still delivered before overflow closes the cursor.
    let mut catchup = s.subscribe(b"/p/", r0).unwrap();
    // Skip /p/b creation at r0+1 to reach r_batch.
    let _ = catchup.try_next().unwrap().unwrap();
    let c1 = catchup.try_next().unwrap().expect("catch-up first delta");
    assert_eq!(c1.rev(), r_batch);
    assert!(catchup.rev_has_more());
    // Burst 3 live writes to overflow cap=2 while catch-up is mid-revision.
    let _ = put(&s, "/p/e", "1");
    let _ = put(&s, "/p/f", "1");
    let _ = put(&s, "/p/g", "1");
    let c2 = catchup
        .try_next()
        .expect("R4 P0 catch-up: remainder of exposed revision must be delivered")
        .expect("catch-up second delta");
    assert_eq!(c2.rev(), r_batch);
    assert!(!catchup.rev_has_more());
    assert_eq!(catchup.position(), r_batch);
    assert_eq!(
        catchup.try_next().unwrap_err(),
        StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
    );
}

/// A cursor that sorts before the listed prefix starts the page at the
/// prefix: keys outside the prefix are never returned, whichever bound.
#[test]
fn list_page_cursor_below_the_prefix_starts_at_the_prefix() {
    use rk_store_api::{ListBound, ListPageOpts};

    let s = MvccCacher::new();
    for k in ["/a/x", "/ns/a", "/ns/b", "/nt/z"] {
        put(&s, k, "v");
    }
    let rev = s.current_revision();
    for bound in [
        ListBound::From(b"/a"),
        ListBound::After(b"/a/x"),
        ListBound::From(b""),
        ListBound::After(b"/"),
    ] {
        let page = s
            .list_page_counted_opts(
                b"/ns/",
                ListPageOpts {
                    bound,
                    limit: 10,
                    at: Some(rev),
                    require_lease: false,
                },
            )
            .unwrap();
        let keys: Vec<&[u8]> = page.page.entries.iter().map(|e| e.key.as_ref()).collect();
        assert_eq!(
            keys,
            [b"/ns/a".as_slice(), b"/ns/b".as_slice()],
            "{bound:?}"
        );
        assert_eq!(page.remaining_item_count, 0, "{bound:?}");
    }
}

#[test]
fn list_page_counted_opts_inclusive_and_unleased() {
    use rk_store_api::{ListBound, ListPageOpts};

    let s = MvccCacher::new();
    for k in ["/ns/a", "/ns/b", "/ns/c", "/ns/d"] {
        put(&s, k, "v");
    }
    let rev = s.current_revision();

    // Clean inclusive cursor (`From("/ns/b")`) includes `/ns/b` itself and sets
    // `ListPage::remaining_item_count` from the same snapshot without needing a lease.
    let inc = s
        .list_page_counted_opts(
            b"/ns/",
            ListPageOpts {
                bound: ListBound::From(b"/ns/b"),
                limit: 2,
                at: Some(rev),
                require_lease: false,
            },
        )
        .unwrap();
    let keys: Vec<&[u8]> = inc.page.entries.iter().map(|e| e.key.as_ref()).collect();
    assert_eq!(keys, [b"/ns/b".as_slice(), b"/ns/c".as_slice()]);
    assert_eq!(inc.page.remaining_item_count, Some(1));
    assert_eq!(inc.remaining_item_count, 1);

    // NUL-terminated inclusive cursor (`From("/ns/b\0")`) skips `/ns/b`.
    let nul = s
        .list_page_counted_opts(
            b"/ns/",
            ListPageOpts {
                bound: ListBound::From(b"/ns/b\0"),
                limit: 2,
                at: Some(rev),
                require_lease: false,
            },
        )
        .unwrap();
    let keys: Vec<&[u8]> = nul.page.entries.iter().map(|e| e.key.as_ref()).collect();
    assert_eq!(keys, [b"/ns/c".as_slice(), b"/ns/d".as_slice()]);
    assert_eq!(nul.page.remaining_item_count, Some(0));

    // After unpinning `rev`, `require_lease: true` returns Compacted, while
    // `require_lease: false` still serves from the snapshot/overlay.
    s.unpin(rev);
    assert!(matches!(
        s.list_page_counted_opts(
            b"/ns/",
            ListPageOpts {
                bound: ListBound::From(b"/ns/b\0"),
                limit: 1,
                at: Some(rev),
                require_lease: true,
            },
        ),
        Err(StoreError::Compacted { .. })
    ));
    let unleased = s
        .list_page_counted_opts(
            b"/ns/",
            ListPageOpts {
                bound: ListBound::From(b"/ns/b\0"),
                limit: 1,
                at: Some(rev),
                require_lease: false,
            },
        )
        .unwrap();
    assert_eq!(unleased.page.entries[0].key.as_ref(), b"/ns/c");
    assert_eq!(unleased.page.remaining_item_count, Some(1));
}

/// Measurement probe (crate-perf round 2, overlay cache): ring deltas visited
/// building reverse-delta overlays across a 10-page historical paginated `LIST`
/// (1000 keys, 500 newer history deltas). Rebuilding the overlay on every page
/// costs about `pages x history`; a lease-cached overlay about `history`.
#[test]
fn probe_historical_pagination_overlay_deltas_visited() {
    let s = MvccCacher::new();
    for i in 0..1000 {
        put(&s, &format!("/p/{i:04}"), "v0");
    }
    let at = s.current_revision();
    for i in 0..500 {
        put(&s, &format!("/p/{:04}", (i * 7) % 1000), "v1");
    }
    let visited = || s.core.overlay_deltas_visited.load(Ordering::Relaxed);
    let base = visited();
    let mut got = Vec::new();
    let mut after: Option<Bytes> = None;
    let mut pages = 0u64;
    loop {
        let p = s
            .list_page_counted(b"/p/", after.as_deref(), 100, Some(at))
            .unwrap();
        pages += 1;
        assert_eq!(p.page.rev, at);
        assert_eq!(p.remaining_item_count, 1000 - 100 * pages);
        got.extend(
            p.page
                .entries
                .iter()
                .map(|e| (e.key.clone(), e.value.clone())),
        );
        after = p.page.continue_after;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(pages, 10);
    let want: Vec<Bytes> = (0..1000)
        .map(|i| Bytes::from(format!("/p/{i:04}")))
        .collect();
    assert_eq!(got.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), want);
    assert!(
        got.iter().all(|(_, v)| v.as_ref() == b"v0"),
        "values as of `at`"
    );
    let n = usize::try_from(visited() - base).unwrap();
    const OVERLAY_DELTAS_VISITED_BUDGET: usize = 500;
    assert!(
        n <= OVERLAY_DELTAS_VISITED_BUDGET,
        "OVERLAY_DELTAS_VISITED measured {n}"
    );
}

/// One random single-delta write under `/a/` or `/b/`: a put, or a delete of a
/// live key.
fn churn(s: &MvccCacher, seed: &mut u64) {
    let n = mix(seed);
    let k = format!(
        "/{}/{:03}",
        if n.is_multiple_of(3) { 'b' } else { 'a' },
        (n >> 8) % 61
    );
    if n.is_multiple_of(5) && s.get_sync(k.as_bytes(), None).unwrap().0.is_some() {
        del(s, &k);
    } else {
        put(s, &k, &format!("v{n}"));
    }
}

/// Brute-force historical page source: every entry of `prefix` after `after` in
/// the snapshot captured while its revision was the head.
fn brute_after(snap: &Snapshot, prefix: &[u8], after: Option<&[u8]>) -> Vec<KvEntry> {
    snap.iter_prefix(prefix)
        .filter(|e| after.is_none_or(|a| e.key.as_ref() > a))
        .map(|e| KvEntry::clone(e))
        .collect()
}

/// Lease-cached reverse-delta overlay equivalence: historical pages equal a
/// brute-force listing of the snapshot captured while their revision was the head,
/// with writes (puts, deletes, re-creates) between pages (cache extension), several
/// prefixes sharing one lease (rebuild on prefix mismatch) and two revisions
/// leased at once (a cache is never served for another revision). A lone cursor's
/// continuation visits only the deltas committed since its previous page, and the
/// cache dies with the lease (last page, `unpin`, compaction).
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // one scripted scenario, read top to bottom
fn cached_overlay_pagination_matches_brute_force_under_interleaved_writes() {
    struct Cursor {
        prefix: &'static [u8],
        snap: Arc<Snapshot>,
        after: Option<Bytes>,
        done: bool,
    }
    let s = MvccCacher::new();
    let mut seed = 0x0c0f_fee0_u64;
    for _ in 0..400 {
        churn(&s, &mut seed);
    }
    let snap_a = s.snapshot();
    for _ in 0..50 {
        churn(&s, &mut seed);
    }
    let snap_b = s.snapshot();
    for _ in 0..50 {
        churn(&s, &mut seed);
    }
    fn cursor(prefix: &'static [u8], snap: &Arc<Snapshot>) -> Cursor {
        Cursor {
            prefix,
            snap: snap.clone(),
            after: None,
            done: false,
        }
    }
    let mut cursors = [
        cursor(b"/a/", &snap_a),
        cursor(b"/b/", &snap_a),
        cursor(b"/a/", &snap_b),
        cursor(b"/", &snap_b),
    ];
    let mut pages = 0usize;
    while cursors.iter().any(|c| !c.done) {
        for c in cursors.iter_mut().filter(|c| !c.done) {
            let limit = usize::try_from(mix(&mut seed) % 7 + 1).unwrap();
            let rev = c.snap.revision();
            let p = s
                .list_page_counted(c.prefix, c.after.as_deref(), limit, Some(rev))
                .unwrap();
            let want = brute_after(&c.snap, c.prefix, c.after.as_deref());
            let take = want.len().min(limit);
            let more = want.len() > limit;
            assert_eq!(p.page.rev, rev);
            assert_eq!(p.page.entries.as_slice(), &want[..take]);
            assert_eq!(
                p.page.continue_after,
                more.then(|| want[take - 1].key.clone())
            );
            assert_eq!(
                p.remaining_item_count,
                u64::try_from(want.len() - take).unwrap()
            );
            assert_eq!(p.page.remaining_item_count, Some(p.remaining_item_count));
            c.after = p.page.continue_after;
            c.done = c.after.is_none();
            pages += 1;
            // Every cached overlay belongs to its own lease's revision.
            let head = s.current_revision().get();
            for pin in &lock(&s.core.pins).pins {
                if let Some(ov) = &pin.overlay {
                    assert_eq!(ov.rev, pin.rev);
                    assert!(ov.rev < ov.head && ov.head <= head);
                }
            }
            // Writes between pages: the next continuation extends its overlay.
            for _ in 0..mix(&mut seed) % 4 {
                churn(&s, &mut seed);
            }
        }
    }
    assert!(pages > 20, "pagination is not vacuous: {pages} pages");

    // A lone cursor visits only the deltas committed since its previous page.
    let snap = s.snapshot();
    let at = snap.revision();
    for _ in 0..40 {
        churn(&s, &mut seed);
    }
    let visited = || s.core.overlay_deltas_visited.load(Ordering::Relaxed);
    let cached = || {
        lock(&s.core.pins)
            .pins
            .iter()
            .any(|p| p.rev == at.get() && p.overlay.is_some())
    };
    let base = visited();
    let first = s.list_page_counted(b"/", None, 4, Some(at)).unwrap();
    assert_eq!(visited() - base, 40, "first page scans `(at, head]` once");
    assert!(cached());
    let all = brute_after(&snap, b"/", None);
    assert_eq!(first.page.entries.as_slice(), &all[..4]);
    let mut want_rest = all.len() - 4;
    assert_eq!(
        first.remaining_item_count,
        u64::try_from(want_rest).unwrap()
    );
    let mut after = first.page.continue_after;
    let mut drop_checked = false;
    while let Some(a) = after {
        let writes = mix(&mut seed) % 4;
        for _ in 0..writes {
            churn(&s, &mut seed);
        }
        let base = visited();
        let p = s
            .list_page_counted(b"/", Some(&a[..]), 4, Some(at))
            .unwrap();
        assert_eq!(visited() - base, writes, "extension visits only new deltas");
        let want = brute_after(&snap, b"/", Some(&a[..]));
        assert_eq!(p.page.entries.as_slice(), &want[..want.len().min(4)]);
        want_rest -= p.page.entries.len();
        assert_eq!(p.remaining_item_count, u64::try_from(want_rest).unwrap());
        after = p.page.continue_after;
        if after.is_none() {
            // The last page drops the overlay; the lease itself lives on.
            assert!(!cached());
            assert!(lock(&s.core.pins).pins.iter().any(|p| p.rev == at.get()));
        } else if !drop_checked && want_rest > 8 {
            // `unpin` drops the cache with the lease: the continuation is a 410
            // and a fresh page rebuilds from `(at, head]`.
            drop_checked = true;
            s.unpin(at);
            assert!(!cached());
            assert!(is_410(s.list_page_counted(
                b"/",
                after.as_deref(),
                4,
                Some(at)
            )));
            let a = after.clone().unwrap();
            let base = visited();
            let head = s.current_revision().get();
            let p = s
                .list_page_counted_opts(
                    b"/",
                    ListPageOpts {
                        bound: ListBound::After(&a[..]),
                        limit: 4,
                        at: Some(at),
                        require_lease: false,
                    },
                )
                .unwrap();
            assert_eq!(visited() - base, head - at.get(), "rebuilt from scratch");
            let want = brute_after(&snap, b"/", Some(&a[..]));
            assert_eq!(p.page.entries.as_slice(), &want[..want.len().min(4)]);
            want_rest -= p.page.entries.len();
            assert_eq!(p.remaining_item_count, u64::try_from(want_rest).unwrap());
            assert!(cached(), "the fresh page re-leased and cached");
            after = p.page.continue_after;
        }
    }
    assert!(drop_checked);
    // Compaction drops every lease and its cache.
    let p = s.list_page_counted(b"/", None, 1, Some(at)).unwrap();
    assert!(p.page.continue_after.is_some() && cached());
    s.compact_sync(s.current_revision());
    assert!(!cached());
    assert_eq!(s.stats().pins, 0);
}

/// Measurement probe (crate-perf round 2, `PinTable::expire`): lease expiries
/// compared by `expire` while 1024 continuations (16 rounds over 64 live leases,
/// none due) are served. A full scan per lease/renew costs `2 x 64` per page.
#[test]
fn probe_pin_table_expire_examined() {
    let (s, clock) = manual_store(MvccConfig {
        pin_capacity: 64,
        pin_ttl_ns: 1_000_000,
        ..MvccConfig::default()
    });
    for i in 0..4 {
        put(&s, &format!("/k/{i}"), "v");
    }
    let mut revs = Vec::new();
    for _ in 0..64 {
        revs.push(s.list_page_counted(b"/k/", None, 1, None).unwrap().page.rev);
        put(&s, "/other", "bump");
    }
    assert_eq!(s.stats().pins, 64);
    let examined = || lock(&s.core.pins).expire_examined;
    let base = examined();
    for round in 0..16u64 {
        clock.0.store(round, Ordering::SeqCst);
        for &rev in &revs {
            let p = s
                .list_page_counted(b"/k/", Some(b"/k/0"), 1, Some(rev))
                .unwrap();
            assert_eq!(keys(&p.page.entries), ["/k/1"]);
            assert_eq!(p.remaining_item_count, 2);
        }
    }
    let n = examined() - base;
    assert_eq!(s.stats().pins, 64, "no lease expired or was evicted");
    const PIN_EXPIRE_EXAMINED_BUDGET: usize = 0;
    assert_eq!(
        n, PIN_EXPIRE_EXAMINED_BUDGET,
        "PIN_EXPIRE_EXAMINED measured {n}"
    );
}

/// `PinTable` with its cached minimum expiry behaves exactly like the
/// scan-on-every-call reference under random lease / insert / renew / prune /
/// revoke sequences, tiny capacities, zero TTLs and a non-monotonic clock.
#[test]
fn pin_table_min_expiry_matches_full_scan_reference() {
    #[derive(Debug, PartialEq)]
    struct Ref {
        rev: u64,
        generation: u64,
        expires_ns: u64,
    }
    fn ref_expire(r: &mut Vec<Ref>, now: u64) {
        r.retain(|p| p.expires_ns > now);
    }
    let mut seed = 0x0e4b_1e5e_u64;
    for _case in 0..64 {
        let mut t = PinTable::default();
        let mut r: Vec<Ref> = Vec::new();
        let mut next_gen = 0u64;
        let cap = usize::try_from(mix(&mut seed) % 6 + 1).unwrap();
        for _ in 0..400 {
            let now = mix(&mut seed) % 200;
            let ttl = mix(&mut seed) % 60;
            let rev = mix(&mut seed) % 8;
            match mix(&mut seed) % 5 {
                0 => {
                    let got = t.lease(rev, now, false).map(|l| l.generation);
                    ref_expire(&mut r, now);
                    let want = r.iter().find(|p| p.rev == rev).map(|p| p.generation);
                    assert_eq!(got, want);
                }
                1 => {
                    t.insert(rev, None, now, ttl, cap);
                    ref_expire(&mut r, now);
                    let expires_ns = now.saturating_add(ttl);
                    if let Some(p) = r.iter_mut().find(|p| p.rev == rev) {
                        p.expires_ns = expires_ns;
                    } else {
                        next_gen += 1;
                        r.push(Ref {
                            rev,
                            generation: next_gen,
                            expires_ns,
                        });
                        while r.len() > cap {
                            r.remove(0);
                        }
                    }
                }
                2 => {
                    let generation = mix(&mut seed) % (next_gen + 1);
                    let got = t.renew(rev, generation, now, ttl);
                    ref_expire(&mut r, now);
                    let want = match r
                        .iter_mut()
                        .find(|p| p.rev == rev && p.generation == generation)
                    {
                        Some(p) => {
                            p.expires_ns = now.saturating_add(ttl);
                            true
                        }
                        None => false,
                    };
                    assert_eq!(got, want);
                }
                3 => {
                    t.prune_below(rev);
                    r.retain(|p| p.rev >= rev);
                }
                _ => {
                    t.pins.retain(|p| p.rev != rev);
                    r.retain(|p| p.rev != rev);
                }
            }
            let got: Vec<Ref> = t
                .pins
                .iter()
                .map(|p| Ref {
                    rev: p.rev,
                    generation: p.generation,
                    expires_ns: p.expires_ns,
                })
                .collect();
            assert_eq!(got, r);
            assert!(
                t.pins.iter().all(|p| p.expires_ns >= t.min_expires_ns),
                "min_expires_ns is a lower bound"
            );
        }
    }
}

// ---------------------------------------------------------------- F-106
// History kept alive past the ring by pinned snapshots, and queued watch
// events, stay within small injected budgets; pinned history is released on
// unpin, lease expiry and the end of a WatchList initial stream.

/// One ring eviction's charge for `put(s, "/other", "x")` (key, value, prev).
const F106_EVICTION: usize = DELTA_OVERHEAD_BYTES + 6 + 1 + 1;

fn f106_store(retained: usize) -> (MvccCacher, Arc<Manual>) {
    manual_store(MvccConfig {
        ring_max_events: 4,
        pin_capacity: 4,
        pin_ttl_ns: 1_000,
        retained_history_max_bytes: retained,
        ..MvccConfig::default()
    })
}

#[test]
fn f106_retained_history_over_budget_revokes_the_oldest_lease() {
    let budget = 10 * F106_EVICTION;
    let (s, _clock) = f106_store(budget);
    for i in 0..4 {
        put(&s, &format!("/i/{i}"), "v");
    }
    let snap = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    put(&s, "/other", "x");
    // Within budget the lease survives eviction past its revision (F-075).
    for _ in 0..5 {
        put(&s, "/other", "x");
    }
    assert!(s.compacted_revision() > snap.page.rev);
    let st = s.stats();
    assert!(st.retained_history_bytes > 0, "{st:?}");
    assert!(st.retained_history_bytes <= budget, "{st:?}");
    assert_eq!(st.retained_history_releases, 0);
    let page2 = s
        .list_page_counted(
            b"/i/",
            snap.page.continue_after.as_deref(),
            1,
            Some(snap.page.rev),
        )
        .unwrap();
    assert_eq!(page2.page.rev, snap.page.rev);
    // Every later write keeps the retained history within budget; once it
    // would exceed it the lease is revoked and its tree freed.
    for _ in 0..32 {
        put(&s, "/other", "x");
        let st = s.stats();
        assert!(st.retained_history_bytes <= budget, "{st:?}");
    }
    let st = s.stats();
    assert_eq!(st.retained_history_releases, 1, "{st:?}");
    assert_eq!(st.retained_history_bytes, 0, "{st:?}");
    assert_eq!(st.pins, 0);
    assert!(is_410(s.list_page_counted(
        b"/i/",
        page2.page.continue_after.as_deref(),
        1,
        Some(page2.page.rev),
    )));
}

#[test]
fn f106_retained_history_is_released_on_unpin_and_lease_expiry() {
    let (s, clock) = f106_store(1 << 20);
    for i in 0..4 {
        put(&s, &format!("/i/{i}"), "v");
    }
    let a = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    for _ in 0..8 {
        put(&s, "/other", "x");
    }
    assert!(s.stats().retained_history_bytes > 0);
    s.unpin(a.page.rev);
    assert_eq!(s.stats().retained_history_bytes, 0, "released on unpin");

    let b = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    for _ in 0..8 {
        put(&s, "/other", "x");
    }
    assert!(s.compacted_revision() > b.page.rev);
    assert!(s.stats().retained_history_bytes > 0);
    clock.0.store(10_000, Ordering::SeqCst);
    let st = s.stats();
    assert_eq!(st.retained_history_bytes, 0, "released on expiry: {st:?}");
    assert_eq!(st.retained_history_releases, 0, "nothing revoked");
    assert_eq!(st.pins, 0);
}

/// Drain a WatchList cursor's initial events: `Ok(n)` added before the
/// end-of-initial-events bookmark, or the error it failed with.
fn f106_drain_initial(w: &mut MvccWatch) -> Result<usize, StoreError> {
    let mut added = 0;
    loop {
        match w.try_next()? {
            Some(WatchEvent::Added { .. }) => added += 1,
            Some(WatchEvent::Bookmark {
                initial_events_end: true,
                ..
            }) => return Ok(added),
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn f106_watch_list_snapshot_is_released_at_the_end_of_its_initial_stream() {
    let (s, _clock) = f106_store(1 << 20);
    for i in 0..200 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    let mut w = s.watch_list(b"/w/").unwrap();
    for _ in 0..8 {
        put(&s, "/other", "x");
    }
    assert!(s.stats().retained_history_bytes > 0);
    assert_eq!(f106_drain_initial(&mut w), Ok(200));
    let st = s.stats();
    assert_eq!(st.retained_history_bytes, 0, "{st:?}");
    assert_eq!(st.watchlist_snapshot_revisions, 0);
    assert_eq!(w.try_next().unwrap(), None, "the cursor stays live");
}

#[test]
fn f106_watch_list_snapshot_over_budget_fails_the_cursor_with_a_retryable_503() {
    let budget = 10 * F106_EVICTION;
    let (s, _clock) = f106_store(budget);
    for i in 0..200 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    let mut w = s.watch_list(b"/w/").unwrap();
    // Start streaming (one batch is buffered), then outgrow the budget.
    assert!(matches!(
        w.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    for _ in 0..32 {
        put(&s, "/other", "x");
        assert!(s.stats().retained_history_bytes <= budget);
    }
    let st = s.stats();
    assert_eq!(st.retained_history_releases, 1, "{st:?}");
    assert_eq!(st.retained_history_bytes, 0, "{st:?}");
    assert_eq!(
        f106_drain_initial(&mut w),
        Err(StoreError::Transient(watch::WATCHLIST_SNAPSHOT_EVICTED))
    );
    assert!(w.is_failed());
    assert_eq!(s.stats().watchlist_snapshot_revisions, 0);
    // A fresh WatchList at the head streams again.
    let mut again = s.watch_list(b"/w/").unwrap();
    assert_eq!(f106_drain_initial(&mut again), Ok(200));
}

#[test]
fn f106_watch_buffer_budget_overflows_slow_watchers_without_blocking_writers() {
    // One queued `put(s, "/q/k", "v")` event: key, value, prev.
    let event = DELTA_OVERHEAD_BYTES + 4 + 1 + 1;
    let budget = 6 * event;
    // The default ring keeps every revision: overflow is the buffer budget's
    // retryable 503, never a compacted 410.
    let (s, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    let slow = || {
        s.subscribe_with(
            b"/q/",
            s.current_revision(),
            WatchOptions {
                queue_capacity: 1000,
                bookmarks: false,
            },
        )
        .unwrap()
    };
    let (mut a, mut b) = (slow(), slow());
    put(&s, "/q/k", "v");
    assert!(s.stats().watch_buffer_bytes > 0);
    for _ in 0..16 {
        put(&s, "/q/k", "v");
        let st = s.stats();
        assert!(st.watch_buffer_bytes <= budget, "{st:?}");
    }
    for w in [&mut a, &mut b] {
        let mut delivered = 0;
        let err = loop {
            match w.try_next() {
                Ok(Some(_)) => delivered += 1,
                Ok(None) => panic!("a watcher over the shared budget must overflow"),
                Err(e) => break e,
            }
        };
        assert!(delivered <= 6, "{delivered}");
        assert_eq!(err, StoreError::Transient(rk_store_api::WATCH_OVERFLOWED));
    }
    drop((a, b));
    assert_eq!(s.stats().watch_buffer_bytes, 0);
    // The budget is free again: a new watcher receives every event.
    let mut c = slow();
    let last = put(&s, "/q/k", "v");
    assert!(
        matches!(c.try_next().unwrap(), Some(WatchEvent::Modified { entry, .. }) if entry.mod_rev == last)
    );
}

/// F-106 (Astra rc3): cursors joining one pinned revision are bounded too, not
/// only distinct revisions; a slot is released when the initial stream ends,
/// when the cursor fails and when it is dropped.
#[test]
fn f106_watch_list_cursors_on_one_revision_are_bounded_and_released() {
    let s = MvccCacher::with_config(MvccConfig {
        max_watchlist_cursors: 3,
        ..MvccConfig::default()
    });
    for i in 0..10 {
        put(&s, &format!("/c/{i}"), "v");
    }
    let mut ws: Vec<_> = (0..3).map(|_| s.watch_list(b"/c/").unwrap()).collect();
    assert_eq!(
        s.stats().watchlist_snapshot_revisions,
        1,
        "one shared revision"
    );
    assert_eq!(
        s.watch_list(b"/c/").unwrap_err(),
        StoreError::Transient("too many concurrent WatchList cursors")
    );
    // Completion releases a slot.
    assert_eq!(f106_drain_initial(&mut ws[0]), Ok(10));
    let mut fourth = s.watch_list(b"/c/").unwrap();
    assert!(s.watch_list(b"/c/").is_err());
    // So does dropping a cursor mid-stream.
    drop(ws.pop());
    let fifth = s.watch_list(b"/c/").unwrap();
    assert_eq!(s.stats().watchlist_snapshots, 3);
    assert_eq!(f106_drain_initial(&mut fourth), Ok(10));
    drop((ws, fifth));
    assert_eq!(s.stats().watchlist_snapshots, 0);
    assert_eq!(s.stats().watchlist_snapshot_revisions, 0);
}

#[test]
fn batch_runs_preserve_order_and_admit_by_watcher_id() {
    use rk_store_api::BatchOp;
    // The first subscriber spans two prefix lengths and matches disjoint
    // runs. It must win the shared budget even though the root prefix sorts
    // first. A short key and a repeated key exercise both run boundaries.
    let keys = ["/a/01", "/a/02", "/", "/b/03", "/a/01", "/b/04", "/b/05"];
    let first_charge = 6 * (DELTA_OVERHEAD_BYTES + 5 + 1) + 1; // repeated key retains its old value
    let budget = first_charge + DELTA_OVERHEAD_BYTES + 2; // either fits alone
    let s = MvccCacher::with_config(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    let head = s.current_revision();
    let mut first = s
        .subscribe_prefixes(&[b"/b/0", b"/a/", b"/a/0"], head)
        .unwrap();
    let mut second = s.subscribe(b"", head).unwrap();
    let rev = s
        .batch_txn_sync(BatchTxnRequest::new(
            keys.iter().map(|k| BatchOp::put(*k, "v")).collect(),
        ))
        .unwrap()
        .rev;
    assert_eq!(s.stats().watch_buffer_bytes, first_charge);
    assert_eq!(s.stats().watch_overflows, 1);
    assert!(second.try_next().is_err());
    for (i, k) in keys.iter().filter(|k| **k != "/").enumerate() {
        let ev = first.try_next().unwrap().unwrap();
        assert_eq!(ev.key().unwrap().as_ref(), k.as_bytes());
        assert_eq!(ev.rev(), rev);
        assert_eq!(first.rev_has_more(), i < 5);
    }
    assert_eq!(first.try_next().unwrap(), None);
    assert_eq!(s.stats().watch_buffer_bytes, 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn apply_committed_batch_matches_single_commits_and_secondary_index() {
    let idx_cfg = SecondaryIndexConfig::new(
        vec![IndexSpec::namespaced("/registry/pods/")],
        |val: &[u8], out: &mut Vec<(String, String)>| {
            if let Ok(s) = std::str::from_utf8(val) {
                for pair in s.split(',') {
                    if let Some((k, v)) = pair.split_once('=') {
                        out.push((k.to_owned(), v.to_owned()));
                    }
                }
            }
        },
    );
    let s = MvccCacher::builder().index_config(idx_cfg).build();
    let r0 = s.current_revision();
    let mut w = s.subscribe(b"/registry/pods/", r0).unwrap();

    let r1 = Revision(r0.get() + 1);
    let r2 = Revision(r0.get() + 2);
    let r3 = Revision(r0.get() + 3);
    let r4 = Revision(r0.get() + 4);
    let outcomes = s
        .apply_committed_batch(vec![
            CommittedEntry::Put {
                put: CommittedPut {
                    key: Bytes::from_static(b"/registry/pods/ns1/a"),
                    value: Bytes::from_static(b"app=web"),
                    create_rev: r1,
                    mod_rev: r1,
                    version: 1,
                },
                flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
            },
            CommittedEntry::Put {
                put: CommittedPut {
                    key: Bytes::from_static(b"/registry/pods/ns1/a"),
                    value: Bytes::from_static(b"app=api"),
                    create_rev: r1,
                    mod_rev: r2,
                    version: 2,
                },
                flags: TxnReturnFlags {
                    return_prev: true,
                    return_current: true,
                },
            },
            CommittedEntry::Batch {
                rev: r3,
                ops: vec![
                    CommittedBatchOp::Put(CommittedPut {
                        key: Bytes::from_static(b"/registry/pods/ns1/b"),
                        value: Bytes::from_static(b"app=api"),
                        create_rev: r3,
                        mod_rev: r3,
                        version: 1,
                    }),
                    CommittedBatchOp::Delete {
                        key: Bytes::from_static(b"/registry/pods/ns1/missing"),
                    },
                ],
                flags: TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                },
            },
            CommittedEntry::Delete {
                key: Bytes::from_static(b"/registry/pods/ns1/a"),
                mod_rev: r4,
                flags: TxnReturnFlags {
                    return_prev: true,
                    return_current: false,
                },
            },
        ])
        .unwrap();

    assert_eq!(outcomes.len(), 4);
    assert!(matches!(
        outcomes.first(),
        Some(CommittedOutcome::Txn(TxnOutcome::Committed {
            rev,
            prev: None,
            current: None,
        })) if *rev == r1
    ));
    assert!(matches!(
        outcomes.get(1),
        Some(CommittedOutcome::Txn(TxnOutcome::Committed {
            rev,
            prev: Some(p),
            current: Some(c),
        })) if *rev == r2 && p.value.as_ref() == b"app=web" && c.value.as_ref() == b"app=api"
    ));
    assert_eq!(s.current_revision(), r4);

    // Secondary index sees only `b` with `app=api`.
    let sel = rk_meta_soa::LabelSelector::parse("app=api").unwrap();
    let selected = s.select(b"/registry/pods/", Some("ns1"), &sel).unwrap();
    assert_eq!(selected.rev, r4);
    assert_eq!(selected.entries.len(), 1);
    assert_eq!(
        selected.entries.first().map(|e| e.key.as_ref()),
        Some(b"/registry/pods/ns1/b".as_slice())
    );

    // Watcher receives all 4 revisions in exact order.
    for expect in [r1, r2, r3, r4] {
        let ev = w.try_next().unwrap().unwrap();
        assert_eq!(ev.rev(), expect);
    }
    assert_eq!(w.try_next().unwrap(), None);

    // Divergence is all-or-nothing: a bad second entry leaves head at r4.
    let err = s.apply_committed_batch(vec![
        CommittedEntry::Put {
            put: CommittedPut {
                key: Bytes::from_static(b"/registry/pods/ns1/c"),
                value: Bytes::from_static(b"app=ok"),
                create_rev: Revision(r4.get() + 1),
                mod_rev: Revision(r4.get() + 1),
                version: 1,
            },
            flags: TxnReturnFlags::default(),
        },
        CommittedEntry::Put {
            put: CommittedPut {
                key: Bytes::from_static(b"/registry/pods/ns1/d"),
                value: Bytes::from_static(b"app=bad"),
                create_rev: Revision(r4.get() + 2),
                mod_rev: Revision(r4.get() + 99), // mismatched revision!
                version: 1,
            },
            flags: TxnReturnFlags::default(),
        },
    ]);
    assert!(err.is_err());
    assert_eq!(s.current_revision(), r4);
    assert!(
        s.get_sync(b"/registry/pods/ns1/c", None)
            .unwrap()
            .0
            .is_none()
    );
}

// ---------------------------------------------------------------- F-165
// Cursor-private batches (WatchList initial entries, catch-up deltas) are
// charged to the watch-buffer budget before they are buffered, so a stalled
// reader cannot keep payload alive past ring eviction or a revoked snapshot
// without a matching charge; catch-up still buffers whole revisions only.

/// Budget charge of one buffered initial entry `put(s, "/w/NNN", "v")`.
const F165_ENTRY: usize = DELTA_OVERHEAD_BYTES + 6 + 1;

/// Budget charge of one catch-up delta creating `/h/NN` with value `v`.
const F165_CREATE: usize = DELTA_OVERHEAD_BYTES + 5 + 1;

/// Commit `n` creates `/h/{tag}{0..n}` as one atomic revision.
fn f165_atomic(s: &MvccCacher, tag: &str, n: usize) -> Revision {
    use rk_store_api::{BatchOp, BatchTxnRequest};
    let ops = (0..n)
        .map(|i| BatchOp::put(format!("/h/{tag}{i}"), "v"))
        .collect();
    s.batch_txn_sync(BatchTxnRequest::new(ops)).unwrap().rev
}

/// Every event a catch-up cursor yields until it is pending: `(rev, has_more)`
/// per event, then the error it failed with, if any.
fn f165_drain(w: &mut MvccWatch) -> (Vec<(u64, bool)>, Option<StoreError>) {
    let mut seen = Vec::new();
    loop {
        match w.try_next() {
            Ok(Some(WatchEvent::Added { entry })) => {
                seen.push((entry.mod_rev.get(), w.rev_has_more()));
            }
            Ok(Some(other)) => panic!("unexpected {other:?}"),
            Ok(None) => return (seen, None),
            Err(e) => return (seen, Some(e)),
        }
    }
}

/// Fails before F-165: the stalled cursor's batch was charged nowhere.
#[test]
fn f165_stalled_watch_list_batch_stays_charged_after_its_snapshot_is_revoked() {
    let (s, _clock) = manual_store(MvccConfig {
        ring_max_events: 4,
        retained_history_max_bytes: 10 * F106_EVICTION,
        watch_buffer_max_bytes: 1 << 20,
        ..MvccConfig::default()
    });
    for i in 0..200 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    let mut w = s.watch_list(b"/w/").unwrap();
    let mut dropped = s.watch_list(b"/w/").unwrap();
    for c in [&mut w, &mut dropped] {
        assert!(matches!(
            c.try_next().unwrap(),
            Some(WatchEvent::Added { .. })
        ));
    }
    // Two batches of 64 buffered (one entry of each delivered): charged in full.
    assert_eq!(s.stats().watch_buffer_bytes, 2 * 64 * F165_ENTRY);
    drop(dropped);
    assert_eq!(
        s.stats().watch_buffer_bytes,
        64 * F165_ENTRY,
        "released on drop"
    );
    // The snapshot is revoked (F-106) while `w` stalls: its private batch keeps
    // 63 entries alive and stays charged.
    for _ in 0..32 {
        put(&s, "/other", "x");
    }
    let st = s.stats();
    assert_eq!(st.retained_history_releases, 1, "{st:?}");
    assert_eq!(st.retained_history_bytes, 0, "{st:?}");
    assert_eq!(st.watch_buffer_bytes, 64 * F165_ENTRY, "{st:?}");
    assert_eq!(
        f106_drain_initial(&mut w),
        Err(StoreError::Transient(watch::WATCHLIST_SNAPSHOT_EVICTED))
    );
    assert_eq!(s.stats().watch_buffer_bytes, 0, "released once delivered");
}

/// Fails before F-165: the batch was 64 entries whatever the budget.
#[test]
fn f165_watch_list_batches_stop_at_the_budget_and_an_exhausted_budget_fails_retryably() {
    let budget = 10 * F165_ENTRY;
    let (s, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    for i in 0..200 {
        put(&s, &format!("/w/{i:03}"), "v");
    }
    let mut a = s.watch_list(b"/w/").unwrap();
    assert!(matches!(
        a.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert_eq!(a.queued(), 9, "one budget's worth buffered");
    assert_eq!(s.stats().watch_buffer_bytes, budget);
    // `a` stalls holding the whole budget: a new cursor cannot buffer one entry.
    let overflows = s.stats().watch_overflows;
    let mut b = s.watch_list(b"/w/").unwrap();
    assert_eq!(
        b.try_next(),
        Err(StoreError::Transient(watch::WATCHLIST_BUFFER_OVER_BUDGET))
    );
    assert!(b.is_failed());
    assert_eq!(s.stats().watch_overflows, overflows + 1);
    assert_eq!(s.stats().watch_buffer_bytes, budget, "`b` holds nothing");
    // A live watcher's next event does not fit either (one shared budget).
    let mut live = s.subscribe(b"/v/", s.current_revision()).unwrap();
    put(&s, "/v/x", "v");
    assert_eq!(
        live.try_next(),
        Err(StoreError::Transient(rk_store_api::WATCH_OVERFLOWED))
    );
    // `a` completes in budget-sized batches, in key order, then goes live.
    let mut keys = Vec::new();
    loop {
        match a.try_next().unwrap() {
            Some(WatchEvent::Added { entry }) => {
                keys.push(entry.key);
                assert!(s.stats().watch_buffer_bytes <= budget);
            }
            Some(WatchEvent::Bookmark {
                initial_events_end: true,
                ..
            }) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(keys.len(), 199);
    assert!(keys.windows(2).all(|k| k.first() < k.last()));
    assert_eq!(s.stats().watch_buffer_bytes, 0);
    assert_eq!(s.stats().watchlist_snapshots, 0);
    let mut again = s.watch_list(b"/w/").unwrap();
    assert_eq!(f106_drain_initial(&mut again), Ok(200));
}

/// Fails before F-165: the whole 10-delta revision was buffered uncharged.
#[test]
fn f165_catch_up_never_buffers_a_revision_over_the_budget_nor_splits_one() {
    let budget = 4 * F165_CREATE;
    let (s, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    let from = s.current_revision();
    let r1 = f165_atomic(&s, "a", 2);
    let r2 = f165_atomic(&s, "b", 2);
    let huge = f165_atomic(&s, "c", 10);
    assert_eq!(huge.get(), r2.get() + 1);
    let mut w = s.subscribe(b"/h/", from).unwrap();
    let (seen, err) = f165_drain(&mut w);
    // r1 and r2 arrive whole (together they fill the budget exactly), the
    // huge revision not at all; the cursor closes for resume at r2.
    assert_eq!(
        seen,
        [
            (r1.get(), true),
            (r1.get(), false),
            (r2.get(), true),
            (r2.get(), false)
        ]
    );
    assert_eq!(
        err,
        Some(StoreError::Transient(rk_store_api::WATCH_OVERFLOWED))
    );
    assert_eq!(w.position(), r2);
    assert_eq!(s.stats().watch_buffer_bytes, 0);
    assert!(s.stats().watch_overflows >= 1);
    // Resuming from r2 hits the same revision: still never a partial one.
    let mut again = s.subscribe(b"/h/", r2).unwrap();
    assert_eq!(
        f165_drain(&mut again),
        (
            Vec::new(),
            Some(StoreError::Transient(rk_store_api::WATCH_OVERFLOWED))
        )
    );
    // With room for it, the revision is delivered whole, charged while
    // buffered and released once delivered.
    let (big, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: 10 * F165_CREATE,
        ..MvccConfig::default()
    });
    let from = big.current_revision();
    let rev = f165_atomic(&big, "c", 10);
    let mut w = big.subscribe(b"/h/", from).unwrap();
    assert!(matches!(
        w.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    assert_eq!(big.stats().watch_buffer_bytes, 10 * F165_CREATE);
    let (seen, err) = f165_drain(&mut w);
    assert_eq!(err, None);
    assert_eq!(seen.len(), 9);
    assert!(seen.iter().all(|&(r, _)| r == rev.get()));
    assert_eq!(seen.last(), Some(&(rev.get(), false)));
    assert_eq!(big.stats().watch_buffer_bytes, 0);
    assert_eq!(w.position(), rev);
}

/// Regression guard: budgeted catch-up yields exactly the unbudgeted event
/// sequence (order, revision grouping, `rev_has_more`), then live events.
#[test]
fn f165_budgeted_catch_up_matches_unbudgeted_order_and_revision_grouping() {
    let run = |budget: usize| {
        let (s, _clock) = manual_store(MvccConfig {
            watch_buffer_max_bytes: budget,
            ..MvccConfig::default()
        });
        let from = s.current_revision();
        for r in 0..40 {
            f165_atomic(&s, &format!("r{r:02}-"), 1 + r % 3);
            put(&s, "/other", "x");
        }
        let mut w = s.subscribe(b"/h/", from).unwrap();
        let (mut seen, err) = f165_drain(&mut w);
        assert_eq!(err, None);
        assert_eq!(s.stats().watch_buffer_bytes, 0);
        let live = f165_atomic(&s, "zzz-", 3);
        let (tail, err) = f165_drain(&mut w);
        assert_eq!(err, None);
        assert_eq!(
            tail,
            [(live.get(), true), (live.get(), true), (live.get(), false)]
        );
        seen.extend(tail);
        seen
    };
    let unbudgeted = run(0);
    assert_eq!(unbudgeted.len(), 79 + 3);
    // Room for one 3-delta revision (keys `/h/rNN-i`) at a time: batches of
    // 1-3 deltas, each ending on a revision boundary.
    assert_eq!(run(3 * (DELTA_OVERHEAD_BYTES + 8 + 1)), unbudgeted);
    assert_eq!(run(1 << 20), unbudgeted);
}

// ---------------------------------------------------------------- F-165b
// Live fan-out and cursor-local batches take headroom from one bounded
// reservation: a cursor reserving between a live watcher's budget admission
// and its enqueue can never leave both charged above the cap.

/// Arm [`watch::LIVE_ADMIT_HOOK`] so a cursor (registered on an unrelated
/// prefix) reserves `charge` bytes at the moment a live fan-out has admitted
/// a revision but not yet queued it. Returns whether the cursor got them.
fn f165b_cursor_reserves_inside_live_admission(
    cursor: MvccWatch,
    charge: usize,
) -> (
    Arc<Mutex<MvccWatch>>,
    std::rc::Rc<core::cell::Cell<Option<bool>>>,
) {
    let cursor = Arc::new(Mutex::new(cursor));
    let granted = std::rc::Rc::new(core::cell::Cell::new(None));
    let (c, g) = (Arc::clone(&cursor), std::rc::Rc::clone(&granted));
    watch::LIVE_ADMIT_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            g.set(Some(lock(&c).reserve_for_test(charge)));
        }));
    });
    (cursor, granted)
}

/// Fails before F-165b: live delivery checked the meter, the cursor then
/// reserved the same headroom, and live charged its event on top (meter
/// `budget + event`).
#[test]
fn f165b_cursor_reserving_inside_live_admission_never_exceeds_the_budget() {
    // One queued create of `/q/k` = "v": key + value, no prev.
    let event = DELTA_OVERHEAD_BYTES + 4 + 1;
    let budget = 4 * event;
    let (s, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    let head = s.current_revision();
    let mut live = s.subscribe(b"/q/", head).unwrap();
    let other = s.subscribe(b"/z/", head).unwrap();
    // The cursor asks for exactly the headroom the live check saw.
    let (other, granted) = f165b_cursor_reserves_inside_live_admission(other, budget);
    let rev = put(&s, "/q/k", "v");
    assert!(
        granted.get().is_some(),
        "the hook ran inside live admission"
    );
    let st = s.stats();
    assert!(
        st.watch_buffer_bytes <= budget,
        "meter {} over budget {budget}",
        st.watch_buffer_bytes
    );
    // Live reserved first, so the cursor's reservation was refused and the
    // live event is delivered whole, charged exactly once.
    assert_eq!(granted.get(), Some(false));
    assert_eq!(st.watch_buffer_bytes, event);
    assert!(matches!(
        live.try_next().unwrap(),
        Some(WatchEvent::Added { entry }) if entry.mod_rev == rev
    ));
    assert_eq!(s.stats().watch_buffer_bytes, 0, "released once delivered");
    drop(other);
    assert_eq!(s.stats().watch_buffer_bytes, 0);
}

/// Fails before F-165b: the multi-key path (one atomic revision, several
/// deltas to one watcher) had the same check-then-charge window.
#[test]
fn f165b_cursor_reserving_inside_multi_key_live_admission_never_exceeds_the_budget() {
    let budget = 4 * F165_CREATE;
    let (s, _clock) = manual_store(MvccConfig {
        watch_buffer_max_bytes: budget,
        ..MvccConfig::default()
    });
    let head = s.current_revision();
    let mut live = s.subscribe(b"/h/", head).unwrap();
    let other = s.subscribe(b"/z/", head).unwrap();
    let (other, granted) = f165b_cursor_reserves_inside_live_admission(other, budget);
    let rev = f165_atomic(&s, "b", 3);
    assert!(
        granted.get().is_some(),
        "the hook ran inside live admission"
    );
    let st = s.stats();
    assert!(
        st.watch_buffer_bytes <= budget,
        "meter {} over budget {budget}",
        st.watch_buffer_bytes
    );
    assert_eq!(granted.get(), Some(false));
    // The whole revision was reserved once, before its first delta queued.
    assert_eq!(st.watch_buffer_bytes, 3 * F165_CREATE);
    let (seen, err) = f165_drain(&mut live);
    assert_eq!(err, None);
    assert_eq!(
        seen,
        [(rev.get(), true), (rev.get(), true), (rev.get(), false)]
    );
    assert_eq!(s.stats().watch_buffer_bytes, 0, "released once delivered");
    drop(other);
    assert_eq!(s.stats().watch_buffer_bytes, 0);
}

#[test]
fn retained_ledger_release_accounts_bytes_and_shrink_boundary() {
    // Partial release subtracts exact released bytes and keeps remaining entries
    // even when backing capacity exceeds the shrink threshold (64).
    let mut ledger = RetainedLedger {
        entries: VecDeque::with_capacity(128),
        bytes: 350,
        ..RetainedLedger::default()
    };
    ledger.entries.push_back((10, 100));
    ledger.entries.push_back((20, 250));
    ledger.release(Some(15));
    assert_eq!(ledger.bytes, 250);
    assert_eq!(ledger.entries.len(), 1);
    assert!(ledger.entries.capacity() >= 128);

    // Exact boundary (`capacity == 64`): kept when emptied.
    let mut at_limit = RetainedLedger {
        entries: VecDeque::with_capacity(64),
        bytes: 50,
        ..RetainedLedger::default()
    };
    assert_eq!(at_limit.entries.capacity(), 64);
    at_limit.entries.push_back((10, 50));
    at_limit.release(None);
    assert!(at_limit.entries.is_empty());
    assert_eq!(at_limit.bytes, 0);
    assert_eq!(at_limit.entries.capacity(), 64);

    // Below boundary (`capacity < 64`): kept when emptied.
    let mut small = RetainedLedger {
        entries: VecDeque::with_capacity(16),
        bytes: 50,
        ..RetainedLedger::default()
    };
    let small_cap = small.entries.capacity();
    assert!(small_cap > 0 && small_cap < 64);
    small.entries.push_back((10, 50));
    small.release(None);
    assert!(small.entries.is_empty());
    assert_eq!(small.entries.capacity(), small_cap);

    // Above boundary (`capacity > 64`): freed when emptied.
    let mut large = RetainedLedger {
        entries: VecDeque::with_capacity(65),
        bytes: 50,
        ..RetainedLedger::default()
    };
    assert!(large.entries.capacity() > 64);
    large.entries.push_back((10, 50));
    large.release(None);
    assert!(large.entries.is_empty());
    assert_eq!(large.entries.capacity(), 0);
}

#[test]
fn apply_committed_batch_staged_revs_scratch_retention_boundary() {
    assert!(STAGED_REVS_KEEP * size_of::<StagedRev>() <= 64 * 1024);
    let s = MvccCacher::new();
    let mut rev = s.current_revision().get();
    let mut next_put = |k: &'static [u8]| {
        rev += 1;
        let r = Revision(rev);
        CommittedEntry::Put {
            put: CommittedPut {
                key: Bytes::from_static(k),
                value: Bytes::from_static(b"v"),
                create_rev: r,
                mod_rev: r,
                version: 1,
            },
            flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }
    };

    // Capacity below `STAGED_REVS_KEEP` is retained across rounds.
    lock(&s.core.writer).staged_revs = Vec::with_capacity(16);
    let mut entries = vec![next_put(b"/k/a")];
    let mut outcomes = Vec::new();
    s.apply_committed_batch_into(&mut entries, &mut outcomes)
        .unwrap();
    assert_eq!(lock(&s.core.writer).staged_revs.capacity(), 16);

    // Exact boundary `STAGED_REVS_KEEP` is retained.
    lock(&s.core.writer).staged_revs = Vec::with_capacity(STAGED_REVS_KEEP);
    entries.push(next_put(b"/k/b"));
    outcomes.clear();
    s.apply_committed_batch_into(&mut entries, &mut outcomes)
        .unwrap();
    assert_eq!(
        lock(&s.core.writer).staged_revs.capacity(),
        STAGED_REVS_KEEP
    );

    // Above `STAGED_REVS_KEEP` is dropped instead of pinned.
    lock(&s.core.writer).staged_revs = Vec::with_capacity(STAGED_REVS_KEEP + 1);
    entries.push(next_put(b"/k/c"));
    outcomes.clear();
    s.apply_committed_batch_into(&mut entries, &mut outcomes)
        .unwrap();
    assert_eq!(lock(&s.core.writer).staged_revs.capacity(), 0);
}

#[test]
fn std_clock_now_wall_ns_returns_epoch_nanos() {
    let wall_ns = StdClock(Instant::now()).now_wall_ns();
    assert!(
        wall_ns > 1_000_000_000,
        "wall clock should be past 1970-01-01T00:00:01Z: {wall_ns}"
    );
}
