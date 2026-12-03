//! Unit tests: MVCC semantics, historical reads, pagination, watch hub, overflow.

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
            let rev = if exists && mix(&mut rng) % 3 == 0 {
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
                let at = if mix(&mut rng) % 4 == 0 {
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
    let mut after = p1.page.continue_after.clone();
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
    let c_old = p_old.page.continue_after.clone().unwrap();
    let c_head = p_head.page.continue_after.clone().unwrap();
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
fn implicit_ring_eviction_prunes_dead_leases() {
    let (s, _clock) = manual_store(MvccConfig {
        ring_max_events: 4,
        pin_capacity: 2,
        ..MvccConfig::default()
    });
    for i in 0..4 {
        put(&s, &format!("/i/{i}"), "v");
    }
    let p1 = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    assert_eq!(s.stats().pins, 1);
    // Budget eviction pushes the floor past the leased revision.
    for _ in 0..8 {
        put(&s, "/other", "x");
    }
    assert!(s.compacted_revision() > p1.page.rev);
    assert_eq!(
        s.stats().pins,
        0,
        "dead lease pruned on implicit compaction"
    );
    // Two fresh clients both fit (the dead lease no longer displaces one).
    let a = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    put(&s, "/other", "y");
    let b = s.list_page_counted(b"/i/", None, 1, None).unwrap();
    assert_eq!(s.stats().pins, 2);
    assert!(
        s.list_page_counted(
            b"/i/",
            a.page.continue_after.as_deref(),
            1,
            Some(a.page.rev)
        )
        .is_ok()
    );
    assert!(
        s.list_page_counted(
            b"/i/",
            b.page.continue_after.as_deref(),
            1,
            Some(b.page.rev)
        )
        .is_ok()
    );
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
            assert_eq!((entry.mod_rev, prev.mod_rev), (r3, r1))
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
            assert_eq!((prev.mod_rev, rev), (r3, rd))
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
    assert_eq!(
        err,
        StoreError::Compacted {
            requested: Revision::INITIAL,
            compacted: revs[3]
        }
    );
    assert_eq!(err.http_status(), 410);
    assert_eq!(w.try_next().unwrap_err(), err, "410 is sticky");
    assert!(w.is_failed());
    // No silent loss: the client resumes from its last delivered RV and receives
    // every event exactly once from history.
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

    // Partially consumed queue: delivered prefix, then 410 at the first lost event.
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
    let d = put(&s, "/q/d", "v");
    assert_eq!(
        w2.try_next().unwrap_err(),
        StoreError::Compacted {
            requested: a,
            compacted: d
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
    let d = put(&s, "/q/d", "v");
    assert_eq!(s.stats().watch_overflows, 1);
    assert_eq!(w.queued(), 0);
    // Sticky 410 *before* anything else: no ADDED for b/c after the overflow.
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Compacted {
            requested: a,
            compacted: d
        }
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
    let snap_rev = s.current_revision();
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
    let lost = put(&s, "/w/x3", "v");
    assert_eq!(s.stats().watch_overflows, 1);
    // Overflow is checked before the buffered initial ADDEDs: immediate 410.
    assert_eq!(
        w.try_next().unwrap_err(),
        StoreError::Compacted {
            requested: snap_rev,
            compacted: lost
        }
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
        max_watchlist_cursors: 2,
        ..MvccConfig::default()
    });
    for i in 0..10 {
        put(&s, &format!("/b/{i}"), "v");
    }
    let mut a = s.watch_list(b"/b/").unwrap();
    let b = s.watch_list(b"/b/").unwrap();
    assert_eq!(s.stats().watchlist_snapshots, 2);
    assert_eq!(
        s.watch_list(b"/b/").unwrap_err(),
        StoreError::Transient("too many concurrent WatchList snapshots")
    );
    // Finishing the initial stream releases the slot (snapshot dropped).
    loop {
        if let WatchEvent::Bookmark {
            initial_events_end: true,
            ..
        } = a.try_next().unwrap().unwrap()
        {
            break;
        }
    }
    assert_eq!(s.stats().watchlist_snapshots, 1);
    let c = s.watch_list(b"/b/").unwrap();
    // Dropping a cursor mid-stream releases its slot too.
    drop(b);
    drop(c);
    assert_eq!(s.stats().watchlist_snapshots, 0);
    assert!(s.watch_list(b"/b/").is_ok());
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
