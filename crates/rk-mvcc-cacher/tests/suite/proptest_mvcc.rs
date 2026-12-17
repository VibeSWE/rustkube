//! Differential property test: random operation sequences against [`MvccCacher`] and a
//! simple reference model (`BTreeMap` state per revision + explicit ring, lease and
//! watch-queue models), checked after **every** operation.
//!
//! Operations: `Put` (unconditional / create / CAS with matching and mismatched
//! revisions, `rv_offset` stamping incl. out-of-bounds), `Delete` (matching /
//! mismatched / absent), `Get` (head + historical + compacted + future), `ListPage`
//! (limits, `start_after`, historical `at`, continuations, `unpin`, lease TTL via a
//! manual clock, lease-capacity eviction), `Compact` (valid, below-floor, future),
//! ring-budget implicit compaction (event and byte budgets), `Watch` / `WatchList`
//! (prefixes, `queue_capacity` 0/1/4/16, bookmarks, WatchList distinct-snapshot limit), polling
//! and dropping watchers.
//!
//! Asserted on every step:
//! * zero panics, and exact `TxnOutcome` / `StoreError` parity with the model;
//! * linearizable state parity at the head and at a rotating uncompacted historical
//!   revision (point reads and full listings), exact `create_rev` / `mod_rev` /
//!   `version`; `410 Gone` exactly below the floor and for revoked/expired/evicted
//!   continuations, **never** on head reads (`at = None`);
//! * watch delivery equals the model stream: catch-up then live, strictly increasing
//!   data revisions, no skipped events, deterministic `410` on overflow (sticky), and
//!   `position()` never past an undelivered event — resuming from it replays exactly
//!   the undelivered suffix;
//! * secondary-index `select` equals a full-scan label filter of the head state;
//! * `stats()` (head, floor, live keys, ring events/bytes, watchers, overflows, leases,
//!   WatchList snapshots, index rows) equals the model.
//!
//! Deterministic (fixed seed unless `PROPTEST_RNG_SEED` is set, no regression files);
//! `PROPTEST_CASES` scales the suite.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::needless_pass_by_value
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::RngSeed;
use rk_meta_soa::{LabelSelector, Op as SelOp, Requirement};
use rk_mvcc_cacher::{
    CountedPage, DELTA_OVERHEAD_BYTES, IndexSpec, MvccCacher, MvccConfig, MvccWatch, Snapshot,
    WatchOptions, decode_continue, encode_continue,
};
use rk_store_api::{
    Clock, ExpectRev, INITIAL_REVISION, KvEntry, KvStore, ListPage, REVISION_DIGITS, Revision,
    StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WatchCursor, WatchEvent,
};

/// Seed used when `PROPTEST_RNG_SEED` is not set.
const SEED: u64 = 0x5eed_0003_2026_1203;

/// Deterministic config; `div` scales `PROPTEST_CASES` down for heavier properties.
fn cfg(div: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: (base.cases / div).max(1),
        failure_persistence: None,
        rng_seed: match base.rng_seed {
            RngSeed::Random => RngSeed::Fixed(SEED),
            fixed => fixed,
        },
        ..base
    }
}

const R0: u64 = INITIAL_REVISION;

/// Keyspace: namespaced pods, a longest-prefix cluster sub-resource, malformed
/// index keys, cluster nodes, an unindexed resource and a prefix-boundary key.
const KEYS: &[&str] = &[
    "/registry/pods/default/a",
    "/registry/pods/default/b",
    "/registry/pods/kube/a",
    "/registry/pods/kube/web-0",
    "/registry/pods/special/x",
    "/registry/pods/noslash",
    "/registry/pods/default/x/y",
    "/registry/nodes/n1",
    "/registry/nodes/n2",
    "/registry/configmaps/default/c",
    "/registry/podsX/default/a",
    "/registry/pods/",
];

const PREFIXES: &[&str] = &[
    "",
    "/registry/",
    "/registry/pods/",
    "/registry/pods/default/",
    "/registry/nodes/",
    "/registry/pods/default/a",
    "/registry/zzz/",
];

const INDEXED: &[(&str, bool)] = &[
    ("/registry/pods/", true),
    ("/registry/nodes/", false),
    ("/registry/pods/special/", false),
];

const LKEYS: &[&str] = &["app", "tier", "env"];
const LVALS: &[&str] = &["web", "db", "a", "", "0", "3", "10"];
const LINT_VALS: &[&str] = &["0", "1", "3", "5", "10"];
const NAMESPACES: &[Option<&str>] = &[None, Some("default"), Some("kube")];

/// Labels live before the first `|` of a value: `k=v,k2=v2|payload`.
fn extract(value: &[u8], out: &mut Vec<(String, String)>) {
    let head = value.split(|&b| b == b'|').next().unwrap_or(&[]);
    let Ok(s) = std::str::from_utf8(head) else {
        return;
    };
    for kv in s.split(',') {
        if let Some((k, v)) = kv.split_once('=') {
            if !k.is_empty() && !out.iter().any(|(e, _)| e == k) {
                out.push((k.to_owned(), v.to_owned()));
            }
        }
    }
}

// ------------------------------------------------------------------------- operations

#[derive(Clone, Copy, Debug)]
enum Expect {
    Any,
    Absent,
    Current,
    Stale,
}

#[derive(Clone, Copy, Debug)]
enum At {
    Head,
    CurrentRev,
    Floor,
    Rel(Index),
}

#[derive(Clone, Debug)]
enum Op {
    Put {
        key: usize,
        value: Vec<u8>,
        expect: Expect,
        rv_offset: Option<u32>,
        ret: (bool, bool),
    },
    Delete {
        key: usize,
        expect: Expect,
        ret: (bool, bool),
    },
    Get {
        key: usize,
        at: At,
    },
    List {
        prefix: usize,
        limit: usize,
        at: At,
        start_after: Option<usize>,
    },
    Continue(Index),
    Unpin(Index),
    Compact(At),
    Tick(u64),
    Subscribe {
        prefix: usize,
        from: At,
        cap: usize,
        bookmarks: bool,
    },
    WatchList {
        prefix: usize,
        cap: usize,
        bookmarks: bool,
    },
    Poll {
        w: Index,
        budget: usize,
    },
    Drop(Index),
    Bookmark,
}

fn at() -> impl Strategy<Value = At> {
    prop_oneof![
        3 => Just(At::Head),
        1 => Just(At::CurrentRev),
        1 => Just(At::Floor),
        3 => any::<Index>().prop_map(At::Rel),
    ]
}

fn expect() -> impl Strategy<Value = Expect> {
    prop_oneof![
        4 => Just(Expect::Any),
        1 => Just(Expect::Absent),
        2 => Just(Expect::Current),
        1 => Just(Expect::Stale),
    ]
}

fn value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        6 => (
            prop::collection::btree_map(prop::sample::select(LKEYS), prop::sample::select(LVALS), 0..3),
            prop::collection::vec(any::<u8>(), 0..20),
        )
            .prop_map(|(labels, payload)| {
                let mut v = labels.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",").into_bytes();
                v.push(b'|');
                v.extend(payload);
                v
            }),
        1 => prop::collection::vec(any::<u8>(), 0..24),
    ]
}

fn cap() -> impl Strategy<Value = usize> {
    prop::sample::select(vec![0usize, 1, 4, 16])
}

fn op() -> impl Strategy<Value = Op> {
    let key = 0..KEYS.len();
    let prefix = 0..PREFIXES.len();
    prop_oneof![
        10 => (key.clone(), value(), expect(), prop::option::weighted(0.15, 0u32..32), any::<(bool, bool)>())
            .prop_map(|(key, value, expect, rv_offset, ret)| Op::Put { key, value, expect, rv_offset, ret }),
        2 => (key.clone(), expect(), any::<(bool, bool)>())
            .prop_map(|(key, expect, ret)| Op::Delete { key, expect, ret }),
        2 => (key.clone(), at()).prop_map(|(key, at)| Op::Get { key, at }),
        3 => (prefix.clone(), prop_oneof![1 => Just(0usize), 4 => 1usize..3], at(), prop::option::weighted(0.3, key))
            .prop_map(|(prefix, limit, at, start_after)| Op::List { prefix, limit, at, start_after }),
        // Fresh small pages over dense prefixes: the source of continuation cursors.
        3 => (0usize..3, 1usize..3, prop_oneof![Just(At::Head), Just(At::CurrentRev)])
            .prop_map(|(prefix, limit, at)| Op::List { prefix, limit, at, start_after: None }),
        4 => any::<Index>().prop_map(Op::Continue),
        1 => any::<Index>().prop_map(Op::Unpin),
        1 => at().prop_map(Op::Compact),
        1 => prop_oneof![Just(0u64), 1u64..2_000].prop_map(Op::Tick),
        2 => (prefix.clone(), at(), cap(), any::<bool>())
            .prop_map(|(prefix, from, cap, bookmarks)| Op::Subscribe { prefix, from, cap, bookmarks }),
        1 => (prefix, cap(), any::<bool>())
            .prop_map(|(prefix, cap, bookmarks)| Op::WatchList { prefix, cap, bookmarks }),
        4 => (any::<Index>(), 1usize..8).prop_map(|(w, budget)| Op::Poll { w, budget }),
        1 => any::<Index>().prop_map(Op::Drop),
        1 => Just(Op::Bookmark),
    ]
}

#[derive(Clone, Copy, Debug)]
struct Setup {
    ring_events: usize,
    ring_bytes: usize,
    pin_cap: usize,
    ttl: u64,
    max_watchlists: usize,
    index: bool,
}

fn setup() -> impl Strategy<Value = Setup> {
    (
        prop_oneof![
            3 => Just((65_536usize, 2usize << 20)),
            1 => (0usize..6).prop_map(|n| (n, 2usize << 20)),
            1 => (0usize..700).prop_map(|b| (65_536, b)),
        ],
        prop_oneof![1 => Just(0usize), 1 => Just(1), 1 => Just(2), 3 => Just(64)],
        prop_oneof![1 => Just(500u64), 3 => Just(1_000_000_000_000)],
        prop::sample::select(vec![0usize, 1, 2, 64]),
        prop_oneof![3 => Just(true), 1 => Just(false)],
    )
        .prop_map(
            |((ring_events, ring_bytes), pin_cap, ttl, max_watchlists, index)| Setup {
                ring_events,
                ring_bytes,
                pin_cap,
                ttl,
                max_watchlists,
                index,
            },
        )
}

fn requirement() -> impl Strategy<Value = Requirement> {
    let ops = prop::sample::select(vec![
        SelOp::Eq,
        SelOp::NotEq,
        SelOp::In,
        SelOp::NotIn,
        SelOp::Exists,
        SelOp::DoesNotExist,
        SelOp::Gt,
        SelOp::Lt,
    ]);
    (
        prop::sample::select(LKEYS),
        ops,
        prop::collection::vec(prop::sample::select(LVALS), 1..3),
        prop::sample::select(LINT_VALS),
    )
        .prop_map(|(k, op, vals, int_val)| {
            let vals: Vec<&str> = match op {
                SelOp::Eq | SelOp::NotEq => vec![vals[0]],
                SelOp::Gt | SelOp::Lt => vec![int_val],
                SelOp::In | SelOp::NotIn => vals,
                SelOp::Exists | SelOp::DoesNotExist => vec![],
            };
            Requirement::new(k, op, vals)
        })
}

fn selector() -> impl Strategy<Value = LabelSelector> {
    prop::collection::vec(requirement(), 0..3).prop_map(LabelSelector::new)
}

// ------------------------------------------------------------------------- the model

#[derive(Debug, Default)]
struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_monotonic_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_wall_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
struct Cursor {
    prefix: Bytes,
    rev: u64,
    after: Bytes,
    limit: usize,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Sub { from: u64, catch_up: bool },
    List,
}

/// Model of one watcher; `handle` is the store's cursor.
#[derive(Debug)]
struct WModel {
    handle: Option<MvccWatch>,
    prefix: Bytes,
    kind: Kind,
    cap: usize,
    bookmarks: bool,
    /// Catch-up deltas / WatchList initial events, delivered before the live queue,
    /// with whether delivering them advances `position()` (initial `ADDED`s do not).
    initial: VecDeque<(WatchEvent, bool)>,
    /// Revision of the last delivered positional event (monotonicity check).
    last: u64,
    first_polled: bool,
    /// Bounded live queue (events and bookmarks), undelivered.
    queue: VecDeque<WatchEvent>,
    overflow: Option<u64>,
    last_bookmark: u64,
    registered: bool,
    holds_watchlist_slot: bool,
    /// Snapshot revision pinned while `holds_watchlist_slot`.
    pos_pinned: u64,
    failed: Option<StoreError>,
    pos: u64,
}

#[derive(Debug)]
struct Model {
    s: Setup,
    head: u64,
    floor: u64,
    /// `states[rev - R0]`: full keyspace at every revision.
    states: Vec<BTreeMap<Bytes, KvEntry>>,
    /// Every committed change: `(rev, key, event)`.
    events: Vec<(u64, Bytes, WatchEvent)>,
    ring: VecDeque<(u64, usize)>,
    charged: usize,
    /// Active `continue` leases in insertion order: `(rev, expires_ns, snapshot)`;
    /// `snapshot` leases (issued on the head) survive budget eviction (F-075).
    leases: VecDeque<(u64, u64, bool)>,
    now: u64,
    watchers: Vec<WModel>,
    watchlists: usize,
    overflows: u64,
    cursors: Vec<Cursor>,
}

fn to_event(rev: u64, prev: Option<KvEntry>, cur: Option<KvEntry>) -> WatchEvent {
    match (prev, cur) {
        (None, Some(entry)) => WatchEvent::Added { entry },
        (Some(prev), Some(entry)) => WatchEvent::Modified {
            entry,
            prev: Arc::new(prev),
        },
        (Some(prev), None) => WatchEvent::Deleted {
            prev,
            rev: Revision(rev),
        },
        (None, None) => unreachable!(),
    }
}

impl Model {
    /// Distinct snapshot revisions pinned by WatchLists still streaming.
    fn pinned_revisions(&self) -> usize {
        self.watchers
            .iter()
            .filter(|w| w.holds_watchlist_slot)
            .map(|w| w.pos_pinned)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    fn new(s: Setup) -> Self {
        Model {
            s,
            head: R0,
            floor: R0,
            states: vec![BTreeMap::new()],
            events: Vec::new(),
            ring: VecDeque::new(),
            charged: 0,
            leases: VecDeque::new(),
            now: 0,
            watchers: Vec::new(),
            watchlists: 0,
            overflows: 0,
            cursors: Vec::new(),
        }
    }

    fn state(&self, rev: u64) -> &BTreeMap<Bytes, KvEntry> {
        &self.states[(rev - R0) as usize]
    }

    fn head_state(&self) -> &BTreeMap<Bytes, KvEntry> {
        self.state(self.head)
    }

    fn resolve(&self, at: At) -> Option<u64> {
        match at {
            At::Head => None,
            At::CurrentRev => Some(self.head),
            At::Floor => Some(self.floor),
            At::Rel(i) => Some(R0 - 2 + i.index((self.head - R0 + 5) as usize) as u64),
        }
    }

    fn expire(&mut self) {
        let now = self.now;
        self.leases.retain(|&(_, exp, _)| exp > now);
    }

    fn has_lease(&mut self, rev: u64) -> bool {
        self.expire();
        self.leases.iter().any(|&(r, _, _)| r == rev)
    }

    fn has_snapshot_lease(&mut self, rev: u64) -> bool {
        self.expire();
        self.leases.iter().any(|&(r, _, snap)| r == rev && snap)
    }

    fn lease_insert(&mut self, rev: u64, snap: bool) {
        self.expire();
        let exp = self.now.saturating_add(self.s.ttl);
        if let Some(l) = self.leases.iter_mut().find(|l| l.0 == rev) {
            l.1 = exp;
            l.2 |= snap;
            return;
        }
        self.leases.push_back((rev, exp, snap));
        while self.leases.len() > self.s.pin_cap {
            self.leases.pop_front();
        }
    }

    fn lease_renew(&mut self, rev: u64) {
        self.expire();
        let exp = self.now.saturating_add(self.s.ttl);
        if let Some(l) = self.leases.iter_mut().find(|l| l.0 == rev) {
            l.1 = exp;
        }
    }

    /// Explicit compaction: every lease below the floor ends.
    fn prune_leases(&mut self) {
        let floor = self.floor;
        self.leases.retain(|&(r, _, _)| r >= floor);
    }

    /// Budget eviction: only overlay leases below the floor end.
    fn prune_overlay_leases(&mut self) {
        let floor = self.floor;
        self.leases.retain(|&(r, _, snap)| r >= floor || snap);
    }

    fn commit(&mut self, key: Bytes, cur: Option<KvEntry>) {
        let rev = self.head + 1;
        let prev = self.head_state().get(&key).cloned();
        let mut st = self.head_state().clone();
        match &cur {
            Some(e) => {
                st.insert(key.clone(), e.clone());
            }
            None => {
                st.remove(&key);
            }
        }
        self.states.push(st);
        self.head = rev;
        // Ring: dense history `(floor, head]` under event + byte budgets.
        let charge = DELTA_OVERHEAD_BYTES + key.len() + prev.as_ref().map_or(0, |p| p.value.len());
        self.ring.push_back((rev, charge));
        self.charged += charge;
        let old_floor = self.floor;
        while self.ring.len() > self.s.ring_events.max(1) || self.charged > self.s.ring_bytes {
            let (r, c) = self.ring.pop_front().unwrap();
            self.charged -= c;
            self.floor = r;
        }
        if self.floor > old_floor {
            self.prune_overlay_leases();
        }
        let ev = to_event(rev, prev, cur);
        self.events.push((rev, key.clone(), ev.clone()));
        // Fan-out to registered watchers of a matching prefix.
        for w in self.watchers.iter_mut().filter(|w| w.registered) {
            if !key.starts_with(&w.prefix) {
                continue;
            }
            if w.queue.len() >= w.cap {
                w.overflow = Some(rev);
                w.queue.clear();
                w.registered = false;
                self.overflows += 1;
            } else {
                w.queue.push_back(ev.clone());
            }
        }
    }

    fn compact(&mut self, target: u64) -> u64 {
        let t = target.min(self.head);
        while self.floor < t {
            let (r, c) = self.ring.pop_front().unwrap();
            self.charged -= c;
            self.floor = r;
        }
        self.prune_leases();
        self.floor
    }

    fn expected_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: u64,
    ) -> (CountedPage, bool) {
        let matching: Vec<&KvEntry> = self
            .state(at)
            .values()
            .filter(|e| e.key.starts_with(prefix) && start_after.is_none_or(|s| e.key.as_ref() > s))
            .collect();
        let limit = if limit == 0 { usize::MAX } else { limit };
        let more = matching.len() > limit;
        let entries: Vec<KvEntry> = matching.iter().take(limit).map(|e| (*e).clone()).collect();
        let continue_after = more.then(|| entries.last().unwrap().key.clone());
        let remaining = if more {
            (matching.len() - limit) as u64
        } else {
            0
        };
        (
            CountedPage {
                page: ListPage {
                    entries,
                    rev: Revision(at),
                    continue_after,
                    remaining_item_count: Some(remaining),
                },
                remaining_item_count: remaining,
            },
            more,
        )
    }

    /// `list_page_counted` semantics, applying lease side effects.
    fn list(
        &mut self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<u64>,
    ) -> Result<CountedPage, StoreError> {
        let continuation = start_after.is_some() && at.is_some();
        let at = match at {
            None => self.head,
            Some(r) if r < self.floor && continuation && self.has_snapshot_lease(r) => r,
            Some(r) if r < self.floor => {
                return Err(StoreError::Compacted {
                    requested: Revision(r),
                    compacted: Revision(self.floor),
                });
            }
            Some(r) if r > self.head => {
                return Err(StoreError::Transient("requested revision is in the future"));
            }
            Some(r) => r,
        };
        if continuation && !self.has_lease(at) {
            return Err(StoreError::Compacted {
                requested: Revision(at),
                compacted: Revision(self.floor.max(self.head)),
            });
        }
        let (page, more) = self.expected_page(prefix, start_after, limit, at);
        if more {
            if continuation {
                self.lease_renew(at);
            } else {
                let snap = at == self.head;
                self.lease_insert(at, snap);
            }
        }
        Ok(page)
    }

    fn get(&self, key: &[u8], at: Option<u64>) -> Result<(Option<KvEntry>, Revision), StoreError> {
        let at = match at {
            None => self.head,
            Some(r) if r < self.floor => {
                return Err(StoreError::Compacted {
                    requested: Revision(r),
                    compacted: Revision(self.floor),
                });
            }
            Some(r) if r > self.head => {
                return Err(StoreError::Transient("requested revision is in the future"));
            }
            Some(r) => r,
        };
        Ok((self.state(at).get(key).cloned(), Revision(at)))
    }

    /// Model of one `try_next` on watcher `i`.
    fn next_event(&mut self, i: usize) -> Result<Option<WatchEvent>, StoreError> {
        let floor = self.floor;
        let head = self.head;
        let w = &mut self.watchers[i];
        if let Some(e) = &w.failed {
            return Err(e.clone());
        }
        // Overflow is checked before every delivery; a catch-up cursor finds its
        // history compacted on its first fill (first poll).
        let err = if w.overflow.is_some() {
            if w.pos < floor {
                Some(StoreError::Compacted {
                    requested: Revision(w.pos),
                    compacted: Revision(floor),
                })
            } else {
                Some(StoreError::Transient(rk_store_api::WATCH_OVERFLOWED))
            }
        } else if !w.first_polled {
            w.first_polled = true;
            match w.kind {
                Kind::Sub {
                    from,
                    catch_up: true,
                } if from < floor => Some(StoreError::Compacted {
                    requested: Revision(from),
                    compacted: Revision(floor),
                }),
                _ => None,
            }
        } else {
            None
        };
        // A WatchList gives its snapshot slot back on its first poll (initial fill
        // or failure) at the latest.
        if (err.is_some() || w.first_polled) && w.holds_watchlist_slot {
            w.holds_watchlist_slot = false;
            self.watchlists -= 1;
        }
        if let Some(err) = err {
            w.registered = false;
            w.initial.clear();
            w.failed = Some(err.clone());
            return Err(err);
        }
        let (ev, advances) = match w.initial.pop_front() {
            Some(item) => item,
            None => match w.queue.pop_front() {
                Some(ev) => (ev, true),
                None => {
                    w.pos = w.pos.max(head);
                    return Ok(None);
                }
            },
        };
        if advances {
            let rev = ev.rev().get();
            if matches!(ev, WatchEvent::Bookmark { .. }) {
                assert!(rev >= w.last, "bookmark {rev} regressed below {}", w.last);
            } else {
                assert!(rev > w.last, "event {rev} not after {}", w.last);
            }
            w.last = rev;
            w.pos = w.pos.max(rev);
        }
        Ok(Some(ev))
    }
}

// ------------------------------------------------------------------------- the runner

struct Run {
    store: MvccCacher,
    clock: Arc<ManualClock>,
    m: Model,
    selectors: Vec<LabelSelector>,
    step: usize,
    cov: Coverage,
}

/// How often each interesting path was exercised (guards against vacuous runs).
#[derive(Clone, Copy, Debug, Default)]
struct Coverage {
    commits: u64,
    conflicts: u64,
    txn_errors: u64,
    gone_reads: u64,
    continuations: u64,
    gone_continuations: u64,
    watch_events: u64,
    bookmarks: u64,
    overflow_410: u64,
    resumed: u64,
    catch_up_410: u64,
    implicit_compactions: u64,
    nonempty_selects: u64,
}

impl Coverage {
    fn add(&mut self, o: &Coverage) {
        self.commits += o.commits;
        self.conflicts += o.conflicts;
        self.txn_errors += o.txn_errors;
        self.gone_reads += o.gone_reads;
        self.continuations += o.continuations;
        self.gone_continuations += o.gone_continuations;
        self.watch_events += o.watch_events;
        self.bookmarks += o.bookmarks;
        self.overflow_410 += o.overflow_410;
        self.resumed += o.resumed;
        self.catch_up_410 += o.catch_up_410;
        self.implicit_compactions += o.implicit_compactions;
        self.nonempty_selects += o.nonempty_selects;
    }
}

fn key(i: usize) -> Bytes {
    Bytes::from_static(KEYS[i].as_bytes())
}

fn prefix(i: usize) -> Bytes {
    Bytes::from_static(PREFIXES[i].as_bytes())
}

/// `(spec prefix, namespace, name)` of an indexed key: longest matching spec prefix.
fn locate(key: &[u8]) -> Option<(&'static str, &str, &str)> {
    let (p, namespaced) = INDEXED
        .iter()
        .filter(|(p, _)| key.starts_with(p.as_bytes()))
        .max_by_key(|(p, _)| p.len())?;
    let rest = std::str::from_utf8(&key[p.len()..]).ok()?;
    let (ns, name) = if *namespaced {
        rest.split_once('/')?
    } else {
        ("", rest)
    };
    if name.is_empty() || name.contains('/') {
        return None;
    }
    Some((p, ns, name))
}

impl Run {
    fn new(s: Setup, selectors: Vec<LabelSelector>) -> Self {
        let clock = Arc::new(ManualClock::default());
        let mut b = MvccCacher::builder()
            .config(MvccConfig {
                ring_max_events: s.ring_events,
                ring_max_bytes: s.ring_bytes,
                watch_queue_capacity: 16,
                pin_capacity: s.pin_cap,
                pin_ttl_ns: s.ttl,
                max_watchlist_snapshots: s.max_watchlists,
                ..MvccConfig::default()
            })
            .clock(clock.clone());
        if s.index {
            let specs = INDEXED
                .iter()
                .map(|(p, ns)| {
                    if *ns {
                        IndexSpec::namespaced(Bytes::from_static(p.as_bytes()))
                    } else {
                        IndexSpec::cluster(Bytes::from_static(p.as_bytes()))
                    }
                })
                .collect();
            b = b.index(specs, extract);
        }
        Run {
            store: b.build(),
            clock,
            m: Model::new(s),
            selectors,
            step: 0,
            cov: Coverage::default(),
        }
    }

    fn expect_rev(&self, k: &Bytes, e: Expect) -> ExpectRev {
        let cur = self.m.head_state().get(k).map(|e| e.mod_rev);
        match e {
            Expect::Any => ExpectRev::Any,
            Expect::Absent => ExpectRev::Absent,
            Expect::Current => ExpectRev::Exact(cur.unwrap_or(Revision(self.m.head))),
            Expect::Stale => ExpectRev::Exact(Revision(cur.map_or(R0, Revision::get) + 1_000)),
        }
    }

    fn txn(&mut self, k: Bytes, put: Option<(Vec<u8>, Option<u32>)>, e: Expect, ret: (bool, bool)) {
        let expect = self.expect_rev(&k, e);
        let flags = TxnReturnFlags {
            return_prev: ret.0,
            return_current: ret.1,
        };
        let mut req = match &put {
            Some((v, _)) => TxnRequest::put(k.clone(), v.clone()),
            None => TxnRequest::delete(k.clone(), None),
        };
        req.expect = expect;
        if let Some((_, Some(off))) = &put {
            req = req.with_rv_offset(*off);
        }
        let req = req.with_return_flags(flags);
        let got = self.store.txn_sync(req);

        let prev = self.m.head_state().get(&k).cloned();
        let ok = match expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        let want = if !ok {
            Ok(TxnOutcome::Conflict {
                rev: Revision(self.m.head),
                current: prev,
            })
        } else {
            let rev = Revision(self.m.head + 1);
            let cur = match put {
                None if prev.is_none() => Err(StoreError::NotFound),
                None => Ok(None),
                Some((mut v, off)) => match off {
                    Some(off) if off as usize + REVISION_DIGITS > v.len() => {
                        Err(StoreError::Transient("invalid rv_offset"))
                    }
                    off => {
                        if let Some(off) = off {
                            let off = off as usize;
                            v[off..off + REVISION_DIGITS]
                                .copy_from_slice(&rev.to_fixed_ascii().unwrap());
                        }
                        Ok(Some(KvEntry {
                            key: k.clone(),
                            value: Bytes::from(v),
                            create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
                            mod_rev: rev,
                            version: prev.as_ref().map_or(1, |p| p.version + 1),
                        }))
                    }
                },
            };
            cur.map(|cur| {
                self.m.commit(k.clone(), cur.clone());
                TxnOutcome::Committed {
                    rev,
                    prev: if ret.0 { prev } else { None },
                    current: if ret.1 { cur } else { None },
                }
            })
        };
        assert_eq!(got, want, "txn on {k:?}");
        match &want {
            Ok(TxnOutcome::Committed { .. }) => self.cov.commits += 1,
            Ok(TxnOutcome::Conflict { .. }) => self.cov.conflicts += 1,
            Err(_) => self.cov.txn_errors += 1,
        }
    }

    fn apply(&mut self, op: &Op) {
        match op {
            Op::Put {
                key: i,
                value,
                expect,
                rv_offset,
                ret,
            } => self.txn(key(*i), Some((value.clone(), *rv_offset)), *expect, *ret),
            Op::Delete {
                key: i,
                expect,
                ret,
            } => self.txn(key(*i), None, *expect, *ret),
            Op::Get { key: i, at } => {
                let at = self.m.resolve(*at);
                let got = self.store.get_sync(&key(*i), at.map(Revision));
                assert_eq!(
                    got,
                    self.m.get(&key(*i), at),
                    "get {:?} at {at:?}",
                    KEYS[*i]
                );
            }
            Op::List {
                prefix: p,
                limit,
                at,
                start_after,
            } => {
                let at = self.m.resolve(*at);
                let sa = start_after.map(key);
                let got = self.store.list_page_counted(
                    &prefix(*p),
                    sa.as_deref(),
                    *limit,
                    at.map(Revision),
                );
                let want = self.m.list(&prefix(*p), sa.as_deref(), *limit, at);
                assert_eq!(
                    got, want,
                    "list {:?} after {sa:?} limit {limit} at {at:?}",
                    PREFIXES[*p]
                );
                if matches!(want, Err(StoreError::Compacted { .. })) {
                    self.cov.gone_reads += 1;
                }
                self.track_cursor(prefix(*p), *limit, &want);
            }
            Op::Continue(i) => {
                if self.m.cursors.is_empty() {
                    return;
                }
                let c = self.m.cursors.remove(i.index(self.m.cursors.len()));
                let got = self.store.list_page_counted(
                    &c.prefix,
                    Some(&c.after),
                    c.limit,
                    Some(Revision(c.rev)),
                );
                let want = self.m.list(&c.prefix, Some(&c.after), c.limit, Some(c.rev));
                assert_eq!(got, want, "continue {c:?}");
                match want {
                    Ok(_) => self.cov.continuations += 1,
                    Err(_) => self.cov.gone_continuations += 1,
                }
                self.track_cursor(c.prefix, c.limit, &want);
            }
            Op::Unpin(i) => {
                let rev = if self.m.cursors.is_empty() {
                    self.m.head
                } else {
                    self.m.cursors[i.index(self.m.cursors.len())].rev
                };
                self.store.unpin(Revision(rev));
                self.m.leases.retain(|&(r, _, _)| r != rev);
            }
            Op::Compact(at) => {
                let target = match at {
                    At::Head => self.m.head + 3,
                    At::Floor => self.m.floor.saturating_sub(1),
                    other => self.m.resolve(*other).unwrap(),
                };
                let got = self.store.compact_sync(Revision(target));
                assert_eq!(got, Revision(self.m.compact(target)), "compact to {target}");
            }
            Op::Tick(ns) => {
                self.m.now += ns;
                self.clock.0.store(self.m.now, Ordering::SeqCst);
            }
            Op::Subscribe {
                prefix: p,
                from,
                cap,
                bookmarks,
            } => {
                let from = self.m.resolve(*from).unwrap_or(self.m.head);
                let opts = WatchOptions {
                    queue_capacity: *cap,
                    bookmarks: *bookmarks,
                };
                let got = self.store.subscribe_with(&prefix(*p), Revision(from), opts);
                if from > self.m.head {
                    assert_eq!(
                        got.err(),
                        Some(StoreError::Transient("requested revision is in the future"))
                    );
                    return;
                }
                if from < self.m.floor {
                    assert_eq!(
                        got.err(),
                        Some(StoreError::Compacted {
                            requested: Revision(from),
                            compacted: Revision(self.m.floor),
                        })
                    );
                    return;
                }
                let handle = got.expect("subscribe");
                assert_eq!(handle.position(), Revision(from));
                let pre = prefix(*p);
                let initial = self
                    .m
                    .events
                    .iter()
                    .filter(|(r, k, _)| *r > from && k.starts_with(&pre))
                    .map(|(_, _, e)| (e.clone(), true))
                    .collect();
                self.m.watchers.push(WModel {
                    handle: Some(handle),
                    prefix: pre,
                    kind: Kind::Sub {
                        from,
                        catch_up: from < self.m.head,
                    },
                    cap: *cap,
                    bookmarks: *bookmarks,
                    initial,
                    first_polled: false,
                    queue: VecDeque::new(),
                    overflow: None,
                    last_bookmark: self.m.head,
                    registered: true,
                    holds_watchlist_slot: false,
                    pos_pinned: 0,
                    failed: None,
                    pos: from,
                    last: from,
                });
            }
            Op::WatchList {
                prefix: p,
                cap,
                bookmarks,
            } => {
                let opts = WatchOptions {
                    queue_capacity: *cap,
                    bookmarks: *bookmarks,
                };
                let got = self.store.watch_list_with(&prefix(*p), opts);
                let head = self.m.head;
                if !self
                    .m
                    .watchers
                    .iter()
                    .any(|w| w.holds_watchlist_slot && w.pos_pinned == head)
                    && self.m.pinned_revisions() >= self.m.s.max_watchlists
                {
                    assert_eq!(
                        got.err(),
                        Some(StoreError::Transient(
                            "too many concurrent WatchList snapshots"
                        ))
                    );
                    return;
                }
                let handle = got.expect("watch_list");
                let pre = prefix(*p);
                let mut initial: VecDeque<(WatchEvent, bool)> = self
                    .m
                    .head_state()
                    .values()
                    .filter(|e| e.key.starts_with(&pre))
                    .map(|e| (WatchEvent::Added { entry: e.clone() }, false))
                    .collect();
                initial.push_back((
                    WatchEvent::Bookmark {
                        rev: Revision(self.m.head),
                        initial_events_end: true,
                    },
                    true,
                ));
                self.m.watchlists += 1;
                self.m.watchers.push(WModel {
                    handle: Some(handle),
                    prefix: pre,
                    kind: Kind::List,
                    cap: *cap,
                    bookmarks: *bookmarks,
                    initial,
                    first_polled: false,
                    queue: VecDeque::new(),
                    overflow: None,
                    last_bookmark: self.m.head,
                    registered: true,
                    holds_watchlist_slot: true,
                    pos_pinned: self.m.head,
                    failed: None,
                    pos: self.m.head,
                    last: 0,
                });
            }
            Op::Poll { w, budget } => {
                let live: Vec<usize> = (0..self.m.watchers.len())
                    .filter(|&i| self.m.watchers[i].handle.is_some())
                    .collect();
                if live.is_empty() {
                    return;
                }
                let i = live[w.index(live.len())];
                for _ in 0..*budget {
                    if !self.poll_once(i) {
                        break;
                    }
                }
            }
            Op::Drop(w) => {
                let live: Vec<usize> = (0..self.m.watchers.len())
                    .filter(|&i| self.m.watchers[i].handle.is_some())
                    .collect();
                if live.is_empty() {
                    return;
                }
                let wm = &mut self.m.watchers[live[w.index(live.len())]];
                drop(wm.handle.take());
                wm.registered = false;
                if wm.holds_watchlist_slot {
                    wm.holds_watchlist_slot = false;
                    self.m.watchlists -= 1;
                }
            }
            Op::Bookmark => {
                let head = self.m.head;
                let mut sent = 0;
                for w in self.m.watchers.iter_mut().filter(|w| w.registered) {
                    if w.bookmarks && head > w.last_bookmark && w.queue.len() < w.cap {
                        w.last_bookmark = head;
                        w.queue.push_back(WatchEvent::Bookmark {
                            rev: Revision(head),
                            initial_events_end: false,
                        });
                        sent += 1;
                    }
                }
                assert_eq!(self.store.broadcast_bookmark(), sent, "bookmarks queued");
            }
        }
    }

    fn track_cursor(
        &mut self,
        prefix: Bytes,
        limit: usize,
        page: &Result<CountedPage, StoreError>,
    ) {
        if let Ok(p) = page {
            if let Some(after) = &p.page.continue_after {
                self.m.cursors.push(Cursor {
                    prefix,
                    rev: p.page.rev.get(),
                    after: after.clone(),
                    limit,
                });
            }
        }
    }

    /// One `try_next` on watcher `i`, checked against the model. Returns `false` once
    /// the watcher is idle or failed.
    fn poll_once(&mut self, i: usize) -> bool {
        let want = self.m.next_event(i);
        let w = &mut self.m.watchers[i];
        let handle = w.handle.as_mut().unwrap();
        let got = handle.try_next();
        assert_eq!(got, want, "watch {:?} ({:?})", w.prefix, w.kind);
        assert_eq!(
            handle.position(),
            Revision(w.pos),
            "position of {:?}",
            w.prefix
        );
        assert_eq!(handle.is_failed(), w.failed.is_some());
        let buffered = if w.first_polled { w.initial.len() } else { 0 };
        assert_eq!(
            handle.queued(),
            w.queue.len() + buffered,
            "queued of {:?}",
            w.prefix
        );
        match got {
            Ok(Some(ev)) => {
                match ev {
                    WatchEvent::Bookmark { .. } => self.cov.bookmarks += 1,
                    _ => self.cov.watch_events += 1,
                }
                true
            }
            Ok(None) => false,
            Err(err) => {
                // Sticky.
                assert_eq!(handle.try_next(), Err(err.clone()));
                if w.overflow.is_some() {
                    self.cov.overflow_410 += 1;
                } else {
                    self.cov.catch_up_410 += 1;
                }
                self.check_resume(i, &err);
                false
            }
        }
    }

    /// After an overflow close (or `410` if history compacted past `pos`), a
    /// fresh watch from `position()` must replay exactly the undelivered
    /// suffix when `pos >= floor`, starting with the first lost event or
    /// earlier (nothing at or before `position()` was skipped).
    fn check_resume(&mut self, i: usize, err: &StoreError) {
        let w = &self.m.watchers[i];
        let Some(lost) = w.overflow else {
            assert!(
                matches!(err, StoreError::Compacted { .. }),
                "watch failed with {err:?}"
            );
            return;
        };
        let pos = w.pos;
        // The first lost event is strictly after the position.
        assert!(lost > pos, "position {pos} past lost event {lost}");
        if pos < self.m.floor {
            assert!(
                matches!(
                    err,
                    StoreError::Compacted { requested, .. } if requested.get() == pos
                ) || *err == StoreError::Transient(rk_store_api::WATCH_OVERFLOWED),
                "unexpected overflow error after compaction: {err:?}"
            );
            return;
        }
        assert_eq!(*err, StoreError::Transient(rk_store_api::WATCH_OVERFLOWED));
        let prefix = w.prefix.clone();
        let opts = WatchOptions {
            queue_capacity: 1024,
            bookmarks: false,
        };
        let mut resumed = self
            .store
            .subscribe_with(&prefix, Revision(pos), opts)
            .expect("resume from position");
        let mut got = Vec::new();
        while let Some(ev) = resumed.try_next().expect("resume stream") {
            got.push(ev);
        }
        let want: Vec<WatchEvent> = self
            .m
            .events
            .iter()
            .filter(|(r, k, _)| *r > pos && k.starts_with(&prefix))
            .map(|(_, _, e)| e.clone())
            .collect();
        assert_eq!(got, want, "resume {prefix:?} from {pos}");
        self.cov.resumed += 1;
        assert!(
            want.iter().any(|e| e.rev().get() == lost),
            "lost event {lost} not replayed"
        );
    }

    /// Whole-store invariants after every operation.
    fn check(&mut self) {
        self.step += 1;
        let m = &mut self.m;
        // Head reads: never 410, exact entries (create/mod/version).
        for (i, k) in KEYS.iter().enumerate() {
            let got = self.store.get_sync(k.as_bytes(), None);
            assert_eq!(got, m.get(&key(i), None), "head get {k}");
        }
        assert_eq!(self.store.current_revision(), Revision(m.head));
        assert_eq!(self.store.compacted_revision(), Revision(m.floor));
        // A rotating uncompacted historical revision: point reads and a full listing.
        let span = m.head - m.floor + 1;
        let r = m.floor + (self.step as u64 * 7_919) % span;
        for (i, k) in KEYS.iter().enumerate() {
            assert_eq!(
                self.store.get_sync(k.as_bytes(), Some(Revision(r))),
                m.get(&key(i), Some(r)),
                "get {k} at {r}"
            );
        }
        let full = self
            .store
            .list_page_counted(b"", None, 0, Some(Revision(r)))
            .expect("uncompacted list");
        assert_eq!(full, m.expected_page(b"", None, 0, r).0, "full list at {r}");
        if m.floor > R0 {
            let below = Revision(m.floor - 1);
            let want = StoreError::Compacted {
                requested: below,
                compacted: Revision(m.floor),
            };
            let got = self.store.get_sync(KEYS[0].as_bytes(), Some(below));
            assert_eq!(got.err(), Some(want.clone()));
            let got = self.store.list_page_counted(b"", None, 0, Some(below));
            assert_eq!(got.err(), Some(want));
        }
        // Version invariants of the head state.
        for e in m.head_state().values() {
            assert!(e.create_rev <= e.mod_rev && e.version >= 1);
            assert!(e.mod_rev.get() <= m.head);
        }
        // Secondary index == full scan of the head state.
        if m.s.index {
            for (p, _) in INDEXED {
                for ns in NAMESPACES {
                    for sel in &self.selectors {
                        let got = self
                            .store
                            .select(p.as_bytes(), *ns, sel)
                            .expect("indexed prefix");
                        let want: Vec<KvEntry> = m
                            .head_state()
                            .values()
                            .filter(|e| {
                                let Some((spec, ens, _)) = locate(&e.key) else {
                                    return false;
                                };
                                let mut labels = Vec::new();
                                extract(&e.value, &mut labels);
                                spec == *p
                                    && ns.is_none_or(|n| n == ens)
                                    && sel.matches_pairs(&labels)
                            })
                            .cloned()
                            .collect();
                        assert_eq!(got.rev, Revision(m.head));
                        assert_eq!(got.entries, want, "select {p} ns={ns:?} {sel:?}");
                        if !want.is_empty() {
                            self.cov.nonempty_selects += 1;
                        }
                    }
                }
            }
            assert!(
                self.store
                    .select(b"/registry/configmaps/", None, &LabelSelector::default())
                    .is_none()
            );
        } else {
            assert!(
                self.store
                    .select(b"/registry/pods/", None, &LabelSelector::default())
                    .is_none()
            );
        }
        // Counters.
        m.expire();
        let st = self.store.stats();
        assert_eq!(st.rev, Revision(m.head));
        assert_eq!(st.compacted, Revision(m.floor));
        assert_eq!(st.live_keys, m.head_state().len());
        assert_eq!(st.ring_events, m.ring.len());
        assert_eq!(st.ring_bytes, m.charged);
        assert_eq!(
            st.watchers,
            m.watchers.iter().filter(|w| w.registered).count()
        );
        assert_eq!(st.watch_overflows, m.overflows);
        assert_eq!(st.pins, m.leases.len(), "leases {:?}", m.leases);
        assert_eq!(st.watchlist_snapshots, m.watchlists);
        assert_eq!(st.watchlist_snapshot_revisions, m.pinned_revisions());
        if m.s.index {
            let rows = m
                .head_state()
                .keys()
                .filter(|k| locate(k).is_some())
                .count();
            assert_eq!(st.index_rows, rows);
        }
    }

    /// Drain every live watcher to idle and check the final streams.
    fn drain(&mut self) {
        for i in 0..self.m.watchers.len() {
            if self.m.watchers[i].handle.is_none() {
                continue;
            }
            while self.poll_once(i) {}
            let w = &self.m.watchers[i];
            if w.failed.is_none() {
                // Caught up: position is the head, nothing is left undelivered.
                assert_eq!(w.handle.as_ref().unwrap().position(), Revision(self.m.head));
                assert!(w.initial.is_empty() && w.queue.is_empty());
            }
        }
    }
}

fn run(s: Setup, selectors: Vec<LabelSelector>, ops: &[Op]) -> Coverage {
    let mut run = Run::new(s, selectors);
    run.check();
    for op in ops {
        let floor = run.m.floor;
        run.apply(op);
        if !matches!(op, Op::Compact(_)) && run.m.floor > floor {
            run.cov.implicit_compactions += 1;
        }
        run.check();
    }
    run.drain();
    run.check();
    run.cov
}

fn scenario() -> impl Strategy<Value = (Setup, Vec<LabelSelector>, Vec<Op>)> {
    (
        setup(),
        prop::collection::vec(selector(), 1..3),
        prop::collection::vec(op(), 1..56),
    )
}

/// The generators must actually reach every interesting path (no vacuous passes):
/// overflow and catch-up `410`s, revoked continuations, CAS conflicts, budget
/// compaction, bookmarks and non-empty index selections.
#[test]
fn mvcc_model_coverage_is_not_vacuous() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::new(ProptestConfig {
        rng_seed: RngSeed::Fixed(SEED),
        ..ProptestConfig::default()
    });
    let mut total = Coverage::default();
    for _ in 0..96 {
        let (s, sel, ops) = scenario().new_tree(&mut runner).unwrap().current();
        total.add(&run(s, sel, &ops));
    }
    let c = total;
    let paths = [
        ("commits", c.commits),
        ("conflicts", c.conflicts),
        ("txn_errors", c.txn_errors),
        ("gone_reads", c.gone_reads),
        ("continuations", c.continuations),
        ("gone_continuations", c.gone_continuations),
        ("watch_events", c.watch_events),
        ("bookmarks", c.bookmarks),
        ("overflow_410", c.overflow_410),
        ("resumed", c.resumed),
        ("catch_up_410", c.catch_up_410),
        ("implicit_compactions", c.implicit_compactions),
        ("nonempty_selects", c.nonempty_selects),
    ];
    for (name, n) in paths {
        assert!(n > 0, "path {name} never exercised: {c:?}");
    }
    if std::env::var_os("MVCC_COVERAGE").is_some() {
        eprintln!("{c:?}");
    }
}

proptest! {
    #![proptest_config(cfg(2))]

    #[test]
    fn mvcc_matches_reference_model((s, selectors, ops) in scenario()) {
        run(s, selectors, &ops);
    }
}

/// One step of [`historical_pages_match_brute_force`].
#[derive(Clone, Debug)]
enum HistOp {
    /// Put (`false`) or delete (`true`) `KEYS[k]`.
    Write(usize, bool),
    /// Advance cursor `c` by one page of `limit`. An idle cursor starts a fresh
    /// `LIST` of `PREFIXES[p]` at the uncompacted recorded revision `rev` picks.
    Page {
        c: usize,
        limit: usize,
        p: usize,
        rev: Index,
    },
    /// Release the lease on cursor `c`'s revision (`unpin`).
    Unpin(usize),
    /// Compact to the recorded revision the index picks.
    Compact(Index),
}

fn hist_op() -> impl Strategy<Value = HistOp> {
    prop_oneof![
        6 => (0..KEYS.len(), any::<bool>()).prop_map(|(k, del)| HistOp::Write(k, del)),
        8 => (0..3usize, 1..5usize, 0..PREFIXES.len(), any::<Index>())
            .prop_map(|(c, limit, p, rev)| HistOp::Page { c, limit, p, rev }),
        1 => (0..3usize).prop_map(HistOp::Unpin),
        1 => any::<Index>().prop_map(HistOp::Compact),
    ]
}

/// An in-flight historical `LIST`: revision, `PREFIXES` index, continuation key.
#[derive(Debug)]
struct HistCursor {
    at: u64,
    prefix: usize,
    after: Bytes,
}

/// Brute-force expected page: the first `limit` entries of `prefix` after `after`
/// in the snapshot captured while its revision was the head, recomputed from
/// scratch (no overlay, no lease).
fn brute_page(snap: &Snapshot, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> CountedPage {
    let mut entries: Vec<KvEntry> = snap
        .iter_prefix(prefix)
        .filter(|e| after.is_none_or(|a| e.key.as_ref() > a))
        .map(|e| KvEntry::clone(e))
        .collect();
    let total = entries.len();
    entries.truncate(limit);
    let remaining = u64::try_from(total - entries.len()).unwrap();
    let continue_after = if total > limit {
        entries.last().map(|e| e.key.clone())
    } else {
        None
    };
    CountedPage {
        page: ListPage {
            entries,
            rev: snap.revision(),
            continue_after,
            remaining_item_count: Some(remaining),
        },
        remaining_item_count: remaining,
    }
}

proptest! {
    #![proptest_config(cfg(2))]

    /// Paginated historical `LIST`s interleaved with writes, `unpin`s and
    /// compactions equal a brute-force recompute from the snapshot captured while
    /// their revision was the head (entries, `continue`, `remainingItemCount`), and
    /// fail with exactly the reference `410` once their lease or revision is gone.
    /// Writes between pages exercise the lease-cached overlay's extension; cursors
    /// of different prefixes on one revision exercise its rebuild.
    #[test]
    fn historical_pages_match_brute_force(ops in prop::collection::vec(hist_op(), 1..60)) {
        let store = MvccCacher::new();
        let mut snaps: BTreeMap<u64, Arc<Snapshot>> = BTreeMap::new();
        snaps.insert(store.current_revision().get(), store.snapshot());
        let mut leases: BTreeSet<u64> = BTreeSet::new();
        let mut floor = store.compacted_revision().get();
        let mut cursors: [Option<HistCursor>; 3] = [None, None, None];
        for (n, op) in ops.iter().enumerate() {
            let head = store.current_revision().get();
            match *op {
                HistOp::Write(k, del) => {
                    let req = if del {
                        TxnRequest::delete(key(k), None)
                    } else {
                        TxnRequest::put(key(k), format!("v{n}"))
                    };
                    if let Ok(TxnOutcome::Committed { rev, .. }) = store.txn_sync(req) {
                        let snap = store.snapshot();
                        prop_assert_eq!(snap.revision(), rev);
                        snaps.insert(rev.get(), snap);
                    }
                }
                HistOp::Page { c, limit, p, rev } => match cursors[c].take() {
                    None => {
                        let live: Vec<u64> = snaps.range(floor..).map(|(r, _)| *r).collect();
                        let at = live[rev.index(live.len())];
                        let pfx = prefix(p);
                        let got = store
                            .list_page_counted(&pfx, None, limit, Some(Revision(at)))
                            .unwrap();
                        prop_assert_eq!(&got, &brute_page(&snaps[&at], &pfx, None, limit));
                        if let Some(after) = got.page.continue_after {
                            leases.insert(at);
                            cursors[c] = Some(HistCursor { at, prefix: p, after });
                        }
                    }
                    Some(cur) => {
                        let pfx = prefix(cur.prefix);
                        let got = store.list_page_counted(
                            &pfx,
                            Some(cur.after.as_ref()),
                            limit,
                            Some(Revision(cur.at)),
                        );
                        let want = if cur.at < floor {
                            Err(StoreError::Compacted {
                                requested: Revision(cur.at),
                                compacted: Revision(floor),
                            })
                        } else if !leases.contains(&cur.at) {
                            Err(StoreError::Compacted {
                                requested: Revision(cur.at),
                                compacted: Revision(floor.max(head)),
                            })
                        } else {
                            Ok(brute_page(
                                &snaps[&cur.at],
                                &pfx,
                                Some(cur.after.as_ref()),
                                limit,
                            ))
                        };
                        prop_assert_eq!(&got, &want);
                        if let Ok(CountedPage {
                            page: ListPage { continue_after: Some(after), .. },
                            ..
                        }) = got
                        {
                            cursors[c] = Some(HistCursor { after, ..cur });
                        }
                    }
                },
                HistOp::Unpin(c) => {
                    if let Some(cur) = &cursors[c] {
                        store.unpin(Revision(cur.at));
                        leases.remove(&cur.at);
                    }
                }
                HistOp::Compact(idx) => {
                    let revs: Vec<u64> = snaps.keys().copied().collect();
                    let target = revs[idx.index(revs.len())];
                    let want = floor.max(target.min(head));
                    floor = store.compact_sync(Revision(target)).get();
                    prop_assert_eq!(floor, want);
                    leases.retain(|&r| r >= floor);
                }
            }
        }
        prop_assert_eq!(store.stats().pins, leases.len());
    }
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn continue_tokens_round_trip(rev in R0..=rk_store_api::MAX_REVISION, key in prop::collection::vec(any::<u8>(), 0..40), junk in prop::collection::vec(any::<u8>(), 0..40)) {
        let token = encode_continue(Revision(rev), &key).unwrap();
        prop_assert_eq!(decode_continue(&token), Ok((Revision(rev), Bytes::from(key))));
        // Any token that decodes re-encodes to itself (canonical, no aliasing).
        if let Ok((r, k)) = decode_continue(&junk) {
            prop_assert!(r.is_fixed_width());
            let again = encode_continue(r, &k).unwrap();
            prop_assert_eq!(again.as_ref(), &junk[..]);
        }
        prop_assert!(encode_continue(Revision(R0 - 1), b"k").is_err());
    }

    #[test]
    fn watch_streams_are_gap_free_and_monotonic(
        caps in prop::collection::vec(cap(), 1..4),
        writes in prop::collection::vec((0..KEYS.len(), any::<bool>()), 1..40),
        poll_every in 1usize..6,
    ) {
        // Several watchers with tiny queues on the root prefix, polled at different
        // rates: every delivered prefix is exactly the commit log, revisions strictly
        // increase, and an overflow never hides an event at or before `position()`.
        let store = MvccCacher::new();
        let mut watchers: Vec<(MvccWatch, Vec<WatchEvent>, bool)> = caps
            .iter()
            .map(|&c| (store.subscribe_with(b"", store.current_revision(), WatchOptions { queue_capacity: c, bookmarks: false }).unwrap(), Vec::new(), false))
            .collect();
        let mut log: Vec<WatchEvent> = Vec::new();
        for (n, (k, del)) in writes.iter().enumerate() {
            let req = if *del { TxnRequest::delete(key(*k), None) } else { TxnRequest::put(key(*k), format!("v{n}")) };
            if let Ok(TxnOutcome::Committed { rev, prev, current }) = store.txn_sync(req) {
                log.push(to_event(rev.get(), prev, current));
            }
            for (j, (w, seen, dead)) in watchers.iter_mut().enumerate() {
                if *dead || (n + j) % poll_every != 0 {
                    continue;
                }
                loop {
                    match w.try_next() {
                        Ok(Some(ev)) => seen.push(ev),
                        Ok(None) => break,
                        Err(StoreError::Transient(why))
                            if why == rk_store_api::WATCH_OVERFLOWED =>
                        {
                            *dead = true;
                            break;
                        }
                        Err(StoreError::Compacted { requested, compacted }) => {
                            prop_assert_eq!(requested, w.position());
                            prop_assert!(compacted > requested);
                            *dead = true;
                            break;
                        }
                        Err(e) => prop_assert!(false, "unexpected {:?}", e),
                    }
                }
            }
        }
        for (w, seen, dead) in &mut watchers {
            while !*dead {
                match w.try_next() {
                    Ok(Some(ev)) => seen.push(ev),
                    Ok(None) => break,
                    Err(StoreError::Transient(why)) if why == rk_store_api::WATCH_OVERFLOWED => {
                        *dead = true;
                    }
                    Err(StoreError::Compacted {
                        requested,
                        compacted,
                    }) => {
                        prop_assert_eq!(requested, w.position());
                        prop_assert!(compacted > requested);
                        *dead = true;
                    }
                    Err(e) => prop_assert!(false, "unexpected {:?}", e),
                }
            }
            prop_assert!(seen.len() <= log.len());
            prop_assert_eq!(&log[..seen.len()], &seen[..]);
            prop_assert!(seen.windows(2).all(|p| p[0].rev() < p[1].rev()));
            let pos = w.position().get();
            prop_assert!(log.iter().filter(|e| e.rev().get() <= pos).count() <= seen.len());
            if !*dead {
                prop_assert_eq!(seen.len(), log.len());
            }
        }
    }
}
