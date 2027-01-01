//! # `rk-mvcc-cacher` — unified MVCC store + watch cache (ADR-013 / ADR-015 / ADR-021)
//!
//! One in-process owner for every committed object version, replacing the separate
//! `rk-mvcc` (Track 01) and `rk-cacher` (Track 02) layers:
//!
//! | piece | what it does |
//! | :--- | :--- |
//! | CoW B+tree snapshot | Persistent `Arc` B+tree with subtree counts; each commit publishes an immutable [`Snapshot`] (one `Arc` swap). `get`/`list_page`/`watch_list` readers clone the `Arc` and never contend with writers. |
//! | [`DeltaRing`] | Bounded, dense, revision-indexed history of `prev -> cur` deltas sharing the tree's `Arc<KvEntry>` buffers. Over-budget eviction advances the compaction floor. |
//! | historical reads | `get`/`list_page` at `rev < head` overlay the reverse deltas `(rev, head]` on the newest snapshot — or hit a pinned snapshot from a paginated `LIST` (bounded TTL + capacity pin table). Latest reads (`at = None`) are served from the captured head snapshot and never fail with `410`. |
//! | continuations | A `LIST` page that leaves more items leases its revision (TTL + capacity bounded). A continuation (`start_after` + `at`) is served only while that lease is active; TTL expiry, capacity eviction or compaction yields a deterministic `410 Gone` (Track 02 §2.1). |
//! | watch hub | Prefix-scoped buckets, bounded per-watcher queues, deterministic `410 Gone` on overflow, catch-up from the ring, `WatchList` + `initial-events-end` bookmark, progress bookmarks. |
//! | secondary index | Optional `rk-meta-soa` `HotMetaTable` label index kept atomically in step with the published snapshot ([`MvccCacher::select`]). |
//!
//! Values are opaque canonical bytes stored exactly once (`Arc<KvEntry>` shared by
//! tree, ring and watch queues; no `OnceLock` wire caches). Revisions are dense and
//! start at `10^12` (13-digit fixed width); `WriteOp::Put::rv_offset` stamps the RV in
//! place before the buffer is shared.
//!
//! The [`KvStore`] futures are runtime agnostic: every operation completes on first
//! poll, and [`MvccWatch`] is a plain `poll_event` state machine woken through
//! [`core::task::Waker`] only for events on its own prefix.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]

mod btree;
mod fxhash;
mod index;
mod ring;
mod watch;

use arc_swap::ArcSwap;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::Waker;
use std::time::Instant;

use bytes::Bytes;
use rk_store_api::{
    BatchOpResult, BatchTxnRequest, BatchTxnResponse, Clock, ExpectRev, INITIAL_REVISION, KvEntry,
    KvStore, ListBound, ListPage, ListPageOpts, MAX_REVISION, REVISION_DIGITS, Revision,
    RevisionError, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};

use crate::btree::Tree;
use crate::index::SecondaryIndex;
pub use crate::index::{IndexSpec, LabelExtractor, SecondaryIndexConfig};
pub use crate::ring::{DELTA_OVERHEAD_BYTES, Delta, DeltaRing, HistoryRing, RingLimits};
pub use crate::watch::{MvccWatch, WatchActivity, WatchOptions, WatchProbe, set_watch_observer};
pub use rk_meta_soa::LabelSelector;

/// Largest `version` a key may ever hold (`1..=MAX_KEY_VERSION`).
///
/// One invariant shared by every write path ([`MvccCacher::txn_sync`],
/// [`MvccCacher::batch_txn_sync`]), [`MvccCacherBuilder::restore`] and
/// `rk-raft-store`'s log pre-evaluation and checkpoint decoder: a put that would
/// produce a larger version is refused cleanly (retryable `503`, nothing staged), so
/// every committed version is accepted again by restore and checkpoint recovery.
/// `u64::MAX` itself is never valid.
pub const MAX_KEY_VERSION: u64 = u64::MAX - 1;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

/// Store tuning knobs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MvccConfig {
    /// Maximum deltas retained in the [`DeltaRing`].
    pub ring_max_events: usize,
    /// Maximum charged bytes retained in the [`DeltaRing`] (ADR-013: 2 MiB).
    pub ring_max_bytes: usize,
    /// Default per-watcher queue capacity (events) for `subscribe`/`watch_list`.
    pub watch_queue_capacity: usize,
    /// Maximum pinned `continue` snapshots.
    pub pin_capacity: usize,
    /// Lifetime of a pinned `continue` snapshot.
    pub pin_ttl_ns: u64,
    /// Maximum *distinct snapshot revisions* concurrently pinned by WatchList
    /// cursors streaming their initial events.
    ///
    /// The bound exists to cap retained historical CoW trees, and every cursor
    /// opened at the same head revision shares one `Arc<Snapshot>`, so admission
    /// counts distinct pinned revisions here; cursors are bounded separately by
    /// [`Self::max_watchlist_cursors`]. A `watch_list` that would pin a new
    /// revision beyond this bound fails with a retryable
    /// [`StoreError::Transient`] (`503`) until one revision is released.
    pub max_watchlist_snapshots: usize,
    /// Maximum WatchList cursors concurrently streaming initial events, across
    /// all revisions (`0` = unbounded). F-106: each holds per-cursor state (its
    /// slot and at most one batch of buffered initial entries) until its initial
    /// stream ends, it fails or it is dropped; past the bound `watch_list` fails
    /// with a retryable [`StoreError::Transient`] (`503`).
    pub max_watchlist_cursors: usize,
    /// Minimum age (clock nanoseconds) of a delta before the soft ring budget
    /// (`ring_max_events` / `ring_max_bytes`) may evict it (F-075, `0` = none).
    pub ring_min_age_ns: u64,
    /// Hard ring event budget, enforced regardless of age (`0` = the soft one).
    pub ring_hard_max_events: usize,
    /// Hard ring byte budget, enforced regardless of age (`0` = the soft one).
    pub ring_hard_max_bytes: usize,
    /// Budget for history that left the ring but is still kept alive by a
    /// pinned snapshot (`continue` leases and WatchList initial snapshots),
    /// charged like the ring (`0` = unbounded). F-106: past it the oldest
    /// pinned revision is released (its continuation gets `410`, its WatchList
    /// cursors a retryable `503`), checked on every write that evicts history,
    /// so it never stays over budget past that write.
    pub retained_history_max_bytes: usize,
    /// Budget for watch-event payload held for watchers but not yet delivered
    /// (`0` = unbounded): live events queued across all watchers (F-106) and
    /// each cursor's private catch-up / WatchList initial batch (F-165). A
    /// watcher whose next live event would exceed it overflows (retryable, like
    /// a full queue; the writer never waits); a cursor whose next catch-up
    /// revision or initial entry cannot fit while it holds nothing fails the
    /// same way (catch-up: closed for resume, initial: retryable `503`).
    pub watch_buffer_max_bytes: usize,
}

impl Default for MvccConfig {
    fn default() -> Self {
        MvccConfig {
            ring_max_events: 65_536,
            ring_max_bytes: 2 << 20,
            watch_queue_capacity: 1024,
            pin_capacity: 64,
            pin_ttl_ns: 300 * 1_000_000_000,
            max_watchlist_snapshots: 64,
            max_watchlist_cursors: 0,
            ring_min_age_ns: 0,
            ring_hard_max_events: 0,
            ring_hard_max_bytes: 0,
            retained_history_max_bytes: 0,
            watch_buffer_max_bytes: 0,
        }
    }
}

impl MvccConfig {
    /// The shipped servers' history budget (F-075): a delta younger than 75 s is
    /// only evicted past the hard budget (512 MiB / 1 Mi events, metered), so a
    /// watch, historical read or `continue` from a revision committed within the
    /// last 75 s never gets `410` while memory stays bounded; 256 `continue` leases.
    /// F-106: history kept alive past the ring by pinned snapshots and queued
    /// watch events are each bounded at 256 MiB, WatchList initial streams at
    /// 4096 concurrent cursors.
    #[must_use]
    pub const fn production() -> Self {
        MvccConfig {
            ring_max_events: 65_536,
            ring_max_bytes: 64 << 20,
            watch_queue_capacity: 1024,
            pin_capacity: 256,
            pin_ttl_ns: 300 * 1_000_000_000,
            max_watchlist_snapshots: 64,
            max_watchlist_cursors: 4096,
            ring_min_age_ns: 75 * 1_000_000_000,
            ring_hard_max_events: 1 << 20,
            ring_hard_max_bytes: 512 << 20,
            retained_history_max_bytes: 256 << 20,
            watch_buffer_max_bytes: 256 << 20,
        }
    }

    fn ring_limits(&self) -> RingLimits {
        let hard = |h: usize, soft: usize| if h == 0 { soft } else { h };
        RingLimits {
            max_events: self.ring_max_events,
            max_bytes: self.ring_max_bytes,
            hard_max_events: hard(self.ring_hard_max_events, self.ring_max_events),
            hard_max_bytes: hard(self.ring_hard_max_bytes, self.ring_max_bytes),
            min_age_ns: self.ring_min_age_ns,
        }
    }
}

/// A history overflow (F-075), reported to the process-wide hook installed with
/// [`set_overflow_hook`] (cold path; the hook must be cheap and must not call back
/// into the store: it runs under the store's writer / lease locks).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Overflow {
    /// The hard ring budget evicted `revisions` revisions younger than the minimum
    /// age; the compaction floor is now `floor`.
    RingForced {
        /// Revisions evicted early by this commit.
        revisions: u64,
        /// The compaction floor after the eviction.
        floor: Revision,
    },
    /// A `continue` lease on `rev` was evicted because `capacity` leases were active.
    LeaseCapacity {
        /// The evicted lease's revision.
        rev: Revision,
        /// The lease capacity ([`MvccConfig::pin_capacity`]).
        capacity: usize,
    },
    /// The snapshot pinned at `rev` (`continue` leases, WatchList cursors) was
    /// released because history it kept alive past the ring (`retained` bytes)
    /// exceeded `budget` ([`MvccConfig::retained_history_max_bytes`], F-106).
    RetainedHistory {
        /// The released revision.
        rev: Revision,
        /// Retained bytes when it was released.
        retained: usize,
        /// The budget.
        budget: usize,
    },
}

static OVERFLOW_HOOK: std::sync::OnceLock<fn(Overflow)> = std::sync::OnceLock::new();

/// Installs the process-wide [`Overflow`] hook (metrics / warnings). Only the first
/// call wins; returns whether this one did.
pub fn set_overflow_hook(hook: fn(Overflow)) -> bool {
    OVERFLOW_HOOK.set(hook).is_ok()
}

#[cold]
#[inline(never)]
fn report_overflow(o: Overflow) {
    if let Some(hook) = OVERFLOW_HOOK.get() {
        hook(o);
    }
}

/// Immutable point-in-time view of the whole keyspace.
#[derive(Debug)]
pub struct Snapshot {
    rev: u64,
    tree: Tree,
}

impl Snapshot {
    /// Revision of this snapshot.
    pub fn revision(&self) -> Revision {
        Revision(self.rev)
    }

    /// Number of live keys.
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// `true` when the keyspace is empty.
    pub fn is_empty(&self) -> bool {
        self.tree.len() == 0
    }

    /// Point read (zero-copy shared entry).
    pub fn get(&self, key: &[u8]) -> Option<&Arc<KvEntry>> {
        self.tree.get(key)
    }

    /// Number of live keys starting with `prefix` (`O(log N)`).
    pub fn count_prefix(&self, prefix: &[u8]) -> usize {
        self.tree.rank_prefix_end(prefix) - self.tree.rank(prefix, false)
    }

    /// Exact live key count and estimated total stored value bytes under a
    /// prefix. Sample the midpoint of at most 32 equal-width slices in key
    /// order. Small collections are exact, while large collections cost a
    /// bounded number of tree descents without copying values or touching
    /// the write path. Key bytes and MVCC history are excluded.
    #[must_use]
    pub fn prefix_storage_estimate(&self, prefix: &[u8]) -> (usize, u64) {
        const SAMPLES: usize = 32;
        let start = self.tree.rank(prefix, false);
        let count = self.tree.rank_prefix_end(prefix) - start;
        if count == 0 {
            return (0, 0);
        }
        let samples = count.min(SAMPLES);
        let width = count / samples;
        let extra = count % samples;
        let mut first = start;
        let mut bytes = 0u64;
        for i in 0..samples {
            let span = width + usize::from(i < extra);
            let len = self.tree.value_len_at_rank(first + span / 2).unwrap_or(0);
            bytes = bytes.saturating_add((len as u64).saturating_mul(span as u64));
            first += span;
        }
        (count, bytes)
    }

    /// Entries starting with `prefix`, in key order.
    pub fn iter_prefix<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> impl Iterator<Item = &'a Arc<KvEntry>> + 'a {
        self.tree
            .range_from(Bound::Included(prefix))
            .take_while(move |e| e.key.starts_with(prefix))
    }
}

/// A [`ListPage`] plus the exact number of matching keys after it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountedPage {
    /// The page.
    pub page: ListPage,
    /// Keys remaining after `page.continue_after` at `page.rev` (`remainingItemCount`;
    /// `0` when the listing is complete).
    pub remaining_item_count: u64,
}

/// Result of a [`MvccCacher::select`] index query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selected {
    /// Matching entries in key order.
    pub entries: Vec<KvEntry>,
    /// Snapshot revision the selection was evaluated at.
    pub rev: Revision,
}

/// Point-in-time counters.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MvccStats {
    /// Head revision.
    pub rev: Revision,
    /// Compaction floor.
    pub compacted: Revision,
    /// Live keys.
    pub live_keys: usize,
    /// Deltas retained in the ring.
    pub ring_events: usize,
    /// Charged ring bytes.
    pub ring_bytes: usize,
    /// Registered watchers.
    pub watchers: usize,
    /// Watchers terminated because their queue overflowed, or (F-165) because
    /// their catch-up / initial batch did not fit the watch-buffer budget.
    pub watch_overflows: u64,
    /// Active `continue` leases (pinned snapshots or overlay-backed revisions).
    pub pins: usize,
    /// WatchList cursors currently retaining an initial-events snapshot.
    pub watchlist_snapshots: usize,
    /// Distinct snapshot revisions those cursors pin (bounded by
    /// [`MvccConfig::max_watchlist_snapshots`]).
    pub watchlist_snapshot_revisions: usize,
    /// Historical reads served from a pinned snapshot.
    pub pin_hits: u64,
    /// Historical reads served by reverse-delta overlay.
    pub overlay_reads: u64,
    /// Deltas examined by historical point reads (key-indexed: a key untouched
    /// since the read revision examines none).
    pub history_deltas_examined: u64,
    /// Revisions the hard ring budget evicted while younger than the minimum age.
    pub ring_forced_evictions: u64,
    /// `continue` leases evicted at the lease capacity.
    pub lease_capacity_evictions: u64,
    /// History bytes kept alive past the ring by pinned snapshots (bounded by
    /// [`MvccConfig::retained_history_max_bytes`]).
    pub retained_history_bytes: usize,
    /// Pinned revisions released over that budget (cumulative).
    pub retained_history_releases: u64,
    /// Undelivered watch-event bytes: live queues plus cursor-private
    /// catch-up / initial batches (bounded by
    /// [`MvccConfig::watch_buffer_max_bytes`]).
    pub watch_buffer_bytes: usize,
    /// Rows in the secondary index.
    pub index_rows: usize,
    /// Live interned symbols in the secondary index.
    pub index_symbols: usize,
}

/// `std::time::Instant`-backed [`Clock`] (default pin-TTL clock).
#[derive(Debug)]
struct StdClock(Instant);

impl Clock for StdClock {
    fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    fn now_wall_ns(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }
}

/// A `continue` lease on one revision. `snap` is the pinned immutable tree when
/// the leasing page was served from one (head pages); historical pages served by
/// reverse-delta overlay lease the revision without materializing a tree.
#[derive(Debug)]
struct Pin {
    rev: u64,
    /// Unique, monotonic lease identity. A lease that is revoked (`unpin`),
    /// evicted, expired or compacted is gone for good: a later lease on the same
    /// revision gets a new generation, so an in-flight continuation holding the old
    /// one can never renew (resurrect) it.
    generation: u64,
    snap: Option<Arc<Snapshot>>,
    expires_ns: u64,
    /// Reverse-delta overlay of the last historical page served under this lease
    /// (never set alongside `snap`): at most one per lease, dropped with it.
    overlay: Option<Box<CachedOverlay>>,
}

const _: () = assert!(std::mem::size_of::<Pin>() <= 48);

/// An active lease observed by a reader: `(generation, snapshot-if-pinned,
/// cached-overlay-if-taken)`.
#[derive(Debug)]
struct Lease {
    generation: u64,
    snap: Option<Arc<Snapshot>>,
    overlay: Option<Box<CachedOverlay>>,
}

/// A historical `LIST`'s reverse-delta overlay, cached on the lease
/// ([`Pin::overlay`]) that serves its continuations so the next page folds in only
/// the deltas committed since this one instead of rescanning `(rev, head]`.
///
/// Valid only for exactly `rev` and `prefix`, as of `head`: `map` holds, for every
/// key of `prefix` changed in `(rev, head]`, its value as of `rev` (the `prev` of
/// its earliest delta after `rev`). Never served for another revision or prefix.
#[derive(Debug)]
struct CachedOverlay {
    rev: u64,
    head: u64,
    prefix: Box<[u8]>,
    map: Overlay,
}

/// Bounded TTL table of revisions leased by in-flight paginated `LIST`s.
#[derive(Debug, Default)]
struct PinTable {
    pins: VecDeque<Pin>,
    /// Last issued lease generation.
    next_generation: u64,
    /// Lower bound on every lease's `expires_ns` (`0` = unknown, `u64::MAX` = no
    /// lease). Every expiry write lowers it to at most the written value; removals
    /// leave it a (conservative) lower bound; a full [`Self::expire`] scan makes it
    /// exact again.
    min_expires_ns: u64,
    /// Leases evicted at the capacity (cumulative).
    capacity_evictions: u64,
    /// Test-only: leases whose expiry `expire` compared.
    #[cfg(test)]
    expire_examined: usize,
}

impl PinTable {
    /// Drop every lease with `expires_ns <= now`. `O(1)` while `now` is below the
    /// earliest expiry (nothing can be due), otherwise one scan that also
    /// recomputes that bound.
    fn expire(&mut self, now: u64) {
        if now < self.min_expires_ns {
            return;
        }
        #[cfg(test)]
        {
            self.expire_examined += self.pins.len();
        }
        let mut min = u64::MAX;
        self.pins.retain(|p| {
            let live = p.expires_ns > now;
            if live {
                min = min.min(p.expires_ns);
            }
            live
        });
        self.min_expires_ns = min;
    }

    /// Record that some lease now expires at `expires_ns`.
    fn note_expiry(&mut self, expires_ns: u64) {
        self.min_expires_ns = self.min_expires_ns.min(expires_ns);
    }

    /// The active lease for `rev`: `None` when there is none (expired, evicted,
    /// compacted, revoked or never leased). `take_overlay` moves the lease's cached
    /// overlay out to the caller (one reader extends it at a time; a concurrent
    /// reader of the same lease rebuilds its own).
    fn lease(&mut self, rev: u64, now: u64, take_overlay: bool) -> Option<Lease> {
        self.expire(now);
        self.pins.iter_mut().find(|p| p.rev == rev).map(|p| Lease {
            generation: p.generation,
            snap: p.snap.clone(),
            overlay: if take_overlay { p.overlay.take() } else { None },
        })
    }

    /// Lease `rev` for a *fresh* (non-continuation) page: refresh the active lease
    /// on `rev` if there is one, otherwise issue a new generation.
    fn insert(&mut self, rev: u64, snap: Option<Arc<Snapshot>>, now: u64, ttl: u64, cap: usize) {
        self.expire(now);
        let expires_ns = now.saturating_add(ttl);
        self.note_expiry(expires_ns);
        if let Some(p) = self.pins.iter_mut().find(|p| p.rev == rev) {
            p.expires_ns = expires_ns;
            if p.snap.is_none() {
                p.snap = snap;
            }
            return;
        }
        self.next_generation += 1;
        self.pins.push_back(Pin {
            rev,
            generation: self.next_generation,
            snap,
            expires_ns,
            overlay: None,
        });
        let Self {
            pins,
            capacity_evictions,
            ..
        } = self;
        while pins.len() > cap {
            if let Some(evicted) = pins.pop_front() {
                *capacity_evictions = capacity_evictions.saturating_add(1);
                report_overflow(Overflow::LeaseCapacity {
                    rev: Revision(evicted.rev),
                    capacity: cap,
                });
            }
        }
    }

    /// Extend the TTL of the exact lease `(rev, generation)` a continuation was
    /// served under. Never re-inserts: if that lease was revoked, evicted, expired
    /// or compacted while the page was in flight, nothing happens and `false` is
    /// returned (the next continuation fails with `410`).
    fn renew(&mut self, rev: u64, generation: u64, now: u64, ttl: u64) -> bool {
        self.expire(now);
        let expires_ns = now.saturating_add(ttl);
        // A lower bound may be conservative: note it even if nothing is renewed.
        self.note_expiry(expires_ns);
        match self
            .pins
            .iter_mut()
            .find(|p| p.rev == rev && p.generation == generation)
        {
            Some(p) => {
                p.expires_ns = expires_ns;
                true
            }
            None => false,
        }
    }

    /// Cache `ov` on the active lease of `ov.rev` for its next continuation
    /// (replacing any overlay cached there). Skipped when that lease pins a
    /// snapshot (its pages never read an overlay) or when all cached overlays would
    /// together index more than `budget` keys (`ring_max_events`: never more keys
    /// than the ring itself retains). The cache is thus bounded by both the lease
    /// capacity and that key budget, and every overlay is dropped with its lease.
    fn stash_overlay(&mut self, ov: Option<Box<CachedOverlay>>, budget: usize) {
        let Some(ov) = ov else {
            return;
        };
        let others: usize = self
            .pins
            .iter()
            .filter(|p| p.rev != ov.rev)
            .filter_map(|p| p.overlay.as_ref())
            .map(|o| o.map.len())
            .sum();
        if others.saturating_add(ov.map.len()) > budget {
            return;
        }
        if let Some(p) = self
            .pins
            .iter_mut()
            .find(|p| p.rev == ov.rev && p.snap.is_none())
        {
            p.overlay = Some(ov);
        }
    }

    /// Drop every lease below the compaction floor.
    fn prune_below(&mut self, floor: u64) {
        self.pins.retain(|p| p.rev >= floor);
    }

    /// Budget (implicit) compaction (F-075): drop the leases below `floor` that need
    /// the evicted history (overlay-backed); a lease holding its own snapshot keeps
    /// serving its pages until its TTL, the capacity or an explicit compaction.
    fn prune_overlay_below(&mut self, floor: u64) {
        self.pins.retain(|p| p.rev >= floor || p.snap.is_some());
    }

    /// Oldest revision an active lease holds a snapshot of.
    fn oldest_snapshot(&mut self, now: u64) -> Option<u64> {
        self.expire(now);
        self.pins
            .iter()
            .filter(|p| p.snap.is_some())
            .map(|p| p.rev)
            .min()
    }

    /// Revoke every snapshot-holding lease on `rev` (F-106); returned so the
    /// caller drops them (and their trees) after releasing this lock.
    fn revoke_snapshots(&mut self, rev: u64) -> Vec<Pin> {
        let mut gone = Vec::new();
        let mut kept = VecDeque::with_capacity(self.pins.len());
        for p in self.pins.drain(..) {
            if p.rev == rev && p.snap.is_some() {
                gone.push(p);
            } else {
                kept.push_back(p);
            }
        }
        self.pins = kept;
        gone
    }

    /// `true` when an active lease on `rev` holds its own snapshot.
    fn has_snapshot(&mut self, rev: u64, now: u64) -> bool {
        self.expire(now);
        self.pins.iter().any(|p| p.rev == rev && p.snap.is_some())
    }
}

/// History that left the ring while an older snapshot was pinned (F-106).
///
/// One entry per eviction: `(floor, bytes)` = the charged bytes of every delta
/// at or below the new `floor` that left the ring then. A pinned snapshot older
/// than `floor` may still hold their superseded values, so the entry counts
/// until the oldest pinned revision reaches `floor` (conservative: the whole
/// eviction is charged as soon as any older pin exists).
#[derive(Debug, Default)]
struct RetainedLedger {
    entries: VecDeque<(u64, usize)>,
    /// Sum of `entries`' bytes.
    bytes: usize,
    /// The ring's cumulative [`DeltaRing::evicted_bytes`] already accounted.
    seen_evicted: u64,
    /// Pinned revisions released over budget (cumulative).
    releases: u64,
}

impl RetainedLedger {
    /// Drop the entries no pin can hold any more (`oldest`: the oldest pinned
    /// revision, `None` = no pin).
    fn release(&mut self, oldest: Option<u64>) {
        let Self { entries, bytes, .. } = self;
        while let Some(&(floor, b)) = entries.front() {
            if oldest.is_some_and(|o| o < floor) {
                break;
            }
            entries.pop_front();
            *bytes -= b;
        }
        if entries.is_empty() && entries.capacity() > 64 {
            *entries = VecDeque::new();
        }
    }
}

/// Maximum retained capacity of writer-owned label scratch buffers (template 4).
const LABEL_SCRATCH_KEEP: usize = 256;

/// Maximum retained capacity of `WriterState::staged_revs` (`2048 * 32 B = 64 KiB`, template 4).
const STAGED_REVS_KEEP: usize = 2048;

/// Scratch owned by the single writer.
#[derive(Debug, Default)]
struct WriterState {
    wakers: Vec<Waker>,
    /// Reusable per-item extraction scratch (always cleared before passing to `LabelExtractor`).
    label_tmp: Vec<(String, String)>,
    /// Flat label buffer reused across multi-delta commits (`batch_txn_sync`, `apply_committed_batch`).
    label_flat: Vec<(String, String)>,
    /// Per-delta slice ranges into `label_flat` (`None` when unindexed or delete).
    label_ranges: Vec<Option<(usize, usize)>>,
    /// Reusable per-round staged revisions for [`MvccCacher::apply_committed_batch_into`].
    staged_revs: Vec<StagedRev>,
}

impl WriterState {
    fn prepare_batch_delta(&mut self, ix: &SecondaryIndex, key: &[u8], cur: Option<&KvEntry>) {
        if ix.prepare_into(key, cur, &mut self.label_tmp) {
            let lo = self.label_flat.len();
            self.label_flat.append(&mut self.label_tmp);
            let hi = self.label_flat.len();
            self.label_ranges.push(Some((lo, hi)));
        } else {
            self.label_ranges.push(None);
        }
    }

    fn reset_label_scratch(&mut self) {
        self.label_tmp.clear();
        if self.label_tmp.capacity() > LABEL_SCRATCH_KEEP {
            self.label_tmp = Vec::new();
        }
        self.label_flat.clear();
        if self.label_flat.capacity() > LABEL_SCRATCH_KEEP {
            self.label_flat = Vec::new();
        }
        self.label_ranges.clear();
        if self.label_ranges.capacity() > LABEL_SCRATCH_KEEP {
            self.label_ranges = Vec::new();
        }
    }
}

/// Shared store state.
pub(crate) struct Core {
    cfg: MvccConfig,
    /// Serializes commits, compaction and watcher registration.
    writer: Mutex<WriterState>,
    current: ArcSwap<Snapshot>,
    pub(crate) ring: RwLock<DeltaRing>,
    pub(crate) hub: Mutex<watch::Registry>,
    pins: Mutex<PinTable>,
    index: Option<RwLock<SecondaryIndex>>,
    /// WatchList cursors currently holding an initial-events snapshot, by the
    /// revision they pin.
    pub(crate) watchlists: Mutex<watch::WatchlistPins>,
    /// History kept alive past the ring by pinned snapshots (F-106; leaf lock,
    /// taken after `pins` / `watchlists` are released).
    retained: Mutex<RetainedLedger>,
    /// Undelivered watch-event bytes across all watchers: live queues (F-106)
    /// and cursor-private batches (F-165).
    pub(crate) watch_bytes: Arc<AtomicUsize>,
    /// Set once by [`MvccCacher::close_watches`]: new watches are refused.
    watches_closed: AtomicBool,
    /// Head revision whose watch fan-out has completed.
    pub(crate) rev: AtomicU64,
    floor: AtomicU64,
    clock: Arc<dyn Clock>,
    pub(crate) overflows: AtomicU64,
    pin_hits: AtomicU64,
    overlay_reads: AtomicU64,
    history_examined: AtomicU64,
    /// Test-only: ring deltas visited building historical `LIST` overlays.
    #[cfg(test)]
    pub(crate) overlay_deltas_visited: AtomicU64,
    /// Test-only hook run by a continuation `list_page_counted` after the page was
    /// read and *before* its lease is renewed (no locks held).
    #[cfg(test)]
    pub(crate) before_lease_renew: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// Test-only hook run by a commit after its head snapshot is published and
    /// *before* its watch fan-out (writer lock held; must not take `hub`/`writer`).
    #[cfg(test)]
    pub(crate) before_fanout: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Core {
    /// Oldest revision any snapshot is pinned at (`continue` lease or WatchList).
    fn oldest_pin(&self) -> Option<u64> {
        let now = self.clock.now_monotonic_ns();
        let lease = lock(&self.pins).oldest_snapshot(now);
        let wl = lock(&self.watchlists).oldest_held();
        match (lease, wl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// History bytes currently kept alive past the ring by pinned snapshots.
    fn retained_bytes(&self) -> usize {
        let oldest = self.oldest_pin();
        let mut l = lock(&self.retained);
        l.release(oldest);
        l.bytes
    }

    /// Account history that left the ring (cumulative `evicted` bytes; the new
    /// `floor`) and keep pinned snapshots within budget, releasing the oldest
    /// pinned revision until they are (F-106). Writer lock held.
    fn note_history_evicted(&self, floor: u64, evicted: u64) {
        let oldest = self.oldest_pin();
        {
            let mut l = lock(&self.retained);
            let fresh = evicted.saturating_sub(l.seen_evicted);
            l.seen_evicted = evicted;
            if fresh > 0 && oldest.is_some_and(|o| o < floor) {
                let bytes = usize::try_from(fresh).unwrap_or(usize::MAX);
                l.entries.push_back((floor, bytes));
                l.bytes = l.bytes.saturating_add(bytes);
            }
        }
        let budget = self.cfg.retained_history_max_bytes;
        if budget == 0 {
            return;
        }
        loop {
            let oldest = self.oldest_pin();
            let retained = {
                let mut l = lock(&self.retained);
                l.release(oldest);
                l.bytes
            };
            let Some(rev) = oldest.filter(|_| retained > budget) else {
                return;
            };
            let leases = lock(&self.pins).revoke_snapshots(rev);
            let snap = lock(&self.watchlists).revoke(rev);
            lock(&self.retained).releases += 1;
            drop((leases, snap));
            report_overflow(Overflow::RetainedHistory {
                rev: Revision(rev),
                retained,
                budget,
            });
        }
    }
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core")
            .field("rev", &self.rev.load(Ordering::Relaxed))
            .field("floor", &self.floor.load(Ordering::Relaxed))
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Builder for [`MvccCacher`].
#[derive(Default)]
pub struct MvccCacherBuilder {
    cfg: MvccConfig,
    clock: Option<Arc<dyn Clock>>,
    index: Option<(Vec<IndexSpec>, Box<dyn LabelExtractor>)>,
}

impl std::fmt::Debug for MvccCacherBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MvccCacherBuilder")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl MvccCacherBuilder {
    /// Tuning knobs.
    pub fn config(mut self, cfg: MvccConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Monotonic clock for pin TTLs (default: `std::time::Instant`).
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Maintain a label index for `specs`, extracting labels with `extractor`.
    ///
    /// Duplicate prefixes are resolved deterministically: the first spec for a
    /// prefix wins and later duplicates are ignored.
    pub fn index(mut self, specs: Vec<IndexSpec>, extractor: impl LabelExtractor) -> Self {
        self.index = Some((specs, Box::new(extractor)));
        self
    }

    /// Maintain a label index from a shareable [`SecondaryIndexConfig`].
    pub fn index_config(self, cfg: SecondaryIndexConfig) -> Self {
        self.index(cfg.specs, cfg.extractor)
    }

    /// Build an empty store at [`INITIAL_REVISION`].
    pub fn build(self) -> MvccCacher {
        self.build_at(INITIAL_REVISION, Tree::default(), None)
    }

    /// Build a store restored from a durable checkpoint (`rk-raft-store`): the live
    /// keyspace `entries` (any order) at head revision `rev`, with their exact
    /// `create_rev` / `mod_rev` / `version`.
    ///
    /// No history before `rev` exists in memory, so the compaction floor **is** `rev`:
    /// reads and watches at older revisions get `410 Gone` (the caller relists). Fails
    /// with [`StoreError::Transient`] — nothing built — when `rev` is not a fixed-width
    /// revision, a key repeats, or an entry is impossible at `rev`
    /// (`INITIAL_REVISION < create_rev <= mod_rev <= rev`,
    /// `1 <= version <= `[`MAX_KEY_VERSION`] — exactly the versions a write can commit).
    pub fn restore(
        self,
        rev: Revision,
        entries: impl IntoIterator<Item = KvEntry>,
    ) -> Result<MvccCacher, StoreError> {
        self.restore_dyn(rev, &mut entries.into_iter())
    }

    /// Non-generic core of [`Self::restore`] (one monomorphisation).
    fn restore_dyn(
        self,
        rev: Revision,
        entries: &mut dyn Iterator<Item = KvEntry>,
    ) -> Result<MvccCacher, StoreError> {
        if !rev.is_fixed_width() {
            return Err(StoreError::Transient(
                "restore: revision outside fixed width",
            ));
        }
        let mut index = self.index.map(|(specs, ex)| SecondaryIndex::new(specs, ex));
        let mut scratch = Vec::new();
        let mut bulk = Some(btree::BulkBuilder::new());
        let mut fallback_tree: Option<Tree> = None;
        for e in entries {
            let ok = e.create_rev.get() > INITIAL_REVISION
                && e.create_rev <= e.mod_rev
                && e.mod_rev <= rev
                && (1..=MAX_KEY_VERSION).contains(&e.version);
            if !ok {
                return Err(StoreError::Transient(
                    "restore: entry impossible at revision",
                ));
            }
            let arc = Arc::new(e);
            if let Some(ix) = index.as_mut() {
                ix.restore_entry(&arc.key, &arc, &mut scratch);
            }
            if let Some(b) = bulk.as_mut() {
                match b.last_key().map(|prev| arc.key.as_ref().cmp(prev)) {
                    None | Some(std::cmp::Ordering::Greater) => {
                        b.push_sorted(arc);
                    }
                    Some(std::cmp::Ordering::Equal) => {
                        return Err(StoreError::Transient("restore: duplicate key"));
                    }
                    Some(std::cmp::Ordering::Less) => {
                        let mut tree = bulk
                            .take()
                            .map_or_else(Tree::default, btree::BulkBuilder::finish);
                        if tree.upsert(arc).is_some() {
                            return Err(StoreError::Transient("restore: duplicate key"));
                        }
                        fallback_tree = Some(tree);
                    }
                }
            } else if let Some(tree) = fallback_tree.as_mut() {
                if tree.upsert(arc).is_some() {
                    return Err(StoreError::Transient("restore: duplicate key"));
                }
            }
        }
        let tree = match (bulk, fallback_tree) {
            (Some(b), _) => b.finish(),
            (None, Some(t)) => t,
            (None, None) => Tree::default(),
        };
        let builder = MvccCacherBuilder {
            cfg: self.cfg,
            clock: self.clock,
            index: None,
        };
        Ok(builder.build_at(rev.get(), tree, index))
    }

    fn build_at(self, rev: u64, tree: Tree, built_index: Option<SecondaryIndex>) -> MvccCacher {
        let cfg = self.cfg;
        let head = Arc::new(Snapshot { rev, tree });
        let index =
            built_index.or_else(|| self.index.map(|(specs, ex)| SecondaryIndex::new(specs, ex)));
        let watch_bytes = Arc::new(AtomicUsize::new(0));
        MvccCacher {
            core: Arc::new(Core {
                cfg,
                writer: Mutex::new(WriterState::default()),
                current: ArcSwap::new(head),
                ring: RwLock::new(DeltaRing::with_limits(rev, cfg.ring_limits())),
                hub: Mutex::new(watch::Registry::with_budget(
                    cfg.watch_buffer_max_bytes,
                    Arc::clone(&watch_bytes),
                )),
                pins: Mutex::new(PinTable::default()),
                index: index.map(RwLock::new),
                watchlists: Mutex::new(watch::WatchlistPins::default()),
                retained: Mutex::new(RetainedLedger::default()),
                watch_bytes,
                watches_closed: AtomicBool::new(false),
                rev: AtomicU64::new(rev),
                floor: AtomicU64::new(rev),
                clock: self
                    .clock
                    .unwrap_or_else(|| Arc::new(StdClock(Instant::now()))),
                overflows: AtomicU64::new(0),
                pin_hits: AtomicU64::new(0),
                overlay_reads: AtomicU64::new(0),
                history_examined: AtomicU64::new(0),
                #[cfg(test)]
                overlay_deltas_visited: AtomicU64::new(0),
                #[cfg(test)]
                before_lease_renew: Mutex::new(None),
                #[cfg(test)]
                before_fanout: Mutex::new(None),
            }),
        }
    }
}

/// One committed put mutation for [`MvccCacher::apply_committed_batch`].
#[derive(Clone, Debug)]
pub struct CommittedPut {
    /// Storage key.
    pub key: Bytes,
    /// Canonical value bytes (already RV-patched if applicable).
    pub value: Bytes,
    /// Expected `create_rev` of the applied entry.
    pub create_rev: Revision,
    /// Expected `mod_rev` of the applied entry.
    pub mod_rev: Revision,
    /// Expected `version` of the applied entry.
    pub version: u64,
}

/// One mutation inside a [`CommittedEntry::Batch`].
#[derive(Clone, Debug)]
pub enum CommittedBatchOp {
    /// Put mutation with expected metadata.
    Put(CommittedPut),
    /// Delete mutation (no-op if the key is absent, matching `BatchTxnRequest`).
    Delete {
        /// Storage key.
        key: Bytes,
    },
}

/// One durable committed entry to apply in [`MvccCacher::apply_committed_batch`].
#[derive(Clone, Debug)]
pub enum CommittedEntry {
    /// Single-key put at `put.mod_rev`.
    Put {
        /// Put payload and expected metadata.
        put: CommittedPut,
        /// Which values to populate in the returned [`CommittedOutcome::Txn`].
        flags: TxnReturnFlags,
    },
    /// Single-key delete at `mod_rev` (key must exist).
    Delete {
        /// Storage key.
        key: Bytes,
        /// Expected `mod_rev`.
        mod_rev: Revision,
        /// Which values to populate in the returned [`CommittedOutcome::Txn`].
        flags: TxnReturnFlags,
    },
    /// Atomic multi-key batch at `rev`.
    Batch {
        /// Expected commit revision.
        rev: Revision,
        /// Batch mutations.
        ops: Vec<CommittedBatchOp>,
        /// Which values to populate in the returned [`CommittedOutcome::Batch`].
        flags: TxnReturnFlags,
    },
}

/// Per-entry result of [`MvccCacher::apply_committed_batch`].
#[derive(Clone, Debug)]
pub enum CommittedOutcome {
    /// Result of a [`CommittedEntry::Put`] or [`CommittedEntry::Delete`].
    Txn(TxnOutcome),
    /// Result of a [`CommittedEntry::Batch`].
    Batch(BatchTxnResponse),
}

#[derive(Debug)]
enum StagedRev {
    Single(Arc<Delta>),
    Batch(Vec<Arc<Delta>>),
}

/// The unified in-memory MVCC store and watch cache. Clones share state.
#[derive(Clone, Debug)]
pub struct MvccCacher {
    core: Arc<Core>,
}

impl Default for MvccCacher {
    fn default() -> Self {
        Self::new()
    }
}

/// Reverse-delta overlay: `key -> value at the target revision` for keys changed after it.
type Overlay = BTreeMap<Bytes, Option<Arc<KvEntry>>>;

impl MvccCacher {
    /// Empty store with default configuration.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Empty store with `cfg`.
    pub fn with_config(cfg: MvccConfig) -> Self {
        Self::builder().config(cfg).build()
    }

    /// Builder.
    pub fn builder() -> MvccCacherBuilder {
        MvccCacherBuilder::default()
    }

    /// Effective configuration.
    pub fn config(&self) -> MvccConfig {
        self.core.cfg
    }

    /// The latest published snapshot (wait-free load via `ArcSwap`).
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.core.current.load_full()
    }

    /// Reports to the process-wide watch observer (if installed) that this
    /// watch cache initialized or replaced an earlier live instance.
    pub fn record_initialized(&self) {
        watch::observe(&[], WatchActivity::Initialized);
    }

    fn now(&self) -> u64 {
        self.core.clock.now_monotonic_ns()
    }

    /// Appends one revision's history with `push` (writer lock held by the caller),
    /// publishes the resulting floor and handles an implicit (budget) compaction:
    /// dead overlay leases go (they must not displace live ones) and an early
    /// eviction of young history is reported ([`Overflow::RingForced`]).
    fn push_history(&self, push: impl FnOnce(&mut DeltaRing, u64) -> u64) {
        let core = &*self.core;
        let now = self.now();
        let (floor, forced, evicted) = {
            let mut ring = write(&core.ring);
            let before = ring.forced_evictions();
            let floor = push(&mut ring, now);
            (
                floor,
                ring.forced_evictions().saturating_sub(before),
                ring.evicted_bytes(),
            )
        };
        let prev_floor = core.floor.swap(floor, Ordering::AcqRel);
        if floor > prev_floor {
            lock(&core.pins).prune_overlay_below(floor);
            core.note_history_evicted(floor, evicted);
        }
        if forced > 0 {
            report_overflow(Overflow::RingForced {
                revisions: forced,
                floor: Revision(floor),
            });
        }
    }

    /// Counters.
    pub fn stats(&self) -> MvccStats {
        let snap = self.core.current.load();
        let (ring_events, ring_bytes, ring_forced_evictions) = {
            let r = read(&self.core.ring);
            (r.len(), r.charged_bytes(), r.forced_evictions())
        };
        // One guard, released before building the stats (a second `lock` in
        // the same expression would self-deadlock on the live temporary).
        let (watchlist_snapshots, watchlist_snapshot_revisions) = {
            let wl = lock(&self.core.watchlists);
            (wl.cursors(), wl.revisions())
        };
        // Before the literal below: its `lock(&self.core.pins)` temporary lives
        // to the end of the function, and this takes `pins` too.
        let retained_history_bytes = self.core.retained_bytes();
        let retained_history_releases = lock(&self.core.retained).releases;
        MvccStats {
            rev: Revision(snap.rev),
            compacted: Revision(self.core.floor.load(Ordering::Acquire)),
            live_keys: snap.tree.len(),
            ring_events,
            ring_bytes,
            watchers: lock(&self.core.hub).watchers(),
            watch_overflows: self.core.overflows.load(Ordering::Relaxed),
            pins: {
                let now = self.now();
                let mut pins = lock(&self.core.pins);
                pins.expire(now);
                pins.pins.len()
            },
            watchlist_snapshots,
            watchlist_snapshot_revisions,
            pin_hits: self.core.pin_hits.load(Ordering::Relaxed),
            overlay_reads: self.core.overlay_reads.load(Ordering::Relaxed),
            history_deltas_examined: self.core.history_examined.load(Ordering::Relaxed),
            ring_forced_evictions,
            lease_capacity_evictions: lock(&self.core.pins).capacity_evictions,
            retained_history_bytes,
            retained_history_releases,
            watch_buffer_bytes: self.core.watch_bytes.load(Ordering::Relaxed),
            index_rows: self.core.index.as_ref().map_or(0, |ix| read(ix).rows()),
            index_symbols: self.core.index.as_ref().map_or(0, |ix| read(ix).symbols()),
        }
    }

    // ------------------------------------------------------------------ writes

    /// Synchronous single-key conditional transaction.
    pub fn txn_sync(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        if req.op.is_check() {
            return Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN));
        }
        let core = &*self.core;
        let mut w = lock(&core.writer);
        let snap = core.current.load_full();
        let prev = snap.tree.get(&req.key).cloned();
        let ok = match req.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        if !ok {
            return Ok(TxnOutcome::Conflict {
                rev: Revision(snap.rev),
                current: prev.map(|p| KvEntry::clone(&p)),
            });
        }
        if matches!(req.op, WriteOp::Delete) && prev.is_none() {
            return Err(StoreError::NotFound);
        }
        if snap.rev >= MAX_REVISION {
            return Err(StoreError::Transient("revision space exhausted"));
        }
        let rev = Revision(snap.rev + 1);
        let cur = match req.op {
            WriteOp::Put {
                value, rv_offset, ..
            } => {
                let version = next_version(prev.as_deref())?;
                let value = patch_rv(value, rev, rv_offset)?;
                Some(Arc::new(KvEntry {
                    key: req.key.clone(),
                    value,
                    create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
                    mod_rev: rev,
                    version,
                }))
            }
            WriteOp::Delete | WriteOp::Check => None,
        };
        // Run the user label extractor *before* mutating any shared state: a panic
        // here leaves ring, snapshot, index and watchers exactly as they were.
        let has_labels = core
            .index
            .as_ref()
            .is_some_and(|ix| read(ix).prepare_into(&req.key, cur.as_deref(), &mut w.label_tmp));
        let mut tree = snap.tree.clone();
        drop(snap);
        match &cur {
            Some(e) => {
                tree.upsert(e.clone());
            }
            None => {
                tree.remove_present(&req.key);
            }
        }
        let delta = Arc::new(Delta {
            rev: rev.get(),
            prev,
            cur,
        });
        // 1. History first: any reader that sees snapshot `rev` finds its delta.
        self.push_history(|r, now| r.push_at(delta.clone(), now));
        // 2. Publish (atomically with the secondary index when configured).
        let next = Arc::new(Snapshot {
            rev: rev.get(),
            tree,
        });
        match &core.index {
            Some(ix) => {
                let mut ix = write(ix);
                let slice = has_labels.then_some(w.label_tmp.as_slice());
                ix.apply_slice(delta.key(), delta.cur.as_deref(), slice);
                core.current.store(next);
            }
            None => core.current.store(next),
        }
        w.reset_label_scratch();
        #[cfg(test)]
        if let Some(hook) = lock(&core.before_fanout).as_ref() {
            hook();
        }
        // 3. Fan out to scoped watchers (never blocks on consumers).
        let mut wakers = std::mem::take(&mut w.wakers);
        let overflowed = lock(&core.hub).fanout(&delta, &mut wakers);
        if overflowed > 0 {
            core.overflows.fetch_add(overflowed, Ordering::Relaxed);
        }
        core.rev.store(rev.get(), Ordering::Release);
        drop(w);
        self.wake(wakers);
        let flags = req.return_flags;
        Ok(TxnOutcome::Committed {
            rev,
            prev: if flags.return_prev {
                delta.prev.as_deref().cloned()
            } else {
                None
            },
            current: if flags.return_current {
                delta.cur.as_deref().cloned()
            } else {
                None
            },
        })
    }

    /// Synchronous atomic multi-key batch transaction committing all mutations at
    /// ONE single revision (`head + 1`).
    pub fn batch_txn_sync(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        let core = &*self.core;
        let mut w = lock(&core.writer);
        let snap = core.current.load_full();

        // Whole-store head fence first: the caller's reads were taken at exactly
        // `expect_head` (nothing commits in between under the writer lock).
        req.check_head(Revision(snap.rev))?;

        if req.ops.is_empty() {
            return Ok(BatchTxnResponse {
                rev: Revision(snap.rev),
                mutated: false,
                results: Vec::new(),
            });
        }

        // Per-op preconditions against the pre-batch snapshot, before any staging
        // and before the no-op fast path: one failure aborts the whole batch.
        // `Any` is unconditional, so it needs no tree lookup at all.
        for op in &req.ops {
            if let ExpectRev::Any = op.expect {
                continue;
            }
            op.expect.check(snap.tree.get(&op.key).map(|e| e.mod_rev))?;
        }

        // Fast check: if every operation is a delete of an absent key, nothing mutates
        // and the revision does not advance.
        let any_mutates = req.ops.iter().any(|op| match op.op {
            WriteOp::Put { .. } => true,
            WriteOp::Delete => snap.tree.get(&op.key).is_some(),
            WriteOp::Check => false,
        });
        if !any_mutates {
            let results = req
                .ops
                .iter()
                .map(|_| BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                })
                .collect();
            return Ok(BatchTxnResponse {
                rev: Revision(snap.rev),
                mutated: false,
                results,
            });
        }

        if snap.rev >= MAX_REVISION {
            return Err(StoreError::Transient("revision space exhausted"));
        }
        let rev = Revision(snap.rev + 1);
        let StagedBatch {
            tree,
            deltas,
            results,
        } = stage_batch_ops(&snap.tree, req, rev)?;

        // Run label extractors *before* mutating shared state for panic safety.
        w.label_flat.clear();
        w.label_ranges.clear();
        if let Some(ix) = &core.index {
            let ix = read(ix);
            for d in &deltas {
                w.prepare_batch_delta(&ix, d.key(), d.cur.as_deref());
            }
        }

        drop(snap);

        // 1. History first: single revision entry in DeltaRing.
        self.push_history(|r, now| r.push_batch_at(deltas.clone(), now));

        // 2. Publish snapshot atomically with secondary index.
        let next = Arc::new(Snapshot {
            rev: rev.get(),
            tree,
        });
        match &core.index {
            Some(ix) => {
                let mut ix = write(ix);
                for (delta, range) in deltas.iter().zip(w.label_ranges.iter().copied()) {
                    let slice = range.and_then(|(lo, hi)| w.label_flat.get(lo..hi));
                    ix.apply_slice(delta.key(), delta.cur.as_deref(), slice);
                }
                core.current.store(next);
            }
            None => core.current.store(next),
        }
        w.reset_label_scratch();

        #[cfg(test)]
        if let Some(hook) = lock(&core.before_fanout).as_ref() {
            hook();
        }
        // 3. Fan out all deltas of this atomic revision to scoped watchers.
        let mut wakers = std::mem::take(&mut w.wakers);
        let overflowed = lock(&core.hub).fanout_batch(&deltas, &mut wakers);
        if overflowed > 0 {
            core.overflows.fetch_add(overflowed, Ordering::Relaxed);
        }
        core.rev.store(rev.get(), Ordering::Release);
        drop(w);
        self.wake(wakers);

        Ok(BatchTxnResponse {
            rev,
            mutated: true,
            results,
        })
    }

    /// Apply a sequence of already-committed entries in one amortized writer round.
    ///
    /// Acquires `writer`, `ring`, `index`, `current`, and `hub` locks once across the
    /// whole batch, path-copies shared B+tree nodes once, verifies each entry's expected
    /// `(mod_rev, create_rev, version)` without cloning `current` unless requested in
    /// `flags`, and fans out every delta in revision order before waking watchers once.
    ///
    /// All-or-nothing: if any entry diverges from the current tree state (or a
    /// [`LabelExtractor`] panics), no shared store state is modified and an error is
    /// returned.
    pub fn apply_committed_batch(
        &self,
        mut entries: Vec<CommittedEntry>,
    ) -> Result<Vec<CommittedOutcome>, StoreError> {
        let mut outcomes = Vec::with_capacity(entries.len());
        self.apply_committed_batch_into(&mut entries, &mut outcomes)?;
        Ok(outcomes)
    }

    /// Like [`Self::apply_committed_batch`], draining `entries` and appending
    /// outcomes into a caller-reused `outcomes` buffer to avoid per-round `Vec`
    /// allocations.
    #[allow(clippy::too_many_lines)]
    pub fn apply_committed_batch_into(
        &self,
        entries: &mut Vec<CommittedEntry>,
        outcomes: &mut Vec<CommittedOutcome>,
    ) -> Result<(), StoreError> {
        outcomes.clear();
        if entries.is_empty() {
            return Ok(());
        }
        let core = &*self.core;
        let mut w = lock(&core.writer);
        let snap = core.current.load_full();
        let mut rev_u64 = snap.rev;
        let mut tree = snap.tree.clone();
        let mut staged = std::mem::take(&mut w.staged_revs);
        staged.clear();
        staged.reserve(entries.len());
        outcomes.reserve(entries.len());

        for entry in entries.drain(..) {
            if rev_u64 >= MAX_REVISION {
                return Err(StoreError::Transient("revision space exhausted"));
            }
            let next_rev = Revision(rev_u64 + 1);
            match entry {
                CommittedEntry::Put { put, flags } => {
                    if put.mod_rev != next_rev {
                        return Err(StoreError::Transient("committed put revision diverged"));
                    }
                    let prev = tree.get(&put.key).cloned();
                    let version = next_version(prev.as_deref())?;
                    let create_rev = prev.as_ref().map_or(next_rev, |p| p.create_rev);
                    if create_rev != put.create_rev || version != put.version {
                        return Err(StoreError::Transient("committed put metadata diverged"));
                    }
                    let cur = Arc::new(KvEntry {
                        key: put.key,
                        value: put.value,
                        create_rev,
                        mod_rev: next_rev,
                        version,
                    });
                    tree.upsert(cur.clone());
                    let prev_ret = flags
                        .return_prev
                        .then(|| prev.as_deref().cloned())
                        .flatten();
                    let cur_ret = flags.return_current.then(|| KvEntry::clone(&cur));
                    rev_u64 = next_rev.get();
                    staged.push(StagedRev::Single(Arc::new(Delta {
                        rev: rev_u64,
                        prev,
                        cur: Some(cur),
                    })));
                    outcomes.push(CommittedOutcome::Txn(TxnOutcome::Committed {
                        rev: next_rev,
                        prev: prev_ret,
                        current: cur_ret,
                    }));
                }
                CommittedEntry::Delete {
                    key,
                    mod_rev,
                    flags,
                } => {
                    if mod_rev != next_rev {
                        return Err(StoreError::Transient("committed delete revision diverged"));
                    }
                    let Some(prev) = tree.get(&key).cloned() else {
                        return Err(StoreError::Transient("committed delete key absent"));
                    };
                    tree.remove_present(&key);
                    let prev_ret = flags.return_prev.then(|| KvEntry::clone(&prev));
                    rev_u64 = next_rev.get();
                    staged.push(StagedRev::Single(Arc::new(Delta {
                        rev: rev_u64,
                        prev: Some(prev),
                        cur: None,
                    })));
                    outcomes.push(CommittedOutcome::Txn(TxnOutcome::Committed {
                        rev: next_rev,
                        prev: prev_ret,
                        current: None,
                    }));
                }
                CommittedEntry::Batch { rev, ops, flags } => {
                    if rev != next_rev || ops.is_empty() {
                        return Err(StoreError::Transient("committed batch revision diverged"));
                    }
                    // PERF-ALLOW(hot-loop-alloc): per-batch committed event deltas/results transferred to caller outcomes
                    let mut deltas = Vec::with_capacity(ops.len());
                    // PERF-ALLOW(hot-loop-alloc): per-batch committed results transferred to caller outcomes
                    let mut results = Vec::with_capacity(ops.len());
                    for op in ops {
                        match op {
                            CommittedBatchOp::Put(put) => {
                                if put.mod_rev != next_rev {
                                    return Err(StoreError::Transient(
                                        "committed batch put revision diverged",
                                    ));
                                }
                                let prev = tree.get(&put.key).cloned();
                                let version = next_version(prev.as_deref())?;
                                let create_rev = prev.as_ref().map_or(next_rev, |p| p.create_rev);
                                if create_rev != put.create_rev || version != put.version {
                                    return Err(StoreError::Transient(
                                        "committed batch put metadata diverged",
                                    ));
                                }
                                let cur = Arc::new(KvEntry {
                                    key: put.key,
                                    value: put.value,
                                    create_rev,
                                    mod_rev: next_rev,
                                    version,
                                });
                                tree.upsert(cur.clone());
                                let prev_ret = flags.return_prev.then(|| prev.clone()).flatten();
                                let cur_ret = flags.return_current.then(|| KvEntry::clone(&cur));
                                deltas.push(Arc::new(Delta {
                                    rev: next_rev.get(),
                                    prev,
                                    cur: Some(cur),
                                }));
                                results.push(BatchOpResult {
                                    mutated: true,
                                    prev: prev_ret,
                                    current: cur_ret,
                                });
                            }
                            CommittedBatchOp::Delete { key } => {
                                let prev = tree.get(&key).cloned();
                                if prev.is_some() {
                                    tree.remove_present(&key);
                                    let prev_ret =
                                        flags.return_prev.then(|| prev.clone()).flatten();
                                    deltas.push(Arc::new(Delta {
                                        rev: next_rev.get(),
                                        prev,
                                        cur: None,
                                    }));
                                    results.push(BatchOpResult {
                                        mutated: true,
                                        prev: prev_ret,
                                        current: None,
                                    });
                                } else {
                                    results.push(BatchOpResult {
                                        mutated: false,
                                        prev: None,
                                        current: None,
                                    });
                                }
                            }
                        }
                    }
                    if deltas.is_empty() {
                        return Err(StoreError::Transient("committed batch did not mutate"));
                    }
                    rev_u64 = next_rev.get();
                    staged.push(StagedRev::Batch(deltas));
                    outcomes.push(CommittedOutcome::Batch(BatchTxnResponse {
                        rev: next_rev,
                        mutated: true,
                        results,
                    }));
                }
            }
        }

        // Extract all secondary-index labels before mutating any shared state (panic safety).
        w.label_flat.clear();
        w.label_ranges.clear();
        if let Some(ix) = &core.index {
            let ix = read(ix);
            for rev_stage in &staged {
                match rev_stage {
                    StagedRev::Single(d) => {
                        w.prepare_batch_delta(&ix, d.key(), d.cur.as_deref());
                    }
                    StagedRev::Batch(ds) => {
                        for d in ds {
                            w.prepare_batch_delta(&ix, d.key(), d.cur.as_deref());
                        }
                    }
                }
            }
        }

        drop(snap);

        // 1. History + Snapshot + Floor publication: keep `core.ring` write-locked
        //    until `core.current` and `core.floor` are both published so no
        //    concurrent historical reader can observe a ring floor beyond the
        //    currently visible head snapshot.
        let now = self.now();
        let next = Arc::new(Snapshot { rev: rev_u64, tree });
        let (floor, prev_floor, forced, evicted) = {
            let mut ring = write(&core.ring);
            let before = ring.forced_evictions();
            let mut floor = 0u64;
            for rev_stage in &staged {
                floor = match rev_stage {
                    StagedRev::Single(d) => ring.push_at(d.clone(), now),
                    StagedRev::Batch(ds) => ring.push_batch_at(ds.clone(), now),
                };
            }
            let forced = ring.forced_evictions().saturating_sub(before);
            let evicted = ring.evicted_bytes();

            // 2. Publish final snapshot atomically with secondary index while
            //    `ring` stays write-locked (lock order: ring -> index -> current).
            match &core.index {
                Some(ix) => {
                    let mut ix = write(ix);
                    let mut range_idx = 0usize;
                    for rev_stage in &staged {
                        match rev_stage {
                            StagedRev::Single(d) => {
                                let slice = w
                                    .label_ranges
                                    .get(range_idx)
                                    .copied()
                                    .flatten()
                                    .and_then(|(lo, hi)| w.label_flat.get(lo..hi));
                                range_idx += 1;
                                ix.apply_slice(d.key(), d.cur.as_deref(), slice);
                            }
                            StagedRev::Batch(ds) => {
                                for d in ds {
                                    let slice = w
                                        .label_ranges
                                        .get(range_idx)
                                        .copied()
                                        .flatten()
                                        .and_then(|(lo, hi)| w.label_flat.get(lo..hi));
                                    range_idx += 1;
                                    ix.apply_slice(d.key(), d.cur.as_deref(), slice);
                                }
                            }
                        }
                    }
                    core.current.store(next);
                }
                None => core.current.store(next),
            }
            let prev_floor = core.floor.swap(floor, Ordering::AcqRel);
            (floor, prev_floor, forced, evicted)
        };
        w.reset_label_scratch();

        if floor > prev_floor {
            lock(&core.pins).prune_overlay_below(floor);
            core.note_history_evicted(floor, evicted);
        }
        if forced > 0 {
            report_overflow(Overflow::RingForced {
                revisions: forced,
                floor: Revision(floor),
            });
        }

        #[cfg(test)]
        if let Some(hook) = lock(&core.before_fanout).as_ref() {
            hook();
        }

        // 3. Fan out all revisions under a single hub lock, then wake once.
        let mut wakers = std::mem::take(&mut w.wakers);
        let overflowed = {
            let mut hub = lock(&core.hub);
            let mut ov = 0u64;
            for rev_stage in &staged {
                ov += match rev_stage {
                    StagedRev::Single(d) => hub.fanout(d, &mut wakers),
                    StagedRev::Batch(ds) => hub.fanout_batch(ds, &mut wakers),
                };
            }
            ov
        };
        if overflowed > 0 {
            core.overflows.fetch_add(overflowed, Ordering::Relaxed);
        }
        core.rev.store(rev_u64, Ordering::Release);
        staged.clear();
        if staged.capacity() <= STAGED_REVS_KEEP {
            w.staged_revs = staged;
        }
        drop(w);
        self.wake(wakers);
        Ok(())
    }

    /// Wake outside the writer lock; recycle the buffer if the lock is free.
    fn wake(&self, mut wakers: Vec<Waker>) {
        if wakers.is_empty() && wakers.capacity() == 0 {
            return;
        }
        for w in wakers.drain(..) {
            w.wake();
        }
        if let Ok(mut st) = self.core.writer.try_lock() {
            if st.wakers.capacity() < wakers.capacity() {
                st.wakers = wakers;
            }
        }
    }

    /// Advance the compaction floor to `min(rev, head)`. Returns the new floor.
    pub fn compact_sync(&self, rev: Revision) -> Revision {
        let core = &*self.core;
        let _w = lock(&core.writer);
        let (floor, evicted) = {
            let mut ring = write(&core.ring);
            let floor = ring.compact(rev.get());
            (floor, ring.evicted_bytes())
        };
        core.floor.store(floor, Ordering::Release);
        lock(&core.pins).prune_below(floor);
        core.note_history_evicted(floor, evicted);
        Revision(floor)
    }

    /// Fails every active watch cursor with a retryable [`StoreError::Transient`]
    /// (`503`, waking any task parked on it) and refuses new `subscribe` / `watch_list`
    /// calls from now on. Used by a durable front-end (`rk-raft-store`) whose writer
    /// shut down or was poisoned, so no watcher hangs forever on a store that will
    /// never publish again. Reads and snapshots are unaffected. Idempotent; returns how
    /// many cursors this call closed.
    pub fn close_watches(&self) -> usize {
        let mut wakers = Vec::new();
        let closed = {
            let _w = lock(&self.core.writer);
            self.core.watches_closed.store(true, Ordering::Release);
            lock(&self.core.hub).close_all(&mut wakers)
        };
        // Wake outside every lock: a waker may run arbitrary code.
        for w in wakers {
            w.wake();
        }
        closed
    }

    /// `true` once [`Self::close_watches`] ran.
    pub fn watches_closed(&self) -> bool {
        self.core.watches_closed.load(Ordering::Acquire)
    }

    /// Highest revision whose events every registered watch cursor already holds
    /// (`core.rev`, published with `Release` strictly after `hub.fanout` /
    /// `hub.fanout_batch`). It trails the published head snapshot
    /// ([`KvStore::current_revision`]) for the instant between a commit's publish and
    /// its fan-out, so progress notifications built on it never advertise a revision
    /// whose events a watcher could still miss (etcd `Bookmarkable`), while
    /// `current_revision()` stays coherent with latest reads.
    #[must_use]
    pub fn watch_notified_revision(&self) -> Revision {
        Revision(self.core.rev.load(Ordering::Acquire))
    }

    /// Queue a progress `BOOKMARK` at the head revision for every watcher that
    /// opted in ([`WatchOptions::bookmarks`]). Returns how many were queued.
    pub fn broadcast_bookmark(&self) -> usize {
        let _w = lock(&self.core.writer);
        let rev = self.core.rev.load(Ordering::Acquire);
        let mut wakers = Vec::new();
        let n = lock(&self.core.hub).bookmark(rev, &mut wakers);
        drop(_w);
        wakers.into_iter().for_each(Waker::wake);
        n
    }

    // ------------------------------------------------------------------- reads

    /// Validate `at` against the head/floor.
    ///
    /// `None` (a latest read) resolves to the already-captured immutable head
    /// snapshot and is **never** rejected with `410`, even if compaction advanced
    /// the floor past it after capture.
    fn resolve_at(&self, snap: &Snapshot, at: Option<Revision>) -> Result<u64, StoreError> {
        let Some(at) = at.map(Revision::get) else {
            return Ok(snap.rev);
        };
        let floor = self.core.floor.load(Ordering::Acquire);
        if at < floor {
            return Err(err_compacted(at, floor));
        }
        if at > snap.rev {
            return Err(StoreError::Transient("requested revision is in the future"));
        }
        Ok(at)
    }

    /// Pinned snapshot for `rev`, if an active lease holds one.
    fn pinned(&self, rev: u64) -> Option<Arc<Snapshot>> {
        let now = self.now();
        let hit = lock(&self.core.pins)
            .lease(rev, now, false)
            .and_then(|l| l.snap);
        if hit.is_some() {
            self.core.pin_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Reverse-delta overlay of `prefix` at `rev` as of the snapshot `head`: for every
    /// key of `prefix` changed in `(rev, head]`, its value as of `rev` (the `prev` of
    /// its earliest delta after `rev`).
    ///
    /// `cached` (taken from the lease serving this page) is extended by only the
    /// deltas in `(cached.head, head]` when it was built for exactly this `rev` and
    /// `prefix` at or below `head`; anything else is discarded and `(rev, head]`
    /// scanned afresh. Either way the result equals a fresh scan: deltas are
    /// immutable once committed, and folding newer ones in insert-if-absent keeps
    /// each key's earliest `prev`. Fails exactly like a fresh scan (`ring.check`).
    fn historical_overlay(
        &self,
        prefix: &[u8],
        rev: u64,
        head: u64,
        cached: Option<Box<CachedOverlay>>,
    ) -> Result<Box<CachedOverlay>, StoreError> {
        let ring = read(&self.core.ring);
        ring.check(rev)?;
        let mut ov = match cached {
            Some(c) if c.rev == rev && c.head <= head && c.prefix.as_ref() == prefix => c,
            _ => Box::new(CachedOverlay {
                rev,
                head: rev,
                prefix: prefix.into(),
                map: Overlay::new(),
            }),
        };
        #[cfg(test)]
        let mut visited = 0u64;
        for d in ring.range(ov.head, head) {
            #[cfg(test)]
            {
                visited += 1;
            }
            if d.key().starts_with(prefix) {
                ov.map
                    .entry(d.key().clone())
                    .or_insert_with(|| d.prev.clone());
            }
        }
        #[cfg(test)]
        self.core
            .overlay_deltas_visited
            .fetch_add(visited, Ordering::Relaxed);
        ov.head = head;
        Ok(ov)
    }

    /// Synchronous point read at `at` (or the head).
    pub fn get_sync(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        let snap = self.core.current.load();
        let at = self.resolve_at(&snap, at)?;
        let cur = snap.tree.get(key);
        // Fast paths: the head itself, or a key untouched since `at`.
        if at == snap.rev || cur.is_some_and(|e| e.mod_rev.get() <= at) {
            return Ok((cur.map(|e| KvEntry::clone(e)), Revision(at)));
        }
        if let Some(p) = self.pinned(at) {
            return Ok((p.tree.get(key).map(|e| KvEntry::clone(e)), Revision(at)));
        }
        self.core.overlay_reads.fetch_add(1, Ordering::Relaxed);
        let ring = read(&self.core.ring);
        ring.check(at)?;
        // The earliest change after `at` carries the value as of `at` in `prev`.
        // Key-indexed: an untouched key (e.g. an absent Event companion) costs one
        // hash miss, never a scan of `(at, head]`.
        let (change, examined) = ring.first_change_after(key, at);
        if examined > 0 {
            self.core
                .history_examined
                .fetch_add(examined, Ordering::Relaxed);
        }
        let value = match change {
            Some(d) => d.prev.as_deref().cloned(),
            None => cur.map(|e| KvEntry::clone(e)),
        };
        Ok((value, Revision(at)))
    }

    /// Atomic, revision-pinned page of `prefix` plus exact `remainingItemCount`.
    ///
    /// Pages that leave more items lease their revision (pinning the immutable head
    /// tree when served from it) so continuations (`start_after = continue_after`,
    /// `at = Some(page.rev)`) are served in `O(log N + limit)` from the same
    /// snapshot, independent of concurrent writes.
    ///
    /// A **continuation** — `start_after` together with `at` — requires that lease
    /// to still be active: once it expired (TTL), was evicted (pin capacity), was
    /// released ([`Self::unpin`]) or was compacted away, the call fails
    /// deterministically with [`StoreError::Compacted`] (`410 Gone`), even if `at`
    /// is still the head or still inside the delta ring. `compacted` then names a
    /// revision a fresh `LIST` is guaranteed to be served at — never past the head
    /// (`max(compaction floor, head)`). A continuation renews only the exact lease
    /// it was served under: one revoked while the page was in flight stays revoked.
    /// `start_after` with `at = None` is a fresh listing that starts after the
    /// given key and needs no lease.
    ///
    /// Fresh head reads (`at = None`) are served from the captured head snapshot
    /// and touch the pin table only when they issue a `continue` lease (the page
    /// leaves more items); unpaginated head reads never take the pin-table lock.
    pub fn list_page_counted(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<CountedPage, StoreError> {
        self.list_page_counted_opts(
            prefix,
            ListPageOpts {
                bound: start_after.map_or(ListBound::Prefix, ListBound::After),
                limit,
                at,
                require_lease: start_after.is_some() && at.is_some(),
            },
        )
    }

    /// Atomic, revision-pinned page of `prefix` plus exact `remainingItemCount`
    /// with explicit cursor bound ([`ListBound::From`] inclusive vs
    /// [`ListBound::After`] exclusive) and lease enforcement (`require_lease`).
    ///
    /// Upstream serves negative-RV continuations from a consistent latest snapshot
    /// without requiring a lease (`staging/src/k8s.io/apiserver/pkg/storage/cacher/watch_cache.go:428`)
    /// and seeks inclusively (`key >= continueKey`, `cacher/store/store_btree.go:264`).
    pub fn list_page_counted_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> Result<CountedPage, StoreError> {
        let head = self.core.current.load();
        let fresh_head = opts.at.is_none();
        let continuation = opts.require_lease && opts.at.is_some();
        let at = match (self.resolve_at(&head, opts.at), opts.at) {
            // F-075: budget eviction passed a lease that holds its own snapshot; its
            // pages are served from that snapshot, never from the evicted history.
            (Err(StoreError::Compacted { .. }), Some(at))
                if continuation && lock(&self.core.pins).has_snapshot(at.get(), self.now()) =>
            {
                at.get()
            }
            (res, _) => res?,
        };
        let lo = match opts.bound {
            ListBound::From(s) if s >= prefix => Bound::Included(s),
            ListBound::After(s) if s >= prefix => Bound::Excluded(s),
            ListBound::Prefix | ListBound::From(_) | ListBound::After(_) => Bound::Included(prefix),
        };
        let limit = if opts.limit == 0 {
            usize::MAX
        } else {
            opts.limit
        };
        // Fresh head reads use the captured head directly: no pin-table lock.
        // Historical (overlay) pages take the lease's cached overlay to extend.
        let leased = if fresh_head {
            None
        } else {
            let now = self.now();
            lock(&self.core.pins).lease(at, now, at != head.rev)
        };
        if continuation && leased.is_none() {
            // `max(floor, head)` is always servable by a fresh read: it is at or
            // above the floor and never past the current head (the floor never
            // exceeds the head), unlike `at + 1` which is `head + 1` (a `503`) for
            // a lease on the head revision.
            let floor = self.core.floor.load(Ordering::Acquire);
            return Err(err_compacted(at, floor.max(head.rev)));
        }
        let (generation, pinned, cached) = match leased {
            Some(l) => (Some(l.generation), l.snap, l.overlay),
            None => (None, None, None),
        };
        let (entries, more, remaining, overlay) = if let Some(ref snap) = pinned {
            self.core.pin_hits.fetch_add(1, Ordering::Relaxed);
            let (entries, more, remaining) = counted_page(&snap.tree, None, prefix, lo, limit);
            (entries, more, remaining, None)
        } else if at == head.rev {
            let (entries, more, remaining) = counted_page(&head.tree, None, prefix, lo, limit);
            (entries, more, remaining, None)
        } else {
            self.core.overlay_reads.fetch_add(1, Ordering::Relaxed);
            let ov = self.historical_overlay(prefix, at, head.rev, cached)?;
            let (entries, more, remaining) =
                counted_page(&head.tree, Some(&ov.map), prefix, lo, limit);
            (entries, more, remaining, Some(ov))
        };
        // The overlay is cached only on a lease that serves a further page; the
        // last page drops it.
        if more {
            let cfg = self.core.cfg;
            match (continuation, generation) {
                // Continuation: renew only the exact lease it was served under.
                (true, Some(generation)) => {
                    #[cfg(test)]
                    if let Some(hook) = lock(&self.core.before_lease_renew).as_ref() {
                        hook();
                    }
                    let now = self.now();
                    let mut pins = lock(&self.core.pins);
                    if pins.renew(at, generation, now, cfg.pin_ttl_ns) {
                        pins.stash_overlay(overlay, cfg.ring_max_events);
                    }
                }
                // Fresh page (or rv<0 inconsistent continuation): issue (or refresh) a lease.
                _ => {
                    let now = self.now();
                    let mut pins = lock(&self.core.pins);
                    // A concurrent compaction may have raced this read: never
                    // lease below it.
                    if at >= self.core.floor.load(Ordering::Acquire) {
                        let base = pinned.or_else(|| (at == head.rev).then(|| Arc::clone(&head)));
                        pins.insert(at, base, now, cfg.pin_ttl_ns, cfg.pin_capacity);
                        pins.stash_overlay(overlay, cfg.ring_max_events);
                    }
                }
            }
        }
        let continue_after = if more {
            entries.last().map(|e| e.key.clone())
        } else {
            None
        };
        let remaining = remaining as u64;
        Ok(CountedPage {
            page: ListPage {
                entries,
                rev: Revision(at),
                continue_after,
                remaining_item_count: Some(remaining),
            },
            remaining_item_count: remaining,
        })
    }

    /// Release the lease (and any snapshot pinned or overlay cached) for `rev` (a
    /// client finished or abandoned paging). Later continuations at `rev` fail with
    /// `410`.
    pub fn unpin(&self, rev: Revision) {
        lock(&self.core.pins).pins.retain(|p| p.rev != rev.get());
    }

    /// Evaluate a label selector over the secondary index for `resource_prefix`
    /// (one of the configured [`IndexSpec`] prefixes), optionally restricted to one
    /// namespace. `None` when no index covers `resource_prefix`.
    pub fn select(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> Option<Selected> {
        let ix = read(self.core.index.as_ref()?);
        // Publication happens under the index write lock: this pair is consistent.
        let snap = self.core.current.load();
        let entries = ix.select(&snap.tree, resource_prefix, namespace, sel)?;
        Some(Selected {
            entries,
            rev: Revision(snap.rev),
        })
    }

    // ----------------------------------------------------------------- watches

    /// Watch `prefix` for events `> from_rev` with explicit [`WatchOptions`].
    ///
    /// `from_rev` follows the [`KvStore::subscribe`] contract literally:
    /// * `from_rev < compacted_revision()` — including `Revision(0)` — fails with
    ///   `410 Gone` ([`StoreError::Compacted`]), exactly like the reference
    ///   `rk-dst` `SimKvStore`. Kubernetes' "`resourceVersion=0` = any/most recent"
    ///   is an API-server translation (use the head or `watch_list`), not a store
    ///   revision.
    /// * `from_rev > current_revision()` fails with the retryable
    ///   [`StoreError::Transient`] (`503`, "requested revision is in the future")
    ///   instead of registering a watcher that may never deliver anything while
    ///   retaining a registry slot forever. Callers wanting "too large RV" waits
    ///   should retry after `read_index`.
    pub fn subscribe_with(
        &self,
        prefix: &[u8],
        from_rev: Revision,
        opts: WatchOptions,
    ) -> Result<MvccWatch, StoreError> {
        self.subscribe_prefixes_with(&[prefix], from_rev, opts)
    }

    /// [`Self::subscribe_with`] over the union of `prefixes`, registered exactly:
    /// keys under none of them are never queued (nor charged against
    /// [`WatchOptions::queue_capacity`]). Prefixes are normalized (sorted,
    /// deduplicated, and a prefix covered by a shorter one dropped). An empty set
    /// fails with [`StoreError::Transient`].
    pub fn subscribe_prefixes_with(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
        opts: WatchOptions,
    ) -> Result<MvccWatch, StoreError> {
        if prefixes.is_empty() {
            return Err(StoreError::Transient("watch needs at least one prefix"));
        }
        let _w = lock(&self.core.writer);
        if self.core.watches_closed.load(Ordering::Acquire) {
            return Err(StoreError::Transient("watch closed: store shut down"));
        }
        let head = self.core.current.load().rev;
        if from_rev.get() > head {
            return Err(StoreError::Transient("requested revision is in the future"));
        }
        MvccWatch::subscribe_locked(&self.core, head, prefixes, from_rev.get(), opts)
    }

    /// Like [`Self::subscribe_prefixes_with`], except a future `from_rev > head`
    /// registers at the current head with `skip_through = from_rev` so live
    /// writes `<= from_rev` are skipped before queue accounting and never
    /// overflow the bounded watch queue.
    pub fn subscribe_prefixes_from_or_future_with(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
        opts: WatchOptions,
    ) -> Result<MvccWatch, StoreError> {
        if prefixes.is_empty() {
            return Err(StoreError::Transient("watch needs at least one prefix"));
        }
        let _w = lock(&self.core.writer);
        if self.core.watches_closed.load(Ordering::Acquire) {
            return Err(StoreError::Transient("watch closed: store shut down"));
        }
        let head = self.core.current.load().rev;
        MvccWatch::subscribe_locked(&self.core, head, prefixes, from_rev.get(), opts)
    }

    /// `sendInitialEvents=true` WatchList with explicit [`WatchOptions`].
    ///
    /// Fails with the retryable [`StoreError::Transient`] when this would pin a
    /// new snapshot revision while [`MvccConfig::max_watchlist_snapshots`]
    /// distinct revisions are already pinned by streaming cursors (bounding
    /// retained historical trees). Joining an already-pinned revision is free.
    pub fn watch_list_with(
        &self,
        prefix: &[u8],
        opts: WatchOptions,
    ) -> Result<MvccWatch, StoreError> {
        self.watch_list_prefixes_with(&[prefix], opts)
    }

    /// [`Self::watch_list_with`] over the union of `prefixes` (normalized as in
    /// [`Self::subscribe_prefixes_with`]): one snapshot slot, the initial snapshot
    /// of every prefix in ascending key order, then exactly-filtered live events.
    pub fn watch_list_prefixes_with(
        &self,
        prefixes: &[&[u8]],
        opts: WatchOptions,
    ) -> Result<MvccWatch, StoreError> {
        if prefixes.is_empty() {
            return Err(StoreError::Transient("watch needs at least one prefix"));
        }
        let _w = lock(&self.core.writer);
        if self.core.watches_closed.load(Ordering::Acquire) {
            return Err(StoreError::Transient("watch closed: store shut down"));
        }
        let snap = self.core.current.load_full();
        MvccWatch::watch_list_locked(&self.core, &snap, prefixes, opts)
    }

    fn default_watch_options(&self) -> WatchOptions {
        WatchOptions {
            queue_capacity: self.core.cfg.watch_queue_capacity,
            bookmarks: false,
        }
    }
}

/// `version` of the next put over `prev`: `1` for a create, `prev.version + 1` otherwise.
/// A key whose `version` would exceed [`MAX_KEY_VERSION`] fails cleanly with
/// [`StoreError::Transient`] (nothing staged) instead of committing a version that
/// restore / checkpoint recovery would refuse, panicking or wrapping.
fn next_version(prev: Option<&KvEntry>) -> Result<u64, StoreError> {
    match prev {
        None => Ok(1),
        Some(p) => p
            .version
            .checked_add(1)
            .filter(|&v| v <= MAX_KEY_VERSION)
            .ok_or(StoreError::Transient("key version space exhausted")),
    }
}

/// Patch a fixed-width ASCII resourceVersion into `value` at `rv_offset`,
/// reusing the buffer in place when uniquely owned.
fn patch_rv(value: Bytes, rev: Revision, rv_offset: Option<u32>) -> Result<Bytes, StoreError> {
    let Some(off) = rv_offset else {
        return Ok(value);
    };
    let mut buf = match value.try_into_mut() {
        Ok(m) => m,
        Err(shared) => bytes::BytesMut::from(shared.as_ref()),
    };
    if rev.patch_fixed_ascii(&mut buf, off as usize).is_err() {
        return Err(StoreError::Transient("invalid rv_offset"));
    }
    Ok(buf.freeze())
}

struct StagedBatch {
    tree: Tree,
    deltas: Vec<Arc<Delta>>,
    results: Vec<BatchOpResult>,
}

/// Stage all operations of a [`BatchTxnRequest`] onto a CoW copy of `base`,
/// returning the mutated tree, revision deltas, and per-op results.
fn stage_batch_ops(
    base: &Tree,
    req: BatchTxnRequest,
    rev: Revision,
) -> Result<StagedBatch, StoreError> {
    let flags = req.return_flags;
    let mut tree = base.clone();
    let mut deltas = Vec::with_capacity(req.ops.len());
    let mut results = Vec::with_capacity(req.ops.len());

    for op in req.ops {
        let prev = tree.get(&op.key).cloned();
        match op.op {
            WriteOp::Put {
                value, rv_offset, ..
            } => {
                let version = next_version(prev.as_deref())?;
                let value = patch_rv(value, rev, rv_offset)?;
                let cur = Arc::new(KvEntry {
                    key: op.key,
                    value,
                    create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
                    mod_rev: rev,
                    version,
                });
                tree.upsert(cur.clone());
                let prev_ret = flags.return_prev.then(|| prev.clone()).flatten();
                let cur_ret = flags.return_current.then(|| KvEntry::clone(&cur));
                deltas.push(Arc::new(Delta {
                    rev: rev.get(),
                    prev,
                    cur: Some(cur),
                }));
                results.push(BatchOpResult {
                    mutated: true,
                    prev: prev_ret,
                    current: cur_ret,
                });
            }
            WriteOp::Delete => {
                if prev.is_some() {
                    tree.remove_present(&op.key);
                    let prev_ret = flags.return_prev.then(|| prev.clone()).flatten();
                    deltas.push(Arc::new(Delta {
                        rev: rev.get(),
                        prev,
                        cur: None,
                    }));
                    results.push(BatchOpResult {
                        mutated: true,
                        prev: prev_ret,
                        current: None,
                    });
                } else {
                    results.push(BatchOpResult {
                        mutated: false,
                        prev: None,
                        current: None,
                    });
                }
            }
            // Compare-only: evaluated with the preconditions, never written.
            WriteOp::Check => results.push(BatchOpResult {
                mutated: false,
                prev: None,
                current: None,
            }),
        }
    }
    Ok(StagedBatch {
        tree,
        deltas,
        results,
    })
}

/// Collect up to `limit` live entries of `prefix` from `lo`, merging the reverse
/// overlay when reading a historical revision. Returns `(entries, more, tree_matching)`
/// where `tree_matching` is the exact count of matching keys in `tree` from `lo`.
fn scan_page(
    tree: &Tree,
    overlay: Option<&Overlay>,
    prefix: &[u8],
    lo: Bound<&[u8]>,
    limit: usize,
) -> (Vec<KvEntry>, bool, usize) {
    let hi = tree.rank_prefix_end(prefix);
    let lo_rank = match lo {
        Bound::Included(k) => tree.rank(k.max(prefix), false),
        Bound::Excluded(k) => {
            if k < prefix {
                tree.rank(prefix, false)
            } else {
                tree.rank(k, true)
            }
        }
        Bound::Unbounded => tree.rank(prefix, false),
    };
    let tree_matching = hi.saturating_sub(lo_rank);
    let est = tree_matching.saturating_add(overlay.map_or(0, Overlay::len));
    if est == 0 {
        return (Vec::new(), false, 0);
    }
    let mut out = Vec::with_capacity(limit.min(est));
    let mut t = tree
        .range_from(lo)
        .take_while(|e| e.key.starts_with(prefix))
        .peekable();
    let empty = Overlay::new();
    let mut o = overlay
        .unwrap_or(&empty)
        .range::<[u8], _>((lo, Bound::Unbounded))
        .peekable();
    loop {
        let take_tree = match (t.peek(), o.peek()) {
            (None, None) => return (out, false, tree_matching),
            (Some(_), None) => Some(true),
            (None, Some(_)) => Some(false),
            (Some(a), Some((b, _))) => match a.key.as_ref().cmp(b.as_ref()) {
                std::cmp::Ordering::Less => Some(true),
                std::cmp::Ordering::Greater => Some(false),
                std::cmp::Ordering::Equal => None,
            },
        };
        let next: Option<&Arc<KvEntry>> = match take_tree {
            Some(true) => t.next(),
            Some(false) => o.next().and_then(|(_, v)| v.as_ref()),
            None => {
                t.next();
                o.next().and_then(|(_, v)| v.as_ref())
            }
        };
        if let Some(e) = next {
            if out.len() == limit {
                return (out, true, tree_matching);
            }
            out.push(KvEntry::clone(e));
        }
    }
}

/// [`scan_page`] plus the exact number of live keys of `prefix` after the page
/// (`0` when it is the last). Returns `(entries, more, remaining)`.
fn counted_page(
    tree: &Tree,
    overlay: Option<&Overlay>,
    prefix: &[u8],
    lo: Bound<&[u8]>,
    limit: usize,
) -> (Vec<KvEntry>, bool, usize) {
    let (entries, more, tree_matching) = scan_page(tree, overlay, prefix, lo, limit);
    let remaining = if more {
        if overlay.is_none() {
            tree_matching.saturating_sub(entries.len())
        } else {
            count_after(
                tree,
                overlay,
                prefix,
                entries.last().map(|e| e.key.as_ref()),
            )
        }
    } else {
        0
    };
    (entries, more, remaining)
}

/// Live keys of `prefix` strictly after `last` (`O(log N)` + overlay size).
fn count_after(
    tree: &Tree,
    overlay: Option<&Overlay>,
    prefix: &[u8],
    last: Option<&[u8]>,
) -> usize {
    let lo = last.unwrap_or(prefix);
    let hi = tree.rank_prefix_end(prefix);
    let lo_rank = tree.rank(lo, last.is_some());
    let mut added = 0usize;
    let mut removed = 0usize;
    if let Some(ov) = overlay {
        let lo_b = if last.is_some() {
            Bound::Excluded(lo)
        } else {
            Bound::Included(lo)
        };
        for (k, v) in ov.range::<[u8], _>((lo_b, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            if v.is_some() {
                added += 1;
            }
            if tree.get(k).is_some() {
                removed += 1;
            }
        }
    }
    hi.saturating_sub(lo_rank)
        .saturating_add(added)
        .saturating_sub(removed)
}

#[cold]
#[inline(never)]
pub(crate) fn err_compacted(requested: u64, compacted: u64) -> StoreError {
    StoreError::Compacted {
        requested: Revision(requested),
        compacted: Revision(compacted),
    }
}

/// Encode a `continue` token: 13-digit fixed-width snapshot RV followed by the last key.
pub fn encode_continue(rev: Revision, last_key: &[u8]) -> Result<Bytes, RevisionError> {
    let mut out = Vec::with_capacity(REVISION_DIGITS + last_key.len());
    out.extend_from_slice(&rev.to_fixed_ascii()?);
    out.extend_from_slice(last_key);
    Ok(Bytes::from(out))
}

/// Decode a token produced by [`encode_continue`] into `(rev, start_after)`.
/// An empty `start_after` (the empty storage key) round-trips.
pub fn decode_continue(token: &[u8]) -> Result<(Revision, Bytes), RevisionError> {
    let Some((head, tail)) = token.split_at_checked(REVISION_DIGITS) else {
        return Err(RevisionError::BadWidth(token.len()));
    };
    let rev = Revision::parse_fixed(head)?;
    Ok((rev, Bytes::copy_from_slice(tail)))
}

impl KvStore for MvccCacher {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        // The published head snapshot: exactly what a latest `get` / `list_page`
        // reads, so `current_revision()` never regresses below a revision a latest
        // read already returned (read-your-writes / `read_index` coherence).
        Revision(self.core.current.load().rev)
    }

    fn watch_progress_revision(&self) -> Revision {
        self.watch_notified_revision()
    }

    fn compacted_revision(&self) -> Revision {
        Revision(self.core.floor.load(Ordering::Acquire))
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        Ok(self.current_revision())
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.get_sync(key, at)
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.list_page_counted(prefix, start_after, limit, at)
            .map(|c| c.page)
    }

    async fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> Result<ListPage, StoreError> {
        self.list_page_counted_opts(prefix, opts).map(|c| c.page)
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.txn_sync(req)
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.batch_txn_sync(req)
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        Ok(self.compact_sync(rev))
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
        self.subscribe_with(prefix, from_rev, self.default_watch_options())
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
        self.watch_list_with(prefix, self.default_watch_options())
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<MvccWatch, StoreError> {
        self.subscribe_prefixes_with(prefixes, from_rev, self.default_watch_options())
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<MvccWatch, StoreError> {
        self.watch_list_prefixes_with(prefixes, self.default_watch_options())
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<MvccWatch, StoreError> {
        self.subscribe_prefixes_from_or_future_with(
            prefixes,
            from_rev,
            self.default_watch_options(),
        )
    }
}

#[cfg(test)]
mod tests;
