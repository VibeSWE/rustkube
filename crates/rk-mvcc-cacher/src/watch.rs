//! Scoped watch hub with bounded per-watcher queues (Track 02 §2.3, ADR-021).
//!
//! * **Scoped buckets.** Watchers are bucketed by their exact key prefix. A commit
//!   probes only the distinct prefix *lengths* currently registered (typically 1–3
//!   lookups), so a write to `/registry/pods/a/x` never touches — or wakes — a
//!   watcher on `/registry/configmaps/`. One watcher may register several exact
//!   prefixes (one id in each bucket, e.g. the two Event prefixes of a namespace):
//!   keys under none of them are never queued, so they can never overflow it.
//! * **Whole revisions.** All matching deltas of one atomic revision are queued
//!   under a single slot lock, and the cursor reports
//!   [`WatchCursor::rev_has_more`] until the last of them is delivered.
//! * **Bounded queues, never stalled writers.** The writer pushes one 8-byte
//!   `Arc<Delta>` per matching watcher. When a queue is full the watcher is marked
//!   overflowed, its queue is freed and it is deregistered; its next poll closes
//!   the watcher ([`StoreError::Transient`] with
//!   [`rk_store_api::WATCH_OVERFLOWED`], upstream `cache_watcher.go:186`) when its
//!   resume revision is still retained in history, or returns `410 Gone`
//!   ([`StoreError::Compacted`]) if history has actually compacted past it.
//!   Events are never silently dropped and the writer never waits on a slow
//!   consumer.
//! * **Catch-up from history.** `subscribe(from_rev)` registers for live events
//!   `> head` atomically with commits, and replays `(from_rev, head]` by pulling
//!   directly from the shared [`crate::DeltaRing`] (not counted against the queue).
//! * **Cursor-local batches are budgeted (F-165).** A cursor's private batch of
//!   catch-up deltas or WatchList initial entries holds strong references that
//!   outlive ring eviction and a revoked snapshot, so it is charged to the same
//!   store-wide meter as live queues ([`crate::MvccConfig::watch_buffer_max_bytes`])
//!   *before* it is buffered, and given back once the batch is delivered (or the
//!   cursor fails or is dropped). Catch-up charges whole atomic revisions, so a
//!   revision is buffered completely or not at all; a cursor that cannot fit
//!   even its next revision (initial entry) while holding nothing fails like an
//!   overflowed watcher instead of buffering past the budget. See
//!   `MvccWatch::reserve_buf` for why this charges instead of splitting a
//!   revision with an intra-revision offset.
//! * **One bounded reservation (F-165b).** Live fan-out and cursor-local
//!   batches take headroom through the same compare-and-swap, [`try_reserve`]:
//!   a live revision reserves its whole charge for a watcher before its first
//!   delta is queued (and is accounted exactly once), so no interleaving of the
//!   two producers can leave the meter above the budget. A live revision that
//!   does not fit overflows the watcher as before (retryable close, or `410`
//!   once compacted); nothing is queued partially or silently dropped.
//! * **Strict capacity, sticky overflow.** Live events are handed to the consumer one
//!   at a time straight from the bounded queue (no private prefetch), so at most
//!   `queue_capacity` live events are ever undelivered. Overflow is checked before
//!   *every* delivery — buffered catch-up deltas and WatchList initial `ADDED`s
//!   included — so nothing is emitted after the watcher overflowed.
//! * **WatchList.** `watch_list` pins the current snapshot and streams it lazily in
//!   key order as `ADDED`, then the `initial-events-end` bookmark, then live events.
//!   At most [`crate::MvccConfig::max_watchlist_snapshots`] distinct snapshot
//!   *revisions* may be pinned by cursors streaming initial events at once,
//!   bounding retained historical CoW trees; cursors opened at an already-pinned
//!   revision share its `Arc<Snapshot>` and are admitted without a new slot, up
//!   to [`crate::MvccConfig::max_watchlist_cursors`] cursors in all (F-106).

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use rk_store_api::{KvEntry, Revision, StoreError, WatchCursor, WatchEvent};

use crate::fxhash::FxHashMap;
use crate::ring::Delta;
use crate::{Core, Snapshot, lock, read};

/// Work performed by the watch cache outside ordinary live delivery.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum WatchActivity {
    /// The watch cache became ready (initial startup or snapshot replacement).
    /// Reported with an empty prefix slice because one unified cache serves all
    /// resources.
    Initialized,
    /// Records loaded into the initial snapshot or history replay buffer.
    InitialEvents(usize),
    /// A subscriber exhausted its own queue. Shared byte pressure and
    /// ordinary cancellation are not evidence of a slow consumer.
    QueueFull,
}

type WatchObserver = fn(&[Bytes], WatchActivity);
static WATCH_OBSERVER: std::sync::OnceLock<WatchObserver> = std::sync::OnceLock::new();

/// Install a process-wide observer for cache initialization, batched replay and
/// slow consumers. Its arguments are normalized storage prefixes (empty for
/// [`WatchActivity::Initialized`], which covers the whole keyspace) and the
/// observed activity. The callback must never block, retain keys or re-enter
/// the store. A queue overflow is reported under the writer lock. Only the
/// first install wins.
pub fn set_watch_observer(observer: fn(&[Bytes], WatchActivity)) -> bool {
    WATCH_OBSERVER.set(observer).is_ok()
}

#[cold]
#[inline(never)]
pub(crate) fn observe(prefixes: &[Bytes], activity: WatchActivity) {
    if let Some(observer) = WATCH_OBSERVER.get() {
        observer(prefixes, activity);
    }
}

/// Items moved from shared state into the cursor per lock acquisition.
const BATCH: usize = 64;
/// Ring deltas scanned per catch-up step (bounds read-lock hold time).
const SCAN_BUDGET: usize = 1024;

/// Retryable error of a WatchList cursor whose initial snapshot was released to
/// keep retained history within [`crate::MvccConfig::retained_history_max_bytes`].
pub(crate) const WATCHLIST_SNAPSHOT_EVICTED: &str =
    "WatchList initial snapshot evicted: retained history over budget; retry";

/// Retryable error of a WatchList cursor whose next initial entry does not fit
/// [`crate::MvccConfig::watch_buffer_max_bytes`] while it buffers nothing
/// (F-165): undelivered watch payload is over budget, the client re-lists.
pub(crate) const WATCHLIST_BUFFER_OVER_BUDGET: &str =
    "WatchList initial events over the watch buffer budget; retry";

/// A drained cursor batch buffer above this many bytes of item slots is freed
/// rather than kept for reuse (AGENTS.md `ScratchBuf`: a huge atomic revision
/// must not pin its slot array once delivered).
const BUF_SHRINK_BYTES: usize = 64 * 1024;

/// Budget charge of one WatchList initial entry while it is buffered (F-165):
/// key, value and the same fixed overhead a delta is charged.
fn initial_charge(e: &KvEntry) -> usize {
    crate::DELTA_OVERHEAD_BYTES
        .saturating_add(e.key.len())
        .saturating_add(e.value.len())
}

/// One pinned WatchList revision: its cursors and the snapshot they share.
#[derive(Debug)]
struct WlPin {
    /// Cursors streaming this revision's initial events (never `0`).
    cursors: usize,
    /// The only strong reference cursors stream from (they hold a `Weak`);
    /// `None` once revoked (F-106): the tree is freed at once and each cursor
    /// fails with a retryable `503` on its next poll.
    snap: Option<Arc<Snapshot>>,
}

/// WatchList initial-snapshot accounting: cursors per pinned snapshot revision.
///
/// Guarded by its own leaf mutex (never held while taking another lock).
/// Admission happens under the writer lock; release happens from any thread.
#[derive(Debug, Default)]
pub(crate) struct WatchlistPins {
    /// Pinned revision -> its cursors and shared snapshot.
    revs: BTreeMap<u64, WlPin>,
    /// Sum of all cursor counts in `revs`.
    cursors: usize,
}

impl WatchlistPins {
    /// Admit one cursor at `snap`'s revision: refused once `max_cursors`
    /// cursors stream initial events (`0` = unbounded); joining a pinned
    /// revision then succeeds (sharing its snapshot); pinning a new one fails
    /// once `max` distinct revisions are pinned. Returns the cursor's handle on
    /// the shared snapshot.
    fn try_acquire(
        &mut self,
        snap: &Arc<Snapshot>,
        max: usize,
        max_cursors: usize,
    ) -> Result<Weak<Snapshot>, StoreError> {
        if max_cursors != 0 && self.cursors >= max_cursors {
            return Err(StoreError::Transient(
                "too many concurrent WatchList cursors",
            ));
        }
        let weak = if let Some(p) = self.revs.get_mut(&snap.rev) {
            p.cursors += 1;
            Arc::downgrade(p.snap.get_or_insert_with(|| Arc::clone(snap)))
        } else if self.revs.len() >= max {
            return Err(StoreError::Transient(
                "too many concurrent WatchList snapshots",
            ));
        } else {
            self.revs.insert(
                snap.rev,
                WlPin {
                    cursors: 1,
                    snap: Some(Arc::clone(snap)),
                },
            );
            Arc::downgrade(snap)
        };
        self.cursors += 1;
        Ok(weak)
    }

    /// Give back one cursor's hold on `rev` (unpinning it on the last one).
    fn release(&mut self, rev: u64) {
        if let Some(p) = self.revs.get_mut(&rev) {
            p.cursors -= 1;
            if p.cursors == 0 {
                self.revs.remove(&rev);
            }
            self.cursors -= 1;
        }
    }

    /// Oldest revision whose snapshot is still held.
    pub(crate) fn oldest_held(&self) -> Option<u64> {
        self.revs
            .iter()
            .find(|(_, p)| p.snap.is_some())
            .map(|(&rev, _)| rev)
    }

    /// Release the snapshot pinned at `rev` (F-106). Returns it so the caller
    /// drops it after releasing this lock.
    pub(crate) fn revoke(&mut self, rev: u64) -> Option<Arc<Snapshot>> {
        self.revs.get_mut(&rev).and_then(|p| p.snap.take())
    }

    /// Cursors currently streaming initial events.
    pub(crate) fn cursors(&self) -> usize {
        self.cursors
    }

    /// Distinct snapshot revisions currently pinned.
    pub(crate) fn revisions(&self) -> usize {
        self.revs.len()
    }
}

/// Per-watcher options.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WatchOptions {
    /// Maximum undelivered live events before the watcher overflows with `410 Gone`.
    ///
    /// `0` is honoured literally: the queue holds no live events, so the first
    /// matching live event overflows the watcher (catch-up from history and
    /// WatchList initial events are not counted against this bound).
    pub queue_capacity: usize,
    /// Receive progress bookmarks from [`crate::MvccCacher::broadcast_bookmark`]
    /// (`allowWatchBookmarks=true`).
    pub bookmarks: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        WatchOptions {
            queue_capacity: 1024,
            bookmarks: false,
        }
    }
}

/// Shrink idle watch queues/buffers above this capacity once drained empty.
const WATCH_QUEUE_SHRINK_CAP: usize = 32;

/// Bit 63 in packed [`Item::Bookmark`] encodes `initial_events_end`.
const BOOKMARK_END_BIT: u64 = 1u64 << 63;
const _: () = assert!(
    rk_store_api::MAX_REVISION < BOOKMARK_END_BIT,
    "MAX_REVISION must fit in the lower 63 bits of Item::Bookmark"
);

/// Reserve `charge` bytes of the store-wide watch-buffer `meter`, bounded by
/// `budget` (`0` = unbounded). `false` (nothing reserved) when that would
/// exceed `budget`.
///
/// F-165b: the single admission operation for **both** producers, live
/// fan-out ([`Registry::fanout`] / [`Registry::fanout_batch`]) and
/// cursor-local batches (`MvccWatch::reserve_buf`). Check and charge are one
/// atomic step, so a cursor reserving while a live revision is being admitted
/// cannot take the same headroom (a separate load, check and later
/// `fetch_add` could, leaving both charged above the cap). One RMW per
/// admitted revision and watcher, like the `fetch_add` it replaces; no
/// allocation.
#[inline]
pub(crate) fn try_reserve(meter: &AtomicUsize, budget: usize, charge: usize) -> bool {
    if charge == 0 {
        return true;
    }
    if budget == 0 {
        meter.fetch_add(charge, Ordering::Relaxed);
        return true;
    }
    // A CAS loop rather than `fetch_update` (deprecated on current
    // toolchains) / `try_update` (newer than the MSRV).
    let mut cur = meter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(charge).filter(|&n| n <= budget) else {
            return false;
        };
        match meter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(seen) => cur = seen,
        }
    }
}

/// Reserve up to `max_count` units of `unit` bytes from `meter` in one atomic
/// step (bounded by `budget`, `0` = unbounded). Returns the total bytes
/// reserved (always an exact multiple of `unit`, or `0` if even one unit does
/// not fit).
fn try_reserve_up_to(meter: &AtomicUsize, budget: usize, unit: usize, max_count: usize) -> usize {
    if unit == 0 || max_count == 0 {
        return 0;
    }
    let count = max_count.min(usize::MAX / unit);
    let want = count * unit;
    if budget == 0 {
        meter.fetch_add(want, Ordering::Relaxed);
        return want;
    }
    let mut cur = meter.load(Ordering::Relaxed);
    loop {
        let avail = budget.saturating_sub(cur);
        let take = if avail >= want {
            want
        } else {
            let n = avail / unit;
            if n == 0 {
                return 0;
            }
            n * unit
        };
        let Some(next) = cur.checked_add(take) else {
            return 0;
        };
        match meter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return take,
            Err(seen) => cur = seen,
        }
    }
}

/// Cold overflow path shared by [`Registry::fanout`] and [`Registry::fanout_batch`].
#[cold]
#[inline(never)]
fn overflow_slot(
    evict: &mut Vec<(u64, Arc<Slot>)>,
    meter: &AtomicUsize,
    id: u64,
    slot: &Arc<Slot>,
    st: &mut SlotState,
    rev: u64,
    full: bool,
) {
    if full {
        observe(&slot.prefixes, WatchActivity::QueueFull);
    }
    // Deterministic overflow close: free unexposed queued items now (preserving
    // any remainder of an already-exposed atomic revision), report on next poll
    // after that revision ends.
    // F-106: the store-wide byte budget overflows the watcher the same way
    // (retryable), never the writer.
    st.overflow = Some(rev);
    st.discard_unexposed_on_overflow(meter);
    slot.overflowed.store(true, Ordering::Release);
    evict.push((id, Arc::clone(slot)));
}

#[cfg(test)]
thread_local! {
    /// Test-only (F-165b), one-shot: run by a live fan-out once it admitted a
    /// watcher's revision against the watch-buffer budget and *before* that
    /// revision is queued (hub and slot locks held: must not take either).
    pub(crate) static LIVE_ADMIT_HOOK: core::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { core::cell::RefCell::new(None) };
}

#[cfg(test)]
fn live_admit_hook() {
    if let Some(f) = LIVE_ADMIT_HOOK.with(|h| h.borrow_mut().take()) {
        f();
    }
}
#[derive(Debug)]
pub(crate) enum Item {
    Delta(Arc<Delta>),
    Initial(Arc<KvEntry>),
    /// Packed bookmark: bit 63 = `initial_events_end`, bits 0..63 = revision.
    Bookmark(u64),
}

const _: () = assert!(core::mem::size_of::<Item>() == 16);

impl Item {
    #[inline]
    fn bookmark(rev: u64, end: bool) -> Self {
        debug_assert!(rev < BOOKMARK_END_BIT, "bookmark revision exceeds 63 bits");
        Item::Bookmark(rev | (u64::from(end) << 63))
    }

    /// Charge against the watch-buffer budget while queued (F-106).
    fn queued_charge(&self) -> usize {
        match self {
            Item::Delta(d) => d.queued_charge(),
            Item::Initial(_) | Item::Bookmark(_) => 0,
        }
    }

    fn into_event(self) -> (WatchEvent, Option<u64>) {
        match self {
            Item::Delta(d) => (d.to_event(), Some(d.rev)),
            Item::Initial(e) => (
                WatchEvent::Added {
                    entry: KvEntry::clone(&e),
                },
                None,
            ),
            Item::Bookmark(packed) => {
                let rev = packed & !BOOKMARK_END_BIT;
                let end = (packed & BOOKMARK_END_BIT) != 0;
                (
                    WatchEvent::Bookmark {
                        rev: Revision(rev),
                        initial_events_end: end,
                    },
                    Some(rev),
                )
            }
        }
    }
}

#[derive(Debug)]
struct SlotState {
    queue: VecDeque<Item>,
    /// Sum of `queue`'s [`Item::queued_charge`]s (also counted in the shared
    /// watch-buffer meter).
    bytes: usize,
    cap: usize,
    /// Revision of the first event that did not fit (`410 Gone`).
    overflow: Option<u64>,
    /// Revision whose leading delta(s) were already popped by the live
    /// consumer while additional deltas of the same atomic revision remain
    /// at the front of `queue`. On overflow, only this exposed remainder is
    /// retained so a client that already observed `open_rev` never skips the
    /// rest of that revision when resuming at `open_rev` (upstream
    /// `watch_cache_history.go:177,240`).
    open_rev: Option<u64>,
    waker: Option<Waker>,
    bookmarks: bool,
    last_bookmark: u64,
}

impl SlotState {
    /// Queue `item` whose [`Item::queued_charge`] the caller already reserved
    /// in the shared meter with [`try_reserve`] (F-165b: never charged twice).
    fn push_reserved(&mut self, item: Item) {
        let charge = item.queued_charge();
        self.push_reserved_charged(item, charge);
    }

    /// Like [`Self::push_reserved`] with a precomputed `charge`.
    #[inline]
    fn push_reserved_charged(&mut self, item: Item, charge: usize) {
        self.bytes = self.bytes.saturating_add(charge);
        self.queue.push_back(item);
    }

    fn pop_front(&mut self, meter: &AtomicUsize) -> Option<Item> {
        let item = self.queue.pop_front()?;
        let c = item.queued_charge();
        self.bytes -= c;
        meter.fetch_sub(c, Ordering::Relaxed);
        if self.queue.is_empty() && self.queue.capacity() > WATCH_QUEUE_SHRINK_CAP {
            self.queue.shrink_to(16);
        }
        Some(item)
    }

    /// Re-derive `bytes` after items left the queue in bulk, giving the
    /// difference back to the shared meter.
    fn recount(&mut self, meter: &AtomicUsize) {
        let kept: usize = self.queue.iter().map(Item::queued_charge).sum();
        meter.fetch_sub(self.bytes - kept, Ordering::Relaxed);
        self.bytes = kept;
    }

    /// Discards all unexposed queued items on overflow while preserving the
    /// leading remainder of an already-exposed atomic revision (`open_rev`),
    /// if any, so a slow consumer never observes a half-delivered revision
    /// before closing.
    fn discard_unexposed_on_overflow(&mut self, meter: &AtomicUsize) {
        let Some(open_rev) = self.open_rev else {
            self.queue = VecDeque::new();
            self.recount(meter);
            return;
        };
        let keep = self
            .queue
            .iter()
            .take_while(|item| matches!(item, Item::Delta(d) if d.rev == open_rev))
            .count();
        if keep == 0 {
            self.queue = VecDeque::new();
            self.open_rev = None;
        } else {
            self.queue.truncate(keep);
            self.queue.shrink_to_fit();
        }
        self.recount(meter);
    }
}

/// Shared per-watcher state (queue + waker), touched by the writer and the cursor.
#[derive(Debug)]
pub(crate) struct Slot {
    state: Mutex<SlotState>,
    /// Store-wide queued watch-event bytes (F-106), shared with [`Registry`].
    meter: Arc<AtomicUsize>,
    /// Normalized registered prefixes (sorted, none a prefix of another).
    prefixes: Box<[Bytes]>,
    /// Live events with `rev <= skip_through` are not queued (covered by catch-up /
    /// the WatchList snapshot, or before a future `from_rev`). Immutable after creation
    /// so fan-out can short-circuit skipped revisions without locking or allocating.
    skip_through: u64,
    /// Lock-free mirror of `state.overflow.is_some()` (set once, never cleared),
    /// checked by the cursor before every delivery.
    overflowed: AtomicBool,
    /// Set once by [`Registry::close_all`] (store shut down): the cursor fails closed
    /// with a retryable `503` before any further delivery.
    closed: AtomicBool,
    /// Revision of the newest live delta matched to this watcher (queued, or lost to
    /// overflow), stored by the writer under the slot lock **before** the commit is
    /// acknowledged ([`WatchProbe::last_matched`]).
    last_matched: AtomicU64,
}

impl Slot {
    fn new(
        opts: WatchOptions,
        skip_through: u64,
        prefixes: Box<[Bytes]>,
        meter: &Arc<AtomicUsize>,
    ) -> Arc<Self> {
        Arc::new(Slot {
            prefixes,
            skip_through,
            meter: Arc::clone(meter),
            state: Mutex::new(SlotState {
                queue: VecDeque::new(),
                bytes: 0,
                // Never clamped: `0` means "no live events may be buffered".
                cap: opts.queue_capacity,
                overflow: None,
                open_rev: None,
                waker: None,
                bookmarks: opts.bookmarks,
                last_bookmark: skip_through,
            }),
            overflowed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            last_matched: AtomicU64::new(0),
        })
    }
}

/// A cheap, cloneable, lock-free view of one watcher's slot for **other** threads:
/// the newest revision the store matched to the watcher's prefixes.
///
/// The writer records a matching delta's revision before the commit returns, so a
/// consumer that publishes "applied through revision `r`" (e.g. a derived index fed
/// by the watch) is provably current for every acknowledged write under its
/// prefixes iff `r >= last_matched()` — unrelated writes (other prefixes) never
/// make it look stale.
#[derive(Clone, Debug)]
pub struct WatchProbe(Arc<Slot>);

impl WatchProbe {
    /// Revision of the newest live delta matched to the watcher (`0` = none yet;
    /// deltas covered by its catch-up / initial snapshot are not counted).
    #[must_use]
    pub fn last_matched(&self) -> Revision {
        Revision(self.0.last_matched.load(Ordering::Acquire))
    }

    /// `true` once the watcher overflowed or the store closed it: it will deliver
    /// nothing more and must be re-created.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.0.overflowed.load(Ordering::Acquire) || self.0.closed.load(Ordering::Acquire)
    }
}

/// One subscription to a prefix that matched this revision. All subscribers
/// to that prefix share a range of hits in the batch scratch; `slot_idx`
/// indexes into that prefix's bucket without cloning `Arc<Slot>`.
#[derive(Copy, Clone, Debug)]
struct BatchMatch {
    id: u64,
    slot_idx: usize,
    range: usize,
    len: usize,
    charge: usize,
}

const _: () = assert!(core::mem::size_of::<BatchMatch>() <= 40);

/// Cleared between revisions. Retain at most 64 KiB total and no references.
#[derive(Debug, Default)]
struct BatchScratch {
    /// Prefix length and delta index. Keep the keys in the original batch.
    hits: Vec<(usize, usize)>,
    matches: Vec<BatchMatch>,
    merged: Vec<(usize, usize)>,
}

impl BatchScratch {
    fn reset(&mut self) {
        let bytes = self.hits.capacity() * size_of::<(usize, usize)>()
            + self.matches.capacity() * size_of::<BatchMatch>()
            + self.merged.capacity() * size_of::<(usize, usize)>();
        if bytes > 64 * 1024 {
            *self = Self::default();
        } else {
            self.hits.clear();
            self.matches.clear();
            self.merged.clear();
        }
    }
}
/// Watcher registry bucketed by exact prefix.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    /// Store-wide queued watch-event bytes (F-106).
    pub(crate) meter: Arc<AtomicUsize>,
    /// [`crate::MvccConfig::watch_buffer_max_bytes`] (`0` = unbounded).
    budget: usize,
    buckets: FxHashMap<Bytes, Vec<(u64, Arc<Slot>)>>,
    /// Sorted `(prefix_len, bucket_count)` for L1-contiguous prefix-length scans.
    lens: Vec<(usize, usize)>,
    next_id: u64,
    watchers: usize,
    /// Reusable scratch for overflowed watchers found during fan-out.
    evict: Vec<(u64, Arc<Slot>)>,
    batch: BatchScratch,
}

/// Sorted, deduplicated `prefixes` with every prefix covered by a shorter one
/// dropped, so each key matches at most one of them (and their key ranges are
/// disjoint and ascending).
pub(crate) fn normalize_prefixes(prefixes: &[&[u8]]) -> Box<[Bytes]> {
    let mut v: Vec<&[u8]> = prefixes.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out: Vec<Bytes> = Vec::with_capacity(v.len());
    for p in v {
        // Sorted order puts a covering prefix right before what it covers.
        if out.last().is_some_and(|q| p.starts_with(q)) {
            continue;
        }
        out.push(Bytes::copy_from_slice(p));
    }
    out.into_boxed_slice()
}

fn key_matches(prefixes: &[Bytes], key: &[u8]) -> bool {
    prefixes.iter().any(|p| key.starts_with(p))
}

impl Registry {
    /// An empty registry whose queued live events may together charge at most
    /// `budget` bytes (`0` = unbounded), metered in `meter`.
    pub(crate) fn with_budget(budget: usize, meter: Arc<AtomicUsize>) -> Self {
        Registry {
            meter,
            budget,
            ..Registry::default()
        }
    }

    pub(crate) fn watchers(&self) -> usize {
        self.watchers
    }

    /// Register `slot` under each of its (normalized) prefixes with one id.
    fn register(&mut self, slot: &Arc<Slot>) -> u64 {
        let Self {
            buckets,
            lens,
            next_id,
            watchers,
            ..
        } = self;
        *next_id += 1;
        let id = *next_id;
        for prefix in &slot.prefixes {
            let bucket = buckets.entry(prefix.clone()).or_default();
            if bucket.is_empty() {
                let len = prefix.len();
                match lens.binary_search_by_key(&len, |&(l, _)| l) {
                    Ok(idx) => {
                        if let Some(entry) = lens.get_mut(idx) {
                            entry.1 += 1;
                        }
                    }
                    Err(idx) => lens.insert(idx, (len, 1)),
                }
            }
            bucket.push((id, slot.clone()));
        }
        *watchers += 1;
        id
    }

    fn deregister(&mut self, prefixes: &[Bytes], id: u64) {
        let Self {
            buckets,
            lens,
            watchers,
            ..
        } = self;
        let mut found = false;
        for prefix in prefixes {
            let prefix: &[u8] = prefix;
            let Some(bucket) = buckets.get_mut(prefix) else {
                continue;
            };
            let Some(pos) = bucket.iter().position(|(i, _)| *i == id) else {
                continue;
            };
            bucket.swap_remove(pos);
            found = true;
            if bucket.is_empty() {
                buckets.remove(prefix);
                let len = prefix.len();
                if let Ok(idx) = lens.binary_search_by_key(&len, |&(l, _)| l) {
                    let remove = if let Some(entry) = lens.get_mut(idx) {
                        entry.1 -= 1;
                        entry.1 == 0
                    } else {
                        false
                    };
                    if remove {
                        lens.remove(idx);
                    }
                }
            }
        }
        if found {
            *watchers -= 1;
        }
    }

    fn evict_overflowed(&mut self) {
        let evict = std::mem::take(&mut self.evict);
        for (id, slot) in &evict {
            self.deregister(&slot.prefixes, *id);
        }
        self.evict = evict;
        self.evict.clear();
    }

    /// Push `delta` to every watcher whose prefix matches its key. Returns the number
    /// of watchers that overflowed.
    pub(crate) fn fanout(&mut self, delta: &Arc<Delta>, wakers: &mut Vec<Waker>) -> u64 {
        if self.watchers == 0 {
            return 0;
        }
        let Self {
            meter,
            budget,
            buckets,
            lens,
            evict,
            ..
        } = self;
        let budget = *budget;
        let key = delta.key().as_ref();
        let charge = delta.queued_charge();
        let mut overflowed = 0u64;
        let mut credit = 0usize;
        for &(len, _) in lens.iter() {
            let Some(prefix) = key.get(..len) else {
                break;
            };
            let Some(bucket) = buckets.get(prefix) else {
                continue;
            };
            let mut remaining = bucket.len();
            for (id, slot) in bucket {
                remaining -= 1;
                if delta.rev <= slot.skip_through || slot.overflowed.load(Ordering::Relaxed) {
                    continue;
                }
                let mut st = lock(&slot.state);
                if st.overflow.is_some() {
                    continue;
                }
                slot.last_matched.store(delta.rev, Ordering::Release);
                // F-165b: the capacity check first, then a bounded reservation
                // (batched per matching bucket to avoid single-atomic CAS churn
                // under high watcher counts; any unused credit is returned
                // before fanout returns).
                let full = st.queue.len() >= st.cap;
                let admitted = if full {
                    false
                } else if charge == 0 {
                    true
                } else if credit >= charge {
                    credit -= charge;
                    true
                } else {
                    credit += try_reserve_up_to(meter, budget, charge, remaining + 1);
                    if credit >= charge {
                        credit -= charge;
                        true
                    } else {
                        false
                    }
                };
                if !admitted {
                    overflow_slot(evict, meter, *id, slot, &mut st, delta.rev, full);
                    overflowed += 1;
                } else {
                    #[cfg(test)]
                    live_admit_hook();
                    st.push_reserved_charged(Item::Delta(delta.clone()), charge);
                }
                if let Some(w) = st.waker.take() {
                    wakers.push(w);
                }
            }
        }
        if credit != 0 {
            meter.fetch_sub(credit, Ordering::Relaxed);
        }
        if !evict.is_empty() {
            self.evict_overflowed();
        }
        overflowed
    }

    /// Push all deltas of one atomic single-revision batch to matching watchers,
    /// enqueuing all matching deltas of a watcher under a single `slot.state` lock
    /// so live consumers never observe a half-enqueued revision.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn fanout_batch(&mut self, deltas: &[Arc<Delta>], wakers: &mut Vec<Waker>) -> u64 {
        let Some(first_delta) = deltas.first() else {
            return 0;
        };
        if self.watchers == 0 {
            return 0;
        }
        if let [single] = deltas {
            return self.fanout(single, wakers);
        }
        let rev = first_delta.rev;
        // Group by exact prefix first. Even interleaved keys now cost one
        // hit per matching bucket, not one per (watcher, delta) pair.
        let Self {
            meter,
            budget,
            buckets,
            lens,
            evict,
            batch,
            ..
        } = self;
        let budget = *budget;
        batch.hits.clear();
        batch.matches.clear();
        for (i, delta) in deltas.iter().enumerate() {
            let key = delta.key();
            for &(len, _) in lens.iter() {
                let Some(prefix) = key.get(..len) else {
                    break;
                };
                if buckets.contains_key(prefix) {
                    batch.hits.push((len, i));
                }
            }
        }
        let prefix_of = |&(len, i): &(usize, usize)| deltas.get(i)?.key().get(..len);
        batch
            .hits
            .sort_unstable_by_key(|hit| (prefix_of(hit), hit.1));
        let mut end = 0;
        for hits in batch.hits.chunk_by(|a, b| prefix_of(a) == prefix_of(b)) {
            let start = end;
            end += hits.len();
            let Some(bucket) = hits
                .first()
                .and_then(prefix_of)
                .and_then(|p| buckets.get(p))
            else {
                continue;
            };
            // Compute the shared charge once even when hundreds of clients
            // watch the same prefix. A slot's normalized prefixes are disjoint.
            let charge = hits
                .iter()
                .filter_map(|&(_, i)| deltas.get(i))
                .fold(0usize, |sum, d| sum.saturating_add(d.queued_charge()));
            for (slot_idx, (id, slot)) in bucket.iter().enumerate() {
                if rev > slot.skip_through && !slot.overflowed.load(Ordering::Relaxed) {
                    batch.matches.push(BatchMatch {
                        id: *id,
                        slot_idx,
                        range: start,
                        len: end - start,
                        charge,
                    });
                }
            }
        }

        // Admission order matters under a shared byte budget.
        batch.matches.sort_unstable_by_key(|m| m.id);
        let mut overflowed = 0u64;
        let mut unbounded_total = 0usize;
        for group in batch.matches.chunk_by(|a, b| a.id == b.id) {
            let Some(first) = group.first() else {
                continue;
            };
            let Some(slot) = batch
                .hits
                .get(first.range)
                .and_then(prefix_of)
                .and_then(|p| buckets.get(p))
                .and_then(|b| b.get(first.slot_idx))
                .map(|(_, s)| s)
            else {
                continue;
            };
            // Single-prefix subscriptions can consume the original slice.
            // Only unions need their disjoint runs merged into commit order.
            let (hits, charge) = if group.len() == 1 {
                let Some(hits) = batch.hits.get(first.range..first.range + first.len) else {
                    continue;
                };
                (hits, first.charge)
            } else {
                batch.merged.clear();
                let mut charge = 0usize;
                for m in group {
                    if let Some(hits) = batch.hits.get(m.range..m.range + m.len) {
                        batch.merged.extend_from_slice(hits);
                        charge = charge.saturating_add(m.charge);
                    }
                }
                batch.merged.sort_unstable_by_key(|&(_, i)| i);
                (batch.merged.as_slice(), charge)
            };
            let mut st = lock(&slot.state);
            if st.overflow.is_some() {
                continue;
            }
            slot.last_matched.store(rev, Ordering::Release);
            // F-165b: the whole revision is reserved for this watcher in one
            // bounded step before its first delta is queued.
            let full = st.queue.len().saturating_add(hits.len()) > st.cap;
            let admitted = if full {
                false
            } else if budget == 0 {
                unbounded_total = unbounded_total.saturating_add(charge);
                true
            } else {
                try_reserve(meter, budget, charge)
            };
            if !admitted {
                overflow_slot(evict, meter, first.id, slot, &mut st, rev, full);
                overflowed += 1;
            } else {
                #[cfg(test)]
                live_admit_hook();
                // `meter` already accounts for `charge` (or will via `unbounded_total`);
                // record the matching slot byte total before releasing `slot.state`.
                st.bytes = st.bytes.saturating_add(charge);
                st.queue.extend(
                    hits.iter()
                        .filter_map(|&(_, i)| deltas.get(i))
                        .cloned()
                        .map(Item::Delta),
                );
            }
            if let Some(w) = st.waker.take() {
                wakers.push(w);
            }
        }
        if unbounded_total != 0 {
            meter.fetch_add(unbounded_total, Ordering::Relaxed);
        }
        batch.reset();
        if !evict.is_empty() {
            self.evict_overflowed();
        }
        overflowed
    }

    /// Closes every registered watcher (store shut down): marks its slot closed under
    /// the slot lock, collects its waker into `wakers` (woken — and dropped — by the
    /// caller **after** every lock is released) and empties the registry. Returns how
    /// many were closed.
    ///
    /// Queued events are deliberately **left in place**: clearing them would let a
    /// racing [`MvccWatch::poll_live`] see an empty queue and advance the cursor's
    /// resume position past events it never delivered. The cursor instead observes
    /// `closed` under the same lock and fails with `503` at its last delivered revision
    /// (the queue is freed with the cursor).
    pub(crate) fn close_all(&mut self, wakers: &mut Vec<Waker>) -> usize {
        let closed = self.watchers;
        for (_, bucket) in core::mem::take(&mut self.buckets) {
            for (_, slot) in bucket {
                let mut st = lock(&slot.state);
                slot.closed.store(true, Ordering::Release);
                if let Some(w) = st.waker.take() {
                    wakers.push(w);
                }
            }
        }
        self.lens.clear();
        self.watchers = 0;
        closed
    }

    /// Queue a progress bookmark at `rev` for every bookmark-enabled watcher with
    /// spare capacity (bookmarks are advisory and never cause an overflow).
    pub(crate) fn bookmark(&mut self, rev: u64, wakers: &mut Vec<Waker>) -> usize {
        let mut sent = 0;
        for bucket in self.buckets.values() {
            for (_, slot) in bucket {
                let mut st = lock(&slot.state);
                if !st.bookmarks
                    || st.overflow.is_some()
                    || rev <= st.last_bookmark
                    || st.queue.len() >= st.cap
                {
                    continue;
                }
                st.last_bookmark = rev;
                // Bookmarks carry no budget charge (nothing to reserve).
                st.push_reserved(Item::bookmark(rev, false));
                sent += 1;
                if let Some(w) = st.waker.take() {
                    wakers.push(w);
                }
            }
        }
        sent
    }
}

#[derive(Debug)]
enum Phase {
    /// WatchList: stream the pinned snapshot in key order.
    Initial {
        /// The pinned snapshot, owned by [`WatchlistPins`] (F-106: revocable).
        snap: Weak<Snapshot>,
        /// Index of the prefix being streamed.
        idx: usize,
        after: Option<Bytes>,
    },
    /// Replaying `(scanned, until]` from the delta ring.
    CatchUp { scanned: u64, until: u64 },
    /// Draining the bounded live queue.
    Live,
    /// Terminal error (sticky).
    Failed(StoreError),
}

/// Runtime-agnostic watch cursor over an [`crate::MvccCacher`].
///
/// Wakes the task registered in [`WatchCursor::poll_event`] only when an event for
/// its prefix (or a bookmark) is queued. Dropping the cursor deregisters it.
#[derive(Debug)]
pub struct MvccWatch {
    core: Arc<Core>,
    slot: Arc<Slot>,
    id: u64,
    pos: u64,
    phase: Phase,
    /// Catch-up deltas / WatchList initial items only (never live-queue items).
    buf: VecDeque<Item>,
    /// Watch-buffer budget bytes reserved for `buf`'s current batch (F-165),
    /// given back to the shared meter when `buf` drains, on failure and on drop.
    buf_bytes: usize,
    /// [`REGISTERED`] | [`WATCHLIST`] | [`MORE_IN_REV`].
    flags: u8,
    /// Snapshot revision pinned while [`WATCHLIST`] is set.
    wl_rev: u64,
}

/// The cursor is registered with the hub.
const REGISTERED: u8 = 1;
/// The cursor holds a WatchList pin on revision `wl_rev` (see [`WatchlistPins`]).
const WATCHLIST: u8 = 1 << 1;
/// The last delivered event is followed by more events of its revision.
const MORE_IN_REV: u8 = 1 << 2;

impl MvccWatch {
    /// Register a cursor for events `> from` (with catch-up from history). Must be
    /// called with the writer lock held so registration is atomic with commits.
    pub(crate) fn subscribe_locked(
        core: &Arc<Core>,
        head: u64,
        prefixes: &[&[u8]],
        from: u64,
        opts: WatchOptions,
    ) -> Result<Self, StoreError> {
        {
            let ring = read(&core.ring);
            ring.check(from)?;
        }
        let slot = Slot::new(
            opts,
            from.max(head),
            normalize_prefixes(prefixes),
            &core.watch_bytes,
        );
        let id = lock(&core.hub).register(&slot);
        let phase = if from < head {
            Phase::CatchUp {
                scanned: from,
                until: head,
            }
        } else {
            Phase::Live
        };
        Ok(MvccWatch {
            core: core.clone(),
            slot,
            id,
            pos: from,
            phase,
            buf: VecDeque::new(),
            buf_bytes: 0,
            flags: REGISTERED,
            wl_rev: 0,
        })
    }

    /// Register a WatchList cursor over `snap`. Writer lock must be held (the
    /// WatchList slot accounting relies on it).
    pub(crate) fn watch_list_locked(
        core: &Arc<Core>,
        snap: &Arc<Snapshot>,
        prefixes: &[&[u8]],
        opts: WatchOptions,
    ) -> Result<Self, StoreError> {
        let rev = snap.rev;
        let snap = lock(&core.watchlists).try_acquire(
            snap,
            core.cfg.max_watchlist_snapshots,
            core.cfg.max_watchlist_cursors,
        )?;
        let slot = Slot::new(opts, rev, normalize_prefixes(prefixes), &core.watch_bytes);
        let id = lock(&core.hub).register(&slot);
        Ok(MvccWatch {
            core: core.clone(),
            slot,
            id,
            pos: rev,
            phase: Phase::Initial {
                snap,
                idx: 0,
                after: None,
            },
            buf: VecDeque::new(),
            buf_bytes: 0,
            flags: REGISTERED | WATCHLIST,
            wl_rev: rev,
        })
    }

    /// A [`WatchProbe`] other threads can use to learn the newest revision matched
    /// to this cursor's prefixes (see its docs).
    #[must_use]
    pub fn probe(&self) -> WatchProbe {
        WatchProbe(self.slot.clone())
    }

    /// Revision this cursor has delivered (or is known caught up) through.
    pub fn position(&self) -> Revision {
        Revision(self.pos)
    }

    /// First (smallest) watched key prefix.
    pub fn prefix(&self) -> &[u8] {
        self.slot.prefixes.first().map_or(&[], |p| p.as_ref())
    }

    /// Every watched key prefix (sorted; none a prefix of another).
    pub fn prefixes(&self) -> &[Bytes] {
        &self.slot.prefixes
    }

    /// `true` once the cursor has failed (e.g. `410 Gone`); it must be re-created.
    pub fn is_failed(&self) -> bool {
        matches!(self.phase, Phase::Failed(_))
    }

    /// Number of events queued for this cursor but not yet delivered (bounded live
    /// queue plus any buffered catch-up / initial items).
    pub fn queued(&self) -> usize {
        lock(&self.slot.state).queue.len() + self.buf.len()
    }

    fn deregister(&mut self) {
        if self.flags & REGISTERED != 0 {
            self.flags &= !REGISTERED;
            lock(&self.core.hub).deregister(&self.slot.prefixes, self.id);
        }
    }

    /// Give back the WatchList initial-snapshot slot (idempotent).
    fn release_watchlist(&mut self) {
        if self.flags & WATCHLIST != 0 {
            self.flags &= !WATCHLIST;
            lock(&self.core.watchlists).release(self.wl_rev);
        }
    }

    fn fail(&mut self, err: StoreError) {
        self.deregister();
        self.release_watchlist();
        self.buf = VecDeque::new();
        self.release_buf();
        self.phase = Phase::Failed(err);
    }

    /// Reserve `charge` bytes of the store-wide watch-buffer budget for a batch
    /// about to stay in `buf` (F-165). `false` (nothing reserved) when that
    /// would exceed [`crate::MvccConfig::watch_buffer_max_bytes`].
    ///
    /// Approach (F-165, residual of F-106): rather than streaming one atomic
    /// revision in bounded chunks behind an intra-revision offset (which would
    /// put partially delivered revisions in cursor state and every resume /
    /// bookmark path), a batch is charged to the meter live queues already use,
    /// before it is buffered. Revision completeness and ordering are untouched:
    /// a batch is still whole revisions (or initial entries) in order, and a
    /// cursor that cannot fit its next unit fails exactly like an overflowed
    /// watcher, so the client resumes or re-lists. Cursor-held payload is thus
    /// bounded by the same budget as queued live events, wherever the ring or
    /// a revoked snapshot no longer holds it. One compare-and-swap per batch,
    /// the same [`try_reserve`] live fan-out admits revisions with (F-165b).
    fn reserve_buf(&mut self, charge: usize) -> bool {
        let ok = try_reserve(
            &self.slot.meter,
            self.core.cfg.watch_buffer_max_bytes,
            charge,
        );
        if ok {
            self.buf_bytes = self.buf_bytes.saturating_add(charge);
        }
        ok
    }

    /// Test-only (F-165b): the cursor-side reservation, as a cursor batch
    /// takes it.
    #[cfg(test)]
    pub(crate) fn reserve_for_test(&mut self, charge: usize) -> bool {
        self.reserve_buf(charge)
    }

    /// Budget bytes a new batch may take now (a hint; [`Self::reserve_buf`]
    /// re-checks atomically).
    fn buf_headroom(&self) -> usize {
        match self.core.cfg.watch_buffer_max_bytes {
            0 => usize::MAX,
            budget => budget.saturating_sub(self.slot.meter.load(Ordering::Relaxed)),
        }
    }

    /// `buf` was drained or cleared: give its batch's charge back and free an
    /// oversized slot array (F-165).
    fn release_buf(&mut self) {
        if self.buf_bytes != 0 {
            self.slot.meter.fetch_sub(self.buf_bytes, Ordering::Relaxed);
            self.buf_bytes = 0;
        }
        if self
            .buf
            .capacity()
            .saturating_mul(core::mem::size_of::<Item>())
            > BUF_SHRINK_BYTES
        {
            self.buf = VecDeque::new();
        }
    }

    /// Fail a cursor whose next batch does not fit the watch-buffer budget
    /// (F-165), the way [`Self::check_overflow`] fails an overflowed watcher.
    fn fail_over_budget(&mut self, err: StoreError) {
        self.core.overflows.fetch_add(1, Ordering::Relaxed);
        self.fail(err);
    }

    /// Enter the sticky `503` state once the store closed this watcher
    /// ([`crate::MvccCacher::close_watches`]). Returns `true` when it (now) failed so.
    fn check_closed(&mut self) -> bool {
        if matches!(self.phase, Phase::Failed(_)) || !self.slot.closed.load(Ordering::Acquire) {
            return false;
        }
        self.fail(StoreError::Transient("watch closed: store shut down"));
        true
    }

    /// Enter the sticky terminal state if the writer overflowed this watcher.
    ///
    /// Upstream (`cache_watcher.go:186-216`) closes a slow watcher rather than
    /// emitting a stale-history `410` when its resume revision is still
    /// retained in history: closing lets the client resume without relisting.
    /// Only when the history ring has actually evicted `self.pos` does this
    /// report [`StoreError::Compacted`].
    fn check_overflow(&mut self) -> bool {
        if matches!(self.phase, Phase::Failed(_)) || !self.slot.overflowed.load(Ordering::Acquire) {
            return false;
        }
        let floor = read(&self.core.ring).floor();
        if self.pos < floor {
            self.fail(StoreError::Compacted {
                requested: Revision(self.pos),
                compacted: Revision(floor),
            });
        } else {
            self.fail(StoreError::Transient(rk_store_api::WATCH_OVERFLOWED));
        }
        true
    }

    /// Stream up to [`BATCH`] snapshot entries, prefix by prefix (normalized
    /// prefixes cover disjoint ascending key ranges, so this is key order).
    ///
    /// F-165: the batch is charged to the watch-buffer budget before the cursor
    /// keeps it (it outlives a revoked snapshot); it stops early at the
    /// budget, and a cursor that cannot fit even one entry fails with a
    /// retryable `503` (the client re-lists). Only called with `buf` empty.
    fn fill_initial(&mut self) {
        let held = match &self.phase {
            Phase::Initial { snap, .. } => snap.upgrade(),
            _ => return,
        };
        let Some(snap) = held else {
            // F-106: the store released this snapshot (retained history over
            // budget); the client re-lists.
            self.fail(StoreError::Transient(WATCHLIST_SNAPSHOT_EVICTED));
            return;
        };
        let headroom = self.buf_headroom();
        let mut charge = 0usize;
        let mut over = false;
        let done = {
            let Phase::Initial { idx, after, .. } = &mut self.phase else {
                return;
            };
            loop {
                let Some(prefix) = self.slot.prefixes.get(*idx) else {
                    break true;
                };
                let lo = match after.as_deref() {
                    Some(k) => Bound::Excluded(k),
                    None => Bound::Included(prefix.as_ref()),
                };
                let room = BATCH.saturating_sub(self.buf.len());
                let mut last = None;
                let mut n = 0;
                for e in snap
                    .tree
                    .range_from(lo)
                    .take_while(|e| e.key.starts_with(prefix))
                    .take(room)
                {
                    let c = initial_charge(e);
                    if charge.saturating_add(c) > headroom {
                        over = true;
                        break;
                    }
                    charge = charge.saturating_add(c);
                    last = Some(e.key.clone());
                    self.buf.push_back(Item::Initial(e.clone()));
                    n += 1;
                }
                if n != 0 {
                    observe(
                        std::slice::from_ref(prefix),
                        WatchActivity::InitialEvents(n),
                    );
                }
                if over || n == room {
                    // Batch full (or at the budget): resume after `last` within
                    // this prefix.
                    if last.is_some() {
                        *after = last;
                    }
                    break false;
                }
                *idx += 1;
                *after = None;
            }
        };
        if !self.reserve_buf(charge) || (over && self.buf.is_empty()) {
            drop(snap);
            self.fail_over_budget(StoreError::Transient(WATCHLIST_BUFFER_OVER_BUDGET));
            return;
        }
        if !done {
            return;
        }
        let rev = snap.rev;
        drop(snap);
        self.buf.push_back(Item::bookmark(rev, true));
        // Give the WatchList pin (and its snapshot) back.
        self.phase = Phase::Live;
        self.release_watchlist();
    }

    /// Buffer whole revisions of `(scanned, until]` from the ring, up to
    /// [`BATCH`] items / [`SCAN_BUDGET`] scanned deltas.
    ///
    /// F-165: each revision's matching deltas are charged to the watch-buffer
    /// budget before any of them is buffered, so a revision is buffered whole
    /// or not at all and never past the budget: the batch ends before a
    /// revision that does not fit, and a cursor that cannot fit its next
    /// revision while holding nothing fails like an overflowed watcher
    /// (closed for resume from its last delivered revision, or `410` once
    /// history compacted past it). Only called with `buf` empty.
    fn fill_catch_up(&mut self, scanned: u64, until: u64) {
        let ring = read(&self.core.ring);
        if scanned < ring.floor() {
            let err = StoreError::Compacted {
                requested: Revision(scanned),
                compacted: Revision(ring.floor()),
            };
            drop(ring);
            self.fail(err);
            return;
        }
        let headroom = self.buf_headroom();
        let mut charge = 0usize;
        let mut over = false;
        let mut pos = scanned;
        let mut scanned_deltas = 0usize;
        let (buf, prefixes) = (&mut self.buf, &self.slot.prefixes);
        let before = buf.len();
        for (rev, deltas) in ring.range_revs(scanned, until) {
            // Charge the entire atomic revision before buffering any of it, and
            // consume it whole before checking batch/scan budgets, so a
            // multi-key single-revision commit is never split across steps.
            let rev_charge = deltas
                .iter()
                .filter(|d| key_matches(prefixes, d.key()))
                .fold(0usize, |acc, d| acc.saturating_add(d.queued_charge()));
            if charge.saturating_add(rev_charge) > headroom {
                over = true;
                break;
            }
            charge = charge.saturating_add(rev_charge);
            for d in deltas {
                scanned_deltas += 1;
                if key_matches(prefixes, d.key()) {
                    buf.push_back(Item::Delta(d.clone()));
                }
            }
            pos = rev;
            if buf.len() >= BATCH || scanned_deltas >= SCAN_BUDGET {
                break;
            }
        }
        let floor = ring.floor();
        drop(ring);
        if !self.reserve_buf(charge) || (over && self.buf.is_empty()) {
            // Nothing of this batch was exposed: everything delivered so far
            // ends on a revision boundary, so resuming from `self.pos` is exact.
            let err = if self.pos < floor {
                StoreError::Compacted {
                    requested: Revision(self.pos),
                    compacted: Revision(floor),
                }
            } else {
                StoreError::Transient(rk_store_api::WATCH_OVERFLOWED)
            };
            self.fail_over_budget(err);
            return;
        }
        if self.buf.len() > before {
            observe(
                &self.slot.prefixes,
                WatchActivity::InitialEvents(self.buf.len() - before),
            );
        }
        self.phase = if pos >= until {
            Phase::Live
        } else {
            Phase::CatchUp {
                scanned: pos,
                until,
            }
        };
    }

    /// Pop exactly one live item (no prefetch: undelivered live events stay in the
    /// bounded shared queue where the writer accounts for them). Returns
    /// `Some((item, advance_pos))` where `advance_pos` is `false` while additional
    /// events of the same revision remain queued. `None` = pending (or overflowed:
    /// the caller's [`Self::check_overflow`] then fails the cursor).
    pub(crate) fn poll_live(&mut self, cx: &mut Context<'_>) -> Option<(Item, bool)> {
        // Load the fanned-out head *before* inspecting the queue: if the queue is
        // empty afterwards, every event `<= head` for this prefix was delivered.
        let head = self.core.rev.load(Ordering::Acquire);
        let mut st = lock(&self.slot.state);
        if self.slot.closed.load(Ordering::Acquire) {
            return None;
        }
        // An overflow frees unexposed queued items, so an empty queue does *not*
        // prove delivery: never advance `pos` from `head`. If an atomic revision
        // was already partially delivered (`MORE_IN_REV`), drain its preserved
        // remainder first so the consumer never skips part of that revision on
        // reconnect (upstream `watch_cache_history.go:177,240`).
        if st.overflow.is_some() {
            if self.flags & MORE_IN_REV != 0 {
                if let Some(item) = st.pop_front(&self.slot.meter) {
                    let more_same_rev = matches!(
                        (&item, st.queue.front()),
                        (Item::Delta(a), Some(Item::Delta(b))) if a.rev == b.rev
                    );
                    if !more_same_rev {
                        st.open_rev = None;
                    }
                    return Some((item, !more_same_rev));
                }
            }
            return None;
        }
        if let Some(item) = st.pop_front(&self.slot.meter) {
            let more_same_rev = matches!(
                (&item, st.queue.front()),
                (Item::Delta(a), Some(Item::Delta(b))) if a.rev == b.rev
            );
            st.open_rev = match &item {
                Item::Delta(a) if more_same_rev => Some(a.rev),
                _ => None,
            };
            return Some((item, !more_same_rev));
        }
        let replaced = match &st.waker {
            Some(w) if w.will_wake(cx.waker()) => None,
            _ => st.waker.replace(cx.waker().clone()),
        };
        drop(st);
        // Dropping a waker may run arbitrary code (e.g. drop the last store handle and
        // call `close_watches()`): never while the slot mutex is held.
        drop(replaced);
        self.pos = self.pos.max(head);
        None
    }

    fn deliver(&mut self, item: Item, advance_pos: bool) -> Poll<Result<WatchEvent, StoreError>> {
        // `advance_pos == false` exactly when more deltas of this revision follow.
        if advance_pos {
            self.flags &= !MORE_IN_REV;
        } else {
            self.flags |= MORE_IN_REV;
        }
        let (ev, rev) = item.into_event();
        if advance_pos {
            if let Some(rev) = rev {
                self.pos = self.pos.max(rev);
            }
        }
        Poll::Ready(Ok(ev))
    }
}

impl WatchCursor for MvccWatch {
    /// Exact: every matching delta of one revision is queued (live) or buffered
    /// (catch-up) together, so the next item tells whether the revision is done.
    fn rev_has_more(&self) -> bool {
        self.flags & MORE_IN_REV != 0
    }

    /// Set (`Release`, under the slot mutex) by [`crate::MvccCacher::close_watches`].
    fn is_closed(&self) -> bool {
        self.slot.closed.load(Ordering::Acquire)
    }

    /// Exact: in `Phase::Live` with no buffered catch-up/initial items, no open
    /// multi-key revision, and no overflow or close, `self.pos` only advances
    /// past a revision once its final delta has been delivered or
    /// [`Self::poll_live`] observed an empty live queue at `core.rev`.
    fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
        if !matches!(self.phase, Phase::Live) || !self.buf.is_empty() || self.rev_has_more() {
            return None;
        }
        // Load `core.rev` before checking `overflowed`/`closed` so any
        // overflow/close that happened-before `head` is guaranteed visible.
        let head = self.core.rev.load(Ordering::Acquire);
        if self.slot.overflowed.load(Ordering::Acquire) || self.is_closed() {
            return None;
        }
        Some(Revision(self.pos.min(head).min(store_progress.get())))
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        loop {
            if let Some(poll) = self.poll_event_step(cx) {
                return poll;
            }
        }
    }
}

impl MvccWatch {
    fn poll_event_step(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Option<Poll<Result<WatchEvent, StoreError>>> {
        // Close is terminal; overflow is deferred only while the remainder
        // of an already-exposed atomic revision (`MORE_IN_REV`) is still
        // being delivered so a client never resumes past undelivered events
        // of that revision (upstream `watch_cache_history.go:177,240`).
        self.check_closed();
        if self.flags & MORE_IN_REV == 0 {
            self.check_overflow();
        }
        if let Some(item) = self.buf.pop_front() {
            let more_same_rev = matches!(
                (&item, self.buf.front()),
                (Item::Delta(a), Some(Item::Delta(b))) if a.rev == b.rev
            );
            if self.buf.is_empty() {
                // The batch is delivered (F-165): give its charge back.
                self.release_buf();
                if matches!(self.phase, Phase::Live) && self.buf.capacity() > WATCH_QUEUE_SHRINK_CAP
                {
                    self.buf = VecDeque::new();
                }
            }
            return Some(self.deliver(item, !more_same_rev));
        }
        match &self.phase {
            Phase::Failed(e) => Some(Poll::Ready(Err(e.clone()))),
            Phase::Initial { .. } => {
                self.fill_initial();
                None
            }
            &Phase::CatchUp { scanned, until } => {
                self.fill_catch_up(scanned, until);
                None
            }
            Phase::Live => {
                if self.buf.capacity() > WATCH_QUEUE_SHRINK_CAP {
                    self.buf = VecDeque::new();
                }
                match self.poll_live(cx) {
                    Some((item, advance_pos)) => Some(self.deliver(item, advance_pos)),
                    None => {
                        // An overflow / close racing the empty-queue check must
                        // not be missed: re-check after registering the waker.
                        if self.check_closed() || self.check_overflow() {
                            return None;
                        }
                        Some(Poll::Pending)
                    }
                }
            }
        }
    }
}

impl Drop for MvccWatch {
    fn drop(&mut self) {
        self.deregister();
        self.release_watchlist();
        // Give a buffered batch's watch-buffer charge back (F-165).
        self.buf.clear();
        self.release_buf();
        // Free undelivered live events (and their watch-buffer charge) now, not
        // when the last `WatchProbe` lets go of the slot.
        let queued = {
            let mut st = lock(&self.slot.state);
            let q = core::mem::take(&mut st.queue);
            st.recount(&self.slot.meter);
            q
        };
        drop(queued);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MvccCacher;
    use rk_store_api::{KvStore, MAX_REVISION, TxnRequest};

    #[test]
    fn item_bookmark_packs_into_16_bytes() {
        assert_eq!(core::mem::size_of::<Item>(), 16);
        for (rev, end) in [
            (0, false),
            (1, true),
            (MAX_REVISION, false),
            (MAX_REVISION, true),
        ] {
            let (ev, got_rev) = Item::bookmark(rev, end).into_event();
            assert_eq!(got_rev, Some(rev));
            assert_eq!(
                ev,
                WatchEvent::Bookmark {
                    rev: Revision(rev),
                    initial_events_end: end,
                }
            );
        }
    }

    #[test]
    fn watch_queue_and_buf_shrink_after_burst() {
        let store = MvccCacher::new();
        // Seed 100 keys so WatchList / CatchUp fill `buf` beyond WATCH_QUEUE_SHRINK_CAP (32).
        for i in 0..100u32 {
            store
                .txn_sync(TxnRequest::put(format!("/pods/p{i:03}"), "v"))
                .unwrap();
        }
        let mut wl = store.watch_list(b"/pods/").unwrap();
        // Drain all 100 initial items + 1 bookmark.
        let mut got = 0usize;
        while let Some(ev) = wl.try_next().unwrap() {
            got += 1;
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
        assert_eq!(got, 101);
        assert!(matches!(wl.phase, Phase::Live));
        assert_eq!(
            wl.buf.capacity(),
            0,
            "WatchList buf must reset once drained into Live"
        );

        // Live burst of 200 writes -> queue grows >= 200, then shrinks when drained empty.
        for i in 0..200u32 {
            store
                .txn_sync(TxnRequest::put(format!("/pods/live-{i:03}"), "v"))
                .unwrap();
        }
        let peak_q_cap = lock(&wl.slot.state).queue.capacity();
        assert!(peak_q_cap >= 200);
        for _ in 0..200 {
            assert!(wl.try_next().unwrap().is_some());
        }
        assert!(wl.try_next().unwrap().is_none());
        let shrunk_q_cap = lock(&wl.slot.state).queue.capacity();
        assert!(
            shrunk_q_cap <= WATCH_QUEUE_SHRINK_CAP,
            "live queue capacity should shrink after burst drain: peak={peak_q_cap}, now={shrunk_q_cap}"
        );
    }

    fn test_delta(key: &'static [u8], rev: u64) -> Arc<Delta> {
        Arc::new(Delta {
            rev,
            prev: None,
            cur: Some(Arc::new(KvEntry {
                key: Bytes::from_static(key),
                value: Bytes::from_static(b"val"),
                create_rev: Revision(rev),
                mod_rev: Revision(rev),
                version: 1,
            })),
        })
    }

    #[test]
    fn try_reserve_up_to_cases() {
        let meter = AtomicUsize::new(0);
        // Zero unit or zero count returns 0 without dividing by zero or charging.
        assert_eq!(try_reserve_up_to(&meter, 100, 0, 5), 0);
        assert_eq!(try_reserve_up_to(&meter, 100, 10, 0), 0);
        assert_eq!(meter.load(Ordering::Relaxed), 0);

        // Unbounded (`budget == 0`): `max_count` > `usize::MAX % 16` (15) kills `/ -> %` and `* -> +`.
        assert_eq!(try_reserve_up_to(&meter, 0, 16, 20), 320);
        assert_eq!(meter.load(Ordering::Relaxed), 320);

        // Bounded partial fit (`avail = 25`, `unit = 10`, `max = 5` -> `n = 2`, `take = 20`).
        meter.store(0, Ordering::Relaxed);
        assert_eq!(try_reserve_up_to(&meter, 25, 10, 5), 20);
        assert_eq!(meter.load(Ordering::Relaxed), 20);

        // Bounded cannot fit even 1 unit (`avail = 5 < 10` -> `n = 0` -> returns 0).
        assert_eq!(try_reserve_up_to(&meter, 25, 10, 5), 0);
        assert_eq!(meter.load(Ordering::Relaxed), 20);

        // Bounded full fit (`avail >= want`).
        meter.store(0, Ordering::Relaxed);
        assert_eq!(try_reserve_up_to(&meter, 100, 10, 5), 50);
        assert_eq!(meter.load(Ordering::Relaxed), 50);
    }

    #[test]
    fn registry_same_length_prefixes_refcount() {
        let meter = Arc::new(AtomicUsize::new(0));
        let mut reg = Registry::with_budget(0, Arc::clone(&meter));
        let opts = WatchOptions::default();
        let pa = normalize_prefixes(&[b"/aa/"]);
        let pb = normalize_prefixes(&[b"/bb/"]);
        let slot_a = Slot::new(opts, 0, pa.clone(), &meter);
        let slot_b = Slot::new(opts, 0, pb.clone(), &meter);

        let id_a = reg.register(&slot_a);
        assert_eq!(reg.lens, vec![(4, 1)]);
        let id_b = reg.register(&slot_b);
        assert_eq!(reg.lens, vec![(4, 2)]);

        reg.deregister(&pa, id_a);
        assert_eq!(reg.lens, vec![(4, 1)]);
        assert_eq!(reg.watchers(), 1);

        reg.deregister(&pb, id_b);
        assert!(reg.lens.is_empty());
        assert_eq!(reg.watchers(), 0);
    }

    #[test]
    fn fanout_lazy_credit_exact_and_refund() {
        let delta = test_delta(b"/p/k", 10);
        let charge = delta.queued_charge();
        assert!(charge > 0);
        let meter = Arc::new(AtomicUsize::new(0));
        let mut reg = Registry::with_budget(charge * 10, Arc::clone(&meter));
        let opts = WatchOptions::default();
        let prefixes = normalize_prefixes(&[b"/p/"]);
        // Watcher 0 is skipped (`skip_through = 100`), watcher 1 is admitted and reserves
        // `remaining + 1 = 2` units, watcher 2 is skipped so 1 unit must be refunded.
        let s0 = Slot::new(opts, 100, prefixes.clone(), &meter);
        let s1 = Slot::new(opts, 0, prefixes.clone(), &meter);
        let s2 = Slot::new(opts, 100, prefixes, &meter);
        reg.register(&s0);
        reg.register(&s1);
        reg.register(&s2);

        let seen_during_admit = Arc::new(AtomicUsize::new(0));
        let seen_hook = Arc::clone(&seen_during_admit);
        let meter_hook = Arc::clone(&meter);
        LIVE_ADMIT_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                seen_hook.store(meter_hook.load(Ordering::Relaxed), Ordering::Relaxed);
            }));
        });

        let mut wakers = Vec::new();
        assert_eq!(reg.fanout(&delta, &mut wakers), 0);
        assert_eq!(
            seen_during_admit.load(Ordering::Relaxed),
            charge * 2,
            "must reserve exactly `remaining + 1 = 2` units when admitting watcher 1"
        );
        assert_eq!(
            meter.load(Ordering::Relaxed),
            charge,
            "unused credit must be refunded after fanout"
        );
    }

    #[test]
    fn fanout_batch_evicts_overflowed_and_charges_unbounded_meter() {
        let d1 = test_delta(b"/p/a", 10);
        let d2 = test_delta(b"/p/b", 10);
        let expected_charge = d1.queued_charge() + d2.queued_charge();
        assert!(expected_charge > 0);
        let meter = Arc::new(AtomicUsize::new(0));
        let mut reg = Registry::with_budget(0, Arc::clone(&meter));
        let prefixes = normalize_prefixes(&[b"/p/"]);
        let ok_slot = Slot::new(
            WatchOptions {
                queue_capacity: 8,
                bookmarks: false,
            },
            0,
            prefixes.clone(),
            &meter,
        );
        let small_slot = Slot::new(
            WatchOptions {
                queue_capacity: 1,
                bookmarks: false,
            },
            0,
            prefixes,
            &meter,
        );
        reg.register(&ok_slot);
        reg.register(&small_slot);

        let mut wakers = Vec::new();
        let overflowed = reg.fanout_batch(&[d1, d2], &mut wakers);
        assert_eq!(overflowed, 1);
        assert_eq!(meter.load(Ordering::Relaxed), expected_charge);
        assert_eq!(reg.watchers(), 1, "overflowed watcher must be evicted");
    }

    #[test]
    fn poll_event_step_buf_shrink_boundary() {
        let store = MvccCacher::new();
        let mut w = store.subscribe(b"/p/", store.current_revision()).unwrap();
        assert!(matches!(w.phase, Phase::Live));
        let mut cx = Context::from_waker(Waker::noop());

        // Empty `buf` in `Phase::Live`: exact boundary `== WATCH_QUEUE_SHRINK_CAP` kept.
        w.buf = VecDeque::with_capacity(WATCH_QUEUE_SHRINK_CAP);
        assert_eq!(w.buf.capacity(), WATCH_QUEUE_SHRINK_CAP);
        assert!(matches!(w.poll_event_step(&mut cx), Some(Poll::Pending)));
        assert_eq!(w.buf.capacity(), WATCH_QUEUE_SHRINK_CAP);

        // Empty `buf` below boundary kept.
        w.buf = VecDeque::with_capacity(8);
        let small_cap = w.buf.capacity();
        assert!(small_cap > 0 && small_cap < WATCH_QUEUE_SHRINK_CAP);
        assert!(matches!(w.poll_event_step(&mut cx), Some(Poll::Pending)));
        assert_eq!(w.buf.capacity(), small_cap);

        // Empty `buf` above boundary freed.
        w.buf = VecDeque::with_capacity(WATCH_QUEUE_SHRINK_CAP + 1);
        assert!(w.buf.capacity() > WATCH_QUEUE_SHRINK_CAP);
        assert!(matches!(w.poll_event_step(&mut cx), Some(Poll::Pending)));
        assert_eq!(w.buf.capacity(), 0);

        // Popping last item from `buf` in `Phase::Live`: exact boundary kept, above freed.
        w.buf = VecDeque::with_capacity(WATCH_QUEUE_SHRINK_CAP);
        w.buf.push_back(Item::bookmark(1, false));
        assert_eq!(w.buf.capacity(), WATCH_QUEUE_SHRINK_CAP);
        assert!(matches!(
            w.poll_event_step(&mut cx),
            Some(Poll::Ready(Ok(_)))
        ));
        assert!(w.buf.is_empty());
        assert_eq!(w.buf.capacity(), WATCH_QUEUE_SHRINK_CAP);

        w.buf = VecDeque::with_capacity(WATCH_QUEUE_SHRINK_CAP + 1);
        w.buf.push_back(Item::bookmark(2, false));
        assert!(w.buf.capacity() > WATCH_QUEUE_SHRINK_CAP);
        assert!(matches!(
            w.poll_event_step(&mut cx),
            Some(Poll::Ready(Ok(_)))
        ));
        assert!(w.buf.is_empty());
        assert_eq!(w.buf.capacity(), 0);
    }
}
