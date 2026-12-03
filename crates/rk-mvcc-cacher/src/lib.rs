//! # `rk-mvcc-cacher` — unified MVCC store + watch cache (ADR-013 / ADR-015 / ADR-021)
//!
//! One in-process owner for every committed object version, replacing the separate
//! `rk-mvcc` (Track 01) and `rk-cacher` (Track 02) layers:
//!
//! | piece | what it does |
//! | :--- | :--- |
//! | CoW B+tree snapshot | Persistent `Arc` B+tree with subtree counts; each commit publishes an immutable [`Snapshot`] (one `Arc` swap). `get`/`list_page`/`watch_list` readers clone the `Arc` and never contend with writers. |
//! | [`DeltaRing`] | Bounded, dense, revision-indexed history of `prev -> cur` deltas sharing the tree's `Arc<KvEntry>` buffers. Over-budget eviction advances the compaction floor. |
//! | historical reads | `get`/`list_page` at `rev < head` overlay the reverse deltas `(rev, head]` on the newest snapshot — or hit a pinned snapshot from a paginated `LIST` (bounded TTL + capacity pin table). |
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

#![warn(missing_docs)]

mod btree;
mod index;
mod ring;
mod watch;

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::Waker;
use std::time::Instant;

use bytes::Bytes;
use rk_meta_soa::LabelSelector;
use rk_store_api::{
    Clock, ExpectRev, INITIAL_REVISION, KvEntry, KvStore, ListPage, MAX_REVISION, REVISION_DIGITS, Revision, RevisionError, StoreError,
    TxnOutcome, TxnRequest, WriteOp,
};

use crate::btree::{Tree, prefix_end};
pub use crate::index::{IndexSpec, LabelExtractor};
use crate::index::SecondaryIndex;
pub use crate::ring::{DELTA_OVERHEAD_BYTES, Delta, DeltaRing, HistoryRing};
pub use crate::watch::{MvccWatch, WatchOptions};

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
}

impl Default for MvccConfig {
    fn default() -> Self {
        MvccConfig {
            ring_max_events: 65_536,
            ring_max_bytes: 2 << 20,
            watch_queue_capacity: 1024,
            pin_capacity: 64,
            pin_ttl_ns: 300 * 1_000_000_000,
        }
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
        let hi = prefix_end(prefix).map_or(self.tree.len(), |e| self.tree.rank(&e, false));
        hi - self.tree.rank(prefix, false)
    }

    /// Entries starting with `prefix`, in key order.
    pub fn iter_prefix<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = &'a Arc<KvEntry>> + 'a {
        self.tree.range_from(Bound::Included(prefix)).take_while(move |e| e.key.starts_with(prefix))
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
    /// Watchers terminated with `410 Gone` because their queue overflowed.
    pub watch_overflows: u64,
    /// Pinned `continue` snapshots.
    pub pins: usize,
    /// Historical reads served from a pinned snapshot.
    pub pin_hits: u64,
    /// Historical reads served by reverse-delta overlay.
    pub overlay_reads: u64,
    /// Rows in the secondary index.
    pub index_rows: usize,
}

/// `std::time::Instant`-backed [`Clock`] (default pin-TTL clock).
#[derive(Debug)]
struct StdClock(Instant);

impl Clock for StdClock {
    fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    fn now_wall_ns(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
    }
}

#[derive(Debug)]
struct Pin {
    snap: Arc<Snapshot>,
    expires_ns: u64,
}

/// Bounded TTL table of snapshots pinned by in-flight paginated `LIST`s.
#[derive(Debug, Default)]
struct PinTable {
    pins: VecDeque<Pin>,
}

impl PinTable {
    fn expire(&mut self, now: u64) {
        self.pins.retain(|p| p.expires_ns > now);
    }

    fn get(&mut self, rev: u64, now: u64) -> Option<Arc<Snapshot>> {
        self.expire(now);
        self.pins.iter().find(|p| p.snap.rev == rev).map(|p| p.snap.clone())
    }

    fn insert(&mut self, snap: Arc<Snapshot>, now: u64, ttl: u64, cap: usize) {
        self.expire(now);
        let expires_ns = now.saturating_add(ttl);
        if let Some(p) = self.pins.iter_mut().find(|p| p.snap.rev == snap.rev) {
            p.expires_ns = expires_ns;
            return;
        }
        self.pins.push_back(Pin { snap, expires_ns });
        while self.pins.len() > cap {
            self.pins.pop_front();
        }
    }
}

/// Scratch owned by the single writer.
#[derive(Debug, Default)]
struct WriterState {
    wakers: Vec<Waker>,
}

/// Shared store state.
pub(crate) struct Core {
    cfg: MvccConfig,
    /// Serializes commits, compaction and watcher registration.
    writer: Mutex<WriterState>,
    current: RwLock<Arc<Snapshot>>,
    pub(crate) ring: RwLock<DeltaRing>,
    pub(crate) hub: Mutex<watch::Registry>,
    pins: Mutex<PinTable>,
    index: Option<RwLock<SecondaryIndex>>,
    /// Head revision whose watch fan-out has completed.
    pub(crate) rev: AtomicU64,
    floor: AtomicU64,
    clock: Arc<dyn Clock>,
    overflows: AtomicU64,
    pin_hits: AtomicU64,
    overlay_reads: AtomicU64,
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
        f.debug_struct("MvccCacherBuilder").field("cfg", &self.cfg).finish_non_exhaustive()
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
    pub fn index(mut self, specs: Vec<IndexSpec>, extractor: impl LabelExtractor) -> Self {
        self.index = Some((specs, Box::new(extractor)));
        self
    }

    /// Build an empty store at [`INITIAL_REVISION`].
    pub fn build(self) -> MvccCacher {
        let cfg = self.cfg;
        let empty = Arc::new(Snapshot { rev: INITIAL_REVISION, tree: Tree::default() });
        MvccCacher {
            core: Arc::new(Core {
                cfg,
                writer: Mutex::new(WriterState::default()),
                current: RwLock::new(empty),
                ring: RwLock::new(DeltaRing::new(INITIAL_REVISION, cfg.ring_max_events, cfg.ring_max_bytes)),
                hub: Mutex::new(watch::Registry::default()),
                pins: Mutex::new(PinTable::default()),
                index: self.index.map(|(specs, ex)| RwLock::new(SecondaryIndex::new(specs, ex))),
                rev: AtomicU64::new(INITIAL_REVISION),
                floor: AtomicU64::new(INITIAL_REVISION),
                clock: self.clock.unwrap_or_else(|| Arc::new(StdClock(Instant::now()))),
                overflows: AtomicU64::new(0),
                pin_hits: AtomicU64::new(0),
                overlay_reads: AtomicU64::new(0),
            }),
        }
    }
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

    /// The latest published snapshot (wait-free for practical purposes: one
    /// uncontended read lock around an `Arc` clone).
    pub fn snapshot(&self) -> Arc<Snapshot> {
        read(&self.core.current).clone()
    }

    fn now(&self) -> u64 {
        self.core.clock.now_monotonic_ns()
    }

    /// Counters.
    pub fn stats(&self) -> MvccStats {
        let snap = self.snapshot();
        let (ring_events, ring_bytes) = {
            let r = read(&self.core.ring);
            (r.len(), r.charged_bytes())
        };
        MvccStats {
            rev: Revision(snap.rev),
            compacted: Revision(self.core.floor.load(Ordering::Acquire)),
            live_keys: snap.tree.len(),
            ring_events,
            ring_bytes,
            watchers: lock(&self.core.hub).watchers(),
            watch_overflows: self.core.overflows.load(Ordering::Relaxed),
            pins: lock(&self.core.pins).pins.len(),
            pin_hits: self.core.pin_hits.load(Ordering::Relaxed),
            overlay_reads: self.core.overlay_reads.load(Ordering::Relaxed),
            index_rows: self.core.index.as_ref().map_or(0, |ix| read(ix).rows()),
        }
    }

    // ------------------------------------------------------------------ writes

    /// Synchronous single-key conditional transaction.
    pub fn txn_sync(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        let core = &*self.core;
        let mut w = lock(&core.writer);
        let snap = read(&core.current).clone();
        let prev = snap.tree.get(&req.key).cloned();
        let ok = match req.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        if !ok {
            return Ok(TxnOutcome::Conflict { rev: Revision(snap.rev), current: prev.map(|p| KvEntry::clone(&p)) });
        }
        if matches!(req.op, WriteOp::Delete) && prev.is_none() {
            return Err(StoreError::NotFound);
        }
        if snap.rev >= MAX_REVISION {
            return Err(StoreError::Transient("revision space exhausted"));
        }
        let rev = Revision(snap.rev + 1);
        let cur = match req.op {
            WriteOp::Put { value, rv_offset, .. } => {
                let value = match rv_offset {
                    Some(off) => {
                        let mut buf = value.to_vec();
                        rev.patch_fixed_ascii(&mut buf, off as usize).map_err(|_| StoreError::Transient("invalid rv_offset"))?;
                        Bytes::from(buf)
                    }
                    None => value,
                };
                Some(Arc::new(KvEntry {
                    key: req.key.clone(),
                    value,
                    create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
                    mod_rev: rev,
                    version: prev.as_ref().map_or(1, |p| p.version + 1),
                }))
            }
            WriteOp::Delete => None,
        };
        let mut tree = snap.tree.clone();
        drop(snap);
        match &cur {
            Some(e) => {
                tree.upsert(e.clone());
            }
            None => {
                tree.remove(&req.key);
            }
        }
        let delta = Arc::new(Delta { rev: rev.get(), key: req.key, prev, cur });
        // 1. History first: any reader that sees snapshot `rev` finds its delta.
        let floor = write(&core.ring).push(delta.clone());
        core.floor.store(floor, Ordering::Release);
        // 2. Publish (atomically with the secondary index when configured).
        let next = Arc::new(Snapshot { rev: rev.get(), tree });
        match &core.index {
            Some(ix) => {
                let mut ix = write(ix);
                ix.apply(&delta.key, delta.cur.as_deref());
                *write(&core.current) = next;
            }
            None => *write(&core.current) = next,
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
            prev: if flags.return_prev { delta.prev.as_deref().cloned() } else { None },
            current: if flags.return_current { delta.cur.as_deref().cloned() } else { None },
        })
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
        let floor = write(&core.ring).compact(rev.get());
        core.floor.store(floor, Ordering::Release);
        lock(&core.pins).pins.retain(|p| p.snap.rev >= floor);
        Revision(floor)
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

    /// Validate `at` against the head/floor; `None` means the head itself.
    fn resolve_at(&self, snap: &Snapshot, at: Option<Revision>) -> Result<u64, StoreError> {
        let at = at.map_or(snap.rev, Revision::get);
        let floor = self.core.floor.load(Ordering::Acquire);
        if at < floor {
            return Err(StoreError::Compacted { requested: Revision(at), compacted: Revision(floor) });
        }
        if at > snap.rev {
            return Err(StoreError::Transient("requested revision is in the future"));
        }
        Ok(at)
    }

    fn pinned(&self, rev: u64) -> Option<Arc<Snapshot>> {
        let now = self.now();
        let hit = lock(&self.core.pins).get(rev, now);
        if hit.is_some() {
            self.core.pin_hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Synchronous point read at `at` (or the head).
    pub fn get_sync(&self, key: &[u8], at: Option<Revision>) -> Result<(Option<KvEntry>, Revision), StoreError> {
        let snap = self.snapshot();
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
        let value = match ring.range(at, snap.rev).find(|d| d.key.as_ref() == key) {
            Some(d) => d.prev.as_deref().cloned(),
            None => cur.map(|e| KvEntry::clone(e)),
        };
        Ok((value, Revision(at)))
    }

    /// Atomic, revision-pinned page of `prefix` plus exact `remainingItemCount`.
    ///
    /// Pages that leave more items pin their snapshot so continuations
    /// (`start_after = continue_after`, `at = Some(page.rev)`) are served in
    /// `O(log N + limit)` from the same immutable tree, independent of concurrent writes.
    pub fn list_page_counted(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<CountedPage, StoreError> {
        let head = self.snapshot();
        let at = self.resolve_at(&head, at)?;
        let lo = match start_after {
            Some(s) if s >= prefix => Bound::Excluded(s),
            _ => Bound::Included(prefix),
        };
        let limit = if limit == 0 { usize::MAX } else { limit };
        let base = if at == head.rev { Some(head.clone()) } else { self.pinned(at) };
        let (entries, more, remaining) = match &base {
            Some(snap) => {
                let (entries, more) = scan_page(&snap.tree, None, prefix, lo, limit);
                let remaining = if more { count_after(&snap.tree, None, prefix, entries.last().map(|e| e.key.as_ref())) } else { 0 };
                (entries, more, remaining)
            }
            None => {
                self.core.overlay_reads.fetch_add(1, Ordering::Relaxed);
                let overlay = {
                    let ring = read(&self.core.ring);
                    ring.check(at)?;
                    let mut ov = Overlay::new();
                    for d in ring.range(at, head.rev) {
                        if d.key.starts_with(prefix) && above(lo, &d.key) {
                            ov.entry(d.key.clone()).or_insert_with(|| d.prev.clone());
                        }
                    }
                    ov
                };
                let (entries, more) = scan_page(&head.tree, Some(&overlay), prefix, lo, limit);
                let remaining =
                    if more { count_after(&head.tree, Some(&overlay), prefix, entries.last().map(|e| e.key.as_ref())) } else { 0 };
                (entries, more, remaining)
            }
        };
        if more {
            if let Some(snap) = base {
                let cfg = self.core.cfg;
                let now = self.now();
                lock(&self.core.pins).insert(snap, now, cfg.pin_ttl_ns, cfg.pin_capacity);
            }
        }
        let continue_after = if more { entries.last().map(|e| e.key.clone()) } else { None };
        Ok(CountedPage { page: ListPage { entries, rev: Revision(at), continue_after }, remaining_item_count: remaining as u64 })
    }

    /// Release the snapshot pinned for `rev` (a client finished or abandoned paging).
    pub fn unpin(&self, rev: Revision) {
        lock(&self.core.pins).pins.retain(|p| p.snap.rev != rev.get());
    }

    /// Evaluate a label selector over the secondary index for `resource_prefix`
    /// (one of the configured [`IndexSpec`] prefixes), optionally restricted to one
    /// namespace. `None` when no index covers `resource_prefix`.
    pub fn select(&self, resource_prefix: &[u8], namespace: Option<&str>, sel: &LabelSelector) -> Option<Selected> {
        let ix = read(self.core.index.as_ref()?);
        // Publication happens under the index write lock: this pair is consistent.
        let snap = self.snapshot();
        let entries = ix.select(&snap.tree, resource_prefix, namespace, sel)?;
        Some(Selected { entries, rev: Revision(snap.rev) })
    }

    // ----------------------------------------------------------------- watches

    /// Watch `prefix` for events `> from_rev` with explicit [`WatchOptions`].
    pub fn subscribe_with(&self, prefix: &[u8], from_rev: Revision, opts: WatchOptions) -> Result<MvccWatch, StoreError> {
        let _w = lock(&self.core.writer);
        let head = read(&self.core.current).rev;
        MvccWatch::subscribe_locked(&self.core, head, prefix, from_rev.get(), opts)
    }

    /// `sendInitialEvents=true` WatchList with explicit [`WatchOptions`].
    pub fn watch_list_with(&self, prefix: &[u8], opts: WatchOptions) -> MvccWatch {
        let _w = lock(&self.core.writer);
        let snap = read(&self.core.current).clone();
        MvccWatch::watch_list_locked(&self.core, snap, prefix, opts)
    }

    fn default_watch_options(&self) -> WatchOptions {
        WatchOptions { queue_capacity: self.core.cfg.watch_queue_capacity, bookmarks: false }
    }
}

/// Collect up to `limit` live entries of `prefix` from `lo`, merging the reverse
/// overlay when reading a historical revision. Returns `(entries, more)`.
fn scan_page(tree: &Tree, overlay: Option<&Overlay>, prefix: &[u8], lo: Bound<&[u8]>, limit: usize) -> (Vec<KvEntry>, bool) {
    let mut out = Vec::new();
    let mut t = tree.range_from(lo).take_while(|e| e.key.starts_with(prefix)).peekable();
    let empty = Overlay::new();
    let mut o = overlay.unwrap_or(&empty).range::<[u8], _>((lo, Bound::Unbounded)).peekable();
    loop {
        let take_tree = match (t.peek(), o.peek()) {
            (None, None) => return (out, false),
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
                return (out, true);
            }
            out.push(KvEntry::clone(e));
        }
    }
}

/// `true` when `key` satisfies the lower bound `lo`.
fn above(lo: Bound<&[u8]>, key: &[u8]) -> bool {
    match lo {
        Bound::Included(b) => key >= b,
        Bound::Excluded(b) => key > b,
        Bound::Unbounded => true,
    }
}

/// Live keys of `prefix` strictly after `last` (`O(log N)` + overlay size).
fn count_after(tree: &Tree, overlay: Option<&Overlay>, prefix: &[u8], last: Option<&[u8]>) -> usize {
    let lo = last.unwrap_or(prefix);
    let end = prefix_end(prefix);
    let hi = end.as_deref().map_or(tree.len(), |e| tree.rank(e, false));
    let lo_rank = tree.rank(lo, last.is_some());
    let mut n = hi.saturating_sub(lo_rank) as isize;
    if let Some(ov) = overlay {
        let lo_b = if last.is_some() { Bound::Excluded(lo) } else { Bound::Included(lo) };
        for (k, v) in ov.range::<[u8], _>((lo_b, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            n += isize::from(v.is_some()) - isize::from(tree.get(k).is_some());
        }
    }
    n.max(0) as usize
}

/// Encode a `continue` token: 13-digit fixed-width snapshot RV followed by the last key.
pub fn encode_continue(rev: Revision, last_key: &[u8]) -> Result<Bytes, RevisionError> {
    let mut out = Vec::with_capacity(REVISION_DIGITS + last_key.len());
    out.extend_from_slice(&rev.to_fixed_ascii()?);
    out.extend_from_slice(last_key);
    Ok(Bytes::from(out))
}

/// Decode a token produced by [`encode_continue`] into `(rev, start_after)`.
pub fn decode_continue(token: &[u8]) -> Result<(Revision, Bytes), RevisionError> {
    if token.len() <= REVISION_DIGITS {
        return Err(RevisionError::BadWidth(token.len()));
    }
    let rev = Revision::parse_fixed(&token[..REVISION_DIGITS])?;
    Ok((rev, Bytes::copy_from_slice(&token[REVISION_DIGITS..])))
}

impl KvStore for MvccCacher {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        Revision(read(&self.core.current).rev)
    }

    fn compacted_revision(&self) -> Revision {
        Revision(self.core.floor.load(Ordering::Acquire))
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        Ok(self.current_revision())
    }

    async fn get(&self, key: &[u8], at: Option<Revision>) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.get_sync(key, at)
    }

    async fn list_page(&self, prefix: &[u8], start_after: Option<&[u8]>, limit: usize, at: Option<Revision>) -> Result<ListPage, StoreError> {
        self.list_page_counted(prefix, start_after, limit, at).map(|c| c.page)
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.txn_sync(req)
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        Ok(self.compact_sync(rev))
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
        self.subscribe_with(prefix, from_rev, self.default_watch_options())
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
        Ok(self.watch_list_with(prefix, self.default_watch_options()))
    }
}

#[cfg(test)]
mod tests;
