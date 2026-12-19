//! Typed watches over a [`WatchCursor`]: selector transitions, KEP-3157
//! WatchList bookmarks and `410 Expired` termination.
//!
//! Progress bookmarks are only offered once the initial snapshot (if any)
//! has been fully delivered, and always carry the high-water revision of
//! the events actually consumed from the cursor, never a revision the
//! client has not seen the state for (dual-prefix watches: only revisions
//! whose every transition was delivered). `sendInitialEvents=false` with
//! `resourceVersion` `""` / `"0"` starts at the current revision without a
//! snapshot.
//!
//! Selector semantics mirror the watch cache (`cacheWatcher.convertToWatchEvent`):
//! an object entering the selected set is `ADDED`, leaving it is `DELETED`
//! (carrying the previous state at the event revision), and changes outside
//! the set are dropped.

use core::any::TypeId;
use core::cmp::Reverse;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::borrow::Cow;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;

use rk_api_meta::Status;
use rk_store_api::{KvEntry, KvStore, Revision, StoreError, WatchCursor, WatchEvent};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, decode_stored, parse_rv, qr, rv_string};
use crate::selector::Selectors;

/// `k8s.io/initial-events-end` bookmark annotation.
pub const INITIAL_EVENTS_END: &str = "k8s.io/initial-events-end";

/// Upstream `410 Expired` watch message.
pub const WATCH_TOO_OLD: &str = "The resourceVersion for the provided watch is too old.";

/// Wait-until-fresh timeout for WatchList (`sendInitialEvents=true`) requests
/// whose `resourceVersion` is ahead of the store (upstream
/// `cacher/watch_cache.go` `blockTimeout = 3 * time.Second`).
pub(crate) const WATCH_FRESH_WAIT: Duration = Duration::from_secs(3);
/// Poll interval while waiting for an unrelated store write to advance the
/// global revision to a future WatchList `resourceVersion`.
const WATCH_FRESH_POLL: Duration = Duration::from_millis(50);

/// Whether a watch must obtain a linearizable [`KvStore::read_index`]
/// revision before it opens its initial snapshot or live cursor.
///
/// Upstream semantics distinguish an unset `resourceVersion` (omitted or `""`:
/// "start at most recent", served by a quorum read — `cacher.go:1313` and the
/// etcd3 watch delegation for unset RV) from `"0"` ("any", which may be served
/// from a possibly stale local cache). Every unset-RV watch — with
/// `sendInitialEvents` unset, `true`, or `false` — therefore needs the
/// barrier: an HA replica restarted after `kill -9` replays only up to its
/// lagging durable commit hint and would otherwise stream `ADDED` events and
/// bookmarks at a revision below what the cluster (and this replica) already
/// served. `"0"` and explicit revisions never call `read_index()`.
pub(crate) fn watch_needs_read_index(p: &WatchParams) -> bool {
    p.resource_version.is_empty()
}

/// Watch request parameters.
#[derive(Clone, Debug, Default)]
pub struct WatchParams {
    /// `labelSelector`.
    pub label_selector: String,
    /// `fieldSelector`.
    pub field_selector: String,
    /// `resourceVersion` to start after.
    pub resource_version: String,
    /// `sendInitialEvents`.
    pub send_initial_events: Option<bool>,
    /// `allowWatchBookmarks`.
    pub allow_bookmarks: bool,
}

/// Raw MVCC metadata carried from a pre-decode watch event so `ErasedWatch` can
/// probe and populate `WatchFrameCache` using `(resource, key, entry_mod_rev,
/// event_rev, service_ip_mode)` before decoding `KvEntry`.
#[derive(Clone, Debug)]
pub(crate) struct RawWatchMeta {
    pub(crate) key: Bytes,
    pub(crate) entry_mod_rev: u64,
    pub(crate) event_rev: u64,
    pub(crate) service_ip_mode: u8,
}

/// Outcome of polling [`KindWatch`] with an optional pre-decode frame cache
/// probe.
pub(crate) enum PolledWatch<K> {
    /// Pre-serialized frame hit in `WatchFrameCache` (object decode skipped).
    Cached(crate::rest::WatchOut),
    /// Normal decoded item plus optional [`RawWatchMeta`] for populating the
    /// pre-decode cache entry.
    Item(WatchItem<K>, Option<RawWatchMeta>),
}

#[inline]
fn service_ip_mode_byte<K: ApiKind>(families: crate::alloc::ClusterIpFamilies) -> u8 {
    if K::DEF.id != crate::registry::ResourceId::Services {
        return 0;
    }
    match families {
        crate::alloc::ClusterIpFamilies::SingleV4 => 1,
        crate::alloc::ClusterIpFamilies::SingleV6 => 2,
        crate::alloc::ClusterIpFamilies::DualV4V6 => 3,
        crate::alloc::ClusterIpFamilies::DualV6V4 => 4,
    }
}

/// One typed watch event.
#[derive(Clone, Debug, PartialEq)]
pub enum WatchItem<K> {
    /// `ADDED`.
    Added(K),
    /// `MODIFIED`.
    Modified(K),
    /// `DELETED`.
    Deleted(K),
    /// `BOOKMARK`.
    Bookmark {
        /// Progress revision.
        rev: Revision,
        /// The WatchList initial-events-end marker.
        initial_events_end: bool,
    },
    /// Terminal `ERROR`.
    Error(Box<Status>),
}

/// A kubelet watches all Pods with an exact spec.nodeName selector. Without
/// sharing, a deletion makes every node decode the same Pod just to reject
/// it. Memoize only the node comparison input from a successful full decode.
/// A hit can rule out a match, never authorize delivery or supply an object.
///
/// Key+RV pick a slot; hits check byte length + SHA-256 digest (~96 KiB table
/// instead of 8.25 MiB of copied protobuf slices). Freed when last watch drops.
pub(crate) struct PodNodes {
    slots: Box<[Mutex<Option<PodNode>>]>,
}
struct PodNode {
    digest: [u8; 32],
    value_len: u32,
    node: Box<str>,
}
fn pod_value_digest(value: &[u8]) -> Option<([u8; 32], u32)> {
    let d = ring::digest::digest(&ring::digest::SHA256, value);
    Some((
        d.as_ref().try_into().ok()?,
        u32::try_from(value.len()).ok()?,
    ))
}

struct NodeFilter {
    nodes: Arc<PodNodes>,
    required: Box<str>,
}

impl NodeFilter {
    const SLOTS: u64 = 1024;
    const MAX_VALUE: usize = 8 * 1024;
    const MAX_NAME: usize = 256;

    fn for_watch<K: ApiKind>(
        sel: &Selectors,
        shared: &Mutex<std::sync::Weak<PodNodes>>,
    ) -> Option<Self> {
        if TypeId::of::<K>() != TypeId::of::<rk_api_core::Pod>() {
            return None;
        }
        let term = sel
            .fields
            .terms
            .iter()
            .find(|t| !t.negate && t.field == "spec.nodeName")?;
        let mut weak = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let nodes = weak.upgrade().unwrap_or_else(|| {
            let nodes = Arc::new(PodNodes {
                slots: (0..Self::SLOTS).map(|_| Mutex::new(None)).collect(),
            });
            *weak = Arc::downgrade(&nodes);
            nodes
        });
        Some(Self {
            nodes,
            required: term.value.as_str().into(),
        })
    }

    fn slot(&self, entry: &KvEntry) -> Option<&Mutex<Option<PodNode>>> {
        use core::hash::{Hash, Hasher};
        if entry.value.len() > Self::MAX_VALUE {
            return None;
        }
        let mut h = std::hash::DefaultHasher::new();
        entry.key.hash(&mut h);
        entry.mod_rev.get().hash(&mut h);
        let index = usize::try_from(h.finish() % Self::SLOTS).ok()?;
        self.nodes.slots.get(index)
    }
}

/// Typed, selector-filtered watch.
pub struct KindWatch<K, W> {
    cursor: Option<W>,
    dual: Option<Box<DualWatch<W>>>,
    wait_fresh: Option<Box<WaitFresh<W>>>,
    sel: Selectors,
    node_filter: Option<NodeFilter>,
    allow_bookmarks: bool,
    hide_initial_end: bool,
    /// The initial snapshot (if any) has been delivered.
    initial_done: bool,
    pending_error: Option<Box<Status>>,
    last_rev: Revision,
    /// Minimum revision floor for live events: live events with `rev <= min_rev`
    /// are suppressed (and progress bookmarks are withheld until `last_rev >=
    /// min_rev`), supporting watches established from a future `resourceVersion`.
    min_rev: Revision,
    /// Some, not all, transitions of a live dual revision were delivered:
    /// a progress bookmark now would trail an already-delivered event.
    rev_open: bool,
    /// Cluster-configured Service IP families for `defaultOnRead` decoration
    /// (upstream `pkg/registry/core/service/storage/storage.go:124,227-326`).
    service_ip_families: crate::alloc::ClusterIpFamilies,
    _kind: PhantomData<fn() -> K>,
}

impl<K, W> core::fmt::Debug for KindWatch<K, W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KindWatch")
            .field(
                "open",
                &(self.cursor.is_some() || self.dual.is_some() || self.wait_fresh.is_some()),
            )
            .field("last_rev", &self.last_rev)
            .finish_non_exhaustive()
    }
}

/// WatchList cursor opened once the store catches up to a future target RV.
pub(crate) enum WatchListOpened<W> {
    Single(W),
    Dual(Box<DualWatch<W>>),
}

/// Store callbacks driving [`WaitFresh`] without exposing `S` in `KindWatch<K, W>`.
pub(crate) trait FreshOpener<W>: Send + Sync {
    fn current_revision(&self) -> Revision;
    fn subscribe_wake(&self, from: Revision) -> Result<W, StoreError>;
    fn open_watch_list(&self) -> Result<WatchListOpened<W>, StoreError>;
}

/// Per-alarm registration inside [`TimerHub`].
#[derive(Default)]
struct AlarmSlot {
    /// Monotonic generation bumped on every deadline change so superseded heap
    /// entries are ignored.
    generation: u64,
    /// Currently armed deadline (`None` when disarmed or already fired).
    at: Option<Instant>,
    waker: Option<Waker>,
}

/// Shared state protected by [`TimerHub::state`].
#[derive(Default)]
struct TimerState {
    slots: BTreeMap<u64, AlarmSlot>,
    /// Min-heap of `(deadline, alarm_id, generation)`.
    heap: BinaryHeap<Reverse<(Instant, u64, u64)>>,
}

impl TimerState {
    fn maybe_compact(&mut self) {
        if self.heap.len() > self.slots.len().saturating_mul(4).max(64) {
            self.heap.retain(|Reverse((_, id, generation))| {
                self.slots
                    .get(id)
                    .is_some_and(|s| s.at.is_some() && s.generation == *generation)
            });
        }
    }
}

/// Single lazily-started background timer thread shared by all [`ThreadAlarm`]
/// handles (`WaitFresh`, CRD binding recovery, and `LoopbackWatch`).
struct TimerHub {
    state: Mutex<TimerState>,
    cv: Condvar,
}

impl TimerHub {
    fn new() -> Self {
        Self {
            state: Mutex::new(TimerState::default()),
            cv: Condvar::new(),
        }
    }

    fn run(&self) {
        let mut due_wakers: Vec<Waker> = Vec::new();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            while let Some(&Reverse((at, id, generation))) = st.heap.peek() {
                let live = st
                    .slots
                    .get(&id)
                    .is_some_and(|s| s.at == Some(at) && s.generation == generation);
                if !live {
                    st.heap.pop();
                    continue;
                }
                break;
            }
            let Some(&Reverse((next_at, _, _))) = st.heap.peek() else {
                st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let now = Instant::now();
            let left = next_at.saturating_duration_since(now);
            if !left.is_zero() {
                st = match self.cv.wait_timeout(st, left) {
                    Ok((g, _)) => g,
                    Err(p) => p.into_inner().0,
                };
                continue;
            }
            while let Some(&Reverse((at, id, generation))) = st.heap.peek() {
                if at > now {
                    break;
                }
                st.heap.pop();
                if let Some(slot) = st.slots.get_mut(&id) {
                    if slot.at == Some(at) && slot.generation == generation {
                        slot.at = None;
                        if let Some(w) = slot.waker.take() {
                            due_wakers.push(w);
                        }
                    }
                }
            }
            if !due_wakers.is_empty() {
                drop(st);
                for w in due_wakers.drain(..) {
                    w.wake();
                }
                if due_wakers.capacity() > 256 {
                    due_wakers = Vec::new();
                }
                st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

static SHARED_TIMER: OnceLock<Arc<TimerHub>> = OnceLock::new();
static TIMER_INIT: Mutex<()> = Mutex::new(());
static NEXT_ALARM_ID: AtomicU64 = AtomicU64::new(1);

fn shared_timer() -> std::io::Result<&'static Arc<TimerHub>> {
    if let Some(hub) = SHARED_TIMER.get() {
        return Ok(hub);
    }
    let _init = TIMER_INIT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(hub) = SHARED_TIMER.get() {
        return Ok(hub);
    }
    let hub = Arc::new(TimerHub::new());
    let worker = Arc::clone(&hub);
    std::thread::Builder::new()
        .name("rk-watch-alarm".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || worker.run())?;
    Ok(SHARED_TIMER.get_or_init(|| hub))
}

/// Executor-agnostic, re-armable timed wake-up backed by a single lazily-started
/// global timer thread (never a tokio timer: a runtime built without
/// `enable_time` panics on one, and non-Tokio executors have no timer driver).
/// Concurrent watches share ONE OS thread total, and dropping the handle
/// cancels its registration immediately.
pub(crate) struct ThreadAlarm {
    hub: &'static Arc<TimerHub>,
    id: u64,
}

impl ThreadAlarm {
    /// Returns a handle to the shared global timer thread (starting it lazily on
    /// first use); `Err` only if the shared OS thread could not be spawned.
    pub(crate) fn spawn() -> std::io::Result<Self> {
        let hub = shared_timer()?;
        let id = NEXT_ALARM_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self { hub, id })
    }

    /// Wakes `waker` once `at` passes (replacing any earlier arming).
    pub(crate) fn arm(&self, at: Instant, waker: &Waker) {
        let mut st = self
            .hub
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev_head = st.heap.peek().map(|Reverse((t, _, _))| *t);
        let slot = st.slots.entry(self.id).or_default();
        let time_changed = slot.at != Some(at);
        if !slot.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            slot.waker = Some(waker.clone());
        }
        if time_changed {
            slot.generation = slot.generation.wrapping_add(1);
            slot.at = Some(at);
            let generation = slot.generation;
            st.heap.push(Reverse((at, self.id, generation)));
            st.maybe_compact();
            if prev_head.is_none_or(|head| at < head) {
                self.hub.cv.notify_one();
            }
        }
    }
}

impl Drop for ThreadAlarm {
    fn drop(&mut self) {
        let mut st = self
            .hub
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.slots.remove(&self.id);
        st.maybe_compact();
    }
}

/// Asynchronous wait-until-fresh state for a `sendInitialEvents=true` WatchList
/// whose `resourceVersion` is ahead of the store (upstream
/// `cacher.waitUntilWatchCacheFreshAndForceAllEvents`).
pub(crate) struct WaitFresh<W> {
    target: Revision,
    deadline: Instant,
    opener: Box<dyn FreshOpener<W>>,
    wake: Option<W>,
    alarm: Option<ThreadAlarm>,
    spawn_alarm: fn() -> std::io::Result<ThreadAlarm>,
}

impl<W: WatchCursor> WaitFresh<W> {
    pub(crate) fn new(target: Revision, opener: Box<dyn FreshOpener<W>>, wait: Duration) -> Self {
        let head = opener.current_revision();
        let wake = opener.subscribe_wake(head).ok();
        Self {
            target,
            deadline: Instant::now() + wait,
            opener,
            wake,
            alarm: None,
            spawn_alarm: ThreadAlarm::spawn,
        }
    }

    fn arm_alarm(&mut self, at: Instant, waker: &Waker) -> Result<(), Box<Status>> {
        if self.alarm.is_none() {
            match (self.spawn_alarm)() {
                Ok(a) => self.alarm = Some(a),
                Err(e) => {
                    self.wake = None;
                    let mut status = error_status(&StoreError::Transient(
                        "failed to start watch freshness timer",
                    ));
                    status.message = format!("{}: {e}", status.message);
                    return Err(status);
                }
            }
        }
        if let Some(alarm) = &self.alarm {
            alarm.arm(at, waker);
        }
        Ok(())
    }

    /// Polls only the freshness deadline without opening the WatchList cursor
    /// (used while CRD binding recovery is withholding custom-resource events).
    /// Returns `Poll::Ready(status)` if the freshness deadline expires (or the
    /// alarm thread cannot be started), and stays `Poll::Pending` otherwise.
    pub(crate) fn poll_deadline(&mut self, cx: &mut Context<'_>) -> Poll<Box<Status>> {
        let cur = self.opener.current_revision();
        if cur >= self.target {
            self.wake = None;
            self.alarm = None;
            return Poll::Pending;
        }
        let now = Instant::now();
        if now >= self.deadline {
            self.wake = None;
            self.alarm = None;
            return Poll::Ready(Box::new(
                ApiError::too_large_resource_version(self.target.get(), cur.get()).into_status(),
            ));
        }
        if let Err(status) = self.arm_alarm(self.deadline, cx.waker()) {
            return Poll::Ready(status);
        }
        Poll::Pending
    }

    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<WatchListOpened<W>, Box<Status>>> {
        loop {
            let cur = self.opener.current_revision();
            if cur >= self.target {
                self.wake = None;
                self.alarm = None;
                return Poll::Ready(self.opener.open_watch_list().map_err(|e| error_status(&e)));
            }
            let now = Instant::now();
            if now >= self.deadline {
                self.wake = None;
                self.alarm = None;
                return Poll::Ready(Err(Box::new(
                    ApiError::too_large_resource_version(self.target.get(), cur.get())
                        .into_status(),
                )));
            }
            if let Some(wake) = self.wake.as_mut() {
                match wake.poll_event(cx) {
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(_)) => {
                        let cur = self.opener.current_revision();
                        if cur >= self.target {
                            continue;
                        }
                        self.wake = self.opener.subscribe_wake(cur).ok();
                        continue;
                    }
                    Poll::Pending => {}
                }
            }
            let next = self.deadline.min(now + WATCH_FRESH_POLL);
            if let Err(status) = self.arm_alarm(next, cx.waker()) {
                return Poll::Ready(Err(status));
            }
            return Poll::Pending;
        }
    }
}

struct StoreWatchOpener<S> {
    store: Arc<S>,
    prefix: String,
    legacy_prefix: Option<String>,
}

impl<S: KvStore> FreshOpener<S::Watch> for StoreWatchOpener<S> {
    fn current_revision(&self) -> Revision {
        self.store.current_revision()
    }

    fn subscribe_wake(&self, from: Revision) -> Result<S::Watch, StoreError> {
        match self.legacy_prefix.as_deref() {
            Some(legacy) => self
                .store
                .subscribe_prefixes(&[self.prefix.as_bytes(), legacy.as_bytes()], from),
            None => self.store.subscribe(self.prefix.as_bytes(), from),
        }
    }

    fn open_watch_list(&self) -> Result<WatchListOpened<S::Watch>, StoreError> {
        match self.legacy_prefix.as_deref() {
            Some(legacy) => {
                let cursor = self
                    .store
                    .watch_list_prefixes(&[self.prefix.as_bytes(), legacy.as_bytes()])?;
                let reader = Box::new(StoreReader(Arc::clone(&self.store)));
                Ok(WatchListOpened::Dual(Box::new(DualWatch::new(
                    cursor,
                    self.prefix.clone(),
                    legacy.to_owned(),
                    reader,
                    true,
                    Revision(0),
                ))))
            }
            None => self
                .store
                .watch_list(self.prefix.as_bytes())
                .map(WatchListOpened::Single),
        }
    }
}

/// Subscribes for live events after `requested`, passing `requested` straight
/// through to [`KvStore::subscribe_prefixes_from_or_future`] so stores that
/// support a future skip floor drop writes `<= requested` before queue
/// accounting (and retrying if a fallback store compacted its head mid-call).
pub(crate) fn subscribe_from_or_future<W>(
    current_rev: impl Fn() -> Revision,
    sub: impl Fn(Revision) -> Result<W, StoreError>,
    requested: Revision,
) -> Result<(W, Revision), StoreError> {
    for attempt in 0..3 {
        let head = current_rev();
        let from = requested.min(head);
        match sub(requested) {
            Ok(c) => return Ok((c, from)),
            Err(StoreError::Compacted { .. }) if from < requested && attempt + 1 < 3 => continue,
            Err(e) => return Err(e),
        }
    }
    let from = requested.min(current_rev());
    sub(requested).map(|c| (c, from))
}

/// Logical step produced by [`DualWatch`] across a primary prefix and its
/// pre-upgrade legacy prefix (primary keys always shadow legacy keys).
enum DualStep {
    /// One logical transition. Never advances progress by itself: a live
    /// revision's transitions are always followed by its [`DualStep::Progress`].
    Transition {
        prev: Option<KvEntry>,
        cur: Option<KvEntry>,
        rev: Revision,
    },
    Bookmark {
        rev: Revision,
        initial_events_end: bool,
    },
    /// Every transition of revision `rev` has been emitted: progress may
    /// advance to it.
    Progress(Revision),
}

/// Owned, revision-pinned point read of one key.
type PointReadFuture =
    Pin<Box<dyn Future<Output = Result<Option<KvEntry>, StoreError>> + Send + 'static>>;

/// Revision-pinned point reads a [`DualWatch`] resolves companion keys with.
trait PointRead: Send + Sync {
    /// `key` as of revision `at` (`Err(Compacted)` once `at` is gone).
    fn read_at(&self, key: Bytes, at: Revision) -> PointReadFuture;
}

/// [`PointRead`] over a shared [`KvStore`].
struct StoreReader<S>(Arc<S>);

impl<S: KvStore> PointRead for StoreReader<S> {
    fn read_at(&self, key: Bytes, at: Revision) -> PointReadFuture {
        let store = Arc::clone(&self.0);
        Box::pin(async move { store.get(&key, Some(at)).await.map(|(entry, _)| entry) })
    }
}

/// Net change of one physical key within one revision: its pre-batch
/// (`rev - 1`) and final (`rev`) states, however many times the batch wrote it.
struct KeyChange {
    pre: Option<KvEntry>,
    post: Option<KvEntry>,
}

/// Both halves of one logical object touched in one revision (`None`: that
/// half was not written in the revision, so its state is unchanged).
#[derive(Default)]
struct PairChange {
    primary: Option<KeyChange>,
    legacy: Option<KeyChange>,
}

/// Live events of one revision, buffered until the cursor reports the
/// revision complete ([`WatchCursor::rev_has_more`]).
struct OpenRev {
    rev: Revision,
    /// Touched logical objects by relative key (sorted: deterministic output).
    keys: BTreeMap<Vec<u8>, PairChange>,
}

/// A complete revision being turned into logical transitions.
struct Closing {
    rev: Revision,
    keys: std::collections::btree_map::IntoIter<Vec<u8>, PairChange>,
}

/// A companion-key lookup the next [`DualStep`] waits on.
enum Lookup {
    /// A logical object changed at `rev` with exactly one half written: the
    /// other (unchanged) half is read at `rev`.
    Live {
        rev: Revision,
        change: Box<PairChange>,
    },
    /// Out-of-order legacy WatchList snapshot entry: emitted only when the
    /// primary key is absent at the snapshot revision.
    VerifyInitial { entry: KvEntry },
}

/// A pending [`Lookup`] and its point read.
struct InFlight {
    lookup: Lookup,
    fut: PointReadFuture,
}

/// WatchList (`sendInitialEvents=true`) snapshot merge state: `O(L)` in the
/// number of pre-upgrade legacy keys, never in the number of primary keys.
#[derive(Default)]
struct InitialMerge {
    /// Legacy snapshot entries not yet emitted, by relative key.
    legacy: BTreeMap<String, KvEntry>,
    /// Legacy snapshot entries that arrived after a primary entry with a
    /// greater-or-equal relative key (out of key order): verified against
    /// the primary key at the snapshot revision before being emitted.
    late: VecDeque<KvEntry>,
    /// Greatest primary relative key emitted so far.
    primary_floor: Option<String>,
    /// The snapshot revision, once its `initial-events-end` bookmark arrived.
    end_rev: Option<Revision>,
}

/// `true` when two optional states are the same stored version.
fn same_version(a: Option<&KvEntry>, b: Option<&KvEntry>) -> bool {
    match (a, b) {
        (None, None) => true,
        // Cheap revision mismatch first: a changed revision never shares a
        // version, so the key bytes are only compared when they may match.
        (Some(a), Some(b)) => a.mod_rev == b.mod_rev && a.key == b.key,
        _ => false,
    }
}

/// Records one write of a logical object's `primary` (or legacy) half in the
/// open revision: the first write keeps its pre-batch state, a repeated write
/// in the same revision only moves the final state.
fn record_half(pair: &mut PairChange, primary: bool, pre: Option<KvEntry>, post: Option<KvEntry>) {
    let half = if primary {
        &mut pair.primary
    } else {
        &mut pair.legacy
    };
    match half {
        // Repeated write in one revision: keep the pre-batch state.
        Some(change) => change.post = post,
        None => *half = Some(KeyChange { pre, post }),
    }
}

/// [`crate::pipeline::rel_key`] without the copy: the same text, borrowed
/// from `key` unless it is not valid UTF-8 (then lossily converted, exactly
/// like `rel_key`).
fn rel_key_str<'k>(key: &'k [u8], prefix: &str) -> Cow<'k, str> {
    String::from_utf8_lossy(key.strip_prefix(prefix.as_bytes()).unwrap_or(key))
}

/// One watch over a primary prefix and its pre-upgrade legacy prefix with
/// primary-key precedence (Events: `/registry/events/` and
/// `/registry/events.k8s.io/events/`).
///
/// * **One exact cursor.** A single store cursor registered on exactly the
///   two prefixes ([`KvStore::subscribe_prefixes`]) yields both halves in one
///   revision-ordered stream, so other namespaces never reach (or overflow)
///   this watcher's queue. Keys under neither prefix (a common-prefix
///   fallback store) only count towards their revision.
/// * **Whole revisions.** Live events are buffered until the cursor reports
///   their revision complete ([`WatchCursor::rev_has_more`]); then repeated
///   writes to each physical key are coalesced into its pre-batch / final
///   states, primary-over-legacy precedence is resolved once per logical
///   object, and exactly the committed transitions are emitted, followed by
///   one [`DualStep::Progress`]. Progress therefore never passes a revision
///   with an undelivered (or `Pending`) half, and intermediate in-batch states
///   are never emitted.
/// * **No per-key state.** A half not written in the revision is resolved
///   with one exact-revision point read (`O(1)` in the store's key-indexed
///   history), so subscribing never lists, never takes a WatchList snapshot
///   slot, and holds memory bounded by one revision. A compacted companion
///   read surfaces as `410 Gone`.
/// * **WatchList.** The snapshot streams in key order: legacy entries are
///   buffered (`O(L)`) and merged in key order with the primary entries,
///   shadowed duplicates dropped, then the `initial-events-end` bookmark.
pub(crate) struct DualWatch<W> {
    cursor: W,
    primary_prefix: String,
    legacy_prefix: String,
    reader: Box<dyn PointRead>,
    initial: Option<Box<InitialMerge>>,
    inflight: Option<InFlight>,
    /// Live revision still being received from the cursor.
    open: Option<OpenRev>,
    /// Complete revision being resolved.
    closing: Option<Closing>,
    /// Event received after a revision boundary the cursor did not signal
    /// (a bookmark or a newer revision while one was open): processed once
    /// the open revision is resolved.
    carry: Option<(WatchEvent, bool)>,
    ready: VecDeque<DualStep>,
    /// Skip live revisions `<= min_rev` without buffering or companion reads.
    min_rev: Revision,
}

impl<W: WatchCursor> DualWatch<W> {
    fn new(
        cursor: W,
        primary_prefix: String,
        legacy_prefix: String,
        reader: Box<dyn PointRead>,
        watch_list: bool,
        min_rev: Revision,
    ) -> Self {
        Self {
            cursor,
            primary_prefix,
            legacy_prefix,
            reader,
            initial: watch_list.then(Box::default),
            inflight: None,
            open: None,
            closing: None,
            carry: None,
            ready: VecDeque::new(),
            min_rev,
        }
    }

    /// Relative key (borrowed from `key`) and primary/legacy side of a stored
    /// key. The caller copies it only when the revision's buffer has no entry
    /// for it yet.
    fn side_of<'k>(&self, key: &'k [u8]) -> Option<(&'k [u8], bool)> {
        match key.strip_prefix(self.primary_prefix.as_bytes()) {
            Some(rel) => Some((rel, true)),
            None => key
                .strip_prefix(self.legacy_prefix.as_bytes())
                .map(|rel| (rel, false)),
        }
    }

    /// The other half's key for `key` (primary <-> legacy).
    fn companion(&self, key: &[u8]) -> Bytes {
        let (from, to) = if key.starts_with(self.primary_prefix.as_bytes()) {
            (&self.primary_prefix, &self.legacy_prefix)
        } else {
            (&self.legacy_prefix, &self.primary_prefix)
        };
        let rel = key.get(from.len()..).unwrap_or_default();
        let mut out = Vec::with_capacity(to.len() + rel.len());
        out.extend_from_slice(to.as_bytes());
        out.extend_from_slice(rel);
        Bytes::from(out)
    }

    /// Whether any lower-RV state is still buffered or in flight (pending
    /// companion-key point read, open multi-key revision, closing transitions,
    /// carried event, ready steps, or initial snapshot merge).
    fn has_pending_work(&self) -> bool {
        self.inflight.is_some()
            || self.open.is_some()
            || self.closing.is_some()
            || self.carry.is_some()
            || !self.ready.is_empty()
            || self.initial.is_some()
    }

    fn poll_step(&mut self, cx: &mut Context<'_>) -> Poll<Result<DualStep, StoreError>> {
        loop {
            if let Some(step) = self.ready.pop_front() {
                return Poll::Ready(Ok(step));
            }
            if let Some(inflight) = self.inflight.as_mut() {
                let found = match inflight.fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        self.inflight = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(found)) => found,
                };
                if let Some(done) = self.inflight.take() {
                    self.resolve(done.lookup, found);
                }
                continue;
            }
            if let Some(closing) = self.closing.as_mut() {
                let rev = closing.rev;
                match closing.keys.next() {
                    Some((rel, change)) => self.close_key(rev, &rel, change),
                    None => {
                        self.closing = None;
                        self.ready.push_back(DualStep::Progress(rev));
                    }
                }
                continue;
            }
            if let Some((ev, more)) = self.carry.take() {
                self.on_live(ev, more);
                continue;
            }
            if let Some(end_rev) = self.initial.as_ref().and_then(|i| i.end_rev) {
                let next = self.initial.as_mut().and_then(|i| i.late.pop_front());
                if let Some(entry) = next {
                    let key = self.companion(&entry.key);
                    self.inflight = Some(InFlight {
                        fut: self.reader.read_at(key, end_rev),
                        lookup: Lookup::VerifyInitial { entry },
                    });
                } else {
                    self.initial = None;
                    self.ready.push_back(DualStep::Bookmark {
                        rev: end_rev,
                        initial_events_end: true,
                    });
                }
                continue;
            }
            let ev = match self.cursor.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(ev)) => ev,
            };
            if self.initial.is_some() {
                self.on_initial(ev);
            } else {
                let more = self.cursor.rev_has_more();
                self.on_live(ev, more);
            }
        }
    }

    /// Resolves one logical object of complete revision `rev`: directly when
    /// both halves were written (or the primary existed throughout), else
    /// after one point read of the unwritten half at `rev`.
    fn close_key(&mut self, rev: Revision, rel: &[u8], change: PairChange) {
        let read = match (&change.primary, &change.legacy) {
            (Some(p), None) if p.pre.is_none() || p.post.is_none() => {
                Some(self.legacy_prefix.as_bytes().to_vec())
            }
            (None, Some(_)) => Some(self.primary_prefix.as_bytes().to_vec()),
            _ => None,
        };
        match read {
            Some(mut key) => {
                key.extend_from_slice(rel);
                // Only a pending companion read keeps the change alive, so
                // only then is it boxed (the common both-halves case resolves
                // inline, allocating nothing).
                self.inflight = Some(InFlight {
                    fut: self.reader.read_at(Bytes::from(key), rev),
                    lookup: Lookup::Live {
                        rev,
                        change: Box::new(change),
                    },
                });
            }
            None => self.resolve_live(rev, change, None),
        }
    }

    fn resolve(&mut self, lookup: Lookup, found: Option<KvEntry>) {
        match lookup {
            Lookup::Live { rev, change } => self.resolve_live(rev, *change, found),
            Lookup::VerifyInitial { entry } => {
                if found.is_none() {
                    let rev = entry.mod_rev;
                    self.ready.push_back(DualStep::Transition {
                        prev: None,
                        cur: Some(entry),
                        rev,
                    });
                }
            }
        }
    }

    /// Emits one logical object's transition from its buffered halves and the
    /// companion key's state at `rev` (`found`).
    fn resolve_live(&mut self, rev: Revision, change: PairChange, found: Option<KvEntry>) {
        let PairChange { primary, legacy } = change;
        let (prev, cur) = match (primary, legacy) {
            (Some(p), Some(l)) => (p.pre.or(l.pre), p.post.or(l.post)),
            // `found`: the unwritten legacy copy (unchanged at `rev`),
            // visible wherever the primary is absent. Both halves unset
            // means the logical object did not change at all.
            (Some(p), None) => match (p.pre, p.post) {
                (None, None) => return,
                (Some(pre), post) => (Some(pre), post.or(found)),
                (None, Some(post)) => (found, Some(post)),
            },
            // A primary copy live at `rev` shadows the legacy copy on
            // both sides of the revision.
            (None, Some(_)) if found.is_some() => return,
            (None, Some(l)) => (l.pre, l.post),
            (None, None) => return,
        };
        if !same_version(prev.as_ref(), cur.as_ref()) {
            self.ready
                .push_back(DualStep::Transition { prev, cur, rev });
        }
    }

    /// Starts resolving the open revision (if any).
    fn close_open(&mut self) {
        if let Some(open) = self.open.take() {
            self.closing = Some(Closing {
                rev: open.rev,
                keys: open.keys.into_iter(),
            });
        }
    }

    /// One live cursor event; `more`: the cursor has more events of its revision.
    fn on_live(&mut self, ev: WatchEvent, more: bool) {
        let rev = ev.rev();
        if let WatchEvent::Bookmark {
            rev,
            initial_events_end,
        } = ev
        {
            if self.open.is_some() {
                self.close_open();
                self.carry = Some((
                    WatchEvent::Bookmark {
                        rev,
                        initial_events_end,
                    },
                    more,
                ));
                return;
            }
            if !initial_events_end && rev < self.min_rev {
                return;
            }
            self.ready.push_back(DualStep::Bookmark {
                rev,
                initial_events_end,
            });
            return;
        }
        if rev <= self.min_rev {
            if !more {
                self.ready.push_back(DualStep::Progress(rev));
            }
            return;
        }
        let boundary = self.open.as_ref().is_some_and(|o| o.rev != rev);
        if boundary && self.open.is_some() {
            // The cursor moved past the open revision without saying so:
            // resolve it first, then come back for `ev`.
            self.close_open();
            self.carry = Some((ev, more));
            return;
        }
        let (pre, post) = match ev {
            WatchEvent::Bookmark { .. } => return,
            WatchEvent::Added { entry } => (None, Some(entry)),
            WatchEvent::Modified { entry, prev } => (Some(Arc::unwrap_or_clone(prev)), Some(entry)),
            WatchEvent::Deleted { prev, .. } => (Some(prev), None),
        };
        // The written key: the new state's, or the deleted state's.
        let side = post
            .as_ref()
            .or(pre.as_ref())
            .and_then(|e| self.side_of(&e.key));
        let open = self.open.get_or_insert_with(|| OpenRev {
            rev,
            keys: BTreeMap::new(),
        });
        // A key under neither prefix only belongs to the revision.
        if let Some((rel, primary)) = side {
            // Look the borrowed relative key up first: only a logical object
            // not yet touched in this revision copies its key into the buffer.
            match open.keys.get_mut(rel) {
                Some(pair) => record_half(pair, primary, pre, post),
                None => record_half(
                    open.keys.entry(rel.to_vec()).or_default(),
                    primary,
                    pre,
                    post,
                ),
            }
        }
        if !more {
            self.close_open();
        }
    }

    fn on_initial(&mut self, ev: WatchEvent) {
        let Some(init) = self.initial.as_deref_mut() else {
            return;
        };
        let entry = match ev {
            WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => entry,
            WatchEvent::Deleted { prev, .. } => {
                if prev.key.starts_with(self.legacy_prefix.as_bytes()) {
                    init.legacy
                        .remove(&*rel_key_str(&prev.key, &self.legacy_prefix));
                }
                return;
            }
            WatchEvent::Bookmark {
                rev,
                initial_events_end: true,
            } => {
                // Everything still buffered sorts after the last primary key.
                for (_, entry) in core::mem::take(&mut init.legacy) {
                    let rev = entry.mod_rev;
                    self.ready.push_back(DualStep::Transition {
                        prev: None,
                        cur: Some(entry),
                        rev,
                    });
                }
                init.end_rev = Some(rev);
                return;
            }
            WatchEvent::Bookmark { .. } => return,
        };
        if entry.key.starts_with(self.primary_prefix.as_bytes()) {
            {
                // Borrowed from the entry's key: never copied per entry.
                let rel = rel_key_str(&entry.key, &self.primary_prefix);
                // Flush legacy entries sorting before this primary key, and
                // drop the one it shadows.
                let rest = init.legacy.split_off(&*rel);
                for (_, leg) in core::mem::replace(&mut init.legacy, rest) {
                    let rev = leg.mod_rev;
                    self.ready.push_back(DualStep::Transition {
                        prev: None,
                        cur: Some(leg),
                        rev,
                    });
                }
                init.legacy.remove(&*rel);
                // Raise the floor in place (its buffer is reused).
                if init.primary_floor.as_deref().is_none_or(|f| f < &*rel) {
                    match init.primary_floor.as_mut() {
                        Some(floor) => {
                            floor.clear();
                            floor.push_str(&rel);
                        }
                        None => init.primary_floor = Some(rel.into_owned()),
                    }
                }
            }
            let rev = entry.mod_rev;
            self.ready.push_back(DualStep::Transition {
                prev: None,
                cur: Some(entry),
                rev,
            });
        } else if entry.key.starts_with(self.legacy_prefix.as_bytes()) {
            let rel = rel_key_str(&entry.key, &self.legacy_prefix);
            if init.primary_floor.as_deref().is_some_and(|f| *rel <= *f) {
                drop(rel);
                init.late.push_back(entry);
            } else {
                // Only a buffered legacy entry owns its relative key.
                let rel = rel.into_owned();
                init.legacy.insert(rel, entry);
            }
        }
    }
}

/// In-stream `ERROR` status of a failed watch cursor. A compacted start or
/// cursor is the cacher's `410 Expired` `too old resource version: X (Y)`
/// (upstream `watch_cache_history.go:236-237`, returned in-stream by
/// `cacher.go:635-640`), via [`ApiError::store`].
#[cold]
#[inline(never)]
pub(crate) fn error_status(e: &StoreError) -> Box<Status> {
    let err = ApiError::store(rk_api_meta::GroupResource::new("", ""), "", e);
    Box::new(err.into_status())
}

/// Bookmark object for kind `K` at `rev`.
pub fn bookmark_object<K: ApiKind>(rev: Revision, initial_events_end: bool) -> K {
    let mut b = K::default();
    b.stamp_type_meta();
    let m = b.meta_mut();
    m.resource_version = rv_string(rev);
    if initial_events_end {
        let mut a = BTreeMap::new();
        a.insert(INITIAL_EVENTS_END.to_owned(), "true".to_owned());
        m.annotations = Some(a);
    }
    b
}

impl<K: ApiKind, W: WatchCursor> KindWatch<K, W> {
    fn new(
        cursor: Option<W>,
        sel: Selectors,
        p: &WatchParams,
        hide_initial_end: bool,
        start: Option<Revision>,
        min_rev: Revision,
        service_ip_families: crate::alloc::ClusterIpFamilies,
    ) -> Self {
        Self {
            cursor,
            dual: None,
            wait_fresh: None,
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: start.is_some(),
            pending_error: None,
            last_rev: start.unwrap_or(Revision(0)),
            min_rev,
            rev_open: false,
            service_ip_families,
            node_filter: None,
            _kind: PhantomData,
        }
    }

    fn new_dual(
        dual: DualWatch<W>,
        sel: Selectors,
        p: &WatchParams,
        hide_initial_end: bool,
        start: Option<Revision>,
        min_rev: Revision,
        service_ip_families: crate::alloc::ClusterIpFamilies,
    ) -> Self {
        Self {
            cursor: None,
            dual: Some(Box::new(dual)),
            wait_fresh: None,
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: start.is_some(),
            pending_error: None,
            last_rev: start.unwrap_or(Revision(0)),
            min_rev,
            rev_open: false,
            service_ip_families,
            node_filter: None,
            _kind: PhantomData,
        }
    }

    fn waiting_fresh(
        wait: WaitFresh<W>,
        sel: Selectors,
        p: &WatchParams,
        hide_initial_end: bool,
        service_ip_families: crate::alloc::ClusterIpFamilies,
    ) -> Self {
        Self {
            cursor: None,
            dual: None,
            wait_fresh: Some(Box::new(wait)),
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: false,
            pending_error: None,
            last_rev: Revision(0),
            min_rev: Revision(0),
            rev_open: false,
            service_ip_families,
            node_filter: None,
            _kind: PhantomData,
        }
    }

    fn failed(e: Box<Status>, start: Revision) -> Self {
        Self {
            cursor: None,
            dual: None,
            wait_fresh: None,
            sel: Selectors::default(),
            allow_bookmarks: false,
            hide_initial_end: false,
            initial_done: false,
            pending_error: Some(e),
            last_rev: start,
            min_rev: Revision(0),
            rev_open: false,
            service_ip_families: crate::alloc::ClusterIpFamilies::SingleV4,
            node_filter: None,
            _kind: PhantomData,
        }
    }

    /// Revision of the last delivered event (progress for bookmarks).
    pub fn last_revision(&self) -> Revision {
        self.last_rev
    }

    /// Advances progress to the highest revision `<= rev` that the underlying
    /// cursor explicitly confirms drained via
    /// [`WatchCursor::confirmed_progress`].
    ///
    /// Callers sample `rev` from [`KvStore::watch_progress_revision`]
    /// **before** the [`Self::poll_item`] that just returned `Pending`. Cursors
    /// that cannot confirm drained progress (the default `None`, e.g.
    /// buffering/reordering cursors) keep event-only progress; dual-prefix
    /// watches also keep event-only progress.
    pub fn observe_progress(&mut self, rev: Revision) {
        if self.dual.is_some()
            || !self.initial_done
            || self.rev_open
            || self.pending_error.is_some()
            || self.wait_fresh.is_some()
        {
            return;
        }
        let Some(confirmed) = self
            .cursor
            .as_ref()
            .filter(|c| !c.rev_has_more() && !c.is_closed())
            .and_then(|c| c.confirmed_progress(rev))
        else {
            return;
        };
        self.last_rev = self.last_rev.max(confirmed.min(rev));
    }

    /// Whether an idle progress tick may drain the cursor and advance progress
    /// via [`Self::observe_progress`]: bookmarks opted in, initial snapshot
    /// finished, single-prefix open cursor with no pending error or fresh wait.
    pub(crate) fn can_observe_progress(&self) -> bool {
        self.allow_bookmarks
            && self.initial_done
            && self.wait_fresh.is_none()
            && self.dual.is_none()
            && self.pending_error.is_none()
            && self.cursor.as_ref().is_some_and(|c| !c.is_closed())
    }

    /// Whether a periodic progress bookmark may be sent now: requested, the
    /// underlying cursor is still open and on a revision boundary, the initial
    /// snapshot (if any) is fully delivered, the store has reached any
    /// requested future `resourceVersion`, and no revision is partially
    /// delivered.
    pub fn bookmarks_allowed(&self) -> bool {
        let open = self
            .cursor
            .as_ref()
            .is_some_and(|c| !c.is_closed() && !c.rev_has_more())
            || self.dual.as_ref().is_some_and(|d| !d.cursor.is_closed());
        open && self.allow_bookmarks
            && self.initial_done
            && !self.rev_open
            && self.last_rev >= self.min_rev
            && self.pending_error.is_none()
            && self.wait_fresh.is_none()
            && self.dual.as_ref().is_none_or(|d| !d.has_pending_work())
    }

    /// The initial snapshot (if any) has been delivered.
    pub fn initial_events_done(&self) -> bool {
        self.initial_done
    }

    /// Whether the watch is waiting for the store to reach a future RV before
    /// opening its WatchList snapshot.
    pub fn is_waiting_fresh(&self) -> bool {
        self.wait_fresh.is_some()
    }

    /// Polls the next event; `Ready(None)` once the watch has terminated.
    pub fn poll_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchItem<K>>> {
        match self.poll_item_with_probe(cx, |_, _| None) {
            Poll::Pending | Poll::Ready(Some(PolledWatch::Cached(_))) => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(PolledWatch::Item(item, _))) => Poll::Ready(Some(item)),
        }
    }

    /// Polls the next event, running `probe` on `sel.is_everything()` events
    /// BEFORE calling `decode_stored::<K>` so `(N-1)/N` concurrent watchers
    /// skip protobuf decoding entirely on a `WatchFrameCache` hit.
    pub(crate) fn poll_item_with_probe<F>(
        &mut self,
        cx: &mut Context<'_>,
        mut probe: F,
    ) -> Poll<Option<PolledWatch<K>>>
    where
        F: FnMut(rk_wire::EventType, &RawWatchMeta) -> Option<crate::rest::WatchOut>,
    {
        loop {
            if let Some(e) = self.pending_error.take() {
                self.cursor = None;
                self.dual = None;
                self.wait_fresh = None;
                return Poll::Ready(Some(PolledWatch::Item(WatchItem::Error(e), None)));
            }
            if let Some(wait) = self.wait_fresh.as_mut() {
                match wait.poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(WatchListOpened::Single(c))) => {
                        self.wait_fresh = None;
                        self.cursor = Some(c);
                    }
                    Poll::Ready(Ok(WatchListOpened::Dual(d))) => {
                        self.wait_fresh = None;
                        self.dual = Some(d);
                    }
                    Poll::Ready(Err(status)) => {
                        self.wait_fresh = None;
                        self.pending_error = Some(status);
                    }
                }
                continue;
            }
            if let Some(dual) = self.dual.as_mut() {
                match dual.poll_step(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(StoreError::Transient(why)))
                        if why == rk_store_api::WATCH_OVERFLOWED =>
                    {
                        self.dual = None;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(e)) => {
                        self.pending_error = Some(error_status(&e));
                        self.dual = None;
                    }
                    Poll::Ready(Ok(step)) => {
                        if let Some(polled) = self.map_dual_step(step, &mut probe) {
                            return Poll::Ready(Some(polled));
                        }
                    }
                }
                continue;
            }
            let Some(cursor) = self.cursor.as_mut() else {
                return Poll::Ready(None);
            };
            match cursor.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(StoreError::Transient(why)))
                    if why == rk_store_api::WATCH_OVERFLOWED =>
                {
                    // Slow-consumer overflow while history is still retained:
                    // close the watch cleanly without an in-stream 410 ERROR
                    // (upstream `cache_watcher.go:186`).
                    self.cursor = None;
                    return Poll::Ready(None);
                }
                Poll::Ready(Err(e)) => self.pending_error = Some(error_status(&e)),
                Poll::Ready(Ok(ev)) => {
                    let more = cursor.rev_has_more();
                    if let Some(polled) = self.map_event(ev, more, &mut probe) {
                        return Poll::Ready(Some(polled));
                    }
                }
            }
        }
    }

    fn map_dual_step<F>(&mut self, step: DualStep, probe: &mut F) -> Option<PolledWatch<K>>
    where
        F: FnMut(rk_wire::EventType, &RawWatchMeta) -> Option<crate::rest::WatchOut>,
    {
        match step {
            DualStep::Bookmark {
                rev,
                initial_events_end,
            } => {
                if !initial_events_end && rev < self.min_rev {
                    return None;
                }
                let show = if initial_events_end {
                    self.initial_done = true;
                    !self.hide_initial_end
                } else {
                    self.allow_bookmarks && self.initial_done
                };
                if self.initial_done {
                    self.last_rev = self.last_rev.max(rev);
                }
                show.then_some(PolledWatch::Item(
                    WatchItem::Bookmark {
                        rev,
                        initial_events_end,
                    },
                    None,
                ))
            }
            // Progress through a live revision only advances at its
            // `Progress` step, once every transition of it was emitted.
            DualStep::Transition { prev, cur, rev } => {
                if self.initial_done && rev <= self.min_rev {
                    return None;
                }
                self.rev_open = self.initial_done;
                self.transition(prev.as_ref(), cur.as_ref(), rev, probe)
            }
            DualStep::Progress(rev) => {
                self.rev_open = false;
                if self.initial_done {
                    self.last_rev = self.last_rev.max(rev);
                }
                None
            }
        }
    }

    /// Non-blocking poll.
    pub fn try_next(&mut self) -> Option<WatchItem<K>> {
        let mut cx = Context::from_waker(core::task::Waker::noop());
        match self.poll_item(&mut cx) {
            Poll::Ready(item) => item,
            Poll::Pending => None,
        }
    }

    /// A cached non-match is equivalent to an absent side of a selector
    /// transition. Check both sides independently, including on deletion.
    fn candidate_at(&mut self, e: &KvEntry, rev: Revision) -> Result<Option<K>, WatchItem<K>> {
        let mut fill = None;
        if let Some(filter) = &self.node_filter {
            if let Some(slot) = filter.slot(e) {
                if let Some((digest, value_len)) = pod_value_digest(e.value.as_ref()) {
                    let cached = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    match cached
                        .as_ref()
                        .filter(|p| p.value_len == value_len && p.digest == digest)
                    {
                        Some(p) if p.node != filter.required => return Ok(None),
                        Some(_) => {}
                        None => fill = Some((slot, digest, value_len)),
                    }
                }
            }
        }
        match decode_stored::<K>(e) {
            Ok(mut o) => {
                if let Some(svc) = o.service_mut() {
                    crate::alloc::default_on_read_service(svc, self.service_ip_families);
                }
                // `decode_stored` already rendered `e.mod_rev`: only an event
                // at another revision (a deleted state) re-renders it.
                if rev != e.mod_rev {
                    o.meta_mut().resource_version = rv_string(rev);
                }
                o.stamp_type_meta();
                if let Some((slot, digest, value_len)) = fill {
                    if let Some(node) = o
                        .field("spec.nodeName")
                        .filter(|n| n.len() <= NodeFilter::MAX_NAME)
                    {
                        let record = PodNode {
                            digest,
                            value_len,
                            node: node.as_ref().into(),
                        };
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(record);
                    }
                }
                Ok(Some(o))
            }
            Err(err) => {
                self.cursor = None;
                self.dual = None;
                Err(WatchItem::Error(Box::new(err.into_status())))
            }
        }
    }

    fn map_event<F>(&mut self, ev: WatchEvent, more: bool, probe: &mut F) -> Option<PolledWatch<K>>
    where
        F: FnMut(rk_wire::EventType, &RawWatchMeta) -> Option<crate::rest::WatchOut>,
    {
        let rev = ev.rev();
        if let WatchEvent::Bookmark {
            rev,
            initial_events_end,
        } = ev
        {
            if !initial_events_end && rev < self.min_rev {
                return None;
            }
            let show = if initial_events_end {
                self.initial_done = true;
                self.rev_open = false;
                !self.hide_initial_end
            } else {
                self.allow_bookmarks && self.initial_done
            };
            if self.initial_done {
                self.last_rev = self.last_rev.max(rev);
            }
            return show.then_some(PolledWatch::Item(
                WatchItem::Bookmark {
                    rev,
                    initial_events_end,
                },
                None,
            ));
        }
        if self.initial_done && rev <= self.min_rev {
            self.rev_open = more;
            if !more {
                self.last_rev = self.last_rev.max(rev);
            }
            return None;
        }
        let item = match ev {
            WatchEvent::Bookmark { .. } => return None,
            WatchEvent::Added { entry } => self.transition(None, Some(&entry), rev, probe),
            WatchEvent::Modified { entry, prev } => {
                self.transition(Some(&prev), Some(&entry), rev, probe)
            }
            WatchEvent::Deleted { prev, rev } => self.transition(Some(&prev), None, rev, probe),
        };
        // Every consumed (delivered or filtered) event advances progress only
        // once its whole atomic revision has been consumed (`!more`, honouring
        // `WatchCursor::rev_has_more`, upstream `watch_cache_history.go:240`),
        // and only after the snapshot: snapshot events are not ordered by
        // revision.
        if self.initial_done {
            self.rev_open = more;
            if !more {
                self.last_rev = self.last_rev.max(rev);
            }
        }
        item
    }

    fn transition<F>(
        &mut self,
        prev: Option<&KvEntry>,
        cur: Option<&KvEntry>,
        rev: Revision,
        probe: &mut F,
    ) -> Option<PolledWatch<K>>
    where
        F: FnMut(rk_wire::EventType, &RawWatchMeta) -> Option<crate::rest::WatchOut>,
    {
        let everything = self.sel.is_everything();
        if everything {
            let (ev_ty, entry) = match (prev, cur) {
                (Some(_), Some(c)) => (rk_wire::EventType::Modified, c),
                (None, Some(c)) => (rk_wire::EventType::Added, c),
                (Some(p), None) => (rk_wire::EventType::Deleted, p),
                (None, None) => return None,
            };
            let rm = RawWatchMeta {
                key: entry.key.clone(),
                entry_mod_rev: entry.mod_rev.get(),
                event_rev: rev.get(),
                service_ip_mode: service_ip_mode_byte::<K>(self.service_ip_families),
            };
            if let Some(hit) = probe(ev_ty, &rm) {
                return Some(PolledWatch::Cached(hit));
            }
            return match self.candidate_at(entry, rev) {
                Ok(Some(o)) => {
                    let item = match ev_ty {
                        rk_wire::EventType::Added => WatchItem::Added(o),
                        rk_wire::EventType::Modified => WatchItem::Modified(o),
                        rk_wire::EventType::Deleted => WatchItem::Deleted(o),
                        _ => return None,
                    };
                    Some(PolledWatch::Item(item, Some(rm)))
                }
                Ok(None) => None,
                Err(item) => Some(PolledWatch::Item(item, None)),
            };
        }
        let (prev_may_match, cur_may_match) = if K::DEF.id == crate::registry::ResourceId::Pods {
            if let crate::selector::ExactField::Exact(want) = self.sel.fields.exact_node_name() {
                let pm = prev.is_some_and(|e| {
                    crate::pipeline::extract_pod_node_name(&e.value).is_none_or(|n| n == want)
                });
                let cm = cur.is_some_and(|e| {
                    crate::pipeline::extract_pod_node_name(&e.value).is_none_or(|n| n == want)
                });
                if !pm && !cm {
                    return None;
                }
                (pm, cm)
            } else {
                (prev.is_some(), cur.is_some())
            }
        } else {
            (prev.is_some(), cur.is_some())
        };
        let cur_obj = match cur.filter(|_| cur_may_match) {
            Some(e) => match self.candidate_at(e, rev) {
                Ok(o) => o,
                Err(item) => return Some(PolledWatch::Item(item, None)),
            },
            None => None,
        };
        let cur_match = if cur.is_some() {
            Some(cur_obj.as_ref().is_some_and(|o| self.sel.matches(o)))
        } else {
            None
        };
        let need_prev = prev_may_match && (cur.is_none() || prev.is_some());
        let prev_obj = match prev.filter(|_| need_prev) {
            Some(e) => match self.candidate_at(e, rev) {
                Ok(o) => o,
                Err(item) => return Some(PolledWatch::Item(item, None)),
            },
            None => None,
        };
        let prev_match = if prev.is_some() {
            Some(prev_obj.as_ref().is_some_and(|o| self.sel.matches(o)))
        } else {
            None
        };
        match (prev_match, cur_match) {
            (Some(true), Some(true)) => {
                cur_obj.map(|o| PolledWatch::Item(WatchItem::Modified(o), None))
            }
            (None | Some(false), Some(true)) => {
                cur_obj.map(|o| PolledWatch::Item(WatchItem::Added(o), None))
            }
            (Some(true), None | Some(false)) => {
                prev_obj.map(|o| PolledWatch::Item(WatchItem::Deleted(o), None))
            }
            _ => None,
        }
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// WATCH (or KEP-3157 WatchList with `sendInitialEvents=true`).
    ///
    /// Whenever `resourceVersion` is unset (omitted or `""`; explicit `"0"`
    /// still uses the local snapshot), obtains a linearizable
    /// [`KvStore::read_index`] revision first (see `watch_needs_read_index`)
    /// so a lagging or freshly restarted replica waits via [`WaitFresh`]
    /// rather than opening a stale local snapshot. A `read_index()` failure is
    /// returned as an error (`503` / `504`), never downgraded to a stale read.
    pub async fn watch<K: ApiKind>(
        &self,
        ns: &str,
        p: &WatchParams,
    ) -> ApiResult<KindWatch<K, S::Watch>> {
        crate::pipeline::check_cluster_scope::<K>(ns)?;
        if ApiError::has_dot_segment(ns) {
            ApiError::validate_storage_key(&K::DEF.collection_prefix(ns))?;
        }
        let linear_rev = if watch_needs_read_index(p) {
            Some(
                self.store
                    .read_index()
                    .await
                    .map_err(|e| ApiError::store(qr::<K>(), "", &e))?,
            )
        } else {
            None
        };
        self.watch_with_min_rev::<K>(ns, p, linear_rev)
    }

    /// WATCH with an optional linearizable `read_index()` revision obtained
    /// when `resourceVersion` is unset (see [`watch_needs_read_index`]).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn watch_with_min_rev<K: ApiKind>(
        &self,
        ns: &str,
        p: &WatchParams,
        linear_rev: Option<Revision>,
    ) -> ApiResult<KindWatch<K, S::Watch>> {
        let mut watch = self.open_kind_watch::<K>(ns, p, linear_rev)?;
        watch.node_filter = NodeFilter::for_watch::<K>(&watch.sel, &self.pod_nodes);
        Ok(watch)
    }

    #[allow(clippy::too_many_lines)]
    fn open_kind_watch<K: ApiKind>(
        &self,
        ns: &str,
        p: &WatchParams,
        linear_rev: Option<Revision>,
    ) -> ApiResult<KindWatch<K, S::Watch>> {
        crate::pipeline::check_cluster_scope::<K>(ns)?;
        let sel = Selectors::parse::<K>(&p.label_selector, &p.field_selector)?;
        let mut eff_ns: Option<&str> = if !K::DEF.namespaced {
            Some("")
        } else if !ns.is_empty() {
            Some(ns)
        } else if let crate::selector::ExactField::Exact(sel_ns) = sel.fields.exact_namespace() {
            if !sel_ns.is_empty() && !sel_ns.contains('/') && !ApiError::has_dot_segment(sel_ns) {
                Some(sel_ns)
            } else {
                None
            }
        } else {
            None
        };
        let mut prefix = K::DEF.collection_prefix(ns);
        let mut legacy_prefix = K::DEF.legacy_collection_prefix(ns);
        if K::DEF.namespaced && ns.is_empty() {
            if let Some(sel_ns) = eff_ns {
                let narrow = K::DEF.collection_prefix(sel_ns);
                if ApiError::validate_storage_key(&narrow).is_ok() {
                    prefix = narrow;
                    legacy_prefix = K::DEF.legacy_collection_prefix(sel_ns);
                } else {
                    eff_ns = None;
                }
            }
        }
        if legacy_prefix.is_none() {
            if let (Some(ens), crate::selector::ExactField::Exact(name)) =
                (eff_ns, sel.fields.exact_name())
            {
                if !name.is_empty() && !name.contains('/') && !ApiError::has_dot_segment(name) {
                    let key = K::DEF.key(ens, name);
                    if ApiError::validate_storage_key(&key).is_ok() {
                        prefix = key;
                    }
                }
            }
        }
        let parsed_rv = parse_rv(p.resource_version.as_str())?;

        let service_ip_families = self.service_alloc.ip_families();
        let (use_watchlist, hide_end, requested) = match (p.send_initial_events, parsed_rv) {
            (Some(true), Some(r)) if r > self.store.current_revision() => {
                let opener = Box::new(StoreWatchOpener {
                    store: Arc::clone(&self.store),
                    prefix,
                    legacy_prefix,
                });
                let wait = WaitFresh::new(r, opener, WATCH_FRESH_WAIT);
                let hide_end = !p.allow_bookmarks;
                let watch = KindWatch::waiting_fresh(wait, sel, p, hide_end, service_ip_families);
                return Ok(watch);
            }
            (Some(true) | None, None)
                if linear_rev.is_some_and(|r| r > self.store.current_revision()) =>
            {
                // `RV=""` with or without `sendInitialEvents`: the initial
                // snapshot must not predate the linearizable revision. The
                // legacy (`sendInitialEvents` unset) form never emits the
                // initial-events-end bookmark.
                let target = linear_rev.unwrap_or(Revision(0));
                let hide_end = p.send_initial_events.is_none() || !p.allow_bookmarks;
                let opener = Box::new(StoreWatchOpener {
                    store: Arc::clone(&self.store),
                    prefix,
                    legacy_prefix,
                });
                let wait = WaitFresh::new(target, opener, WATCH_FRESH_WAIT);
                let watch = KindWatch::waiting_fresh(wait, sel, p, hide_end, service_ip_families);
                return Ok(watch);
            }
            (Some(true), _) => (true, !p.allow_bookmarks, None),
            (None, None) => (true, true, None),
            (Some(false), None) => {
                // No snapshot: start at the linearizable (or current) revision.
                let r = linear_rev.unwrap_or_else(|| self.store.current_revision());
                (false, false, Some(r))
            }
            (_, Some(r)) => (false, false, Some(r)),
        };
        let fail_rev = requested.unwrap_or_else(|| self.store.current_revision());

        if let Some(legacy_prefix) = legacy_prefix {
            // One revision-ordered cursor registered on exactly both
            // prefixes (other namespaces never charge its queue); companion
            // keys are resolved on demand (no snapshot slot, no listing).
            // Every acquisition error propagates.
            let prefixes = [prefix.as_bytes(), legacy_prefix.as_bytes()];
            let opened = if use_watchlist {
                self.store
                    .watch_list_prefixes(&prefixes)
                    .map(|c| (c, None, Revision(0)))
            } else {
                let req = requested.unwrap_or(Revision(0));
                subscribe_from_or_future(
                    || self.store.current_revision(),
                    |from| {
                        self.store
                            .subscribe_prefixes_from_or_future(&prefixes, from)
                    },
                    req,
                )
                .map(|(c, sub_from)| (c, Some(sub_from), req))
            };
            return match opened {
                Ok((c, start, min_rev)) => {
                    let reader = Box::new(StoreReader(Arc::clone(&self.store)));
                    let dual =
                        DualWatch::new(c, prefix, legacy_prefix, reader, use_watchlist, min_rev);
                    Ok(KindWatch::new_dual(
                        dual,
                        sel,
                        p,
                        hide_end,
                        start,
                        min_rev,
                        service_ip_families,
                    ))
                }
                Err(e @ StoreError::Compacted { .. }) => {
                    Ok(KindWatch::failed(error_status(&e), fail_rev))
                }
                Err(e) => Err(ApiError::store(qr::<K>(), "", &e)),
            };
        }

        let opened = if use_watchlist {
            self.store
                .watch_list(prefix.as_bytes())
                .map(|c| (c, None, Revision(0)))
        } else {
            let req = requested.unwrap_or(Revision(0));
            subscribe_from_or_future(
                || self.store.current_revision(),
                |from| {
                    self.store
                        .subscribe_prefixes_from_or_future(&[prefix.as_bytes()], from)
                },
                req,
            )
            .map(|(c, sub_from)| (c, Some(sub_from), req))
        };
        match opened {
            Ok((c, start, min_rev)) => Ok(KindWatch::new(
                Some(c),
                sel,
                p,
                hide_end,
                start,
                min_rev,
                service_ip_families,
            )),
            Err(e @ StoreError::Compacted { .. }) => {
                Ok(KindWatch::failed(error_status(&e), fail_rev))
            }
            Err(e) => Err(ApiError::store(qr::<K>(), "", &e)),
        }
    }
}

#[cfg(test)]
mod alarm_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct OrderWaker {
        id: usize,
        log: Arc<(Mutex<Vec<usize>>, Condvar)>,
        count: Arc<AtomicUsize>,
    }

    impl std::task::Wake for OrderWaker {
        fn wake(self: Arc<Self>) {
            let (lock, cv) = &*self.log;
            let mut v = lock.lock().unwrap();
            v.push(self.id);
            self.count.fetch_add(1, Ordering::SeqCst);
            cv.notify_all();
        }
    }

    /// Concurrent `ThreadAlarm` handles share a single global timer hub/thread,
    /// wake in deadline order, and cancel cleanly when dropped.
    #[test]
    fn shared_thread_alarm_multiplexes_concurrent_waiters_and_cancels_on_drop() {
        let a_late = ThreadAlarm::spawn().unwrap();
        let a_early = ThreadAlarm::spawn().unwrap();
        let a_cancelled = ThreadAlarm::spawn().unwrap();
        assert!(Arc::ptr_eq(a_late.hub, a_early.hub));
        assert!(Arc::ptr_eq(a_early.hub, a_cancelled.hub));

        let log = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let count = Arc::new(AtomicUsize::new(0));
        let mk = |id| {
            Waker::from(Arc::new(OrderWaker {
                id,
                log: Arc::clone(&log),
                count: Arc::clone(&count),
            }))
        };
        let now = Instant::now();
        // Arm later timer first, then earlier timer (must preempt sleep), plus a
        // cancelled timer that must never fire.
        a_late.arm(now + Duration::from_millis(80), &mk(2));
        a_cancelled.arm(now + Duration::from_millis(20), &mk(99));
        drop(a_cancelled);
        a_early.arm(now + Duration::from_millis(30), &mk(1));

        let (lock, cv) = &*log;
        let g = lock.lock().unwrap();
        let (g, timeout) = cv
            .wait_timeout_while(g, Duration::from_secs(3), |v| v.len() < 2)
            .unwrap();
        assert!(!timeout.timed_out(), "alarms did not fire in time: {g:?}");
        assert_eq!(
            *g,
            vec![1, 2],
            "alarms must fire in deadline order without cancelled id"
        );
    }
}
