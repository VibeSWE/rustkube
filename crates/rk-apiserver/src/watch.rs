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

use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;

use rk_api_meta::Status;
use rk_store_api::{KvEntry, KvStore, Revision, StoreError, WatchCursor, WatchEvent};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, decode_stored, parse_rv, qr, rel_key, rv_string};
use crate::selector::Selectors;

/// `k8s.io/initial-events-end` bookmark annotation.
pub const INITIAL_EVENTS_END: &str = "k8s.io/initial-events-end";

/// Upstream `410 Expired` watch message.
pub const WATCH_TOO_OLD: &str = "The resourceVersion for the provided watch is too old.";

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

/// Typed, selector-filtered watch.
pub struct KindWatch<K, W> {
    cursor: Option<W>,
    dual: Option<Box<DualWatch<W>>>,
    sel: Selectors,
    allow_bookmarks: bool,
    hide_initial_end: bool,
    /// The initial snapshot (if any) has been delivered.
    initial_done: bool,
    pending_error: Option<Box<Status>>,
    last_rev: Revision,
    /// Some, not all, transitions of a live dual revision were delivered:
    /// a progress bookmark now would trail an already-delivered event.
    rev_open: bool,
    _kind: PhantomData<fn() -> K>,
}

impl<K, W> core::fmt::Debug for KindWatch<K, W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KindWatch")
            .field("open", &(self.cursor.is_some() || self.dual.is_some()))
            .field("last_rev", &self.last_rev)
            .finish_non_exhaustive()
    }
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
        (Some(a), Some(b)) => a.key == b.key && a.mod_rev == b.mod_rev,
        _ => false,
    }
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
struct DualWatch<W> {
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
}

impl<W: WatchCursor> DualWatch<W> {
    fn new(
        cursor: W,
        primary_prefix: String,
        legacy_prefix: String,
        reader: Box<dyn PointRead>,
        watch_list: bool,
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
                Some(self.legacy_prefix.clone().into_bytes())
            }
            (None, Some(_)) => Some(self.primary_prefix.clone().into_bytes()),
            _ => None,
        };
        let lookup = Lookup::Live {
            rev,
            change: Box::new(change),
        };
        match read {
            Some(mut key) => {
                key.extend_from_slice(rel);
                self.inflight = Some(InFlight {
                    fut: self.reader.read_at(Bytes::from(key), rev),
                    lookup,
                });
            }
            None => self.resolve(lookup, None),
        }
    }

    fn resolve(&mut self, lookup: Lookup, found: Option<KvEntry>) {
        match lookup {
            Lookup::Live { rev, change } => {
                let PairChange { primary, legacy } = *change;
                let (prev, cur) = match (primary, legacy) {
                    (Some(p), Some(l)) => (p.pre.or(l.pre), p.post.or(l.post)),
                    // `found`: the unwritten legacy copy (unchanged at `rev`),
                    // visible wherever the primary is absent.
                    (Some(p), None) => (p.pre.or_else(|| found.clone()), p.post.or(found)),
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
        let boundary = matches!(ev, WatchEvent::Bookmark { .. })
            || self.open.as_ref().is_some_and(|o| o.rev != rev);
        if boundary && self.open.is_some() {
            // The cursor moved past the open revision without saying so:
            // resolve it first, then come back for `ev`.
            self.close_open();
            self.carry = Some((ev, more));
            return;
        }
        let (key, pre, post) = match ev {
            WatchEvent::Bookmark {
                rev,
                initial_events_end,
            } => {
                self.ready.push_back(DualStep::Bookmark {
                    rev,
                    initial_events_end,
                });
                return;
            }
            WatchEvent::Added { entry } => (entry.key.clone(), None, Some(entry)),
            WatchEvent::Modified { entry, prev } => (entry.key.clone(), Some(prev), Some(entry)),
            WatchEvent::Deleted { prev, .. } => (prev.key.clone(), Some(prev), None),
        };
        let side = match key.strip_prefix(self.primary_prefix.as_bytes()) {
            Some(rel) => Some((rel, true)),
            None => key
                .strip_prefix(self.legacy_prefix.as_bytes())
                .map(|rel| (rel, false)),
        };
        let open = self.open.get_or_insert_with(|| OpenRev {
            rev,
            keys: BTreeMap::new(),
        });
        // A key under neither prefix only belongs to the revision.
        if let Some((rel, primary)) = side {
            let pair = open.keys.entry(rel.to_vec()).or_default();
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
                    init.legacy.remove(&rel_key(&prev.key, &self.legacy_prefix));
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
            let rel = rel_key(&entry.key, &self.primary_prefix);
            // Flush legacy entries sorting before this primary key, and drop
            // the one it shadows.
            let rest = init.legacy.split_off(&rel);
            for (_, leg) in core::mem::replace(&mut init.legacy, rest) {
                let rev = leg.mod_rev;
                self.ready.push_back(DualStep::Transition {
                    prev: None,
                    cur: Some(leg),
                    rev,
                });
            }
            init.legacy.remove(&rel);
            let rev = entry.mod_rev;
            self.ready.push_back(DualStep::Transition {
                prev: None,
                cur: Some(entry),
                rev,
            });
            if init.primary_floor.as_ref().is_none_or(|f| *f < rel) {
                init.primary_floor = Some(rel);
            }
        } else if entry.key.starts_with(self.legacy_prefix.as_bytes()) {
            let rel = rel_key(&entry.key, &self.legacy_prefix);
            if init.primary_floor.as_ref().is_some_and(|f| rel <= *f) {
                init.late.push_back(entry);
            } else {
                init.legacy.insert(rel, entry);
            }
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn error_status(e: &StoreError) -> Box<Status> {
    let err = match e {
        StoreError::Compacted { .. } => ApiError::expired(WATCH_TOO_OLD),
        other => ApiError::store(rk_api_meta::GroupResource::new("", ""), "", other),
    };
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
    ) -> Self {
        Self {
            cursor,
            dual: None,
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: start.is_some(),
            pending_error: None,
            last_rev: start.unwrap_or(Revision(0)),
            rev_open: false,
            _kind: PhantomData,
        }
    }

    fn new_dual(
        dual: DualWatch<W>,
        sel: Selectors,
        p: &WatchParams,
        hide_initial_end: bool,
        start: Option<Revision>,
    ) -> Self {
        Self {
            cursor: None,
            dual: Some(Box::new(dual)),
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: start.is_some(),
            pending_error: None,
            last_rev: start.unwrap_or(Revision(0)),
            rev_open: false,
            _kind: PhantomData,
        }
    }

    fn failed(e: Box<Status>, start: Revision) -> Self {
        Self {
            cursor: None,
            dual: None,
            sel: Selectors::default(),
            allow_bookmarks: false,
            hide_initial_end: false,
            initial_done: false,
            pending_error: Some(e),
            last_rev: start,
            rev_open: false,
            _kind: PhantomData,
        }
    }

    /// Revision of the last delivered event (progress for bookmarks).
    pub fn last_revision(&self) -> Revision {
        self.last_rev
    }

    /// Advances progress to the store's watch progress revision `rev`
    /// ([`KvStore::watch_progress_revision`]), which the caller sampled
    /// **before** the [`Self::poll_item`] that just returned `Pending`: every
    /// event `<= rev` was fanned out to this cursor before `rev` was
    /// published and has since been consumed (delivered or filtered), so the
    /// client's view is current through `rev`. Only single-prefix cursors on
    /// a revision boundary, after the initial snapshot, advance; dual-prefix
    /// watches keep event-only progress.
    pub fn observe_progress(&mut self, rev: Revision) {
        let Some(c) = self.cursor.as_ref() else {
            return;
        };
        if self.dual.is_none()
            && self.initial_done
            && !self.rev_open
            && !c.rev_has_more()
            && !c.is_closed()
        {
            self.last_rev = self.last_rev.max(rev);
        }
    }

    /// Whether a periodic progress bookmark may be sent now: requested, the
    /// initial snapshot (if any) fully delivered, no revision partially
    /// delivered, and the underlying cursor neither mid-revision nor closed.
    pub fn bookmarks_allowed(&self) -> bool {
        self.allow_bookmarks
            && self.initial_done
            && !self.rev_open
            && !self
                .cursor
                .as_ref()
                .is_some_and(|c| c.rev_has_more() || c.is_closed())
    }

    /// The initial snapshot (if any) has been delivered.
    pub fn initial_events_done(&self) -> bool {
        self.initial_done
    }

    /// Polls the next event; `Ready(None)` once the watch has terminated.
    pub fn poll_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchItem<K>>> {
        loop {
            if let Some(e) = self.pending_error.take() {
                self.cursor = None;
                self.dual = None;
                return Poll::Ready(Some(WatchItem::Error(e)));
            }
            if let Some(dual) = self.dual.as_mut() {
                match dual.poll_step(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        self.pending_error = Some(error_status(&e));
                        self.dual = None;
                    }
                    Poll::Ready(Ok(step)) => {
                        if let Some(item) = self.map_dual_step(step) {
                            return Poll::Ready(Some(item));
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
                Poll::Ready(Err(e)) => self.pending_error = Some(error_status(&e)),
                Poll::Ready(Ok(ev)) => {
                    let rev_has_more = cursor.rev_has_more();
                    if let Some(item) = self.map_event(ev, rev_has_more) {
                        return Poll::Ready(Some(item));
                    }
                }
            }
        }
    }

    fn map_dual_step(&mut self, step: DualStep) -> Option<WatchItem<K>> {
        match step {
            DualStep::Bookmark {
                rev,
                initial_events_end,
            } => {
                let show = if initial_events_end {
                    self.initial_done = true;
                    !self.hide_initial_end
                } else {
                    self.allow_bookmarks && self.initial_done
                };
                if self.initial_done {
                    self.last_rev = self.last_rev.max(rev);
                }
                show.then_some(WatchItem::Bookmark {
                    rev,
                    initial_events_end,
                })
            }
            // Progress through a live revision only advances at its
            // `Progress` step, once every transition of it was emitted.
            DualStep::Transition { prev, cur, rev } => {
                self.rev_open = self.initial_done;
                self.transition(prev.as_ref(), cur.as_ref(), rev)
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

    fn decode_at(&mut self, e: &KvEntry, rev: Revision) -> Result<K, WatchItem<K>> {
        match decode_stored::<K>(e) {
            Ok(mut o) => {
                o.meta_mut().resource_version = rv_string(rev);
                o.stamp_type_meta();
                Ok(o)
            }
            Err(err) => {
                self.cursor = None;
                self.dual = None;
                Err(WatchItem::Error(Box::new(err.into_status())))
            }
        }
    }

    fn map_event(&mut self, ev: WatchEvent, rev_has_more: bool) -> Option<WatchItem<K>> {
        let rev = ev.rev();
        let item = match ev {
            WatchEvent::Bookmark {
                rev,
                initial_events_end,
            } => {
                self.rev_open = false;
                let show = if initial_events_end {
                    self.initial_done = true;
                    !self.hide_initial_end
                } else {
                    self.allow_bookmarks && self.initial_done
                };
                if self.initial_done {
                    self.last_rev = self.last_rev.max(rev);
                }
                return show.then_some(WatchItem::Bookmark {
                    rev,
                    initial_events_end,
                });
            }
            WatchEvent::Added { entry } => self.transition(None, Some(&entry), rev),
            WatchEvent::Modified { entry, prev } => self.transition(Some(&prev), Some(&entry), rev),
            WatchEvent::Deleted { prev, rev } => self.transition(Some(&prev), None, rev),
        };
        // Every consumed (delivered or filtered) event advances progress only
        // after the snapshot (snapshot events are not ordered by revision) and
        // only once its revision has no remaining events (`!rev_has_more`).
        if self.initial_done {
            if rev_has_more {
                self.rev_open = true;
            } else {
                self.rev_open = false;
                self.last_rev = self.last_rev.max(rev);
            }
        }
        item
    }

    fn transition(
        &mut self,
        prev: Option<&KvEntry>,
        cur: Option<&KvEntry>,
        rev: Revision,
    ) -> Option<WatchItem<K>> {
        let everything = self.sel.is_everything();
        let cur_obj = match cur {
            Some(e) => match self.decode_at(e, rev) {
                Ok(o) => Some(o),
                Err(item) => return Some(item),
            },
            None => None,
        };
        let cur_match = cur_obj.as_ref().map(|o| everything || self.sel.matches(o));
        // The previous state only matters when it can change the event kind.
        let need_prev = cur.is_none() || (!everything && prev.is_some());
        let prev_obj = match prev.filter(|_| need_prev) {
            Some(e) => match self.decode_at(e, rev) {
                Ok(o) => Some(o),
                Err(item) => return Some(item),
            },
            None => None,
        };
        let prev_match = if everything {
            prev.map(|_| true)
        } else {
            prev_obj.as_ref().map(|o| self.sel.matches(o))
        };
        match (prev_match, cur_match) {
            (Some(true), Some(true)) => cur_obj.map(WatchItem::Modified),
            (None | Some(false), Some(true)) => cur_obj.map(WatchItem::Added),
            (Some(true), None | Some(false)) => prev_obj.map(WatchItem::Deleted),
            _ => None,
        }
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// WATCH (or KEP-3157 WatchList with `sendInitialEvents=true`).
    pub fn watch<K: ApiKind>(
        &self,
        ns: &str,
        p: &WatchParams,
    ) -> ApiResult<KindWatch<K, S::Watch>> {
        let sel = Selectors::parse::<K>(&p.label_selector, &p.field_selector)?;
        let prefix = K::DEF.collection_prefix(ns);
        let rv = p.resource_version.as_str();
        let unset = rv.is_empty() || rv == "0";
        let (use_watchlist, hide_end, start) = match p.send_initial_events {
            Some(true) => {
                if let Some(r) = parse_rv(rv)?.filter(|r| r.get() > 0) {
                    self.check_not_too_large(r)?;
                }
                (true, false, None)
            }
            None if unset => (true, true, None),
            Some(false) if unset => {
                // No snapshot: start at the current revision.
                let r = self.store.current_revision();
                (false, false, Some(r))
            }
            _ => {
                let r = parse_rv(rv)?.unwrap_or(Revision(0));
                self.check_not_too_large(r)?;
                (false, false, Some(r))
            }
        };
        let fail_rev = start.unwrap_or_else(|| self.store.current_revision());

        if let Some(legacy_prefix) = K::DEF.legacy_collection_prefix(ns) {
            // One revision-ordered cursor registered on exactly both
            // prefixes (other namespaces never charge its queue); companion
            // keys are resolved on demand (no snapshot slot, no listing).
            // Every acquisition error propagates.
            let prefixes = [prefix.as_bytes(), legacy_prefix.as_bytes()];
            let cursor = if use_watchlist {
                self.store.watch_list_prefixes(&prefixes)
            } else {
                self.store
                    .subscribe_prefixes(&prefixes, start.unwrap_or(Revision(0)))
            };
            return match cursor {
                Ok(c) => {
                    let reader = Box::new(StoreReader(Arc::clone(&self.store)));
                    let dual = DualWatch::new(c, prefix, legacy_prefix, reader, use_watchlist);
                    Ok(KindWatch::new_dual(dual, sel, p, hide_end, start))
                }
                Err(e @ StoreError::Compacted { .. }) => {
                    Ok(KindWatch::failed(error_status(&e), fail_rev))
                }
                Err(e) => Err(ApiError::store(qr::<K>(), "", &e)),
            };
        }

        let cursor = if use_watchlist {
            self.store.watch_list(prefix.as_bytes())
        } else {
            self.store
                .subscribe(prefix.as_bytes(), start.unwrap_or(Revision(0)))
        };
        match cursor {
            Ok(c) => Ok(KindWatch::new(Some(c), sel, p, hide_end, start)),
            Err(e @ StoreError::Compacted { .. }) => {
                Ok(KindWatch::failed(error_status(&e), fail_rev))
            }
            Err(e) => Err(ApiError::store(qr::<K>(), "", &e)),
        }
    }
}
