//! Typed watches over a [`WatchCursor`]: selector transitions, KEP-3157
//! WatchList bookmarks and `410 Expired` termination.
//!
//! Progress bookmarks are only offered once the initial snapshot (if any)
//! has been fully delivered, and always carry the high-water revision of
//! the events actually consumed from the cursor, never a revision the
//! client has not seen the state for. `sendInitialEvents=false` with
//! `resourceVersion` `""` / `"0"` starts at the current revision without a
//! snapshot.
//!
//! Selector semantics mirror the watch cache (`cacheWatcher.convertToWatchEvent`):
//! an object entering the selected set is `ADDED`, leaving it is `DELETED`
//! (carrying the previous state at the event revision), and changes outside
//! the set are dropped.

use core::marker::PhantomData;
use core::task::{Context, Poll};
use std::collections::BTreeMap;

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
    sel: Selectors,
    allow_bookmarks: bool,
    hide_initial_end: bool,
    /// The initial snapshot (if any) has been delivered.
    initial_done: bool,
    pending_error: Option<Box<Status>>,
    last_rev: Revision,
    _kind: PhantomData<fn() -> K>,
}

impl<K, W> core::fmt::Debug for KindWatch<K, W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KindWatch")
            .field("open", &self.cursor.is_some())
            .field("last_rev", &self.last_rev)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn error_status(e: &StoreError) -> Box<Status> {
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
            sel,
            allow_bookmarks: p.allow_bookmarks,
            hide_initial_end,
            initial_done: start.is_some(),
            pending_error: None,
            last_rev: start.unwrap_or(Revision(0)),
            _kind: PhantomData,
        }
    }

    fn failed(e: Box<Status>, start: Revision) -> Self {
        Self {
            cursor: None,
            sel: Selectors::default(),
            allow_bookmarks: false,
            hide_initial_end: false,
            initial_done: false,
            pending_error: Some(e),
            last_rev: start,
            _kind: PhantomData,
        }
    }

    /// Revision of the last delivered event (progress for bookmarks).
    pub fn last_revision(&self) -> Revision {
        self.last_rev
    }

    /// Whether a periodic progress bookmark may be sent now: requested,
    /// and the initial snapshot (if any) fully delivered.
    pub fn bookmarks_allowed(&self) -> bool {
        self.allow_bookmarks && self.initial_done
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
                return Poll::Ready(Some(WatchItem::Error(e)));
            }
            let Some(cursor) = self.cursor.as_mut() else {
                return Poll::Ready(None);
            };
            match cursor.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => self.pending_error = Some(error_status(&e)),
                Poll::Ready(Ok(ev)) => {
                    if let Some(item) = self.map_event(ev) {
                        return Poll::Ready(Some(item));
                    }
                }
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
                Err(WatchItem::Error(Box::new(err.into_status())))
            }
        }
    }

    fn map_event(&mut self, ev: WatchEvent) -> Option<WatchItem<K>> {
        let rev = ev.rev();
        let item = match ev {
            WatchEvent::Bookmark {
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
                return show.then_some(WatchItem::Bookmark {
                    rev,
                    initial_events_end,
                });
            }
            WatchEvent::Added { entry } => self.transition(None, Some(&entry), rev),
            WatchEvent::Modified { entry, prev } => self.transition(Some(&prev), Some(&entry), rev),
            WatchEvent::Deleted { prev, rev } => self.transition(Some(&prev), None, rev),
        };
        // Every consumed (delivered or filtered) event advances progress,
        // but only after the snapshot: snapshot events are not ordered by
        // revision.
        if self.initial_done {
            self.last_rev = self.last_rev.max(rev);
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
        let (cursor, hide_end, start) = match p.send_initial_events {
            Some(true) => {
                if let Some(r) = parse_rv(rv)?.filter(|r| r.get() > 0) {
                    self.check_not_too_large(r)?;
                }
                (self.store.watch_list(prefix.as_bytes()), false, None)
            }
            None if unset => (self.store.watch_list(prefix.as_bytes()), true, None),
            Some(false) if unset => {
                // No snapshot: start at the current revision.
                let r = self.store.current_revision();
                (self.store.subscribe(prefix.as_bytes(), r), false, Some(r))
            }
            _ => {
                let r = parse_rv(rv)?.unwrap_or(Revision(0));
                self.check_not_too_large(r)?;
                (self.store.subscribe(prefix.as_bytes(), r), false, Some(r))
            }
        };
        let fail_rev = start.unwrap_or_else(|| self.store.current_revision());
        match cursor {
            Ok(c) => Ok(KindWatch::new(Some(c), sel, p, hide_end, start)),
            Err(e @ StoreError::Compacted { .. }) => {
                Ok(KindWatch::failed(error_status(&e), fail_rev))
            }
            Err(e) => Err(ApiError::store(qr::<K>(), "", &e)),
        }
    }
}
