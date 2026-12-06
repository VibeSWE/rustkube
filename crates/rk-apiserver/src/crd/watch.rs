//! Custom resource watches: the [`crate::watch::KindWatch`] semantics
//! (selector transitions, KEP-3157 WatchList bookmarks, `410 Expired`)
//! over unstructured JSON objects decoded at the request version, encoded
//! as objects, `Table` rows or `meta.k8s.io` `PartialObjectMetadata`
//! (the full negotiated target, bookmarks included).
//!
//! Every watch is tied to the `(uid, version)` of the CRD that served it: a
//! second store cursor follows **exactly** the CRD's own storage key (events
//! of other keys sharing it as a prefix, e.g. `widgets.example.com.au` for
//! `widgets.example.com`, are ignored) from the very `mod_revision` the
//! request was routed at ([`rk_crd::CompiledCrd::mod_rev`]), and is polled
//! (and registered for wake-ups) before the custom resource cursor. So the
//! moment that CRD is deleted, recreated (new uid) or stops serving the
//! version — even between routing and subscription — the stream ends: it
//! never delivers an event of a replacement CRD sharing the storage
//! prefix, whichever pipeline made the change. When that revision was
//! compacted the binding re-reads the key's current state (a WatchList of
//! the key) instead.
//!
//! The store watches by prefix, so a burst on another CRD whose key
//! extends this one (`widgets.example.com.au`) — or on the CRD itself
//! (label-only updates) — can overflow the binding's bounded queue. An
//! overflowed / lagging binding never ends the stream by itself: it reads
//! exactly its key (a point `get`, never a WatchList snapshot, so a
//! saturated snapshot budget cannot fail it), checks that the key still
//! holds the same `uid` serving the version and resubscribes from exactly
//! that read's revision. Custom resource events are held back meanwhile.
//! A transient failure of the read or the resubscription is retried with
//! timed exponential backoff ([`RecoveryPolicy`]: 10 ms doubling up to
//! 500 ms) while the watch is open, so a brief store outage never burns
//! the retries in a burst of immediate self-wake-ups — on any executor:
//! a parked helper thread ([`ThreadAlarm`], never a tokio timer, which
//! panics in a runtime built without one) wakes the task when the delay
//! elapses. Only a deleted, replaced or unserving CRD — or a recovery that
//! has not succeeded within the recovery window (5 s, an independent
//! deadline timer polled alongside the in-flight read, so a read that
//! never completes cannot outlast it) — ends it. A recovery outlasting the
//! window — or whose timer thread cannot be started — is delivered as a
//! watch `ERROR` event carrying the failure (`503` for a transient one)
//! before the stream closes: never a silent EOF, a hang or a busy loop.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::Arc;
use std::time::Instant;

use rk_api_apiextensions::CustomResourceDefinition;
use rk_api_meta::Status;
use rk_crd::table::{TableListMeta, TableOpts};
use rk_store_api::{KvEntry, KvStore, Revision, StoreError, WatchCursor, WatchEvent};
use rk_wire::url::IncludeObject;
use rk_wire::{EventType, WireFormat};
use serde_json::{Map, Value};

use super::convert_ctx::{ConversionCache, MAX_ROUNDS, Resolving, resolve_owned, run_sync};
use super::object::decode_storage;
use super::rest::{CrRef, CrSelectors, partial};
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{ApiPipeline, Clock, decode_stored, parse_rv, rv_string};
use crate::rest::{RestWatch, WatchOut, encode_msg};
use crate::watch::{
    FreshOpener, INITIAL_EVENTS_END, ProgressFn, ThreadAlarm, WATCH_FRESH_WAIT, WaitFresh,
    WatchListOpened, WatchParams, error_status, progress_fn, subscribe_from_or_future,
};

/// The negotiated encoding of watch events.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WatchTarget {
    /// The custom resource itself.
    Object,
    /// `meta.k8s.io` `Table` rows: `(includeObject, apiVersion)`. Ages are
    /// relative to "now" at each event and `columnDefinitions` are sent with
    /// the first event only (upstream `handlers/response.go:80-99`).
    Table(IncludeObject, &'static str),
    /// `meta.k8s.io` `PartialObjectMetadata` of `apiVersion`.
    Partial(&'static str),
}

enum Item {
    Obj(EventType, Value),
    Bookmark { rev: Revision, end: bool },
    Error(Box<Status>),
}

/// A point read of a key: the entry and the read revision.
pub(super) type KeyRead =
    Pin<Box<dyn Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send>>;

/// Starts a point read of a key ([`KvStore::get`]).
pub(super) type ReadKey = Arc<dyn Fn(&[u8]) -> KeyRead + Send + Sync>;

/// Subscribes to a key prefix after a revision ([`KvStore::subscribe`]).
type Resubscribe<W> = Arc<dyn Fn(&[u8], Revision) -> Result<W, StoreError> + Send + Sync>;

/// How an overflowed binding retries its recovery (read + resubscribe)
/// after transient store failures: timed exponential backoff from `first`
/// doubling up to `cap`, for at most `window` after the recovery started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryPolicy {
    /// Delay before the first retry.
    pub(crate) first: Duration,
    /// Upper bound of the doubling delay.
    pub(crate) cap: Duration,
    /// How long a recovery (failed attempts, backoff and an in-flight read
    /// alike) may last before the watch reports the store failure (watch
    /// `ERROR`) and ends.
    pub(crate) window: Duration,
}

impl RecoveryPolicy {
    /// 10 ms doubling up to 500 ms, for 5 s.
    pub(crate) const DEFAULT: Self = Self {
        first: Duration::from_millis(10),
        cap: Duration::from_millis(500),
        window: Duration::from_secs(5),
    };
}

/// Where the bound CRD stands ([`Binding::poll_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bound {
    /// Still the same `uid` serving the version.
    Serving,
    /// Re-reading the key after an overflow: hold custom resource events.
    Recovering,
    /// Gone, recreated or no longer serving the version.
    Ended,
    /// The store kept failing for the whole recovery window: the failure
    /// ([`Binding::failure`]) is reported before the stream ends.
    Failed,
}

/// The CRD generation a watch is bound to.
struct Binding<W> {
    /// Watch of the CRD's own key (`None` while recovering, or once it
    /// ended: then the custom resource stream ends too).
    cursor: Option<W>,
    /// Point read of [`Self::key`] after the cursor overflowed or lagged.
    read: ReadKey,
    /// Resubscription of [`Self::key`] from that read's revision.
    resubscribe: Resubscribe<W>,
    /// The in-flight recovery read.
    recovering: Option<KeyRead>,
    /// When the next recovery attempt starts (backing off after a
    /// failure).
    retry_at: Option<Instant>,
    /// The one timer of the recovery: armed at [`Self::retry_at`] while
    /// backing off, else at [`Self::deadline`] alongside the in-flight read.
    alarm: Option<ThreadAlarm>,
    /// Starts [`Self::alarm`] ([`ThreadAlarm::spawn`]; a test hook).
    spawn_alarm: fn() -> std::io::Result<ThreadAlarm>,
    /// The delay before the next retry after a failure.
    delay: Duration,
    /// When the recovery gives up (`None`: not recovering): armed when it
    /// starts, independent of whether any read ever completes.
    deadline: Option<Instant>,
    policy: RecoveryPolicy,
    /// The latest store failure of the recovery; reported when it gives up
    /// ([`Bound::Failed`]).
    failure: Option<Box<Status>>,
    /// The CRD's exact storage key: other keys under the same prefix are
    /// ignored.
    key: String,
    uid: String,
    version: String,
    /// The cursor is a WatchList of the key (its `mod_revision` was
    /// compacted when the watch was opened) still replaying the current
    /// state: the key must show up before the initial-events-end bookmark,
    /// or it is gone.
    replaying: bool,
    /// The key was seen during the replay.
    seen: bool,
}

impl<W: WatchCursor> Binding<W> {
    /// Starts (or restarts) the overflow recovery: a point read of the key.
    /// The recovery window starts with the first attempt.
    fn recover(&mut self) {
        self.cursor = None;
        self.replaying = false;
        self.retry_at = None;
        self.deadline
            .get_or_insert_with(|| Instant::now() + self.policy.window);
        self.recovering = Some((self.read)(self.key.as_bytes()));
    }

    /// Whether `at` has passed; otherwise the task is woken when it does
    /// (by a [`ThreadAlarm`] on any executor, also a tokio runtime without
    /// a timer) and nothing wakes it before — never an immediate
    /// self-wake-up. `Err`: no timer thread could be started, the binding
    /// failed ([`Bound::Failed`]) instead of busy-looping.
    fn due(&mut self, at: Instant, cx: &mut Context<'_>) -> Result<bool, Bound> {
        if Instant::now() >= at {
            return Ok(true);
        }
        if self.alarm.is_none() {
            match (self.spawn_alarm)() {
                Ok(t) => self.alarm = Some(t),
                Err(e) => return Err(self.timer_failed(&e)),
            }
        }
        if let Some(t) = &self.alarm {
            t.arm(at, cx.waker());
        }
        Ok(false)
    }

    /// No recovery timer could be started: the recovery ends with a `503`.
    #[cold]
    #[inline(never)]
    fn timer_failed(&mut self, e: &std::io::Error) -> Bound {
        let mut status = error_status(&StoreError::Transient(
            "failed to start the overflow recovery timer",
        ));
        status.message = format!("{}: {e}", status.message);
        self.failure = Some(status);
        self.give_up()
    }

    /// Ends the recovery with the latest store failure (or a timeout when
    /// none completed): the pending read and timers are dropped and the
    /// binding fails ([`Bound::Failed`]) instead of ending silently.
    #[cold]
    #[inline(never)]
    fn give_up(&mut self) -> Bound {
        self.cursor = None;
        self.recovering = None;
        self.retry_at = None;
        self.alarm = None;
        if self.failure.is_none() {
            self.failure = Some(error_status(&StoreError::Transient(
                "timed out re-reading the custom resource definition",
            )));
        }
        Bound::Failed
    }

    /// A failed recovery attempt (`err`): retried after a timed,
    /// exponentially growing backoff ([`RecoveryPolicy`]) until the
    /// recovery window is over — then the binding fails with `err`.
    #[cold]
    #[inline(never)]
    fn recovery_failed(&mut self, err: &StoreError, cx: &mut Context<'_>) -> Bound {
        self.recovering = None;
        self.failure = Some(error_status(err));
        let now = Instant::now();
        let deadline = *self.deadline.get_or_insert(now + self.policy.window);
        if now >= deadline {
            return self.give_up();
        }
        let at = deadline.min(now + self.delay);
        self.delay = self.delay.saturating_mul(2).min(self.policy.cap);
        self.retry_at = Some(at);
        match self.due(at, cx) {
            // Already elapsed: retry on the next poll.
            Ok(true) => cx.waker().wake_by_ref(),
            Ok(false) => {}
            Err(failed) => return failed,
        }
        Bound::Recovering
    }

    /// Polls the recovery: the backoff, then the read — alongside the
    /// recovery deadline, so a read that never completes still ends it —
    /// which verifies the key still holds the same uid serving the version
    /// and resubscribes from exactly the read revision.
    fn poll_recovery(&mut self, cx: &mut Context<'_>) -> Option<Bound> {
        if let Some(at) = self.retry_at {
            match self.due(at, cx) {
                Ok(true) => self.recover(),
                Ok(false) => return Some(Bound::Recovering),
                Err(failed) => return Some(failed),
            }
        }
        let fut = self.recovering.as_mut()?;
        let read = match fut.as_mut().poll(cx) {
            Poll::Pending => {
                let Some(deadline) = self.deadline else {
                    return Some(Bound::Recovering);
                };
                return Some(match self.due(deadline, cx) {
                    Ok(true) => self.give_up(),
                    Ok(false) => Bound::Recovering,
                    Err(failed) => failed,
                });
            }
            Poll::Ready(r) => r,
        };
        self.recovering = None;
        let (entry, rev) = match read {
            Ok(r) => r,
            Err(e) => return Some(self.recovery_failed(&e, cx)),
        };
        if !entry.as_ref().is_some_and(|e| self.still_serves(e)) {
            return Some(Bound::Ended);
        }
        match (self.resubscribe)(self.key.as_bytes(), rev) {
            Ok(c) => {
                self.cursor = Some(c);
                self.deadline = None;
                self.alarm = None;
                self.failure = None;
                self.delay = self.policy.first;
                None
            }
            Err(e) => Some(self.recovery_failed(&e, cx)),
        }
    }

    /// Where the bound CRD stands (registers `cx` for the next CRD change).
    fn poll_state(&mut self, cx: &mut Context<'_>) -> Bound {
        loop {
            if let Some(state) = self.poll_recovery(cx) {
                return state;
            }
            let Some(c) = self.cursor.as_mut() else {
                return Bound::Ended;
            };
            let ev = match c.poll_event(cx) {
                Poll::Pending => return Bound::Serving,
                Poll::Ready(Err(_)) => {
                    // Overflowed / lagged (a burst on this key or another
                    // under the same prefix): re-read exactly this key.
                    self.recover();
                    continue;
                }
                Poll::Ready(Ok(ev)) => ev,
            };
            if ev.key().is_some_and(|k| k.as_ref() != self.key.as_bytes()) {
                continue;
            }
            let gone = match ev {
                WatchEvent::Deleted { .. } => true,
                WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                    self.seen = true;
                    !self.still_serves(&entry)
                }
                WatchEvent::Bookmark {
                    initial_events_end, ..
                } => {
                    let end = self.replaying && initial_events_end;
                    self.replaying &= !initial_events_end;
                    end && !self.seen
                }
            };
            if gone {
                self.cursor = None;
                return Bound::Ended;
            }
        }
    }

    fn still_serves(&self, entry: &KvEntry) -> bool {
        decode_stored::<CustomResourceDefinition>(entry).is_ok_and(|crd| {
            crd.metadata.uid == self.uid
                && crd
                    .spec
                    .versions
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .any(|v| v.name == self.version && v.served)
        })
    }
}

/// Encoded, selector-filtered custom resource watch.
pub(crate) struct CrWatch<W> {
    r: CrRef,
    cursor: Option<W>,
    wait_fresh: Option<Box<WaitFresh<W>>>,
    binding: Binding<W>,
    sel: CrSelectors,
    allow_bookmarks: bool,
    hide_initial_end: bool,
    initial_done: bool,
    pending_error: Option<Box<Status>>,
    last_rev: Revision,
    min_rev: Revision,
    /// `true` while an atomic multi-object live revision is only partially
    /// consumed (`WatchCursor::rev_has_more()`).
    rev_open: bool,
    target: WatchTarget,
    /// `Table` "now" source, sampled per event.
    clock: Arc<dyn Clock>,
    /// A `Table` event was sent: later ones omit `columnDefinitions`.
    table_headers_sent: bool,
    /// The store's watch fan-out watermark, sampled per progress bookmark.
    progress: ProgressFn,
    /// A periodic bookmark at this watermark, emitted in order once every
    /// event `<= watermark` (including in-flight conversions and open
    /// multi-object revisions) has been consumed
    /// ([`crate::watch::KindWatch::progress_bookmark_at`]).
    progress_due: Option<Revision>,
    /// Cursor event popped ahead of a due progress bookmark (`ev.rev() >
    /// watermark`), held until the bookmark is emitted in order behind all
    /// lower-RV events (`cacher.go:1004`).
    staged: Option<(WatchEvent, bool)>,
    /// An event of a `strategy: Webhook` CRD waiting for its conversion
    /// webhook call (driven by `poll_out`, on the watch's own task;
    /// dropping the watch cancels it): the event, its `rev_has_more()` flag,
    /// the round and the call.
    converting: Option<(WatchEvent, bool, usize, Resolving)>,
}

struct CrWatchOpener<S> {
    store: Arc<S>,
    prefix: String,
}

impl<S: KvStore> FreshOpener<S::Watch> for CrWatchOpener<S> {
    fn current_revision(&self) -> Revision {
        self.store.current_revision()
    }

    fn subscribe_wake(&self, from: Revision) -> Result<S::Watch, StoreError> {
        self.store.subscribe(self.prefix.as_bytes(), from)
    }

    fn open_watch_list(&self) -> Result<WatchListOpened<S::Watch>, StoreError> {
        self.store
            .watch_list(self.prefix.as_bytes())
            .map(WatchListOpened::Single)
    }
}

impl<W: WatchCursor> CrWatch<W> {
    /// [`Self::map_event`] of a `strategy: Webhook` CRD: run under a
    /// conversion context; when it needs conversions the event is parked in
    /// [`Self::converting`] until the webhook answered (`None` meanwhile).
    ///
    /// A parked event is NOT delivered: `last_rev` and `rev_open` stay at the
    /// last delivered state (the run's advance is rolled back), so no progress
    /// bookmark ever claims a revision whose event the client has not
    /// received; they advance only when the converted event is emitted.
    fn map_converted(
        &mut self,
        ev: WatchEvent,
        more: bool,
        cache: ConversionCache,
        round: usize,
    ) -> Option<Item> {
        let delivered = self.last_rev;
        let was_open = self.rev_open;
        let (item, cache, misses) = run_sync(cache, || self.map_event(ev.clone(), more));
        if misses.is_empty() {
            return item;
        }
        self.last_rev = delivered;
        self.rev_open = was_open;
        if round >= MAX_ROUNDS {
            self.cursor = None;
            let e = ApiError::internal(
                "conversion webhook failed: custom resource conversion did not settle",
            );
            return Some(Item::Error(Box::new(e.into_status())));
        }
        self.converting = Some((ev, more, round, resolve_owned(cache, misses)));
        None
    }

    fn decode_at(&mut self, e: &KvEntry, rev: Revision) -> Result<Value, Item> {
        decode_storage(&e.value, &self.r.crd, &self.r.ver, &rv_string(rev)).map_err(|err| {
            self.cursor = None;
            Item::Error(Box::new(err.into_status()))
        })
    }

    fn transition(
        &mut self,
        prev: Option<&KvEntry>,
        cur: Option<&KvEntry>,
        rev: Revision,
    ) -> Option<Item> {
        let everything = self.sel.is_everything();
        let cur_obj = match cur.map(|e| self.decode_at(e, rev)) {
            Some(Ok(o)) => Some(o),
            Some(Err(item)) => return Some(item),
            None => None,
        };
        let cur_match = cur_obj
            .as_ref()
            .map(|o| everything || self.sel.matches(&self.r.ver, o));
        let need_prev = cur.is_none() || (!everything && prev.is_some());
        let prev_obj = match prev.filter(|_| need_prev).map(|e| self.decode_at(e, rev)) {
            Some(Ok(o)) => Some(o),
            Some(Err(item)) => return Some(item),
            None => None,
        };
        let prev_match = if everything {
            prev.map(|_| true)
        } else {
            prev_obj.as_ref().map(|o| self.sel.matches(&self.r.ver, o))
        };
        match (prev_match, cur_match) {
            (Some(true), Some(true)) => cur_obj.map(|o| Item::Obj(EventType::Modified, o)),
            (None | Some(false), Some(true)) => cur_obj.map(|o| Item::Obj(EventType::Added, o)),
            (Some(true), None | Some(false)) => prev_obj.map(|o| Item::Obj(EventType::Deleted, o)),
            _ => None,
        }
    }

    fn above_floor(&self, rev: Revision) -> bool {
        rev > self.min_rev
    }

    fn map_event(&mut self, ev: WatchEvent, more: bool) -> Option<Item> {
        let rev = ev.rev();
        if let WatchEvent::Bookmark {
            rev,
            initial_events_end,
        } = ev
        {
            if !initial_events_end && !self.above_floor(rev) {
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
            return show.then_some(Item::Bookmark {
                rev,
                end: initial_events_end,
            });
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
            WatchEvent::Added { entry } => self.transition(None, Some(&entry), rev),
            WatchEvent::Modified { entry, prev } => self.transition(Some(&prev), Some(&entry), rev),
            WatchEvent::Deleted { prev, rev } => self.transition(Some(&prev), None, rev),
        };
        if self.initial_done {
            self.rev_open = more;
            if !more {
                self.last_rev = self.last_rev.max(rev);
            }
        }
        item
    }

    fn bookmark_object(&self, rev: Revision, end: bool) -> Value {
        let mut meta = Map::new();
        meta.insert("resourceVersion".into(), Value::from(rv_string(rev)));
        if end {
            let mut a = Map::new();
            a.insert(INITIAL_EVENTS_END.into(), Value::from("true"));
            meta.insert("annotations".into(), Value::Object(a));
        }
        let mut o = Map::new();
        o.insert(
            "apiVersion".into(),
            Value::from(self.r.crd.api_version(&self.r.ver.name)),
        );
        o.insert("kind".into(), Value::from(self.r.crd.names.kind.clone()));
        o.insert("metadata".into(), Value::Object(meta));
        Value::Object(o)
    }

    fn encode_obj(&mut self, event: EventType, obj: &Value, bookmark: bool, end: bool) -> WatchOut {
        let rv = obj
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let encoded = match self.target {
            WatchTarget::Object => serde_json::to_vec(obj),
            WatchTarget::Partial(mav) => serde_json::to_vec(&partial(obj, mav)),
            WatchTarget::Table(include, mav) => {
                let mut include_object = include;
                if bookmark && end && include == IncludeObject::None {
                    include_object = IncludeObject::Metadata;
                }
                let opts = TableOpts {
                    meta_api_version: mav,
                    include_object,
                    no_headers: core::mem::replace(&mut self.table_headers_sent, true),
                    now_unix: self.clock.now().unix_seconds(),
                };
                // Upstream `apiextensions-apiserver` `tableconvertor.go:97-99`
                // sets `table.ResourceVersion = m.GetResourceVersion()` on
                // single-object Table conversions (both bookmarks and ordinary
                // watch events).
                let meta = TableListMeta {
                    resource_version: rv.clone(),
                    ..TableListMeta::default()
                };
                serde_json::to_vec(&rk_crd::table::table(
                    &self.r.ver,
                    core::iter::once(obj),
                    &meta,
                    &opts,
                ))
            }
        };
        match encoded {
            Ok(body) => WatchOut {
                event,
                body,
                resource_version: rv,
                initial_events_end: end,
            },
            Err(e) => error_out(&ApiError::internal(format!("failed to encode event: {e}"))),
        }
    }

    fn encode(&mut self, item: Item) -> WatchOut {
        match item {
            Item::Obj(ev, o) => self.encode_obj(ev, &o, false, false),
            Item::Bookmark { rev, end } => {
                let b = self.bookmark_object(rev, end);
                self.encode_obj(EventType::Bookmark, &b, true, end)
            }
            Item::Error(s) => WatchOut {
                event: EventType::Error,
                body: encode_msg(&*s, WireFormat::Json, false).unwrap_or_default(),
                resource_version: String::new(),
                initial_events_end: false,
            },
        }
    }
}

#[cfg(test)]
impl<W: WatchCursor> CrWatch<W> {
    /// Test hook: the binding overflows now, and its recovery reads go
    /// through `read` and are retried by `policy`.
    pub(super) fn force_recovery(&mut self, read: ReadKey, policy: RecoveryPolicy) {
        self.force_recovery_with(read, policy, ThreadAlarm::spawn);
    }

    /// [`Self::force_recovery`] whose recovery timer is started by `spawn`.
    pub(super) fn force_recovery_with(
        &mut self,
        read: ReadKey,
        policy: RecoveryPolicy,
        spawn: fn() -> std::io::Result<ThreadAlarm>,
    ) {
        self.binding.spawn_alarm = spawn;
        self.binding.alarm = None;
        self.binding.read = read;
        self.binding.policy = policy;
        self.binding.delay = policy.first;
        self.binding.deadline = None;
        self.binding.recover();
    }
}

fn error_out(e: &ApiError) -> WatchOut {
    crate::rest::error_out(e)
}

impl<W: WatchCursor> CrWatch<W> {
    fn emit_due_bookmark(&mut self, watermark: Revision) -> Poll<Option<WatchOut>> {
        if !(self.allow_bookmarks && self.initial_done)
            || self.rev_open
            || self.converting.is_some()
            || self.wait_fresh.is_some()
            || self.cursor.as_ref().is_some_and(WatchCursor::is_closed)
        {
            return Poll::Pending;
        }
        self.progress_due = None;
        self.last_rev = self.last_rev.max(watermark);
        if !self.above_floor(self.last_rev) {
            return Poll::Pending;
        }
        let rev = self.last_rev;
        Poll::Ready(Some(self.encode(Item::Bookmark { rev, end: false })))
    }

    /// The custom resource cursor is drained: every event `<=` a deferred
    /// bookmark's watermark was consumed (and no multi-object revision or
    /// conversion is open), so emit it.
    fn drained(&mut self) -> Poll<Option<WatchOut>> {
        if !self.initial_done || self.rev_open || self.converting.is_some() {
            return Poll::Pending;
        }
        let Some(watermark) = self.progress_due else {
            return Poll::Pending;
        };
        self.emit_due_bookmark(watermark)
    }
}

enum CrCursorStep {
    Event(WatchEvent, bool),
    Emit(WatchOut),
    Closed,
    Pending,
}

impl<W: WatchCursor> CrWatch<W> {
    /// Pulls the next custom-resource cursor event, emitting a due bookmark in
    /// order ahead of events with `rev > watermark` (upstream `cacher.go:1004`).
    fn poll_cursor_step(&mut self, cx: &mut Context<'_>) -> CrCursorStep {
        let Some(cursor) = self.cursor.as_mut() else {
            return CrCursorStep::Closed;
        };
        if let Some(watermark) = self.progress_due {
            if self.initial_done
                && !self.rev_open
                && self.last_rev >= watermark
                && !cursor.is_closed()
            {
                return match self.emit_due_bookmark(watermark) {
                    Poll::Ready(Some(bm)) => CrCursorStep::Emit(bm),
                    _ => CrCursorStep::Pending,
                };
            }
        }
        if let Some((ev, more)) = self.staged.take() {
            return CrCursorStep::Event(ev, more);
        }
        match cursor.poll_event(cx) {
            Poll::Pending => match self.drained() {
                Poll::Ready(Some(bm)) => CrCursorStep::Emit(bm),
                _ => CrCursorStep::Pending,
            },
            Poll::Ready(Err(StoreError::Transient(why)))
                if why == rk_store_api::WATCH_OVERFLOWED =>
            {
                self.cursor = None;
                self.staged = None;
                CrCursorStep::Closed
            }
            Poll::Ready(Err(e)) => {
                self.pending_error = Some(error_status(&e));
                CrCursorStep::Pending
            }
            Poll::Ready(Ok(ev)) => {
                let more = cursor.rev_has_more();
                if self.initial_done && !self.rev_open {
                    if let Some(watermark) = self.progress_due {
                        if !matches!(
                            ev,
                            WatchEvent::Bookmark {
                                initial_events_end: true,
                                ..
                            }
                        ) && ev.rev() > watermark
                            && !cursor.is_closed()
                        {
                            self.staged = Some((ev, more));
                            return match self.emit_due_bookmark(watermark) {
                                Poll::Ready(Some(bm)) => CrCursorStep::Emit(bm),
                                _ => CrCursorStep::Pending,
                            };
                        }
                    }
                }
                CrCursorStep::Event(ev, more)
            }
        }
    }
}

impl<W: WatchCursor + Send> RestWatch for CrWatch<W> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        loop {
            if let Some(e) = self.pending_error.take() {
                self.cursor = None;
                self.wait_fresh = None;
                self.staged = None;
                return Poll::Ready(Some(self.encode(Item::Error(e))));
            }
            if let Some((_, _, _, call)) = self.converting.as_mut() {
                let Poll::Ready(done) = call.as_mut().poll(cx) else {
                    return Poll::Pending;
                };
                let Some((ev, more, round, _)) = self.converting.take() else {
                    continue;
                };
                let item = match done {
                    Ok(cache) => self.map_converted(ev, more, cache, round + 1),
                    Err(e) => {
                        self.cursor = None;
                        Some(Item::Error(Box::new(e.into_status())))
                    }
                };
                if let Some(item) = item {
                    return Poll::Ready(Some(self.encode(item)));
                }
                continue;
            }
            if self.cursor.is_some() || self.wait_fresh.is_some() {
                match self.binding.poll_state(cx) {
                    Bound::Serving => {}
                    Bound::Recovering => {
                        if let Some(wait) = self.wait_fresh.as_mut() {
                            if let Poll::Ready(status) = wait.poll_deadline(cx) {
                                self.wait_fresh = None;
                                self.pending_error = Some(status);
                                continue;
                            }
                        }
                        return Poll::Pending;
                    }
                    Bound::Ended => {
                        self.cursor = None;
                        self.wait_fresh = None;
                        self.staged = None;
                    }
                    Bound::Failed => {
                        self.pending_error = self.binding.failure.take();
                        if self.pending_error.is_none() {
                            self.cursor = None;
                            self.wait_fresh = None;
                            self.staged = None;
                        }
                        continue;
                    }
                }
            }
            if let Some(wait) = self.wait_fresh.as_mut() {
                match wait.poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(WatchListOpened::Single(c))) => {
                        self.wait_fresh = None;
                        self.cursor = Some(c);
                    }
                    Poll::Ready(Ok(WatchListOpened::Dual(_))) => self.wait_fresh = None,
                    Poll::Ready(Err(status)) => {
                        self.wait_fresh = None;
                        self.pending_error = Some(status);
                    }
                }
                continue;
            }
            match self.poll_cursor_step(cx) {
                CrCursorStep::Pending if self.pending_error.is_some() => continue,
                CrCursorStep::Pending => return Poll::Pending,
                CrCursorStep::Closed => return Poll::Ready(None),
                CrCursorStep::Emit(bm) => return Poll::Ready(Some(bm)),
                CrCursorStep::Event(ev, more) => {
                    let item = if self.r.crd.conversion.is_some() {
                        self.map_converted(ev, more, ConversionCache::default(), 0)
                    } else {
                        self.map_event(ev, more)
                    };
                    if let Some(item) = item {
                        return Poll::Ready(Some(self.encode(item)));
                    }
                }
            }
        }
    }

    fn progress_bookmark(&mut self) -> Option<WatchOut> {
        if !(self.allow_bookmarks && self.initial_done)
            || self.cursor.is_none()
            || self.wait_fresh.is_some()
            || self.pending_error.is_some()
            || self.cursor.as_ref().is_some_and(WatchCursor::is_closed)
        {
            return None;
        }
        // Advance to the store's fan-out watermark once every event `<=
        // watermark` (including any in-flight conversion or open multi-object
        // revision) has been consumed (upstream `cacher.go:904-958,1004`,
        // `cache_watcher.go:423,552`, `watch_cache_history.go:240`).
        let watermark = (self.progress)();
        if !self.above_floor(self.last_rev.max(watermark)) {
            return None;
        }
        if !self.rev_open
            && self.converting.is_none()
            && self.staged.is_none()
            && watermark <= self.last_rev
        {
            return self.above_floor(self.last_rev).then(|| {
                self.encode(Item::Bookmark {
                    rev: self.last_rev,
                    end: false,
                })
            });
        }
        self.progress_due = Some(self.progress_due.map_or(watermark, |w| w.max(watermark)));
        None
    }

    fn initial_events_done(&self) -> bool {
        self.initial_done
    }

    fn is_waiting_fresh(&self) -> bool {
        self.wait_fresh.is_some()
    }
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Binds a watch to exactly the CRD revision `r` was routed at: every
    /// change of the CRD's key committed after it — also one committed
    /// before this subscription — ends the stream.
    fn bind_crd(&self, r: &CrRef) -> ApiResult<Binding<S::Watch>> {
        let key = r.crd.key.clone();
        let from = match r.crd.mod_rev {
            0 => self.store.current_revision(),
            rev => Revision(rev),
        };
        let store = Arc::clone(&self.store);
        let read: ReadKey = Arc::new(move |k: &[u8]| {
            let (store, k) = (Arc::clone(&store), k.to_vec());
            Box::pin(async move { store.get(&k, None).await })
        });
        let store = Arc::clone(&self.store);
        let resubscribe: Resubscribe<S::Watch> =
            Arc::new(move |k: &[u8], rev: Revision| store.subscribe(k, rev));
        let (cursor, replaying) = match self.store.subscribe(key.as_bytes(), from) {
            Ok(c) => (c, false),
            Err(StoreError::Compacted { .. }) => (
                self.store
                    .watch_list(key.as_bytes())
                    .map_err(|e| ApiError::store(super::object::cr_gr(&r.crd), "", &e))?,
                true,
            ),
            Err(e) => return Err(ApiError::store(super::object::cr_gr(&r.crd), "", &e)),
        };
        Ok(Binding {
            cursor: Some(cursor),
            read,
            resubscribe,
            recovering: None,
            retry_at: None,
            alarm: None,
            spawn_alarm: ThreadAlarm::spawn,
            delay: RecoveryPolicy::DEFAULT.first,
            deadline: None,
            policy: RecoveryPolicy::DEFAULT,
            failure: None,
            key,
            uid: r.crd.uid.clone(),
            version: r.ver.name.clone(),
            replaying,
            seen: false,
        })
    }

    /// WATCH (or WatchList) of custom resources.
    #[cfg(test)]
    pub(crate) fn cr_watch(
        &self,
        r: CrRef,
        ns: &str,
        p: &WatchParams,
        target: WatchTarget,
    ) -> ApiResult<CrWatch<S::Watch>> {
        self.cr_watch_with_min_rev(r, ns, p, target, None)
    }

    /// WATCH (or WatchList) of custom resources with an optional linearizable
    /// `read_index()` revision obtained when `sendInitialEvents` is set and
    /// `resourceVersion` is omitted (upstream `cacher.go:1313`).
    pub(crate) fn cr_watch_with_min_rev(
        &self,
        r: CrRef,
        ns: &str,
        p: &WatchParams,
        target: WatchTarget,
        linear_rev: Option<Revision>,
    ) -> ApiResult<CrWatch<S::Watch>> {
        let sel = CrSelectors::parse(&r.ver, &p.label_selector, &p.field_selector)?;
        let mut prefix = r.crd.prefix();
        if r.crd.namespaced && !ns.is_empty() {
            prefix.push_str(ns);
            prefix.push('/');
        }
        let binding = self.bind_crd(&r)?;
        let parsed_rv = parse_rv(p.resource_version.as_str())?;
        let fresh_target = match (p.send_initial_events, parsed_rv) {
            (Some(true), Some(x)) if x > self.store.current_revision() => Some(x),
            (Some(true), None) if linear_rev.is_some_and(|x| x > self.store.current_revision()) => {
                linear_rev
            }
            _ => None,
        };
        if let Some(x) = fresh_target {
            let opener = Box::new(CrWatchOpener {
                store: Arc::clone(&self.store),
                prefix,
            });
            let wait = WaitFresh::new(x, opener, WATCH_FRESH_WAIT);
            return Ok(self.new_cr_watch(
                r,
                None,
                Some(Box::new(wait)),
                binding,
                sel,
                p.allow_bookmarks,
                !p.allow_bookmarks,
                false,
                None,
                Revision(0),
                Revision(0),
                target,
            ));
        }
        let (opened, hide_end, requested) = match (p.send_initial_events, parsed_rv) {
            (Some(true), _) => (
                self.store
                    .watch_list(prefix.as_bytes())
                    .map(|c| (c, None, Revision(0))),
                !p.allow_bookmarks,
                None,
            ),
            (None, None) => (
                self.store
                    .watch_list(prefix.as_bytes())
                    .map(|c| (c, None, Revision(0))),
                true,
                None,
            ),
            (Some(false), None) => {
                let x = linear_rev.unwrap_or_else(|| self.store.current_revision());
                (
                    subscribe_from_or_future(
                        || self.store.current_revision(),
                        |from| {
                            self.store
                                .subscribe_prefixes_from_or_future(&[prefix.as_bytes()], from)
                        },
                        x,
                    )
                    .map(|(c, sub_from)| (c, Some(sub_from), x)),
                    false,
                    Some(x),
                )
            }
            (_, Some(x)) => (
                subscribe_from_or_future(
                    || self.store.current_revision(),
                    |from| {
                        self.store
                            .subscribe_prefixes_from_or_future(&[prefix.as_bytes()], from)
                    },
                    x,
                )
                .map(|(c, sub_from)| (c, Some(sub_from), x)),
                false,
                Some(x),
            ),
        };
        let fail_rev = requested.unwrap_or_else(|| self.store.current_revision());
        let (cursor, pending_error, last_rev, min_rev, initial_done) = match opened {
            Ok((c, start, min_rev)) => (
                Some(c),
                None,
                start.unwrap_or(Revision(0)),
                min_rev,
                start.is_some(),
            ),
            Err(e @ StoreError::Compacted { .. }) => {
                (None, Some(error_status(&e)), fail_rev, Revision(0), false)
            }
            Err(e) => return Err(ApiError::store(super::object::cr_gr(&r.crd), "", &e)),
        };
        Ok(self.new_cr_watch(
            r,
            cursor,
            None,
            binding,
            sel,
            p.allow_bookmarks && pending_error.is_none(),
            hide_end,
            initial_done,
            pending_error,
            last_rev,
            min_rev,
            target,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn new_cr_watch(
        &self,
        r: CrRef,
        cursor: Option<S::Watch>,
        wait_fresh: Option<Box<WaitFresh<S::Watch>>>,
        binding: Binding<S::Watch>,
        sel: CrSelectors,
        allow_bookmarks: bool,
        hide_initial_end: bool,
        initial_done: bool,
        pending_error: Option<Box<Status>>,
        last_rev: Revision,
        min_rev: Revision,
        target: WatchTarget,
    ) -> CrWatch<S::Watch> {
        CrWatch {
            r,
            cursor,
            wait_fresh,
            binding,
            sel,
            allow_bookmarks,
            hide_initial_end,
            initial_done,
            pending_error,
            last_rev,
            min_rev,
            rev_open: false,
            target,
            clock: Arc::clone(&self.clock),
            table_headers_sent: false,
            progress: progress_fn(&self.store),
            progress_due: None,
            staged: None,
            converting: None,
        }
    }
}
