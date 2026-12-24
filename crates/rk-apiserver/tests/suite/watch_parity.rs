//! Watch parity with upstream v1.37.3 (audit round 2, WD1-WD5 / LS6):
//! periodic bookmarks advance to the store's head even for an idle scope
//! (the cacher's bookmark timer), `Table` watches compute ages per event and
//! send `columnDefinitions` once, `timeoutSeconds` follows
//! `handlers/get.go`, and an expired watch reports the cacher's
//! `too old resource version: X (Y)`.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use rk_api_meta::Time;
use rk_apiserver::loopback::LoopbackClient;
use rk_apiserver::rest::{RestReply, WatchOut, WatchResponse};
use rk_apiserver::server::ApiServer;
use rk_apiserver::{ApiPipeline, Clock};
use rk_client_api::{
    ClientWatchEvent, CollectionRef, GroupVersionResource, Identity, NamespaceScope,
    RequestContext, RkClient, WatchOptions, WatchStream,
};
use rk_dst::block_on;
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_store_api::{
    BatchOp, BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::{EventType, Method};
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};
use crate::crd::{WIDGETS, create_crd, widget};

type Api = ApiPipeline<MvccCacher>;

const JSON: &str = "application/json";
const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";
const QUIET: &str = "/api/v1/namespaces/quiet/configmaps";
const BUSY: &str = "/api/v1/namespaces/busy/configmaps";
const CMS: &str = "/api/v1/namespaces/ns/configmaps";
const T0: i64 = 1_800_000_000;

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Time {
        Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}, "data": {"k": name}})
}

fn post(a: &Api, path: &str, body: &Value) -> u64 {
    let (code, o) = json_of(call(a, Method::Post, path, body));
    assert_eq!(code, 201, "{o}");
    o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn open(a: &Api, target: &str, accept: &str) -> WatchResponse {
    match call_raw(a, Method::Get, target, &[], "", accept) {
        RestReply::Watch(w) => w,
        other => panic!("{target}: not a watch: {:?}", json_of(other)),
    }
}

fn poll(w: &mut WatchResponse) -> Poll<Option<WatchOut>> {
    w.stream.poll_out(&mut Context::from_waker(Waker::noop()))
}

fn next(w: &mut WatchResponse) -> WatchOut {
    match poll(w) {
        Poll::Ready(Some(ev)) => ev,
        other => panic!(
            "expected an event, got {:?}",
            other.map(|o| o.map(|e| e.event))
        ),
    }
}

fn body(ev: &WatchOut) -> Value {
    serde_json::from_slice(&ev.body).unwrap()
}

/// What the stream's bookmark timer gets on a tick via `faeddbe0`'s
/// cursor-confirmed `progress_bookmark_at`.
fn tick(w: &mut WatchResponse, a: &Api) -> WatchOut {
    w.stream
        .progress_bookmark_at(a.store().watch_progress_revision())
        .expect("expected bookmark or drained event on tick")
}

fn has_headers(table: &Value) -> bool {
    table["columnDefinitions"]
        .as_array()
        .is_some_and(|c| !c.is_empty())
}

/// WD1 + WD5: a watch whose scope sees no event while the rest of the store
/// churns gets periodic bookmarks at the store head (upstream cacher
/// `dispatchEvents` bookmark timer, `cacher.go:904-958`), not its last
/// matching event, and resumes from one without `410` after the history it
/// started from was compacted; resuming from the stale start is `410` with
/// the cacher's `too old resource version: X (Y)`
/// (`watch_cache_history.go:236-237`).
#[test]
fn idle_scoped_watch_bookmarks_advance_to_head_and_resume_without_410() {
    let a: Api = ApiPipeline::new(MvccCacher::new());
    let rv0 = post(&a, QUIET, &cm("q"));
    let mut w = open(
        &a,
        &format!(
            "{QUIET}?watch=true&allowWatchBookmarks=true&labelSelector=app%3Dquiet&resourceVersion={rv0}"
        ),
        JSON,
    );
    for i in 0..20 {
        post(&a, BUSY, &cm(&format!("b{i}")));
    }
    let head = a.store().current_revision().get();
    assert!(head > rv0);
    assert!(poll(&mut w).is_pending(), "nothing in scope changed");

    let b = tick(&mut w, &a);
    assert_eq!(b.event, EventType::Bookmark);
    assert_eq!(
        b.resource_version,
        head.to_string(),
        "bookmark stuck at {rv0}"
    );
    assert!(poll(&mut w).is_pending(), "one bookmark per tick");
    // Nothing new: the next tick repeats the same revision at once.
    let again = w.stream.progress_bookmark().expect("no drain needed");
    assert_eq!(again.resource_version, head.to_string());

    let floor = a.store().compact_sync(Revision(head)).get();
    assert_eq!(floor, head);
    let mut stale = open(
        &a,
        &format!("{QUIET}?watch=true&resourceVersion={rv0}"),
        JSON,
    );
    let err = next(&mut stale);
    assert_eq!(err.event, EventType::Error);
    let st = body(&err);
    assert_eq!(st["code"], 410, "{st}");
    assert_eq!(st["reason"], "Expired", "{st}");
    assert_eq!(
        st["message"],
        format!("too old resource version: {rv0} ({floor})"),
        "{st}"
    );

    let mut resumed = open(
        &a,
        &format!(
            "{QUIET}?watch=true&allowWatchBookmarks=true&labelSelector=app%3Dquiet&resourceVersion={}",
            b.resource_version
        ),
        JSON,
    );
    assert!(
        poll(&mut resumed).is_pending(),
        "resume from the bookmark is not 410"
    );
    let mut q2 = cm("q2");
    q2["metadata"]["labels"] = json!({"app": "quiet"});
    let rv2 = post(&a, QUIET, &q2);
    let ev = next(&mut resumed);
    assert_eq!(ev.event, EventType::Added);
    assert_eq!(ev.resource_version, rv2.to_string());
}

/// WD1: a deferred bookmark never overtakes an event already fanned out to
/// the watch: the event is delivered first, then the bookmark at the head.
#[test]
fn deferred_bookmark_follows_queued_events() {
    let a: Api = ApiPipeline::new(MvccCacher::new());
    let rv0 = post(&a, QUIET, &cm("q"));
    let mut w = open(
        &a,
        &format!("{QUIET}?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}"),
        JSON,
    );
    let rv1 = post(&a, QUIET, &cm("q1"));
    post(&a, BUSY, &cm("b"));
    let head = a.store().current_revision().get();
    // On a progress tick while an event is queued, `progress_bookmark_at`
    // drains the queued event first instead of emitting a bookmark past it.
    let ev = tick(&mut w, &a);
    assert_eq!(
        (ev.event, ev.resource_version),
        (EventType::Added, rv1.to_string())
    );
    let b = tick(&mut w, &a);
    assert_eq!(
        (b.event, b.resource_version),
        (EventType::Bookmark, head.to_string())
    );
    assert!(poll(&mut w).is_pending());
}

/// WD1: without `allowWatchBookmarks` no periodic bookmark is ever sent.
#[test]
fn no_periodic_bookmark_without_allow_watch_bookmarks() {
    let a: Api = ApiPipeline::new(MvccCacher::new());
    let rv0 = post(&a, QUIET, &cm("q"));
    let mut w = open(
        &a,
        &format!("{QUIET}?watch=true&resourceVersion={rv0}"),
        JSON,
    );
    post(&a, BUSY, &cm("b"));
    assert!(
        w.stream
            .progress_bookmark_at(a.store().watch_progress_revision())
            .is_none()
    );
    assert!(poll(&mut w).is_pending());
}

/// WD2 + WD4 (LS6): a `Table` watch converts each event when it is encoded
/// (upstream `handlers/response.go:80-99`): ages are relative to "now" at
/// that event (`printers.go:932-938`), and `columnDefinitions` come with the
/// first event only (`NoHeaders` afterwards).
#[test]
fn table_watch_ages_are_per_event_and_headers_are_sent_once() {
    let now = Arc::new(AtomicI64::new(T0));
    let a = ApiPipeline::new(MvccCacher::new()).with_clock(TestClock(Arc::clone(&now)));
    post(&a, CMS, &cm("a"));
    let mut w = open(&a, &format!("{CMS}?watch=true"), TABLE);
    let first = body(&next(&mut w));
    assert_eq!(first["kind"], "Table");
    assert!(has_headers(&first), "{first}");
    assert_eq!(first["rows"][0]["cells"], json!(["a", 1, "0s"]), "{first}");

    now.store(T0 + 100, Ordering::SeqCst);
    post(&a, CMS, &cm("b"));
    let second = body(&next(&mut w));
    assert!(!has_headers(&second), "headers repeated: {second}");
    assert_eq!(
        second["rows"][0]["cells"],
        json!(["b", 1, "0s"]),
        "{second}"
    );

    now.store(T0 + 105, Ordering::SeqCst);
    let (code, o) = json_of(call(
        &a,
        Method::Patch,
        &format!("{CMS}/a"),
        &json!({"data": {"x": "y"}}),
    ));
    assert_eq!(code, 200, "{o}");
    let third = body(&next(&mut w));
    assert!(!has_headers(&third), "{third}");
    assert_eq!(
        third["rows"][0]["cells"],
        json!(["a", 2, "105s"]),
        "{third}"
    );
}

/// WD1 + WD2 + WD4 for custom resources: per-event ages, headers once, and
/// idle-scope bookmarks at the store head.
#[test]
fn custom_resource_table_watch_ages_headers_and_idle_bookmarks() {
    let now = Arc::new(AtomicI64::new(T0));
    let a = ApiPipeline::new(MvccCacher::new())
        .with_crds()
        .with_clock(TestClock(Arc::clone(&now)));
    create_crd(&a);
    // `v1beta1` has no additionalPrinterColumns: the default Name / Age.
    let v1b = "/apis/example.com/v1beta1/namespaces/default/widgets";
    post(&a, WIDGETS, &widget("a", 1));
    let mut w = open(
        &a,
        &format!("{v1b}?watch=true&allowWatchBookmarks=true"),
        TABLE,
    );
    let first = body(&next(&mut w));
    assert!(has_headers(&first), "{first}");
    assert_eq!(first["rows"][0]["cells"], json!(["a", "0s"]), "{first}");

    now.store(T0 + 100, Ordering::SeqCst);
    post(&a, WIDGETS, &widget("b", 1));
    let second = body(&next(&mut w));
    assert!(!has_headers(&second), "headers repeated: {second}");
    assert_eq!(second["rows"][0]["cells"], json!(["b", "0s"]), "{second}");
    assert!(poll(&mut w).is_pending());

    for i in 0..5 {
        post(
            &a,
            "/apis/example.com/v1/namespaces/busy/widgets",
            &widget(&format!("c{i}"), 1),
        );
    }
    let head = a.store().current_revision().get();
    let b = tick(&mut w, &a);
    assert_eq!(b.event, EventType::Bookmark);
    assert_eq!(b.resource_version, head.to_string());
    assert!(!has_headers(&body(&b)));
}

/// WD3: `timeoutSeconds` (upstream `handlers/get.go:272-281`): unset or `0`
/// is the server default `minRequestTimeout * (1 + rand)` (30-60 min), a
/// negative value an already-expired deadline, a positive one as given, for
/// built-in and custom resources alike.
#[test]
fn watch_timeout_seconds_follow_upstream() {
    let a = ApiPipeline::new(MvccCacher::new()).with_crds();
    create_crd(&a);
    let window = |d: Option<Duration>| {
        let d = d.expect("a server-side deadline");
        assert!(
            (1800..3600).contains(&d.as_secs()),
            "{d:?} outside [30m, 60m)"
        );
        d
    };
    for base in [CMS, WIDGETS] {
        let mut defaults = Vec::new();
        for q in ["", "&timeoutSeconds=0"] {
            for _ in 0..4 {
                defaults.push(window(
                    open(&a, &format!("{base}?watch=true{q}"), JSON).timeout,
                ));
            }
        }
        assert!(
            defaults.iter().any(|d| *d != defaults[0]),
            "{base}: the default deadline is randomised: {defaults:?}"
        );
        let t = |q: &str| open(&a, &format!("{base}?watch=true&timeoutSeconds={q}"), JSON).timeout;
        assert_eq!(t("-1"), Some(Duration::ZERO), "{base}");
        assert_eq!(t("2"), Some(Duration::from_secs(2)), "{base}");
    }
}

// ===========================================================================
// Round-2 (R2) audit regression tests: P0-1, P0-2, P1-1, P1-2, P1-3, P2-a..e
// ===========================================================================

/// Test store wrapping [`MvccCacher`] that holds point reads (`get` with
/// `at = Some(_)`) on a matching prefix pending until `released` flips true,
/// deterministically reproducing an async HA linearizable store companion read.
struct GatedGetStore {
    inner: MvccCacher,
    gate_prefix: &'static [u8],
    released: Arc<AtomicBool>,
    blocked_calls: Arc<AtomicUsize>,
}

struct GatedGetFuture {
    key: Vec<u8>,
    at: Option<Revision>,
    inner: MvccCacher,
    gate: bool,
    released: Arc<AtomicBool>,
    blocked_calls: Arc<AtomicUsize>,
    counted: bool,
}

impl Future for GatedGetFuture {
    type Output = Result<(Option<KvEntry>, Revision), StoreError>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.gate && !self.released.load(Ordering::SeqCst) {
            if !self.counted {
                self.counted = true;
                self.blocked_calls.fetch_add(1, Ordering::SeqCst);
            }
            return Poll::Pending;
        }
        Poll::Ready(self.inner.get_sync(&self.key, self.at))
    }
}

impl KvStore for GatedGetStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        GatedGetFuture {
            key: key.to_vec(),
            at,
            inner: self.inner.clone(),
            gate: at.is_some() && key.starts_with(self.gate_prefix),
            released: Arc::clone(&self.released),
            blocked_calls: Arc::clone(&self.blocked_calls),
            counted: false,
        }
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.inner.list_page(prefix, start_after, limit, at)
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.inner.txn(req)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe_prefixes(prefixes, from_rev)
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list_prefixes(prefixes)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

/// P0-1: a bookmark must NEVER be emitted while an Events dual-prefix watch's
/// legacy companion-key read is still pending (upstream `cacher.go:942`,
/// `cache_watcher.go:423`).
#[test]
fn p0_1_dual_watch_no_bookmark_while_companion_read_pending() {
    let released = Arc::new(AtomicBool::new(false));
    let blocked_calls = Arc::new(AtomicUsize::new(0));
    let store = GatedGetStore {
        inner: MvccCacher::new(),
        gate_prefix: b"/registry/events.k8s.io/events/",
        released: Arc::clone(&released),
        blocked_calls: Arc::clone(&blocked_calls),
    };
    let a = crate::common::fault_pipeline(store);
    let rv0 = a.store().current_revision().get();

    // Open a namespaced Events watch (dual-prefix: events.k8s.io + legacy /registry/events/).
    let RestReply::Watch(mut w) = call_raw(
        &a,
        Method::Get,
        &format!(
            "/apis/events.k8s.io/v1/namespaces/ns/events?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}"
        ),
        &[],
        "",
        JSON,
    ) else {
        panic!("expected Events watch");
    };

    // Commit a primary Event at rv1, then an unrelated ConfigMap at rv2 > rv1.
    let ev_body = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": "ev1", "namespace": "ns"},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "reportingController": "test-ctrl",
        "reportingInstance": "test-inst",
        "action": "Test",
        "reason": "Testing",
        "regarding": {"kind": "Pod", "name": "p1", "namespace": "ns"},
        "type": "Normal"
    });
    let (code, created) = json_of(call(
        &a,
        Method::Post,
        "/apis/events.k8s.io/v1/namespaces/ns/events",
        &ev_body,
    ));
    assert_eq!(code, 201, "{created}");
    let rv1: u64 = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let (code2, cm_created) = json_of(call(&a, Method::Post, BUSY, &cm("unrelated")));
    assert_eq!(code2, 201, "{cm_created}");
    let rv2: u64 = cm_created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(rv2 > rv1);

    // First poll pops rv1 and parks on the async legacy companion-key read.
    assert!(
        poll(&mut w).is_pending(),
        "companion-key read should be parked pending"
    );
    assert_eq!(
        blocked_calls.load(Ordering::SeqCst),
        1,
        "legacy companion read must have been started and held"
    );

    // Bookmark tick arrives while companion read for rv1 is still pending.
    assert!(
        w.stream.progress_bookmark().is_none(),
        "must not emit immediate bookmark while companion read is pending"
    );
    assert!(
        w.stream.progress_bookmark_at(Revision(rv2)).is_none(),
        "must not emit progress bookmark while companion read is pending"
    );
    // Polling again while companion read is STILL pending must NOT emit BOOKMARK rv2!
    assert!(
        poll(&mut w).is_pending(),
        "P0-1 regression: BOOKMARK {rv2} emitted ahead of pending companion read at {rv1}"
    );

    // Release the companion read: ADDED rv1 arrives first; afterwards dual-prefix
    // watches keep event-only progress (BOOKMARK at rv1, never ahead of rv1).
    released.store(true, Ordering::SeqCst);
    let ev = next(&mut w);
    assert_eq!(
        (ev.event, ev.resource_version.as_str()),
        (EventType::Added, rv1.to_string().as_str())
    );
    assert!(poll(&mut w).is_pending());
    let bm = w
        .stream
        .progress_bookmark_at(Revision(rv2))
        .expect("bookmark after companion read settled");
    assert_eq!(
        (bm.event, bm.resource_version.as_str()),
        (EventType::Bookmark, rv1.to_string().as_str())
    );
    assert!(poll(&mut w).is_pending());
}

/// P0-2: an atomic multi-object revision must NEVER be split by a bookmark on
/// either built-in (`KindWatch`) or custom resource (`CrWatch`) watches
/// (`WatchCursor::rev_has_more`, upstream `watch_cache_history.go:240`).
#[test]
fn p0_2_multi_object_revision_never_split_by_bookmark() {
    let a = ApiPipeline::new(MvccCacher::new()).with_crds();
    create_crd(&a);

    // 1. Built-in KindWatch (ConfigMap): seed two ConfigMaps so we obtain valid
    //    storage-envelope bytes, then commit both keys in ONE atomic revision.
    post(&a, CMS, &cm("a"));
    post(&a, CMS, &cm("b"));
    let raw_a = a
        .store()
        .get_sync(b"/registry/configmaps/ns/a", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let raw_b = a
        .store()
        .get_sync(b"/registry/configmaps/ns/b", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let rv_before_cm = a.store().current_revision().get();
    let mut w_cm = open(
        &a,
        &format!("{CMS}?watch=true&allowWatchBookmarks=true&resourceVersion={rv_before_cm}"),
        JSON,
    );
    let batch_cm = block_on(a.store().batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(Bytes::from_static(b"/registry/configmaps/ns/a"), raw_a),
        BatchOp::put(Bytes::from_static(b"/registry/configmaps/ns/b"), raw_b),
    ])))
    .unwrap();
    let rv_cm = batch_cm.rev.get();

    // Deliver the first object of rv_cm (rev_has_more() == true).
    let ev1 = next(&mut w_cm);
    assert_eq!(ev1.event, EventType::Modified);
    assert_eq!(ev1.resource_version, rv_cm.to_string());
    // Event-only bookmark must NOT split atomic ConfigMap revision rv_cm!
    assert!(
        w_cm.stream.progress_bookmark().is_none(),
        "P0-2: immediate bookmark split atomic ConfigMap revision {rv_cm}"
    );
    // Progress tick drains the second object of rv_cm first, THEN the next tick
    // emits the bookmark at rv_cm.
    let ev2 = tick(&mut w_cm, &a);
    assert_eq!(ev2.event, EventType::Modified);
    assert_eq!(ev2.resource_version, rv_cm.to_string());
    let bm = tick(&mut w_cm, &a);
    assert_eq!(bm.event, EventType::Bookmark);
    assert_eq!(bm.resource_version, rv_cm.to_string());
    assert!(poll(&mut w_cm).is_pending());

    // 2. Custom resource CrWatch (Widget).
    post(&a, WIDGETS, &widget("w1", 1));
    post(&a, WIDGETS, &widget("w2", 1));
    let raw_w1 = a
        .store()
        .get_sync(b"/registry/crds/example.com/widgets/default/w1", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let raw_w2 = a
        .store()
        .get_sync(b"/registry/crds/example.com/widgets/default/w2", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let rv_before_cr = a.store().current_revision().get();
    let mut w_cr = open(
        &a,
        &format!("{WIDGETS}?watch=true&allowWatchBookmarks=true&resourceVersion={rv_before_cr}"),
        JSON,
    );
    let batch_cr = block_on(a.store().batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(
            Bytes::from_static(b"/registry/crds/example.com/widgets/default/w1"),
            raw_w1,
        ),
        BatchOp::put(
            Bytes::from_static(b"/registry/crds/example.com/widgets/default/w2"),
            raw_w2,
        ),
    ])))
    .unwrap();
    let rv_cr = batch_cr.rev.get();

    let cr1 = next(&mut w_cr);
    assert_eq!(cr1.event, EventType::Modified);
    assert_eq!(cr1.resource_version, rv_cr.to_string());
    assert!(
        w_cr.stream.progress_bookmark().is_none(),
        "P0-2: immediate bookmark split atomic CRD revision {rv_cr}"
    );
    let cr2 = tick(&mut w_cr, &a);
    assert_eq!(cr2.event, EventType::Modified);
    assert_eq!(cr2.resource_version, rv_cr.to_string());
    let cr_bm = tick(&mut w_cr, &a);
    assert_eq!(cr_bm.event, EventType::Bookmark);
    assert_eq!(cr_bm.resource_version, rv_cr.to_string());
    assert!(poll(&mut w_cr).is_pending());
}

/// P1-1: HTTP watch pump (`rk-apiserver/src/server.rs`) sends a pre-deadline
/// bookmark shortly before `timeoutSeconds=10` expires while another namespace
/// churns (upstream `cache_watcher.go:261`, `reflector.go:588,1058`).
#[test]
fn p1_1_http_pump_emits_pre_deadline_bookmark() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let pipe = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let rv0 = post(&pipe, QUIET, &cm("seed"));
        let srv = ApiServer::new(Arc::clone(&pipe))
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = srv.local_addr();

        // Churn in another namespace so head advances past rv0.
        for i in 0..5 {
            post(&pipe, BUSY, &cm(&format!("b{i}")));
        }
        let head = pipe.store().current_revision().get();
        assert!(head > rv0);

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ignored = conn.await;
        });

        let started = Instant::now();
        let uri = format!(
            "{QUIET}?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}&timeoutSeconds=10"
        );
        let req = http::Request::builder()
            .method("GET")
            .uri(&uri)
            .header("host", format!("127.0.0.1:{}", addr.port()))
            .header("accept", JSON)
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        let mut body = resp.into_body();
        let mut bookmarks = Vec::new();
        let mut first_bm_at = None;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(14), body.frame())
            .await
            .expect("watch did not close at timeoutSeconds=10")
        {
            if let Ok(data) = frame.unwrap().into_data() {
                for line in String::from_utf8_lossy(&data).lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let v: Value = serde_json::from_str(line).unwrap();
                    if v["type"] == "BOOKMARK" {
                        if first_bm_at.is_none() {
                            first_bm_at = Some(started.elapsed());
                        }
                        bookmarks.push(v);
                    }
                }
            }
        }
        let elapsed = started.elapsed();
        assert!(
            !bookmarks.is_empty(),
            "P1-1: expected pre-deadline BOOKMARK before timeoutSeconds=10 (elapsed {elapsed:?})"
        );
        assert_eq!(
            bookmarks[0]["object"]["metadata"]["resourceVersion"],
            head.to_string(),
            "{bookmarks:?}"
        );
        let bm_at = first_bm_at.unwrap();
        assert!(
            bm_at >= Duration::from_secs(6) && bm_at <= Duration::from_millis(9500),
            "pre-deadline bookmark arrived at {bm_at:?}, expected ~8s (2s before 10s deadline)"
        );
        assert!(
            elapsed >= Duration::from_millis(9500),
            "stream closed too early: {elapsed:?}"
        );

        srv.shutdown().await;
    });
}

/// P1-2: `LoopbackWatch` emits periodic progress bookmarks (and pre-deadline
/// bookmarks) with the same semantics as HTTP so idle in-process controllers
/// advance their RV while other namespaces churn.
#[test]
fn p1_2_loopback_watch_emits_periodic_bookmarks() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let pipe = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let rv0 = post(&pipe, QUIET, &cm("q"));
        let client = LoopbackClient::new(Arc::clone(&pipe))
            .with_bookmark_interval(Duration::from_millis(120));
        let ctx = RequestContext::new(Identity::new("system:admin"));
        let gvr = GroupVersionResource::new("", "v1", "configmaps");
        let mut w = client
            .watch(
                &ctx,
                &CollectionRef::new(gvr, NamespaceScope::Namespaced("quiet".to_owned())),
                &WatchOptions {
                    resource_version: rv0.to_string(),
                    allow_watch_bookmarks: true,
                    timeout_seconds: Some(30),
                    ..WatchOptions::default()
                },
            )
            .await
            .unwrap();

        for i in 0..5 {
            post(&pipe, BUSY, &cm(&format!("b{i}")));
        }
        let head = pipe.store().current_revision().get();
        assert!(head > rv0);

        let ev = tokio::time::timeout(
            Duration::from_secs(3),
            core::future::poll_fn(|cx| Pin::new(&mut w).poll_next_event(cx)),
        )
        .await
        .expect("LoopbackWatch did not emit periodic bookmark")
        .expect("stream open")
        .unwrap();
        match ev {
            ClientWatchEvent::Bookmark {
                resource_version,
                initial_events_end,
            } => {
                assert!(!initial_events_end);
                assert_eq!(resource_version, head.to_string());
            }
            other => panic!("expected periodic Bookmark, got {other:?}"),
        }
    });
}

/// P1-3: non-bookmark CRD Table watch events (and single-GET Table replies)
/// set top-level `Table.metadata.resourceVersion` to the object's RV
/// (upstream `tableconvertor.go:97-99`).
#[test]
fn p1_3_crd_table_watch_events_carry_top_level_rv() {
    let a = ApiPipeline::new(MvccCacher::new()).with_crds();
    create_crd(&a);
    let rv0 = a.store().current_revision().get();
    let mut w = open(
        &a,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv0}"),
        TABLE,
    );

    let rv1 = post(&a, WIDGETS, &widget("w1", 2));
    let ev1 = body(&next(&mut w));
    assert_eq!(
        ev1["metadata"]["resourceVersion"],
        rv1.to_string(),
        "P1-3: ADDED CRD Table missing top-level RV: {ev1}"
    );

    let (code, patched) = json_of(call(
        &a,
        Method::Patch,
        &format!("{WIDGETS}/w1"),
        &json!({"spec": {"size": 5}}),
    ));
    assert_eq!(code, 200, "{patched}");
    let rv2 = patched["metadata"]["resourceVersion"].as_str().unwrap();
    let ev2 = body(&next(&mut w));
    assert_eq!(
        ev2["metadata"]["resourceVersion"], rv2,
        "P1-3: MODIFIED CRD Table missing top-level RV: {ev2}"
    );

    let (code, deleted) = json_of(call(
        &a,
        Method::Delete,
        &format!("{WIDGETS}/w1"),
        &Value::Null,
    ));
    assert_eq!(code, 200, "{deleted}");
    let ev3_out = next(&mut w);
    let ev3 = body(&ev3_out);
    assert_eq!(
        ev3["metadata"]["resourceVersion"], ev3_out.resource_version,
        "P1-3: DELETED CRD Table missing top-level RV: {ev3}"
    );
    assert!(!ev3_out.resource_version.is_empty());
}

/// P2-a: `timeoutSeconds` mirrors Go's signed int64 `time.Duration(s) *
/// time.Second` wrapping semantics (upstream `handlers/get.go:274`).
#[test]
fn p2_a_watch_timeout_wrapping_i64_parity() {
    let a = ApiPipeline::new(MvccCacher::new());
    let t = |q: &str| open(&a, &format!("{CMS}?watch=true&timeoutSeconds={q}"), JSON).timeout;
    // 9223372037 * 1e9 wraps negative in signed i64 -> expires immediately.
    assert_eq!(t("9223372037"), Some(Duration::ZERO));
    // -9223372037 * 1e9 wraps positive in signed i64 (~292 years).
    let neg_wrap = t("-9223372037").unwrap();
    assert_eq!(
        neg_wrap,
        Duration::from_nanos(
            u64::try_from((-9_223_372_037_i64).wrapping_mul(1_000_000_000)).unwrap()
        )
    );
    // Max non-overflowing positive seconds.
    assert_eq!(t("9223372036"), Some(Duration::from_secs(9_223_372_036)));
    // i64::MAX * 1e9 == -1e9 -> expires immediately.
    assert_eq!(t(&i64::MAX.to_string()), Some(Duration::ZERO));
    // i64::MIN * 1e9 == 0 mod 2^64 -> randomized [30m, 60m) default.
    let min_wrap = t(&i64::MIN.to_string()).unwrap();
    assert!((1800..3600).contains(&min_wrap.as_secs()), "{min_wrap:?}");
}

/// P2-b: a future-RV WatchList keeps its original timeout budget instead of
/// re-arming a fresh full timeout after freshness resolves (upstream `get.go:281`).
#[test]
fn p2_b_future_rv_watchlist_keeps_original_timeout_budget() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let pipe = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let rv0 = post(&pipe, CMS, &cm("seed"));
        let target = rv0 + 1;
        let srv = ApiServer::new(Arc::clone(&pipe))
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = srv.local_addr();

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ignored = conn.await;
        });

        let started = Instant::now();
        let uri = format!(
            "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target}&timeoutSeconds=3"
        );
        let req = http::Request::builder()
            .method("GET")
            .uri(&uri)
            .header("host", format!("127.0.0.1:{}", addr.port()))
            .header("accept", JSON)
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // Wait 1.5s, then satisfy the future RV.
        let pipe_w = Arc::clone(&pipe);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            post(&pipe_w, CMS, &cm("fresh"));
        });

        let body = tokio::time::timeout(Duration::from_secs(6), resp.into_body().collect())
            .await
            .expect("watch did not close")
            .unwrap()
            .to_bytes();
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("k8s.io/initial-events-end"),
            "WatchList should deliver initial-events-end bookmark: {text}"
        );
        // Must close near the original 3s deadline (~3.0s), NOT re-armed at 1.5s + 3s = 4.5s.
        assert!(
            elapsed >= Duration::from_millis(2700) && elapsed < Duration::from_millis(3800),
            "P2-b: WatchList re-armed timeout instead of keeping 3s budget: closed after {elapsed:?}"
        );

        srv.shutdown().await;
    });
}

/// P2-c: cursor-confirmed `progress_bookmark_at` drains queued matching events
/// before advancing the bookmark past them on both built-in and CRD watches.
#[test]
fn p2_c_progress_bookmark_drains_queued_events_before_advancing() {
    let a = ApiPipeline::new(MvccCacher::new()).with_crds();
    create_crd(&a);
    let rv0 = post(&a, CMS, &cm("seed"));
    let mut w_cm = open(
        &a,
        &format!("{CMS}?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}"),
        JSON,
    );
    let rv_cr0 = post(&a, WIDGETS, &widget("w0", 1));
    let mut w_cr = open(
        &a,
        &format!("{WIDGETS}?watch=true&allowWatchBookmarks=true&resourceVersion={rv_cr0}"),
        JSON,
    );

    // Queued matching events drain before a bookmark at the store watermark.
    let rv1 = post(&a, CMS, &cm("a"));
    let rv2 = post(&a, CMS, &cm("b"));
    let rv3 = post(&a, BUSY, &cm("unrelated"));
    let e1 = tick(&mut w_cm, &a);
    assert_eq!(
        (e1.event, e1.resource_version),
        (EventType::Added, rv1.to_string())
    );
    let e2 = tick(&mut w_cm, &a);
    assert_eq!(
        (e2.event, e2.resource_version),
        (EventType::Added, rv2.to_string())
    );
    let bm_cm = tick(&mut w_cm, &a);
    assert_eq!(
        (bm_cm.event, bm_cm.resource_version),
        (EventType::Bookmark, rv3.to_string())
    );
    assert!(poll(&mut w_cm).is_pending());

    // Same for CRD watch.
    let rv_next = post(&a, WIDGETS, &widget("w1", 2));
    let rv_tail = post(&a, BUSY, &cm("other"));
    let added = tick(&mut w_cr, &a);
    assert_eq!(
        (added.event, added.resource_version),
        (EventType::Added, rv_next.to_string())
    );
    let bm = tick(&mut w_cr, &a);
    assert_eq!(
        (bm.event, bm.resource_version),
        (EventType::Bookmark, rv_tail.to_string())
    );
    assert!(poll(&mut w_cr).is_pending());
}

/// P2-d: CRD Table validates `includeObject=bogus` -> 400 (`response.go:288`),
/// and `includeObject=None` serialises explicit `columnDefinitions: null` on
/// later frames and row `object: null` (`rk-crd/src/table.rs`).
#[test]
fn p2_d_crd_table_option_validation_and_null_shape() {
    let a = ApiPipeline::new(MvccCacher::new()).with_crds();
    create_crd(&a);
    post(&a, WIDGETS, &widget("w1", 1));

    // Invalid includeObject -> 400 BadRequest on LIST, GET, and WATCH.
    for path in [
        format!("{WIDGETS}?includeObject=bogus"),
        format!("{WIDGETS}/w1?includeObject=bogus"),
        format!("{WIDGETS}?watch=true&includeObject=bogus"),
    ] {
        let (code, st) = json_of(call_raw(&a, Method::Get, &path, &[], "", TABLE));
        assert_eq!(code, 400, "{path}: expected 400, got {code}: {st}");
        assert_eq!(st["reason"], "BadRequest", "{st}");
    }

    // includeObject=None on a CRD Table watch: explicit nulls.
    let mut w = open(
        &a,
        &format!("{WIDGETS}?watch=true&includeObject=None"),
        TABLE,
    );
    let f1 = body(&next(&mut w));
    assert!(has_headers(&f1), "{f1}");
    assert_eq!(
        f1["rows"][0].as_object().unwrap().get("object"),
        Some(&Value::Null),
        "P2-d: row object must be explicit null: {f1}"
    );

    post(&a, WIDGETS, &widget("w2", 2));
    let f2 = body(&next(&mut w));
    assert_eq!(
        f2.as_object().unwrap().get("columnDefinitions"),
        Some(&Value::Null),
        "P2-d: later frame must serialise columnDefinitions: null: {f2}"
    );
    assert_eq!(
        f2["rows"][0].as_object().unwrap().get("object"),
        Some(&Value::Null),
        "P2-d: later frame row object must be explicit null: {f2}"
    );
}

/// P2-e: slow-consumer queue overflow closes the watch cleanly without
/// emitting a stale-history `410` ERROR when the watcher's RV is still
/// retained in history (upstream `cache_watcher.go:186`).
#[test]
fn p2_e_slow_consumer_overflow_closes_without_410_when_retained() {
    let a = ApiPipeline::new(MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 2,
        ..MvccConfig::default()
    }))
    .with_crds();
    create_crd(&a);
    let rv0 = post(&a, CMS, &cm("seed"));

    let mut w_cm = open(&a, &format!("{CMS}?watch=true&resourceVersion={rv0}"), JSON);
    let mut w_cr = open(
        &a,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv0}"),
        JSON,
    );

    // Burst 5 matching writes (> watch_queue_capacity = 2) while history retains rv0.
    for i in 0..5 {
        post(&a, CMS, &cm(&format!("cm{i}")));
        post(&a, WIDGETS, &widget(&format!("w{i}"), 1));
    }
    assert!(a.store().compacted_revision().get() <= rv0);

    // Both watches must close cleanly (Ready(None)), NOT emit a 410 ERROR frame!
    assert!(
        matches!(poll(&mut w_cm), Poll::Ready(None)),
        "P2-e: slow ConfigMap watch should close cleanly instead of 410"
    );
    assert!(
        matches!(poll(&mut w_cr), Poll::Ready(None)),
        "P2-e: slow CRD watch should close cleanly instead of 410"
    );

    // Resuming from rv0 succeeds without 410 and delivers all 5 events!
    let mut resumed = open(&a, &format!("{CMS}?watch=true&resourceVersion={rv0}"), JSON);
    for i in 0..5 {
        let ev = next(&mut resumed);
        assert_eq!(ev.event, EventType::Added);
        assert_eq!(body(&ev)["metadata"]["name"], format!("cm{i}"));
    }
}

/// R4 P0: combined two-object atomic batch + queue overflow must deliver the
/// second object of the exposed revision before closing, so a client resuming
/// from `R` never permanently skips `b@R` (`watch_cache_history.go:177,240`).
#[test]
fn r4_p0_batch_overflow_preserves_exposed_revision_remainder() {
    let a = ApiPipeline::new(MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 2,
        ..MvccConfig::default()
    }))
    .with_crds();
    create_crd(&a);

    post(&a, CMS, &cm("a"));
    post(&a, CMS, &cm("b"));
    let raw_a = a
        .store()
        .get_sync(b"/registry/configmaps/ns/a", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let raw_b = a
        .store()
        .get_sync(b"/registry/configmaps/ns/b", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let rv0 = a.store().current_revision().get();
    let mut w = open(&a, &format!("{CMS}?watch=true&resourceVersion={rv0}"), JSON);

    let batch = block_on(a.store().batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(Bytes::from_static(b"/registry/configmaps/ns/a"), raw_a),
        BatchOp::put(Bytes::from_static(b"/registry/configmaps/ns/b"), raw_b),
    ])))
    .unwrap();
    let rv_batch = batch.rev.get();

    // Deliver MODIFIED a@R, pause consumer, commit 2 more matching writes to overflow cap=2.
    let ev1 = next(&mut w);
    assert_eq!(ev1.event, EventType::Modified);
    assert_eq!(ev1.resource_version, rv_batch.to_string());
    assert_eq!(body(&ev1)["metadata"]["name"], "a");

    let rv_c = post(&a, CMS, &cm("c"));
    let rv_d = post(&a, CMS, &cm("d"));

    // Must still deliver MODIFIED b@R before clean EOF!
    let ev2 = match poll(&mut w) {
        Poll::Ready(Some(ev)) => ev,
        other => panic!("R4 P0: lost second object b@{rv_batch} on overflow: {other:?}"),
    };
    assert_eq!(ev2.event, EventType::Modified);
    assert_eq!(ev2.resource_version, rv_batch.to_string());
    assert_eq!(body(&ev2)["metadata"]["name"], "b");

    // Next poll closes cleanly (EOF).
    assert!(matches!(poll(&mut w), Poll::Ready(None)));

    // Reflector saved rv_batch and resumes from rv_batch -> sees c and d without skipping b!
    let mut resumed = open(
        &a,
        &format!("{CMS}?watch=true&resourceVersion={rv_batch}"),
        JSON,
    );
    let e_c = next(&mut resumed);
    assert_eq!(e_c.resource_version, rv_c.to_string());
    assert_eq!(body(&e_c)["metadata"]["name"], "c");
    let e_d = next(&mut resumed);
    assert_eq!(e_d.resource_version, rv_d.to_string());
    assert_eq!(body(&e_d)["metadata"]["name"], "d");

    // Also cover custom resource CrWatch (Widget): same 2-object batch + overflow.
    post(&a, WIDGETS, &widget("w1", 1));
    post(&a, WIDGETS, &widget("w2", 1));
    let raw_w1 = a
        .store()
        .get_sync(b"/registry/crds/example.com/widgets/default/w1", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let raw_w2 = a
        .store()
        .get_sync(b"/registry/crds/example.com/widgets/default/w2", None)
        .unwrap()
        .0
        .unwrap()
        .value;
    let rv_cr0 = a.store().current_revision().get();
    let mut w_cr = open(
        &a,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv_cr0}"),
        JSON,
    );
    let batch_cr = block_on(a.store().batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put(
            Bytes::from_static(b"/registry/crds/example.com/widgets/default/w1"),
            raw_w1,
        ),
        BatchOp::put(
            Bytes::from_static(b"/registry/crds/example.com/widgets/default/w2"),
            raw_w2,
        ),
    ])))
    .unwrap();
    let rv_cr_batch = batch_cr.rev.get();
    let cr1 = next(&mut w_cr);
    assert_eq!(cr1.event, EventType::Modified);
    assert_eq!(cr1.resource_version, rv_cr_batch.to_string());
    assert_eq!(body(&cr1)["metadata"]["name"], "w1");
    let rv_w3 = post(&a, WIDGETS, &widget("w3", 1));
    let rv_w4 = post(&a, WIDGETS, &widget("w4", 1));
    let cr2 = match poll(&mut w_cr) {
        Poll::Ready(Some(ev)) => ev,
        other => panic!("R4 P0 (CRD): lost w2@{rv_cr_batch} on overflow: {other:?}"),
    };
    assert_eq!(cr2.event, EventType::Modified);
    assert_eq!(cr2.resource_version, rv_cr_batch.to_string());
    assert_eq!(body(&cr2)["metadata"]["name"], "w2");
    assert!(matches!(poll(&mut w_cr), Poll::Ready(None)));
    let mut resumed_cr = open(
        &a,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv_cr_batch}"),
        JSON,
    );
    let e_w3 = next(&mut resumed_cr);
    assert_eq!(e_w3.resource_version, rv_w3.to_string());
    assert_eq!(body(&e_w3)["metadata"]["name"], "w3");
    let e_w4 = next(&mut resumed_cr);
    assert_eq!(e_w4.resource_version, rv_w4.to_string());
    assert_eq!(body(&e_w4)["metadata"]["name"], "w4");
}

// ---------------------------------------------------------------------------
// Golden render bytes (crate-perf round 2): watch frames, GET / LIST bodies
// and raw-item LISTs over a fixed fixture must stay byte-identical.
// ---------------------------------------------------------------------------

const GOLDEN_CMS: &str = "/api/v1/namespaces/golden/configmaps";
const PROTOBUF: &str = "application/vnd.kubernetes.protobuf";
const PARTIAL: &str = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io";
const PARTIAL_LIST: &str = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io";

/// FNV-1a 64 offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64 of `bytes`, continuing from `h`.
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// A fixed ConfigMap `golden/{name}` exactly as storage holds it (fixed uid,
/// creation timestamp, labels and data: no random or clock-derived field).
fn golden_cm(name: &str, value: &str) -> Bytes {
    let cm = rk_api_core::ConfigMap {
        type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
        metadata: rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            namespace: "golden".to_owned(),
            uid: format!("uid-{name}"),
            creation_timestamp: Time::from_unix_seconds(T0 - 90),
            labels: Some(std::collections::BTreeMap::from([(
                "app".to_owned(),
                "golden".to_owned(),
            )])),
            ..rk_api_meta::ObjectMeta::default()
        },
        data: Some(std::collections::BTreeMap::from([(
            "k".to_owned(),
            value.to_owned(),
        )])),
        ..rk_api_core::ConfigMap::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&cm, &mut raw).unwrap();
    Bytes::from(raw)
}

/// Folds one watch frame (framed exactly like the HTTP pump) plus its
/// `resourceVersion` / initial-events-end marker into `h`.
fn hash_frame(h: u64, format: rk_wire::WireFormat, ev: &WatchOut) -> u64 {
    let mut framed = Vec::new();
    if format == rk_wire::WireFormat::Protobuf {
        rk_wire::write_proto_event_raw(ev.event, &ev.body, &mut framed).unwrap();
    } else {
        rk_wire::write_json_event_raw(ev.event, &ev.body, &mut framed);
    }
    let h = fnv1a(h, &framed);
    let h = fnv1a(h, ev.resource_version.as_bytes());
    fnv1a(h, &[u8::from(ev.initial_events_end), 0xff])
}

/// Folds one complete reply (status, headers, body / raw items) into `h`.
fn hash_reply(h: u64, r: RestReply) -> u64 {
    match r {
        RestReply::Response(r) => {
            let mut h = fnv1a(h, &r.code.to_le_bytes());
            h = fnv1a(h, r.content_type.as_bytes());
            h = fnv1a(h, &r.body);
            h = fnv1a(h, r.resource_version.as_bytes());
            h = fnv1a(h, &[u8::from(r.is_status)]);
            for (k, v) in &r.headers {
                h = fnv1a(h, k.as_bytes());
                h = fnv1a(h, v.as_bytes());
            }
            for w in &r.warnings {
                h = fnv1a(h, w.as_bytes());
            }
            fnv1a(h, &[0xfe])
        }
        RestReply::List(l) => {
            let mut h = fnv1a(h, &[u8::from(l.format == rk_wire::WireFormat::Protobuf)]);
            h = fnv1a(h, l.meta.resource_version.as_bytes());
            h = fnv1a(h, l.meta.continue_.as_bytes());
            for it in &l.items {
                h = fnv1a(h, &it.body);
                h = fnv1a(h, it.resource_version.as_bytes());
            }
            fnv1a(h, &[0xfd])
        }
        RestReply::Watch(_) | RestReply::Stream(_) => panic!("unexpected watch/stream reply"),
    }
}

/// Byte-identity guard for the serialization paths: JSON / protobuf /
/// Table / `PartialObjectMetadata` watch frames (`ADDED`, `MODIFIED`,
/// `DELETED` at a newer revision, progress and initial-events-end
/// bookmarks), GET / LIST bodies (compact, pretty, Table, partial) and
/// raw-item LISTs over a fixed fixture, digested with FNV-1a 64.
#[test]
fn golden_watch_get_list_render_bytes() {
    let a = ApiPipeline::new(MvccCacher::new()).with_clock(TestClock(Arc::new(AtomicI64::new(T0))));
    let commit = |ops: Vec<BatchOp>| -> u64 {
        block_on(a.store().batch_txn(BatchTxnRequest::new(ops)))
            .unwrap()
            .rev
            .get()
    };
    let rv0 = a.store().current_revision().get();
    let mut live: Vec<WatchResponse> = [JSON, PROTOBUF, TABLE, PARTIAL]
        .iter()
        .map(|accept| {
            open(
                &a,
                &format!("{GOLDEN_CMS}?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}"),
                accept,
            )
        })
        .collect();
    let g1 = Bytes::from_static(b"/registry/configmaps/golden/g1");
    let g2 = Bytes::from_static(b"/registry/configmaps/golden/g2");
    commit(vec![BatchOp::put(g1.clone(), golden_cm("g1", "a"))]);
    commit(vec![BatchOp::put(g1.clone(), golden_cm("g1", "b"))]);
    commit(vec![BatchOp::delete(g1)]);
    commit(vec![BatchOp::put(g2, golden_cm("g2", "c"))]);

    let mut h = FNV_OFFSET;
    for w in &mut live {
        for want in [
            EventType::Added,
            EventType::Modified,
            EventType::Deleted,
            EventType::Added,
        ] {
            let ev = next(w);
            assert_eq!(ev.event, want);
            h = hash_frame(h, w.format, &ev);
        }
        h = match w.stream.progress_bookmark() {
            Some(bm) => hash_frame(h, w.format, &bm),
            None => fnv1a(h, b"no-bookmark"),
        };
    }
    for accept in [JSON, PROTOBUF, TABLE] {
        let mut w = open(
            &a,
            &format!(
                "{GOLDEN_CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
            ),
            accept,
        );
        for _ in 0..8 {
            let ev = next(&mut w);
            h = hash_frame(h, w.format, &ev);
            if ev.initial_events_end {
                break;
            }
        }
    }
    let one = format!("{GOLDEN_CMS}/g2");
    let pretty = format!("{GOLDEN_CMS}/g2?pretty=true");
    for (target, accept) in [
        (one.as_str(), JSON),
        (pretty.as_str(), JSON),
        (one.as_str(), PROTOBUF),
        (one.as_str(), TABLE),
        (one.as_str(), PARTIAL),
        (GOLDEN_CMS, JSON),
        (GOLDEN_CMS, PROTOBUF),
        (GOLDEN_CMS, TABLE),
        (GOLDEN_CMS, PARTIAL_LIST),
    ] {
        h = hash_reply(h, call_raw(&a, Method::Get, target, &[], "", accept));
    }
    let id = Identity::new("system:admin").with_group("system:masters");
    for accept in [JSON, PROTOBUF] {
        let r = block_on(a.handle(&rk_apiserver::rest::RestRequest {
            method: Method::Get,
            target: GOLDEN_CMS,
            accept,
            content_type: "",
            body: &[],
            identity: &id,
            user_agent: "",
            raw_items: true,
            if_none_match: "",
            accept_encoding: "",
        }));
        h = hash_reply(h, r);
    }
    // Replayed against the pre-optimization server at 87613e85, then moved to
    // the v1.38 text of the ConfigMap table's `Data` column (with the v1.37
    // text the digest is still 0xa0d1_d6d6_3f76_1cb9).
    const GOLDEN: u64 = 0x5d3f_96a5_a39a_4db9;
    assert_eq!(h, GOLDEN, "golden render digest {h:#018x}");
}
