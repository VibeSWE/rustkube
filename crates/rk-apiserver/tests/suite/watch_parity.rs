//! Watch parity with upstream v1.37.3 (audit round 2, WD1-WD5 / LS6):
//! periodic bookmarks advance to the store's head even for an idle scope
//! (the cacher's bookmark timer), `Table` watches compute ages per event and
//! send `columnDefinitions` once, `timeoutSeconds` follows
//! `handlers/get.go`, and an expired watch reports the cacher's
//! `too old resource version: X (Y)`.

use core::sync::atomic::{AtomicI64, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::time::Duration;

use rk_api_meta::Time;
use rk_apiserver::rest::{RestReply, WatchOut, WatchResponse};
use rk_apiserver::{ApiPipeline, Clock};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, Revision};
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

/// What the stream's bookmark timer gets on a tick: the bookmark itself, or
/// (deferred until the cursor drained) the next polled event.
fn tick(w: &mut WatchResponse) -> WatchOut {
    match w.stream.progress_bookmark() {
        Some(b) => b,
        None => next(w),
    }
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

    let b = tick(&mut w);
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
    assert!(
        w.stream.progress_bookmark().is_none(),
        "an undelivered event precedes the head"
    );
    let ev = next(&mut w);
    assert_eq!(
        (ev.event, ev.resource_version),
        (EventType::Added, rv1.to_string())
    );
    let b = next(&mut w);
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
    assert!(w.stream.progress_bookmark().is_none());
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
    let b = tick(&mut w);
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
