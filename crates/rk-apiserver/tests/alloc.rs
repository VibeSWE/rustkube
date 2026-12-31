//! Allocation profile of the built-in request path (its own binary: it
//! installs a counting global allocator).
//!
//! A built-in request is dispatched inline — `handle` → `resource` →
//! `dispatch_kind` → `resource_kind::<K>` → the read handler — so a warm
//! `GET` / `LIST` never heap-allocates a future: every allocation it makes
//! is a small buffer (decoded strings, the encoded body), far below the
//! size of any request-dispatch future.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    unreachable_pub
)]

use core::task::{Context, Poll, Waker};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use bytes::Bytes;
use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest, WatchOut, WatchResponse};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{BatchOp, BatchTxnRequest, KvStore};
use rk_wire::{EventType, Method};

/// Counts this thread's allocations (thread-local: other test threads do
/// not interfere).
struct CountingAlloc;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

/// Tracks this thread's live bytes (`delta` allocated, negative = freed)
/// and their peak while armed.
fn track(delta: isize) {
    if ARMED.try_with(Cell::get) != Ok(true) {
        return;
    }
    if let Ok(live) = LIVE.try_with(Cell::get) {
        let live = live.saturating_add(delta);
        LIVE.set(live);
        PEAK.set(PEAK.get().max(live));
    }
}

fn bytes(n: usize) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}

fn record(size: usize) {
    // `try_with`: allocations during thread teardown are not counted.
    if ARMED.try_with(Cell::get) != Ok(true) {
        return;
    }
    if let Ok(n) = COUNT.try_with(Cell::get) {
        COUNT.set(n + 1);
    }
    if let Ok(l) = LARGEST.try_with(Cell::get) {
        LARGEST.set(l.max(size));
    }
}

#[allow(unsafe_code)]
// SAFETY: forwards every call to `System` unchanged; only counts.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record(l.size());
        track(bytes(l.size()));
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        track(-bytes(l.size()));
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        record(new);
        track(bytes(new) - bytes(l.size()));
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// `(allocations, largest allocation)` of running `f` on this thread.
fn profile(f: impl FnOnce()) -> (usize, usize) {
    COUNT.with(|c| c.set(0));
    LARGEST.with(|l| l.set(0));
    ARMED.with(|a| a.set(true));
    f();
    ARMED.with(|a| a.set(false));
    (COUNT.with(Cell::get), LARGEST.with(Cell::get))
}

/// Peak bytes live on this thread while running `f`, above the bytes live
/// when it started, and its result.
fn peak_live<T>(f: impl FnOnce() -> T) -> (usize, T) {
    LIVE.with(|l| l.set(0));
    PEAK.with(|p| p.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (usize::try_from(PEAK.with(Cell::get)).unwrap_or(0), out)
}

fn request(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
) -> u16 {
    let reply = block_on(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type: "application/json",
        body,
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    match reply {
        RestReply::Response(r) => r.code,
        _ => 0,
    }
}

/// Allocations of a warm built-in `GET` of one small ConfigMap (request
/// parsing, the decoded object including `managedFields[0].manager = "unknown"`,
/// the encoded body, plus 2 for `Vary: Accept-Encoding`):
/// an inline dispatch adds none, a boxed dispatch future would add one > 4 KiB each.
const MAX_GET_ALLOCS: usize = 21;
/// Allocations of a warm built-in `LIST` of one small ConfigMap.
const MAX_LIST_ALLOCS: usize = 28;
/// Maximum single allocation size on a small ConfigMap read (any boxed
/// `resource_kind` / `try_auth_review` dispatch future exceeds 4 KiB).
const MAX_SINGLE_ALLOC_BYTES: usize = 4096;

#[test]
fn built_in_reads_allocate_no_dispatch_future() {
    let id = Identity::new("system:admin").with_group("system:masters");
    let mut seen = Vec::new();
    for api in [
        ApiPipeline::new(MvccCacher::new()),
        ApiPipeline::new(MvccCacher::new()).with_crds(),
        // Aggregation enabled with no remote `APIService`: after the first
        // (lazy) route load, built-in reads pay one atomic load — never a
        // boxed readiness / routing future.
        ApiPipeline::new(MvccCacher::new())
            .with_aggregation(rk_apiserver::AggregationConfig::generate("").unwrap()),
    ] {
        let cm =
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":"v"}}"#;
        let cms = "/api/v1/namespaces/default/configmaps";
        assert_eq!(request(&api, &id, Method::Post, cms, cm), 201);
        let one = "/api/v1/namespaces/default/configmaps/c";
        // Warm-up (lazy CRD load, lazy aggregation route load, caches).
        assert_eq!(request(&api, &id, Method::Get, one, &[]), 200);
        assert_eq!(request(&api, &id, Method::Get, cms, &[]), 200);
        for (target, max) in [(one, MAX_GET_ALLOCS), (cms, MAX_LIST_ALLOCS)] {
            let (n, largest) = profile(|| {
                assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
            });
            seen.push((target, n, largest, max));
        }
    }
    for &(target, n, largest, max) in &seen {
        assert!(
            n <= max && largest < MAX_SINGLE_ALLOC_BYTES,
            "GET {target}: {n} allocations (largest {largest} B) > ({max}, {MAX_SINGLE_ALLOC_BYTES} B) — a boxed dispatch future? {seen:?}"
        );
    }
}

/// Built-in discovery with the aggregation layer enabled (and no remote
/// `APIService`) allocates exactly what it does without the layer: once
/// routes are loaded, the readiness check is one atomic load — no boxed
/// readiness future per request.
#[test]
fn aggregation_adds_no_allocation_to_built_in_discovery() {
    let id = Identity::new("system:admin").with_group("system:masters");
    let mut counts = Vec::new();
    for api in [
        ApiPipeline::new(MvccCacher::new()),
        ApiPipeline::new(MvccCacher::new())
            .with_aggregation(rk_apiserver::AggregationConfig::generate("").unwrap()),
    ] {
        let target = "/apis/apps/v1";
        // Warm-up (lazy route load, rendered discovery caches).
        assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        let (n, largest) = profile(|| {
            assert_eq!(request(&api, &id, Method::Get, target, &[]), 200);
        });
        counts.push((n, largest));
    }
    assert!(
        counts[1].0 <= counts[0].0,
        "aggregation-enabled discovery allocates more than built-in: {counts:?}"
    );
}

/// Empty (and Kubernetes-whitespace-only) selectors allocate 0 bytes on the
/// hot unfiltered LIST / WATCH path, and a valid non-empty label selector is
/// parsed once (no double parse through `label_parse_error`).
#[test]
fn empty_selector_parse_zero_allocs() {
    for raw in ["", "   ", "\t\r\n"] {
        let (n, largest) = profile(|| {
            let sel = rk_apiserver::selector::Selectors::parse::<rk_api_core::Pod>(raw, "")
                .expect("empty selector must parse");
            assert!(sel.is_everything());
        });
        assert_eq!(
            (n, largest),
            (0, 0),
            "Selectors::parse({raw:?}, \"\") allocated {n} times (largest {largest} B)"
        );
        let (n2, largest2) = profile(|| {
            assert!(rk_meta_soa::label_parse_error(raw).is_none());
        });
        assert_eq!(
            (n2, largest2),
            (0, 0),
            "label_parse_error({raw:?}) allocated {n2} times (largest {largest2} B)"
        );
    }
    // Valid non-empty selector is parsed once: total allocations must match
    // `LabelSelector::parse` alone (not `label_parse_error` + `LabelSelector::parse`).
    let (single_n, _) = profile(|| {
        let _ = rk_meta_soa::LabelSelector::parse("app=web,env in (prod,qa)").unwrap();
    });
    let (api_n, _) = profile(|| {
        let sel = rk_apiserver::selector::Selectors::parse::<rk_api_core::Pod>(
            "app=web,env in (prod,qa)",
            "",
        )
        .unwrap();
        assert!(!sel.is_everything());
    });
    assert!(
        api_n <= single_n,
        "Selectors::parse allocated {api_n} times vs single LabelSelector::parse {single_n} (double parse?)"
    );
}

// ---------------------------------------------------------------------------
// Watch delivery budgets include response decoding, filtering and rendering.
// Each test warms its buffers and completes the request and store futures
// before `profile` arms the counter.
// ---------------------------------------------------------------------------

/// Watchers of one collection in the fan-out probe.
const FAN_OUT: usize = 8;
/// The fan-out probe's ConfigMap key.
const CM_KEY: &[u8] = b"/registry/configmaps/default/c";
/// Namespaced `events.k8s.io/v1` Events (a dual-prefix watch).
const EVENTS: &str = "/apis/events.k8s.io/v1/namespaces/ns/events";

fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

/// The raw reply of one request (never inside a counted region).
fn reply(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
) -> RestReply {
    block_on(Box::pin(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type: "application/json",
        body,
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    })))
}

fn open_watch(api: &ApiPipeline<MvccCacher>, id: &Identity, target: &str) -> WatchResponse {
    match reply(api, id, Method::Get, target, &[]) {
        RestReply::Watch(w) => w,
        RestReply::Response(r) => panic!(
            "{target}: not a watch: {} {}",
            r.code,
            String::from_utf8_lossy(&r.body)
        ),
        RestReply::List(_) => panic!("{target}: not a watch: raw list"),
        RestReply::Stream(_) => panic!("{target}: not a watch: stream"),
    }
}

/// The next ready watch frame (a pending or ended stream is a failure).
fn next_out(w: &mut WatchResponse) -> WatchOut {
    match w.stream.poll_out(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Some(ev)) => ev,
        Poll::Ready(None) => panic!("watch ended"),
        Poll::Pending => panic!("watch pending"),
    }
}

/// Commits `ops` as one revision (never inside a counted region).
fn commit(api: &ApiPipeline<MvccCacher>, ops: Vec<BatchOp>) -> u64 {
    block_on(Box::pin(api.store().batch_txn(BatchTxnRequest::new(ops))))
        .unwrap()
        .rev
        .get()
}

/// The stored bytes of `key`.
fn stored(api: &ApiPipeline<MvccCacher>, key: &[u8]) -> Bytes {
    api.store().get_sync(key, None).unwrap().0.unwrap().value
}

/// One `events.k8s.io/v1` Event named `name` in namespace `ns`.
fn event_body(name: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"events.k8s.io/v1","kind":"Event","metadata":{{"name":"{name}","namespace":"ns"}},"eventTime":"2026-01-01T00:00:00.000000Z","reportingController":"test-ctrl","reportingInstance":"test-inst","action":"Test","reason":"Testing","regarding":{{"kind":"Pod","name":"p1","namespace":"ns"}},"type":"Normal"}}"#
    )
    .into_bytes()
}

/// Allocations of delivering ONE `MODIFIED` ConfigMap event to each of
/// [`FAN_OUT`] watchers of the collection (decode, selector, encode per
/// watcher; the store write itself is not counted).
#[test]
fn probe_watch_fan_out_allocs() {
    let id = admin();
    let api = ApiPipeline::new(MvccCacher::new());
    let cms = "/api/v1/namespaces/default/configmaps";
    let cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":"v"}}"#;
    assert_eq!(request(&api, &id, Method::Post, cms, cm), 201);
    let raw = stored(&api, CM_KEY);
    let rv0 = api.store().current_revision().get();
    let target = format!("{cms}?watch=true&resourceVersion={rv0}");
    let mut watchers: Vec<WatchResponse> = (0..FAN_OUT)
        .map(|_| open_watch(&api, &id, &target))
        .collect();
    let put = || {
        commit(
            &api,
            vec![BatchOp::put(Bytes::from_static(CM_KEY), raw.clone())],
        )
    };
    // Warm-up event (thread-local encoder buffers, cursor queues).
    put();
    for w in &mut watchers {
        assert_eq!(next_out(w).event, EventType::Modified);
    }
    let rev = put();
    let mut rvs = Vec::with_capacity(FAN_OUT);
    let (n, largest) = profile(|| {
        for w in &mut watchers {
            let ev = next_out(w);
            assert_eq!(ev.event, EventType::Modified);
            rvs.push(ev.resource_version);
        }
    });
    assert!(rvs.iter().all(|rv| *rv == rev.to_string()), "{rvs:?}");
    assert!(
        largest > 0,
        "fan-out to {FAN_OUT} watchers allocated nothing"
    );
    const WATCH_FAN_OUT_BUDGET: usize = 16 * FAN_OUT;
    assert!(n <= WATCH_FAN_OUT_BUDGET, "WATCH_FAN_OUT measured {n}");
}

/// Allocations of one live dual-prefix (Events) revision writing BOTH halves
/// of one logical Event (primary `/registry/events/` and legacy
/// `/registry/events.k8s.io/events/`): `DualWatch::on_live` sees the same
/// relative key twice, then the pair resolves inline into one `MODIFIED`.
#[test]
fn probe_dual_watch_on_live_allocs() {
    let id = admin();
    let api = ApiPipeline::new(MvccCacher::new());
    assert_eq!(
        request(&api, &id, Method::Post, EVENTS, &event_body("ev1")),
        201
    );
    let primary: &'static [u8] = b"/registry/events/ns/ev1";
    let legacy: &'static [u8] = b"/registry/events.k8s.io/events/ns/ev1";
    let raw = stored(&api, primary);
    let rv0 = api.store().current_revision().get();
    let mut w = open_watch(
        &api,
        &id,
        &format!("{EVENTS}?watch=true&resourceVersion={rv0}"),
    );
    let both = || {
        commit(
            &api,
            vec![
                BatchOp::put(Bytes::from_static(primary), raw.clone()),
                BatchOp::put(Bytes::from_static(legacy), raw.clone()),
            ],
        )
    };
    // Warm-up revision.
    both();
    assert_eq!(next_out(&mut w).event, EventType::Modified);
    let rev = both();
    let mut out = None;
    let (n, _) = profile(|| out = Some(next_out(&mut w)));
    let ev = out.unwrap();
    assert_eq!(
        (ev.event, ev.resource_version),
        (EventType::Modified, rev.to_string())
    );
    const DUAL_ON_LIVE_BUDGET: usize = 25;
    assert!(n <= DUAL_ON_LIVE_BUDGET, "DUAL_ON_LIVE measured {n}");
}

/// Allocations of one dual-prefix (Events) WatchList initial snapshot
/// (`InitialMerge`): primary Events interleaved in key order with
/// pre-upgrade legacy entries (one of them shadowed by its primary copy),
/// drained up to the `initial-events-end` bookmark.
#[test]
fn probe_initial_merge_allocs() {
    let id = admin();
    let api = ApiPipeline::new(MvccCacher::new());
    // Even names stay primary, odd names move to the legacy prefix, and
    // `e04` exists under both (the primary copy shadows the legacy one).
    for i in 0..12 {
        let name = format!("e{i:02}");
        assert_eq!(
            request(&api, &id, Method::Post, EVENTS, &event_body(&name)),
            201
        );
        let primary = format!("/registry/events/ns/{name}");
        let legacy = format!("/registry/events.k8s.io/events/ns/{name}");
        let raw = stored(&api, primary.as_bytes());
        if i % 2 == 1 {
            commit(
                &api,
                vec![
                    BatchOp::delete(Bytes::from(primary)),
                    BatchOp::put(Bytes::from(legacy), raw),
                ],
            );
        } else if i == 4 {
            commit(&api, vec![BatchOp::put(Bytes::from(legacy), raw)]);
        }
    }
    let target = format!(
        "{EVENTS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
    );
    let drain = |w: &mut WatchResponse, events: &mut usize| {
        loop {
            let ev = next_out(w);
            if ev.initial_events_end {
                break;
            }
            *events += 1;
            assert!(*events <= 64, "initial snapshot did not end");
        }
    };
    // Warm-up snapshot.
    let mut warm = open_watch(&api, &id, &target);
    let mut warm_events = 0;
    drain(&mut warm, &mut warm_events);
    assert_eq!(warm_events, 12);
    let mut w = open_watch(&api, &id, &target);
    let mut events = 0;
    let (n, _) = profile(|| drain(&mut w, &mut events));
    assert_eq!(
        events, 12,
        "6 primary + 6 legacy (one legacy copy shadowed)"
    );
    const INITIAL_MERGE_BUDGET: usize = 304;
    assert!(n <= INITIAL_MERGE_BUDGET, "INITIAL_MERGE measured {n}");
}

const POD_KEY: &[u8] = b"/registry/pods/default/worker";

fn pod_value(node: &str, image: &str) -> Bytes {
    use rk_apiserver::kind::ApiKind;
    let mut pod = rk_api_core::Pod::default();
    pod.metadata.name = "worker".into();
    pod.metadata.namespace = "default".into();
    pod.spec.node_name = node.into();
    pod.spec.containers = Some(vec![rk_api_core::Container {
        name: "worker".into(),
        image: image.into(),
        ..Default::default()
    }]);
    let mut buf = Vec::new();
    pod.encode_for_storage(&mut buf).unwrap();
    Bytes::from(buf)
}

/// Reproduce the kubelet fan-out during mass deletion. Only one node
/// receives the pod. The other nodes must drain through the same revision
/// without allocating a decoded Pod for each of them.
#[test]
fn node_filtered_pod_deletion_fan_out() {
    let api = ApiPipeline::new(MvccCacher::new());
    let rv = commit(
        &api,
        vec![BatchOp::put(
            Bytes::from_static(POD_KEY),
            pod_value("node-99", "v1"),
        )],
    );
    let mut watches: Vec<_> = (0..100)
        .map(|i| {
            block_on(api.watch::<rk_api_core::Pod>(
                "",
                &rk_apiserver::WatchParams {
                    resource_version: rv.to_string(),
                    field_selector: format!("spec.nodeName=node-{i}"),
                    ..Default::default()
                },
            ))
            .unwrap()
        })
        .collect();
    let rev = commit(&api, vec![BatchOp::delete(Bytes::from_static(POD_KEY))]);
    let (first, _) = profile(|| assert!(watches[0].try_next().is_none()));
    let (others, _) = profile(|| {
        for watch in &mut watches[1..99] {
            assert!(watch.try_next().is_none());
        }
    });
    let Some(rk_apiserver::WatchItem::Deleted(pod)) = watches[99].try_next() else {
        panic!("assigned node missed deletion");
    };
    assert_eq!(pod.metadata.resource_version, rev.to_string());
    assert_eq!(pod.spec.node_name, "node-99");
    assert!(watches.iter().all(|w| w.last_revision().get() == rev));
    assert_eq!(
        others, 0,
        "first node {first} allocations, 98 other non-matching nodes {others}"
    );
}

#[test]
fn node_filtered_pod_watch_preserves_both_sides_in_one_revision() {
    use rk_apiserver::{WatchItem, WatchParams};
    let api = ApiPipeline::new(MvccCacher::new());
    let put = |node, image| BatchOp::put(Bytes::from_static(POD_KEY), pod_value(node, image));
    let start = commit(&api, vec![put("a", "v1")]);
    let watch = |field: &str, label: &str| {
        block_on(api.watch::<rk_api_core::Pod>(
            "",
            &WatchParams {
                resource_version: start.to_string(),
                field_selector: field.into(),
                label_selector: label.into(),
                allow_bookmarks: true,
                ..Default::default()
            },
        ))
        .unwrap()
    };
    let mut other = watch("spec.nodeName=c", "");
    let mut a = watch("spec.host=a", "");
    let mut b = watch("spec.nodeName=b", "");
    let mut excluded = watch("spec.nodeName=b", "role=excluded");
    let mut negated = watch("spec.nodeName!=a", "");
    // Same storage key and modification revision, different bytes. The
    // second write must still admit a, even after caching the move to b.
    let rev = commit(&api, vec![put("b", "v2"), put("a", "v3")]);
    assert!(other.try_next().is_none());
    assert_eq!(other.last_revision().get(), rev);
    assert!(excluded.try_next().is_none());
    let Some(WatchItem::Deleted(old)) = a.try_next() else {
        panic!("missing leave")
    };
    assert_eq!(old.spec.containers.as_ref().unwrap()[0].image, "v1");
    assert_eq!(old.metadata.resource_version, rev.to_string());
    assert_eq!(a.last_revision().get(), start);
    assert!(!a.bookmarks_allowed());
    let Some(WatchItem::Added(new)) = a.try_next() else {
        panic!("missing re-entry")
    };
    assert_eq!(new.spec.containers.as_ref().unwrap()[0].image, "v3");
    assert!(a.bookmarks_allowed());
    assert_eq!(a.last_revision().get(), rev);
    for watcher in [&mut b, &mut negated] {
        let Some(WatchItem::Added(entered)) = watcher.try_next() else {
            panic!("missing entry")
        };
        let Some(WatchItem::Deleted(left)) = watcher.try_next() else {
            panic!("missing exit")
        };
        assert_eq!(entered.spec.containers.as_ref().unwrap()[0].image, "v2");
        assert_eq!(entered, left);
        assert!(watcher.try_next().is_none());
    }
}

#[test]
fn node_filtered_watchlist_handles_unassigned_large_and_invalid_pods() {
    use rk_apiserver::{WatchItem, WatchParams};
    let api = ApiPipeline::new(MvccCacher::new());
    let put = |value| BatchOp::put(Bytes::from_static(POD_KEY), value);
    commit(&api, vec![put(pod_value("", "v1"))]);
    let watch = |field: &str| {
        block_on(api.watch::<rk_api_core::Pod>(
            "",
            &WatchParams {
                field_selector: field.into(),
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..Default::default()
            },
        ))
        .unwrap()
    };
    let mut bound = watch("spec.nodeName=a");
    let mut empty = watch("spec.nodeName=");
    assert!(matches!(
        bound.try_next(),
        Some(WatchItem::Bookmark {
            initial_events_end: true,
            ..
        })
    ));
    assert!(matches!(empty.try_next(), Some(WatchItem::Added(_))));
    assert!(matches!(
        empty.try_next(),
        Some(WatchItem::Bookmark {
            initial_events_end: true,
            ..
        })
    ));
    let image = "v".repeat(9000);
    commit(&api, vec![put(pod_value("a", &image))]);
    assert!(matches!(empty.try_next(), Some(WatchItem::Deleted(_))));
    let Some(WatchItem::Added(obj)) = bound.try_next() else {
        panic!("missing oversized Pod")
    };
    assert_eq!(obj.spec.containers.as_ref().unwrap()[0].image, image);
    commit(&api, vec![put(pod_value("a", "v2"))]);
    assert!(empty.try_next().is_none());
    assert!(matches!(bound.try_next(), Some(WatchItem::Modified(_))));
    commit(&api, vec![put(Bytes::from_static(b"invalid protobuf"))]);
    for watcher in [&mut empty, &mut bound] {
        assert!(matches!(watcher.try_next(), Some(WatchItem::Error(_))));
        assert!(watcher.try_next().is_none());
    }
}

/// `rk_controller_manager::vaptypecheck::TYPE_CHECK_BUDGET`: the work one
/// policy's type check may spend.
const TYPE_CHECK_BUDGET: u64 = 500_000;

/// Peak memory a type check may hold for one kind's declaration at the
/// whole budget.
const DECLARATION_PEAK_LIMIT: usize = 64 << 20;

/// A served document whose `l0` (`example.com/v1` `Kind`) references
/// `l1` `fanout` times, and so on `depth` levels: `fanout^depth` nodes once
/// inlined.
fn repeated_refs(depth: usize, fanout: usize) -> serde_json::Value {
    let mut schemas = serde_json::Map::new();
    for level in 0..depth {
        let props: serde_json::Map<String, serde_json::Value> = (0..fanout)
            .map(|i| {
                let next = if level + 1 == depth {
                    serde_json::json!({ "type": "string" })
                } else {
                    serde_json::json!({ "$ref": format!("#/components/schemas/l{}", level + 1) })
                };
                (format!("f{i}"), next)
            })
            .collect();
        let mut s = serde_json::json!({ "type": "object", "properties": props });
        if level == 0 {
            s["x-kubernetes-group-version-kind"] =
                serde_json::json!([{ "group": "example.com", "version": "v1", "kind": "Kind" }]);
        }
        schemas.insert(format!("l{level}"), s);
    }
    serde_json::json!({ "components": { "schemas": schemas } })
}

/// A served document of one inline `root` schema (a CRD's shape).
fn crd_doc(root: serde_json::Value) -> serde_json::Value {
    let mut root = root;
    root["x-kubernetes-group-version-kind"] =
        serde_json::json!([{ "group": "example.com", "version": "v1", "kind": "Kind" }]);
    serde_json::json!({ "components": { "schemas": { "com.example.v1.Kind": root } } })
}

/// A large valid CRD: `spec` with `width` objects of `width` integers.
fn large_crd(width: usize) -> serde_json::Value {
    let leaf: serde_json::Map<String, serde_json::Value> = (0..width)
        .map(|i| {
            (
                format!("field{i}"),
                serde_json::json!({ "type": "integer" }),
            )
        })
        .collect();
    let groups: serde_json::Map<String, serde_json::Value> = (0..width)
        .map(|i| {
            let o = serde_json::json!({ "type": "object", "properties": leaf.clone() });
            (format!("group{i}"), o)
        })
        .collect();
    crd_doc(serde_json::json!({
        "type": "object",
        "properties": { "spec": { "type": "object", "properties": groups } },
    }))
}

/// A CRD nested `depth` objects deep under long property names, ending in
/// `width` objects: every object's type name is `O(depth)` long.
fn deep_crd(depth: usize, width: usize) -> serde_json::Value {
    let leaf = serde_json::json!({
        "type": "object",
        "properties": { "x": { "type": "string" } },
    });
    let wide: serde_json::Map<String, serde_json::Value> = (0..width)
        .map(|i| (format!("w{i}"), leaf.clone()))
        .collect();
    let mut inner = serde_json::json!({ "type": "object", "properties": wide });
    let long = "n".repeat(200);
    for _ in 0..depth {
        inner = serde_json::json!({ "type": "object", "properties": { long.clone(): inner } });
    }
    crd_doc(inner)
}

/// RC16FB-03-E: the memory a type check holds for one kind's declaration
/// (resolution, then upstream's per-object type names) is bounded by the
/// work budget whatever the schema: repeated references that inline to
/// `4^16` nodes and a deep schema whose type names would total tens of
/// MiB both stop at the budget, a large valid CRD resolves in full, and
/// none peaks above [`DECLARATION_PEAK_LIMIT`].
#[test]
fn rc17_fb03e_declaration_memory_is_bounded_by_the_budget() {
    use rk_apiserver::openapi::decltype::{self, Gvk};

    let gvk = Gvk::new("example.com", "v1", "Kind");
    let cases = [
        ("repeated references", repeated_refs(16, 4), false),
        ("deep long names", deep_crd(100, 2000), false),
        ("large valid CRD", large_crd(300), true),
    ];
    for (name, doc, completes) in cases {
        let (peak, resolved) = peak_live(|| {
            let mut budget = TYPE_CHECK_BUDGET;
            decltype::decl_type_from_document(&doc, &gvk, &mut budget)
                .ok()
                .flatten()
                .and_then(|t| t.assign_type_identity("Kind", 1, &mut budget))
                .is_some()
        });
        eprintln!("{name}: peak {peak} bytes, completes {resolved}");
        assert_eq!(resolved, completes, "{name}");
        assert!(
            peak <= DECLARATION_PEAK_LIMIT,
            "{name}: peak {peak} bytes above {DECLARATION_PEAK_LIMIT}"
        );
    }
}

/// Steady-state latency & `CountingAlloc` measurements across Domain 2 hot paths:
/// `zstd_compress`, pipeline GET / LIST (Protobuf & JSON, identity & zstd) / UPDATE / PATCH,
/// `ErasedWatch` + `WatchFrameCache` fan-out, and end-to-end loopback HTTP requests.
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn steady_state_domain2_perf_and_allocs() {
    use std::time::Instant;

    let id = admin();
    let api = ApiPipeline::new(MvccCacher::new());

    // 1. zstd_compress (4 KiB and 32 KiB realistic JSON-like payloads)
    let make_payload = |target_len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(target_len + 256);
        let mut i = 0usize;
        while out.len() < target_len {
            out.extend_from_slice(
                format!(
                    r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"pod-{i:04}","namespace":"default","labels":{{"app":"web","tier":"frontend"}}}},"spec":{{"containers":[{{"name":"app","image":"nginx:1.27"}}]}}}}"#
                )
                .as_bytes(),
            );
            i += 1;
        }
        out.truncate(target_len);
        out
    };
    let p4k = make_payload(4 * 1024);
    let p32k = make_payload(32 * 1024);
    // Warm up zstd
    assert!(!rk_apiserver::httpcache::zstd_compress(&p4k).is_empty());
    assert!(!rk_apiserver::httpcache::zstd_compress(&p32k).is_empty());

    for (label, payload, iters) in [("zstd_4k", &p4k, 500usize), ("zstd_32k", &p32k, 200usize)] {
        let (allocs, largest) = profile(|| {
            let out = rk_apiserver::httpcache::zstd_compress(payload);
            assert!(!out.is_empty());
        });
        let t0 = Instant::now();
        for _ in 0..iters {
            let out = rk_apiserver::httpcache::zstd_compress(payload);
            std::hint::black_box(out);
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
        eprintln!("METRIC {label}: us_per_op={us:.2} allocs={allocs} largest_b={largest}");
        assert!(
            allocs <= 1,
            "{label} allocated {allocs} > 1 (zstd context should be reused)"
        );
    }

    // 2. Seed 200 Pods for GET / LIST / UPDATE / PATCH
    let pods_url = "/api/v1/namespaces/default/pods";
    for i in 0..200usize {
        let body = format!(
            r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"pod-{i:03}","namespace":"default","labels":{{"app":"bench","shard":"{}"}}}},"spec":{{"containers":[{{"name":"c","image":"busybox:1.36","command":["sleep","3600"]}}]}}}}"#,
            i % 8
        );
        assert_eq!(
            request(&api, &id, Method::Post, pods_url, body.as_bytes()),
            201
        );
    }

    // Seed an unmanaged Pod (empty managedFields, non-empty uid) to exercise skipNonApplied fast path
    let unmanaged_key = b"/registry/pods/default/unmanaged-pod";
    {
        use rk_apiserver::kind::ApiKind;
        let mut pod = rk_api_core::Pod::default();
        pod.metadata.name = "unmanaged-pod".into();
        pod.metadata.namespace = "default".into();
        pod.metadata.uid = "uid-unmanaged-bench".into();
        pod.spec.node_name = "node-1".into();
        pod.spec.containers = Some(vec![rk_api_core::Container {
            name: "c".into(),
            image: "busybox:1.36".into(),
            ..Default::default()
        }]);
        pod.apply_defaults();
        pod.stamp_type_meta();
        let mut buf = Vec::new();
        pod.encode_for_storage(&mut buf).unwrap();
        commit(
            &api,
            vec![BatchOp::put(
                Bytes::from_static(unmanaged_key),
                Bytes::from(buf),
            )],
        );
    }

    let req_with = |method: Method,
                    target: &str,
                    accept: &str,
                    content_type: &str,
                    accept_encoding: &str,
                    body: &[u8]|
     -> u16 {
        let r = block_on(Box::pin(api.handle(&RestRequest {
            method,
            target,
            accept,
            content_type,
            body,
            identity: &id,
            user_agent: "bench-client/1.0",
            raw_items: false,
            if_none_match: "",
            accept_encoding,
        })));
        match r {
            RestReply::Response(resp) => resp.code,
            _ => 0,
        }
    };

    let pod0_url = "/api/v1/namespaces/default/pods/pod-000";
    let unmanaged_url = "/api/v1/namespaces/default/pods/unmanaged-pod";
    let pb = "application/vnd.kubernetes.protobuf";
    let json = "application/json";

    // Warm up
    assert_eq!(req_with(Method::Get, pod0_url, json, json, "", &[]), 200);
    assert_eq!(req_with(Method::Get, pod0_url, pb, pb, "", &[]), 200);
    assert_eq!(req_with(Method::Get, pods_url, pb, pb, "", &[]), 200);
    assert_eq!(req_with(Method::Get, pods_url, pb, pb, "zstd", &[]), 200);
    assert_eq!(req_with(Method::Get, pods_url, json, json, "", &[]), 200);
    assert_eq!(
        req_with(Method::Get, pods_url, json, json, "zstd", &[]),
        200
    );

    // Measure GET (JSON & Protobuf)
    for (label, accept) in [("pipe_get_json", json), ("pipe_get_pb", pb)] {
        let (allocs, largest) = profile(|| {
            assert_eq!(
                req_with(Method::Get, pod0_url, accept, accept, "", &[]),
                200
            );
        });
        let iters = 500usize;
        let t0 = Instant::now();
        for _ in 0..iters {
            assert_eq!(
                req_with(Method::Get, pod0_url, accept, accept, "", &[]),
                200
            );
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
        eprintln!("METRIC {label}: us_per_op={us:.2} allocs={allocs} largest_b={largest}");
    }

    // Measure LIST 200 Pods (Protobuf & JSON, identity & zstd)
    for (label, accept, ae, iters) in [
        ("pipe_list200_pb_id", pb, "", 50usize),
        ("pipe_list200_pb_zstd", pb, "zstd", 50usize),
        ("pipe_list200_json_id", json, "", 50usize),
        ("pipe_list200_json_zstd", json, "zstd", 50usize),
    ] {
        let (allocs, largest) = profile(|| {
            assert_eq!(
                req_with(Method::Get, pods_url, accept, accept, ae, &[]),
                200
            );
        });
        let t0 = Instant::now();
        for _ in 0..iters {
            assert_eq!(
                req_with(Method::Get, pods_url, accept, accept, ae, &[]),
                200
            );
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
        eprintln!("METRIC {label}: us_per_op={us:.2} allocs={allocs} largest_b={largest}");
    }

    // Measure UPDATE (managed & unmanaged/skipNonApplied)
    let update_body_for = |target: &str, label_val: usize| -> Vec<u8> {
        let RestReply::Response(r) = reply(&api, &id, Method::Get, target, &[]) else {
            panic!("get failed");
        };
        let mut v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        v["metadata"]["labels"]["iter"] = serde_json::Value::String(label_val.to_string());
        serde_json::to_vec(&v).unwrap()
    };

    for (label, target) in [
        ("pipe_update_managed", pod0_url),
        ("pipe_update_unmanaged", unmanaged_url),
    ] {
        // Warm up
        let b0 = update_body_for(target, 0);
        assert_eq!(req_with(Method::Put, target, json, json, "", &b0), 200);

        let b1 = update_body_for(target, 1);
        let (allocs, largest) = profile(|| {
            assert_eq!(req_with(Method::Put, target, json, json, "", &b1), 200);
        });
        let iters = 60usize;
        let mut total = std::time::Duration::ZERO;
        for i in 0..iters {
            let b = update_body_for(target, i + 2);
            let t0 = Instant::now();
            assert_eq!(req_with(Method::Put, target, json, json, "", &b), 200);
            total += t0.elapsed();
        }
        let us = total.as_secs_f64() * 1e6 / (iters as f64);
        eprintln!("METRIC {label}: us_per_op={us:.2} allocs={allocs} largest_b={largest}");
        if label == "pipe_update_unmanaged" {
            assert!(
                allocs <= 170,
                "skipNonApplied UPDATE allocated {allocs} > 170 (was 275 before early-exit)"
            );
        }
    }

    // Measure PATCH (Strategic Merge Patch & JSON Merge Patch, managed & unmanaged)
    for (label, target, ct) in [
        (
            "pipe_patch_smp_managed",
            pod0_url,
            "application/strategic-merge-patch+json",
        ),
        (
            "pipe_patch_smp_unmanaged",
            unmanaged_url,
            "application/strategic-merge-patch+json",
        ),
        (
            "pipe_patch_merge_managed",
            pod0_url,
            "application/merge-patch+json",
        ),
    ] {
        let p0 = br#"{"metadata":{"labels":{"patch":"0"}}}"#;
        assert_eq!(req_with(Method::Patch, target, json, ct, "", p0), 200);

        let p1 = br#"{"metadata":{"labels":{"patch":"1"}}}"#;
        let (allocs, largest) = profile(|| {
            assert_eq!(req_with(Method::Patch, target, json, ct, "", p1), 200);
        });
        let iters = 60usize;
        let mut total = std::time::Duration::ZERO;
        for i in 0..iters {
            let body = format!(r#"{{"metadata":{{"labels":{{"patch":"{i}"}}}}}}"#);
            let t0 = Instant::now();
            assert_eq!(
                req_with(Method::Patch, target, json, ct, "", body.as_bytes()),
                200
            );
            total += t0.elapsed();
        }
        let us = total.as_secs_f64() * 1e6 / (iters as f64);
        eprintln!("METRIC {label}: us_per_op={us:.2} allocs={allocs} largest_b={largest}");
        if label == "pipe_patch_smp_unmanaged" {
            assert!(
                allocs <= 250,
                "skipNonApplied PATCH allocated {allocs} > 250 (was 353 before early-exit)"
            );
        }
    }

    // 3. ErasedWatch + WatchFrameCache fan-out (16 watchers x 200 events)
    {
        let raw = stored(&api, b"/registry/pods/default/pod-000");
        let rv0 = api.store().current_revision().get();
        let target = format!("{pods_url}?watch=true&resourceVersion={rv0}");
        let fan = 16usize;
        let mut watchers: Vec<WatchResponse> =
            (0..fan).map(|_| open_watch(&api, &id, &target)).collect();
        // Warm up
        commit(
            &api,
            vec![BatchOp::put(
                Bytes::from_static(b"/registry/pods/default/pod-000"),
                raw.clone(),
            )],
        );
        for w in &mut watchers {
            assert_eq!(next_out(w).event, EventType::Modified);
        }

        // Measure 1 miss + (fan - 1) cache hits
        commit(
            &api,
            vec![BatchOp::put(
                Bytes::from_static(b"/registry/pods/default/pod-000"),
                raw.clone(),
            )],
        );
        let (miss_allocs, _) = profile(|| {
            assert_eq!(next_out(&mut watchers[0]).event, EventType::Modified);
        });
        let (hit_allocs, _) = profile(|| {
            for w in &mut watchers[1..] {
                assert_eq!(next_out(w).event, EventType::Modified);
            }
        });
        let rounds = 100usize;
        let mut miss_dur = std::time::Duration::ZERO;
        let mut hit_dur = std::time::Duration::ZERO;
        for _ in 0..rounds {
            commit(
                &api,
                vec![BatchOp::put(
                    Bytes::from_static(b"/registry/pods/default/pod-000"),
                    raw.clone(),
                )],
            );
            let t0 = Instant::now();
            assert_eq!(next_out(&mut watchers[0]).event, EventType::Modified);
            miss_dur += t0.elapsed();
            let t1 = Instant::now();
            for w in &mut watchers[1..] {
                assert_eq!(next_out(w).event, EventType::Modified);
            }
            hit_dur += t1.elapsed();
        }
        let miss_us = miss_dur.as_secs_f64() * 1e6 / (rounds as f64);
        let hit_us = hit_dur.as_secs_f64() * 1e6 / ((rounds * (fan - 1)) as f64);
        let hit_allocs_per = hit_allocs as f64 / ((fan - 1) as f64);
        eprintln!("METRIC watch_poll_miss: us_per_op={miss_us:.2} allocs={miss_allocs}");
        eprintln!(
            "METRIC watch_poll_hit: us_per_op={hit_us:.2} allocs_per_poll={hit_allocs_per:.2}"
        );
        assert!(
            hit_allocs < fan,
            "watch cache hit allocated {hit_allocs} across {} polls (> 1 alloc/poll)",
            fan - 1
        );
    }

    // 4. Full HTTP ingress (ApiServer loopback HTTP/1.1: Received::at + APF + Pipeline + zstd)
    {
        use http_body_util::{BodyExt as _, Full};
        use hyper_util::rt::TokioIo;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let api_http = ApiPipeline::new(MvccCacher::new());
            for i in 0..200usize {
                let body = format!(
                    r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"pod-{i:03}","namespace":"default","labels":{{"app":"bench"}}}},"spec":{{"containers":[{{"name":"c","image":"busybox:1.36","command":["sleep","3600"]}}]}}}}"#
                );
                let _ = api_http
                    .handle(&RestRequest {
                        method: Method::Post,
                        target: pods_url,
                        accept: json,
                        content_type: json,
                        body: body.as_bytes(),
                        identity: &id,
                        user_agent: "seed",
                        raw_items: false,
                        if_none_match: "",
                        accept_encoding: "",
                    })
                    .await;
            }
            let srv = rk_apiserver::ApiServer::new(std::sync::Arc::new(api_http))
                .bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let addr = srv.local_addr();
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            let conn_task = tokio::spawn(async move {
                drop(conn.await);
            });

            async fn send_req(
                sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
                method: http::Method,
                uri: &str,
                accept: &str,
                ct: &str,
                ae: &str,
                body: Bytes,
            ) -> (u16, Bytes) {
                let mut builder = http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(http::header::ACCEPT, accept)
                    .header(http::header::USER_AGENT, "bench-http/1.0");
                if !ct.is_empty() {
                    builder = builder.header(http::header::CONTENT_TYPE, ct);
                }
                if !ae.is_empty() {
                    builder = builder.header(http::header::ACCEPT_ENCODING, ae);
                }
                let req = builder.body(Full::new(body)).unwrap();
                let resp = sender.send_request(req).await.unwrap();
                let status = resp.status().as_u16();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (status, bytes)
            }

            // Warm up
            assert_eq!(
                send_req(&mut sender, http::Method::GET, pod0_url, json, "", "", Bytes::new())
                    .await
                    .0,
                200
            );
            assert_eq!(
                send_req(&mut sender, http::Method::GET, pods_url, pb, "", "zstd", Bytes::new())
                    .await
                    .0,
                200
            );

            // Helper to measure allocations of an async HTTP round-trip on this current_thread rt
            async fn profile_async<F: std::future::Future>(f: F) -> (usize, usize, F::Output) {
                COUNT.with(|c| c.set(0));
                LARGEST.with(|l| l.set(0));
                ARMED.with(|a| a.set(true));
                let out = f.await;
                ARMED.with(|a| a.set(false));
                (COUNT.with(Cell::get), LARGEST.with(Cell::get), out)
            }

            // HTTP GET (1 Pod, JSON)
            let (http_get_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::GET,
                pod0_url,
                json,
                "",
                "",
                Bytes::new(),
            ))
            .await;
            assert_eq!(s, 200);
            let iters = 200usize;
            let t0 = Instant::now();
            for _ in 0..iters {
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::GET,
                    pod0_url,
                    json,
                    "",
                    "",
                    Bytes::new(),
                )
                .await;
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_get_json: us_per_op={:.2} allocs={http_get_allocs}",
                t0.elapsed().as_secs_f64() * 1e6 / (iters as f64)
            );

            // HTTP GET (1 Pod, JSON + zstd)
            let (http_get_zstd_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::GET,
                pod0_url,
                json,
                "",
                "zstd",
                Bytes::new(),
            ))
            .await;
            assert_eq!(s, 200);
            let t0 = Instant::now();
            for _ in 0..iters {
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::GET,
                    pod0_url,
                    json,
                    "",
                    "zstd",
                    Bytes::new(),
                )
                .await;
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_get_json_zstd: us_per_op={:.2} allocs={http_get_zstd_allocs}",
                t0.elapsed().as_secs_f64() * 1e6 / (iters as f64)
            );

            // HTTP LIST 200 Pods (Protobuf + zstd)
            let (http_list_pb_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::GET,
                pods_url,
                pb,
                "",
                "zstd",
                Bytes::new(),
            ))
            .await;
            assert_eq!(s, 200);
            let list_iters = 40usize;
            let t0 = Instant::now();
            for _ in 0..list_iters {
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::GET,
                    pods_url,
                    pb,
                    "",
                    "zstd",
                    Bytes::new(),
                )
                .await;
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_list200_pb_zstd: us_per_op={:.2} allocs={http_list_pb_allocs}",
                t0.elapsed().as_secs_f64() * 1e6 / (list_iters as f64)
            );

            // HTTP LIST 200 Pods (JSON + zstd)
            let (http_list_json_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::GET,
                pods_url,
                json,
                "",
                "zstd",
                Bytes::new(),
            ))
            .await;
            assert_eq!(s, 200);
            let t0 = Instant::now();
            for _ in 0..list_iters {
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::GET,
                    pods_url,
                    json,
                    "",
                    "zstd",
                    Bytes::new(),
                )
                .await;
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_list200_json_zstd: us_per_op={:.2} allocs={http_list_json_allocs}",
                t0.elapsed().as_secs_f64() * 1e6 / (list_iters as f64)
            );

            // HTTP PATCH (Strategic Merge Patch)
            let body = Bytes::from_static(br#"{"metadata":{"labels":{"hp":"warm"}}}"#);
            let (http_patch_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::PATCH,
                pod0_url,
                json,
                "application/strategic-merge-patch+json",
                "",
                body,
            ))
            .await;
            assert_eq!(s, 200);
            let patch_iters = 40usize;
            let t0 = Instant::now();
            for i in 0..patch_iters {
                let body = Bytes::from(format!(r#"{{"metadata":{{"labels":{{"hp":"{i}"}}}}}}"#));
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::PATCH,
                    pod0_url,
                    json,
                    "application/strategic-merge-patch+json",
                    "",
                    body,
                )
                .await;
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_patch_smp: us_per_op={:.2} allocs={http_patch_allocs}",
                t0.elapsed().as_secs_f64() * 1e6 / (patch_iters as f64)
            );

            // HTTP UPDATE
            let (_, cur_bytes) = send_req(
                &mut sender,
                http::Method::GET,
                pod0_url,
                json,
                "",
                "",
                Bytes::new(),
            )
            .await;
            let mut v: serde_json::Value = serde_json::from_slice(&cur_bytes).unwrap();
            v["metadata"]["labels"]["hu"] = serde_json::Value::String("warm".to_owned());
            let body = Bytes::from(serde_json::to_vec(&v).unwrap());
            let (http_upd_allocs, _, (s, _)) = profile_async(send_req(
                &mut sender,
                http::Method::PUT,
                pod0_url,
                json,
                json,
                "",
                body,
            ))
            .await;
            assert_eq!(s, 200);
            let upd_iters = 40usize;
            let mut upd_dur = std::time::Duration::ZERO;
            for i in 0..upd_iters {
                let (_, cur_bytes) = send_req(
                    &mut sender,
                    http::Method::GET,
                    pod0_url,
                    json,
                    "",
                    "",
                    Bytes::new(),
                )
                .await;
                let mut v: serde_json::Value = serde_json::from_slice(&cur_bytes).unwrap();
                v["metadata"]["labels"]["hu"] = serde_json::Value::String(i.to_string());
                let body = Bytes::from(serde_json::to_vec(&v).unwrap());
                let t0 = Instant::now();
                let (s, _) = send_req(
                    &mut sender,
                    http::Method::PUT,
                    pod0_url,
                    json,
                    json,
                    "",
                    body,
                )
                .await;
                upd_dur += t0.elapsed();
                assert_eq!(s, 200);
            }
            eprintln!(
                "METRIC http_update: us_per_op={:.2} allocs={http_upd_allocs}",
                upd_dur.as_secs_f64() * 1e6 / (upd_iters as f64)
            );

            // Measure single-thread HTTP-side overhead: legacy owned APF vs borrowed single-parse APF
            let apf = rk_apf::ApfController::with_bootstrap(rk_apf::ApfConfig::default());
            let (http_pre_allocs, _) = profile(|| {
                let mut scratch = rk_wire::UrlScratch::new();
                let (info, _) = rk_wire::parse_request_with_body_allow_dots_lenient(
                    Method::Get,
                    pod0_url,
                    false,
                    &mut scratch,
                )
                .unwrap();
                let verb = info.authz_verb("GET");
                let apf_req = rk_apf::RequestInfoRef {
                    user: &id.username,
                    groups: &id.groups,
                    verb: verb.as_ref(),
                    api_group: info.api_group,
                    resource: info.resource,
                    subresource: info.subresource,
                    namespace: info.namespace,
                    name: &info.name,
                    is_resource_request: info.is_resource_request(),
                    path: info.path,
                };
                let cls = apf.classify_ref(apf_req);
                assert!(cls.is_exempt);
            });
            eprintln!("METRIC http_pre_deadline_apf_allocs: allocs={http_pre_allocs}");
            assert_eq!(
                http_pre_allocs, 0,
                "single-parse + borrowed APF classification must allocate 0 times"
            );
            // Steady-state HTTP allocation regression ceilings (post Domain 2 audit).
            assert!(
                http_get_allocs <= 64,
                "HTTP GET Pod JSON allocated {http_get_allocs} > 64"
            );
            assert!(
                http_get_zstd_allocs <= 76,
                "HTTP GET Pod JSON+zstd allocated {http_get_zstd_allocs} > 76"
            );
            assert!(
                http_list_pb_allocs <= 6100,
                "HTTP LIST 200 Pods Protobuf+zstd allocated {http_list_pb_allocs} > 6100"
            );
            assert!(
                http_list_json_allocs <= 6100,
                "HTTP LIST 200 Pods JSON+zstd allocated {http_list_json_allocs} > 6100"
            );
            assert!(
                http_patch_allocs <= 740,
                "HTTP PATCH Pod SMP allocated {http_patch_allocs} > 740"
            );
            assert!(
                http_upd_allocs <= 775,
                "HTTP UPDATE Pod allocated {http_upd_allocs} > 775"
            );

            drop(sender);
            conn_task.abort();
            srv.shutdown().await;
        });
    }
}

#[test]
fn single_field_selector_allocates_only_owned_output() {
    for raw in [
        "spec.nodeName=node-1",
        "metadata.name==test",
        "status.phase!=Failed",
    ] {
        let (count, _) = profile(|| {
            let selector = rk_apiserver::selector::FieldSelector::parse(raw).unwrap();
            std::hint::black_box(selector);
        });
        // One Vec<FieldTerm>, one field and one value.
        assert!(count <= 3, "{raw} allocated {count} times");
    }
}

#[test]
fn canonical_network_warnings_do_not_allocate() {
    use rk_api_networking::{IPBlock, NetworkPolicy, NetworkPolicyIngressRule, NetworkPolicyPeer};
    use rk_apiserver::ApiKind;
    let mut policy = NetworkPolicy::default();
    policy.spec.ingress.push(NetworkPolicyIngressRule {
        from: vec![NetworkPolicyPeer {
            ip_block: Some(Box::new(IPBlock {
                cidr: "2001:db8::/32".into(),
                except: vec!["2001:db8:1::/48".into(), "2001:db8:2::/48".into()],
            })),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut svc = rk_api_core::Service::default();
    svc.spec.cluster_ip = "10.0.0.1".into();
    svc.spec.cluster_ips = vec!["10.0.0.1".into(), "2001:db8::a".into()];
    svc.spec.load_balancer_source_ranges = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
    let (count, largest) = profile(|| {
        assert!(policy.warnings_on_create().is_empty());
        assert!(svc.warnings_on_update(&svc).is_empty());
    });
    assert_eq!((count, largest), (0, 0));
}

#[test]
fn repeated_hpa_defaulting_does_not_allocate() {
    use rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler;
    use rk_apiserver::ApiKind;

    let mut hpa = HorizontalPodAutoscaler::default();
    hpa.spec.behavior = Some(Box::default());
    hpa.apply_defaults();
    let expected = hpa.clone();
    let (count, largest) = profile(|| hpa.apply_defaults());
    assert_eq!(hpa, expected);
    assert_eq!((count, largest), (0, 0));
}

#[test]
fn hpa_table_does_not_allocate_per_extra_metric() {
    use rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler;
    use rk_apiserver::ApiKind;
    use rk_apiserver_presentation::table::horizontal_pod_autoscaler_v2;

    let mut opts = rk_wire::TableOptions::at(1000);
    opts.include_object = rk_wire::url::IncludeObject::None;
    opts.no_headers = true;
    let count = |hpa: &HorizontalPodAutoscaler| {
        profile(|| {
            let rows =
                horizontal_pod_autoscaler_v2(std::slice::from_ref(hpa), None, &opts).unwrap();
            assert_eq!(rows.rows.as_deref().unwrap().len(), 1);
        })
        .0
    };
    let mut hpa = HorizontalPodAutoscaler::default();
    hpa.apply_defaults();
    let one = count(&hpa);
    let cpu = hpa.spec.metrics.first().unwrap().clone();
    hpa.spec.metrics.resize(3, cpu);
    // The second visible target and the overflow count share a buffer.
    // Allow one growth of the row's JSON string scratch space.
    let three = count(&hpa);
    assert!(
        three <= one + 1,
        "one metric: {one}, three metrics: {three}"
    );
}

#[test]
fn event_storage_reuses_the_owned_payload() {
    use rk_api_events::{Event, EventSeries};
    use rk_apiserver::ApiKind;

    let opts = rk_wire::DecodeOptions::default();
    let mut event: Event =
        rk_wire::decode_json(&event_body("sample"), &opts, &mut Vec::new()).unwrap();
    event.note = "diagnostic message ".repeat(64);
    event.metadata.annotations = Some([("example.org/info".into(), "x".repeat(4096))].into());
    event.related = Some(Box::new(event.regarding.clone()));
    let mut buf = Vec::new();
    for series in [false, true] {
        if series {
            event.series = Some(Box::new(EventSeries {
                count: 3,
                last_observed_time: rk_api_meta::MicroTime::from_unix(1_800_000_000, 0),
            }));
        }
        let original = event.clone();
        buf.clear();
        event.encode_for_storage(&mut buf).unwrap();
        buf.clear();
        let (calls, largest) = profile(|| event.encode_for_storage(&mut buf).unwrap());
        assert_eq!(event, original);
        assert_eq!(Event::decode_from_storage(&buf, &opts).unwrap(), original);
        let core: rk_api_core::Event = rk_wire::decode_protobuf(&buf, &opts).unwrap();
        let mut expected = Vec::new();
        rk_wire::encode_protobuf(&core, &mut expected).unwrap();
        assert_eq!(buf, expected);
        assert_eq!(core.message, original.note);
        assert_eq!(core.involved_object, original.regarding);
        assert_eq!(core.related, original.related);
        assert_eq!(core.reporting_component, original.reporting_controller);
        assert_eq!(core.series.as_ref().map(|s| s.count), series.then_some(3));
        // Only the storage version's distinct boxed EventSeries may allocate.
        assert!(
            calls <= usize::from(series) && largest <= size_of::<rk_api_core::EventSeries>(),
            "series={series} calls={calls} largest={largest}"
        );
    }
}

#[test]
fn complete_pod_level_resources_need_no_defaulting_allocations() {
    use rk_api_core::{
        Container, Pod, ResourceRequirements, defaults::default_pod_level_resources,
    };
    let resources = ResourceRequirements {
        requests: Some(
            [
                ("cpu".into(), rk_api_meta::Quantity::parse("100m").unwrap()),
                (
                    "memory".into(),
                    rk_api_meta::Quantity::parse("100Mi").unwrap(),
                ),
            ]
            .into(),
        ),
        ..Default::default()
    };
    let mut pod = Pod::default();
    pod.spec.resources = Some(Box::new(ResourceRequirements {
        limits: resources.requests.clone(),
        ..resources
    }));
    pod.spec.containers = Some(vec![Container::default(); 2]);
    for container_requests in [false, true] {
        if container_requests {
            for c in pod.spec.containers.iter_mut().flatten() {
                c.resources.requests =
                    Some([("cpu".into(), rk_api_meta::Quantity::parse("10m").unwrap())].into());
            }
        }
        let original = pod.clone();
        let (calls, _) = profile(|| default_pod_level_resources(&mut pod));
        assert_eq!(pod, original);
        assert_eq!(calls, 0, "container_requests={container_requests}");
    }
}

#[test]
fn valid_node_status_quantities_do_not_allocate_error_paths() {
    use rk_api_core::{Node, validation::validate_node_status_update};
    let mut old = Node::default();
    old.metadata.name = "worker".into();
    old.metadata.resource_version = "1".into();
    let mut new = old.clone();
    let check =
        |node: &Node| profile(|| assert!(validate_node_status_update(node, &old).is_empty()));
    let baseline = check(&new);
    let quantities: std::collections::BTreeMap<_, _> = [
        "cpu",
        "memory",
        "pods",
        "ephemeral-storage",
        "hugepages-2Mi",
        "hugepages-1Gi",
    ]
    .into_iter()
    .map(|name| (name.to_owned(), rk_api_meta::Quantity::parse("10").unwrap()))
    .collect();
    new.status.capacity = Some(quantities.clone());
    new.status.allocatable = Some(quantities);
    assert_eq!(check(&new), baseline);
}

#[test]
fn pod_status_condition_matching_and_validation_do_not_allocate() {
    use rk_api_core::{
        PodCondition, PodSpec, PodStatus,
        validation::{prepare_pod_status_update, validate_pod_status_update},
    };
    let old = PodStatus {
        pod_ip: "10.1.2.3".into(),
        pod_ips: ["10.1.2.3", "2001:db8::1"]
            .map(|ip| rk_api_core::PodIP { ip: ip.into() })
            .to_vec(),
        host_ip: "2001:db8::2".into(),
        host_ips: ["2001:db8::2", "10.1.2.4"]
            .map(|ip| rk_api_core::HostIP { ip: ip.into() })
            .to_vec(),
        conditions: [
            "PodScheduled",
            "Initialized",
            "PodReadyToStartContainers",
            "Ready",
            "ContainersReady",
            "DisruptionTarget",
        ]
        .into_iter()
        .zip(1..)
        .map(|(name, generation)| PodCondition {
            type_: name.to_owned(),
            observed_generation: generation,
            ..Default::default()
        })
        .collect(),
        ..Default::default()
    };
    let path = rk_api_meta::validation::FieldPath::new("status");
    let spec = PodSpec::default();
    for (clear, reorder) in [(false, false), (true, false), (true, true)] {
        let mut updated = old.clone();
        if clear {
            for c in &mut updated.conditions {
                c.observed_generation = 0;
            }
        }
        if reorder {
            updated.conditions.reverse();
        }
        let (calls, _) = profile(|| {
            prepare_pod_status_update(&mut updated, &old);
            assert!(validate_pod_status_update(&updated, &old, &spec, &path).is_empty());
        });
        assert_eq!(calls, 0);
        if reorder {
            updated.conditions.reverse();
        }
        assert_eq!(updated, old);
    }
}

#[test]
fn pod_status_strategy_reuses_validation_paths_after_warmup() {
    use rk_api_core::{Pod, PodIP};
    use rk_apiserver::ApiKind;
    let mut old = Pod::default();
    old.metadata.name = "worker".into();
    old.metadata.namespace = "default".into();
    old.metadata.resource_version = "42".into();
    old.metadata.labels = Some([("app".into(), "worker".into())].into());
    old.metadata.annotations = Some([("example.org/source".into(), "probe".into())].into());
    let mut new = old.clone();
    new.status.phase = "Running".into();
    new.status.pod_ip = "10.0.0.1".into();
    new.status.pod_ips = vec![PodIP {
        ip: new.status.pod_ip.clone(),
    }];
    assert!(new.validate_status_update(&old).is_empty());
    let (calls, largest) = profile(|| assert!(new.validate_status_update(&old).is_empty()));
    assert_eq!((calls, largest), (0, 0));
}

#[test]
fn pod_status_small_device_lists_need_no_duplicate_set_allocations() {
    use rk_api_core::{Container, ContainerStatus, Pod, ResourceHealth, ResourceStatus};
    use rk_apiserver::ApiKind;
    let mut pod = Pod::default();
    pod.metadata.resource_version = "1".into();
    let mut container = Container {
        name: "worker".into(),
        ..Default::default()
    };
    container.resources.requests = Some([("example.org/gpu".into(), "8".parse().unwrap())].into());
    pod.spec.containers = Some(vec![container]);
    pod.status.container_statuses.push(ContainerStatus {
        name: "worker".into(),
        allocated_resources_status: vec![ResourceStatus {
            name: "example.org/gpu".into(),
            resources: (0..8)
                .map(|i| ResourceHealth {
                    resource_id: format!("device-{i}"),
                    health: "Healthy".into(),
                    message: None,
                })
                .collect(),
        }],
        ..Default::default()
    });
    assert!(pod.validate_status_update(&pod).is_empty());
    let (calls, largest) = profile(|| assert!(pod.validate_status_update(&pod).is_empty()));
    assert_eq!((calls, largest), (0, 0));
}

#[test]
fn namespace_label_reuses_storage_on_defaulting_and_generated_name_retry() {
    use rk_api_core::{
        Namespace,
        defaults::{LABEL_METADATA_NAME, apply_defaults_namespace},
    };
    use rk_apiserver::ApiKind;
    let mut ns = Namespace::default();
    ns.metadata.name = "space-12345".into();
    apply_defaults_namespace(&mut ns);
    let (calls, _) = profile(|| {
        apply_defaults_namespace(&mut ns);
        ns.prepare_named(None);
        "space-67890".clone_into(&mut ns.metadata.name);
        ns.prepare_named(Some("space-12345"));
    });
    assert_eq!(calls, 0);
    assert_eq!(
        ns.metadata
            .labels
            .unwrap()
            .get(LABEL_METADATA_NAME)
            .unwrap(),
        "space-67890"
    );
}

#[test]
fn job_tables_allocate_only_retained_cells_and_rows_for_short_templates() {
    use rk_api_batch::{CronJob, Job};
    use rk_api_core::Container;
    use rk_api_meta::{ListMeta, Time};
    use rk_apiserver_presentation::table;
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut job = Job::default();
    job.spec.template.spec.containers = Some(
        ["init", "worker"]
            .map(|name| Container {
                name: name.into(),
                image: "example.com/app:v1".into(),
                ..Default::default()
            })
            .to_vec(),
    );
    job.spec.completions = Some(10);
    job.status.succeeded = 4;
    job.status.start_time = Some(Time::from_unix_seconds(65));
    let mut cron = CronJob::default();
    cron.spec.job_template.spec = job.spec.clone();
    cron.status.last_schedule_time = job.status.start_time;
    let jobs = vec![job; 10];
    let crons = vec![cron; 10];
    let list = ListMeta::default();
    let (jobs_allocs, _) = profile(|| {
        let t = table::job(&jobs, Some(&list), &opts).unwrap();
        assert_eq!(t.rows.unwrap().len(), jobs.len());
    });
    let (cron_allocs, _) = profile(|| {
        let t = table::cron_job(&crons, Some(&list), &opts).unwrap();
        assert_eq!(t.rows.unwrap().len(), crons.len());
    });
    // Each row retains one cells vector and eight or ten JSON values.
    assert!(jobs_allocs <= 3 + 9 * jobs.len(), "{jobs_allocs}");
    assert!(cron_allocs <= 3 + 11 * crons.len(), "{cron_allocs}");
}

#[test]
fn ingress_table_short_hosts_and_addresses_need_no_temporary_allocations() {
    use rk_api_networking::{Ingress, IngressLoadBalancerIngress, IngressRule};
    use rk_apiserver_presentation::table;
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut ing = Ingress::default();
    for (host, ip) in [("app.test", "10.0.0.2"), ("api.test", "10.0.0.1")] {
        ing.spec.rules.push(IngressRule {
            host: host.into(),
            ..Default::default()
        });
        ing.status
            .load_balancer
            .ingress
            .push(IngressLoadBalancerIngress {
                ip: ip.into(),
                ..Default::default()
            });
    }
    let items = vec![ing; 10];
    let (calls, _) = profile(|| {
        let table = table::ingress(&items, Some(&rk_api_meta::ListMeta::default()), &opts).unwrap();
        assert_eq!(table.rows.unwrap().len(), items.len());
    });
    // One cells vector plus six retained JSON values per row.
    assert!(calls <= 3 + 7 * items.len(), "{calls}");
}

#[test]
fn csi_driver_table_writes_short_audiences_and_modes_without_temporary_allocations() {
    use rk_api_storage::{CSIDriver, TokenRequest};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut driver = CSIDriver::default();
    driver.spec.token_requests = ["", "vault", "service"]
        .into_iter()
        .map(|audience| TokenRequest {
            audience: audience.into(),
            ..Default::default()
        })
        .collect();
    driver.spec.volume_lifecycle_modes = vec!["Persistent".into(), "Ephemeral".into()];
    let items = vec![driver; 10];
    let (calls, _) = profile(|| {
        let table = rk_apiserver_presentation::table::csi_driver(
            &items,
            Some(&rk_api_meta::ListMeta::default()),
            &opts,
        )
        .unwrap();
        assert_eq!(table.rows.unwrap().len(), items.len());
    });
    // Each row retains one cells vector and eight JSON values.
    assert!(calls <= 3 + 9 * items.len(), "{calls}");
}
