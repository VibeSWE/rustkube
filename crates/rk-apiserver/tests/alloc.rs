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
