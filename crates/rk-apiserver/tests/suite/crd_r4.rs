//! Regression tests for the `rk-crd` R3 review findings (one section per
//! finding; the revoked-`Established` cleanup and the revalidating CRD
//! fence retry need crate internals and live in `src/crd/tests.rs`, the
//! `WriteOp::Check` result alignment in `rk-raft-store`).

use core::task::{Context, Poll, Waker};

use rk_apiserver::ApiPipeline;
use rk_apiserver::openapi::bundle::OpenApiBundle;
use rk_apiserver::rest::{RestReply, WatchResponse};
use rk_dst::block_on;
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_store_api::{ExpectRev, KvStore, TxnOutcome, TxnRequest};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};
use crate::crd::{CRD, CRDS, WIDGETS, api, condition, crd, create_crd, get_json, widget};
use crate::r4::{Fault, FaultStore};

const JSON: &str = "application/json";
const BETA: &str = "/apis/example.com/v1beta1/namespaces/default/widgets";
const CR_PREFIX: &str = "/registry/crds/example.com/widgets/";

pub(crate) fn send<S: KvStore>(
    api: &ApiPipeline<S>,
    method: Method,
    target: &str,
    body: &Value,
) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call(api, method, target, body))
}

/// The stored instance `default/<name>` of `widgets.example.com`, read
/// straight from the store (no request, so no reconcile).
fn stored(fs: &FaultStore, name: &str) -> Option<Value> {
    let key = format!("{CR_PREFIX}default/{name}");
    block_on(fs.inner.get(key.as_bytes(), None))
        .unwrap()
        .0
        .map(|e| serde_json::from_slice(&e.value).unwrap())
}

// ---------------------------------------------------------------------------
// P1-2: a body-only `DeleteOptions.dryRun` never runs the writing reconcile
// ---------------------------------------------------------------------------

#[test]
fn body_dry_run_deletes_never_run_the_writing_reconcile() {
    let fs = FaultStore::default();
    let api = ApiPipeline::new(fs.clone()).with_crds();
    create_crd(&api);
    assert_eq!(send(&api, Method::Post, WIDGETS, &widget("w", 2)).0, 201);
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "foo"}});
    let cms = "/api/v1/namespaces/default/configmaps";
    assert_eq!(send(&api, Method::Post, cms, &cm).0, 201);
    // The CRD's cleanup fails: the state is dirty with a pending cleanup.
    fs.inject(CR_PREFIX.to_owned(), Fault::UncertainNoCommit);
    let (code, d) = send(&api, Method::Delete, CRD, &Value::Null);
    assert_eq!(code, 200, "{d}");
    assert!(api.crd_reconcile_pending());
    assert!(stored(&fs, "w").is_some());
    let rev = fs.inner.current_revision();

    let dry = json!({"apiVersion": "v1", "kind": "DeleteOptions", "dryRun": ["All"]});
    // An unrelated built-in DELETE (no `?dryRun`).
    let (code, b) = send(&api, Method::Delete, &format!("{cms}/foo"), &dry);
    assert_eq!(code, 200, "{b}");
    // A custom resource DELETE of the terminating CRD's instance.
    let (code, b) = send(&api, Method::Delete, &format!("{WIDGETS}/w"), &dry);
    assert_eq!(code, 200, "{b}");
    // A deletecollection.
    let (code, b) = send(&api, Method::Delete, cms, &dry);
    assert_eq!(code, 200, "{b}");
    assert_eq!(fs.inner.current_revision(), rev, "a dry run wrote nothing");
    assert!(api.crd_reconcile_pending(), "still dirty");
    assert!(
        stored(&fs, "w").is_some(),
        "the pending instance is untouched"
    );

    // The next real request finishes the cleanup; `foo` was never deleted.
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    assert!(!api.crd_reconcile_pending());
    assert!(stored(&fs, "w").is_none());
    assert_eq!(get_json(&api, &format!("{cms}/foo"), JSON).0, 200);
}

// ---------------------------------------------------------------------------
// P1-4: `/status` through an older version keeps storage-only fields of
// list items
// ---------------------------------------------------------------------------

/// `status` of `v1` (`detail` everywhere) or `v1beta1` (no `detail`).
pub(crate) fn list_status(detail: bool) -> Value {
    let mut cond = json!({"type": "object", "required": ["type"], "properties": {
        "type": {"type": "string"}, "status": {"type": "string"}
    }});
    let mut event = json!({"type": "object", "properties": {"reason": {"type": "string"}}});
    if detail {
        cond["properties"]["detail"] = json!({"type": "string"});
        event["properties"]["detail"] = json!({"type": "string"});
    }
    json!({"type": "object", "properties": {
        "phase": {"type": "string"},
        "replicas": {"type": "integer"},
        "selector": {"type": "string"},
        "conditions": {
            "type": "array",
            "x-kubernetes-list-type": "map",
            "x-kubernetes-list-map-keys": ["type"],
            "items": cond
        },
        "events": {"type": "array", "items": event}
    }})
}

#[test]
fn status_through_an_older_version_keeps_list_item_fields_it_does_not_declare() {
    let api = api();
    let mut c = crd();
    for (i, detail) in [(0, true), (1, false)] {
        c["spec"]["versions"][i]["schema"]["openAPIV3Schema"]["properties"]["status"] =
            list_status(detail);
    }
    let (code, b) = send(&api, Method::Post, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    assert_eq!(send(&api, Method::Post, WIDGETS, &widget("a", 2)).0, 201);
    let a1 = format!("{WIDGETS}/a");
    let ab = format!("{BETA}/a");
    let mut v1 = get_json(&api, &a1, JSON).1;
    v1["status"] = json!({
        "phase": "Pending",
        "conditions": [
            {"type": "Ready", "status": "False", "detail": "d-ready"},
            {"type": "Synced", "status": "True", "detail": "d-synced"}
        ],
        "events": [
            {"reason": "r1", "detail": "e1"},
            {"reason": "r2", "detail": "e2"}
        ]
    });
    let (code, b) = send(&api, Method::Put, &format!("{a1}/status"), &v1);
    assert_eq!(code, 200, "{b}");

    let mut beta = get_json(&api, &ab, JSON).1;
    assert_eq!(
        beta["status"]["conditions"],
        json!([
            {"type": "Ready", "status": "False"},
            {"type": "Synced", "status": "True"}
        ]),
        "{beta}"
    );
    assert_eq!(
        beta["status"]["events"],
        json!([{"reason": "r1"}, {"reason": "r2"}]),
        "{beta}"
    );
    // The older client changes the phase, flips one condition, reorders and
    // extends the map-keyed list, and rewrites one positional item.
    beta["status"]["phase"] = json!("Ready");
    beta["status"]["conditions"] = json!([
        {"type": "Synced", "status": "True"},
        {"type": "Ready", "status": "True"},
        {"type": "Extra", "status": "Unknown"}
    ]);
    beta["status"]["events"][1]["reason"] = json!("r2b");
    let (code, b) = send(&api, Method::Put, &format!("{ab}/status"), &beta);
    assert_eq!(code, 200, "{b}");

    let v1 = get_json(&api, &a1, JSON).1;
    assert_eq!(v1["status"]["phase"], "Ready", "{v1}");
    assert_eq!(
        v1["status"]["conditions"],
        json!([
            {"type": "Synced", "status": "True", "detail": "d-synced"},
            {"type": "Ready", "status": "True", "detail": "d-ready"},
            {"type": "Extra", "status": "Unknown"}
        ]),
        "{v1}"
    );
    assert_eq!(
        v1["status"]["events"],
        json!([
            {"reason": "r1", "detail": "e1"},
            {"reason": "r2b", "detail": "e2"}
        ]),
        "{v1}"
    );
}

// ---------------------------------------------------------------------------
// P1-5: running out of cleanup rounds keeps the state dirty
// ---------------------------------------------------------------------------

/// Bumps the stored `w`'s revision (a label write straight to the store).
fn touch(inner: &MvccCacher) {
    let key = format!("{CR_PREFIX}default/w");
    let cur = block_on(inner.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let mut obj: Value = serde_json::from_slice(&cur.value).unwrap();
    obj["metadata"]["labels"]["touched"] = json!(cur.mod_rev.get().to_string());
    let mut req = TxnRequest::put(key.into_bytes(), serde_json::to_vec(&obj).unwrap());
    req.expect = ExpectRev::Exact(cur.mod_rev);
    assert!(matches!(
        block_on(inner.txn(req)).unwrap(),
        TxnOutcome::Committed { .. }
    ));
}

#[test]
fn exhausted_cleanup_rounds_keep_the_state_dirty_until_the_cleanup_finishes() {
    /// `rk_apiserver`'s reconcile round cap.
    const ROUNDS: usize = 16;
    let fs = FaultStore::default();
    let api = ApiPipeline::new(fs.clone()).with_crds();
    create_crd(&api);
    assert_eq!(send(&api, Method::Post, WIDGETS, &widget("w", 2)).0, 201);
    // Every round's fenced delete of `w` loses its compare-and-swap: `w`
    // changes right after each round listed it.
    for _ in 0..ROUNDS {
        let inner = fs.inner.clone();
        fs.hook(CR_PREFIX.to_owned(), move || touch(&inner));
    }
    let (code, d) = send(&api, Method::Delete, CRD, &Value::Null);
    assert_eq!(code, 200, "{d}");
    assert_eq!(fs.hooks_left(), 0, "every round raced");
    assert!(
        api.crd_reconcile_pending(),
        "unfinished cleanup must stay dirty"
    );
    assert!(api.crd_reconcile_error().is_none());
    assert!(stored(&fs, "w").is_some());

    // The conflicts are over: the next request (a plain read of a built-in
    // resource, no CRD event) resumes and finishes the finalization.
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    assert!(!api.crd_reconcile_pending());
    assert!(stored(&fs, "w").is_none());
    assert_eq!(get_json(&api, WIDGETS, JSON).0, 404);
}

// ---------------------------------------------------------------------------
// P1-6: an overflowed CRD binding re-lists instead of ending the watch
// ---------------------------------------------------------------------------

/// A CRD `<plural>.<group>` serving `v1` only.
pub(crate) fn named_crd(group: &str, plural: &str, singular: &str, kind: &str) -> Value {
    let mut c = crd();
    c["metadata"]["name"] = json!(format!("{plural}.{group}"));
    c["spec"]["group"] = json!(group);
    c["spec"]["names"] = json!({"plural": plural, "singular": singular, "kind": kind});
    c["spec"]["versions"].as_array_mut().unwrap().truncate(1);
    c
}

/// Every event available now, and whether the stream ended.
pub(crate) fn poll_watch(w: &mut WatchResponse) -> (Vec<Value>, bool) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = Vec::new();
    loop {
        match w.stream.poll_out(&mut cx) {
            Poll::Ready(Some(ev)) => out.push(serde_json::from_slice(&ev.body).unwrap()),
            Poll::Ready(None) => return (out, true),
            Poll::Pending => return (out, false),
        }
    }
}

#[test]
fn a_burst_on_a_crd_sharing_the_key_prefix_never_ends_another_crds_watch() {
    const QUEUE: usize = 8;
    let api = ApiPipeline::new(MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: QUEUE,
        ..MvccConfig::default()
    }))
    .with_crds();
    create_crd(&api);
    let au = named_crd("example.com.au", "widgets", "widget", "Widget");
    assert_eq!(send(&api, Method::Post, CRDS, &au).0, 201);
    let au_url = format!("{CRDS}/widgets.example.com.au");
    let mut wa = match call_raw(
        &api,
        Method::Get,
        &format!("{WIDGETS}?watch=true"),
        &[],
        "",
        JSON,
    ) {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    };
    assert_eq!(poll_watch(&mut wa), (Vec::new(), false));

    // Far more `widgets.example.com.au` writes than the binding's queue
    // holds, none of them observed by the watch meanwhile.
    for i in 0..QUEUE * 4 {
        let (_, mut cur) = get_json(&api, &au_url, JSON);
        cur["metadata"]["labels"] = json!({"burst": i.to_string()});
        let (code, b) = send(&api, Method::Put, &au_url, &cur);
        assert_eq!(code, 200, "{b}");
    }
    let (events, ended) = poll_watch(&mut wa);
    assert!(
        events.is_empty() && !ended,
        "{events:?} ended={ended}: the overflow ended an unrelated watch"
    );
    assert_eq!(send(&api, Method::Post, WIDGETS, &widget("w", 2)).0, 201);
    let (events, ended) = poll_watch(&mut wa);
    assert!(!ended);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["name"], "w", "{events:?}");

    // Another burst, then its own CRD goes: the re-listed binding ends it.
    for i in 0..QUEUE * 4 {
        let (_, mut cur) = get_json(&api, &au_url, JSON);
        cur["metadata"]["labels"] = json!({"again": i.to_string()});
        assert_eq!(send(&api, Method::Put, &au_url, &cur).0, 200);
    }
    assert_eq!(
        send(&api, Method::Delete, &format!("{WIDGETS}/w"), &Value::Null).0,
        200
    );
    assert_eq!(send(&api, Method::Delete, CRD, &Value::Null).0, 200);
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    let (_, ended) = poll_watch(&mut wa);
    assert!(ended, "its own CRD's deletion ends it");
}

// ---------------------------------------------------------------------------
// P1-7: live CRD OpenAPI replaces a stale bundle capture of it
// ---------------------------------------------------------------------------

pub(crate) fn openapi<S: KvStore>(api: &ApiPipeline<S>, path: &str) -> Value
where
    S::Watch: 'static,
{
    let (code, b) = get_json(api, path, JSON);
    assert_eq!(code, 200, "{path}: {b}");
    b
}

/// `doc["paths"][p]`, with or without the leading `/`.
pub(crate) fn path<'d>(doc: &'d Value, p: &str) -> Option<&'d Value> {
    let paths = &doc["paths"];
    paths
        .get(p)
        .or_else(|| paths.get(p.trim_start_matches('/')))
}

/// The bundled-vs-served entries of `section` whose key contains `needle`.
fn entries<'d>(doc: &'d Value, section: &[&str], needle: &str) -> Vec<(&'d String, &'d Value)> {
    let mut v = doc;
    for s in section {
        v = &v[*s];
    }
    v.as_object()
        .map(|m| m.iter().filter(|(k, _)| k.contains(needle)).collect())
        .unwrap_or_default()
}

#[test]
fn live_crd_openapi_replaces_a_stale_bundle_capture_and_keeps_built_ins() {
    const LEASE: &str = "io.k8s.api.coordination.v1.Lease";
    const WIDGET: &str = "io.k8s.coordination.v1.Widget";
    const V3: &str = "/openapi/v3/apis/coordination.k8s.io/v1";
    const SCALE: &str = "/apis/coordination.k8s.io/v1/namespaces/{namespace}/widgets/{name}/scale";
    let api = api();
    // `widgets.coordination.k8s.io/v1` exists (no `/scale`, old schema)
    // when the bundle is captured.
    let mut c = named_crd("coordination.k8s.io", "widgets", "widget", "Widget");
    c["spec"]["versions"][0]["subresources"] = json!({"status": {}});
    let (code, b) = send(&api, Method::Post, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    let crd_url = format!("{CRDS}/widgets.coordination.k8s.io");
    let mut v2 = openapi(&api, "/openapi/v2");
    let mut v3 = openapi(&api, V3);
    assert!(path(&v2, SCALE).is_none() && path(&v3, SCALE).is_none());
    assert!(
        v2["definitions"].get(WIDGET).is_some(),
        "{}",
        v2["definitions"]
    );
    v2["definitions"][LEASE]["description"] = json!("BUNDLED LEASE (v2)");
    v3["components"]["schemas"][LEASE]["description"] = json!("BUNDLED LEASE (v3)");
    let bundle = json!({
        "openapi_v2": v2,
        "openapi_v3": { "apis/coordination.k8s.io/v1": v3 }
    });
    api.catalog().set_openapi_bundle(Some(
        OpenApiBundle::from_json(&serde_json::to_vec(&bundle).unwrap()).unwrap(),
    ));
    let v2_before = openapi(&api, "/openapi/v2");
    let v3_before = openapi(&api, V3);
    assert_eq!(
        v2_before["definitions"][LEASE]["description"],
        "BUNDLED LEASE (v2)"
    );

    // The CRD gains a field and `/scale`.
    let (_, mut cur) = get_json(&api, &crd_url, JSON);
    let v = &mut cur["spec"]["versions"][0];
    v["subresources"] = crd()["spec"]["versions"][0]["subresources"].clone();
    v["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["liveOnly"] =
        json!({"type": "string"});
    let (code, b) = send(&api, Method::Put, &crd_url, &cur);
    assert_eq!(code, 200, "{b}");
    let (_, got) = get_json(&api, &crd_url, JSON);
    assert_eq!(condition(&got, "Established").unwrap()["status"], "True");

    let v2_after = openapi(&api, "/openapi/v2");
    let v3_after = openapi(&api, V3);
    for (doc, defs) in [
        (&v2_after, &v2_after["definitions"]),
        (&v3_after, &v3_after["components"]["schemas"]),
    ] {
        assert!(
            path(doc, SCALE).is_some(),
            "no live /scale: {}",
            doc["paths"]
        );
        assert!(
            defs[WIDGET].to_string().contains("liveOnly"),
            "stale Widget schema: {}",
            defs[WIDGET]
        );
    }
    // Every bundled `leases` path and the `Lease` schemas stay verbatim.
    for (before, after, section) in [
        (&v2_before, &v2_after, &["paths"][..]),
        (&v2_before, &v2_after, &["definitions"][..]),
        (&v3_before, &v3_after, &["paths"][..]),
        (&v3_before, &v3_after, &["components", "schemas"][..]),
    ] {
        let want = entries(before, section, "ease");
        let got = entries(after, section, "ease");
        assert!(!want.is_empty(), "{section:?}");
        for ((gk, gv), (wk, wv)) in got.iter().zip(&want) {
            assert_eq!(gk, wk, "{section:?}");
            assert_eq!(gv, wv, "{section:?} {wk}");
        }
        assert_eq!(got.len(), want.len(), "{section:?}");
    }
    assert_eq!(
        v3_after["components"]["schemas"][LEASE]["description"],
        "BUNDLED LEASE (v3)"
    );
}
