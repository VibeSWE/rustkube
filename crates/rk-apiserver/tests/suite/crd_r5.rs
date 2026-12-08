//! Regression tests for the `rk-crd` R4 review findings (one section per
//! finding; the spec-derived cleanup prefix and the full-candidate
//! `/status` / `/scale` retries need crate internals and live in
//! `src/crd/tests.rs`, the linear `WriteOp::Check` alignment in
//! `rk-store-api` / `rk-raft-store`).

use rk_apiserver::ApiPipeline;
use rk_apiserver::openapi::bundle::OpenApiBundle;
use rk_apiserver::rest::RestReply;
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use rk_store_api::KvStore;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_raw, json_of};
use crate::crd::{CRD, CRDS, WIDGETS, api, crd, create_crd, get_json, widget};
use crate::crd_r4::{list_status, named_crd, openapi, path, poll_watch, send};

const JSON: &str = "application/json";

// ---------------------------------------------------------------------------
// P1-4: an overflowed CRD binding recovers without a WatchList snapshot
// ---------------------------------------------------------------------------

#[test]
fn an_overflowed_binding_recovers_while_the_snapshot_budget_is_exhausted() {
    const QUEUE: usize = 8;
    let store = MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: QUEUE,
        max_watchlist_snapshots: 1,
        ..MvccConfig::default()
    });
    let api = ApiPipeline::new(store.clone()).with_crds();
    create_crd(&api);
    let (code, list) = get_json(&api, WIDGETS, JSON);
    assert_eq!(code, 200, "{list}");
    let rv = list["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut wa = match call_raw(
        &api,
        Method::Get,
        &format!("{WIDGETS}?watch=true&resourceVersion={rv}"),
        &[],
        "",
        JSON,
    ) {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    };
    assert_eq!(poll_watch(&mut wa), (Vec::new(), false));

    // The sole WatchList snapshot slot is held (never drained).
    let hold = store.watch_list(b"/registry/").unwrap();
    // Cursors at the held revision would share its snapshot: move the head so
    // any further WatchList needs a second (unavailable) snapshot.
    store
        .txn_sync(rk_store_api::TxnRequest::put(
            &b"/unrelated/advance-head"[..],
            &b"x"[..],
        ))
        .unwrap();
    assert!(
        store.watch_list(b"/registry/").is_err(),
        "the snapshot budget is exhausted"
    );

    // Label-only updates of the CRD itself overflow the binding's queue.
    let label_burst = |tag: &str| {
        for i in 0..QUEUE * 4 {
            let (_, mut cur) = get_json(&api, CRD, JSON);
            cur["metadata"]["labels"] = json!({ tag: i.to_string() });
            let (code, b) = send(&api, Method::Put, CRD, &cur);
            assert_eq!(code, 200, "{b}");
        }
    };
    label_burst("burst");
    let (events, ended) = poll_watch(&mut wa);
    assert!(
        events.is_empty() && !ended,
        "{events:?} ended={ended}: the overflow recovery ended the watch"
    );
    assert_eq!(send(&api, Method::Post, WIDGETS, &widget("w", 2)).0, 201);
    let (events, ended) = poll_watch(&mut wa);
    assert!(!ended);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["name"], "w", "{events:?}");

    // Again (recovery is not one-shot), then the CRD goes: that ends it.
    label_burst("again");
    let (_, mut w) = get_json(&api, &format!("{WIDGETS}/w"), JSON);
    w["spec"]["size"] = json!(3);
    assert_eq!(send(&api, Method::Put, &format!("{WIDGETS}/w"), &w).0, 200);
    let (events, ended) = poll_watch(&mut wa);
    assert!(!ended);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["spec"]["size"], 3, "{events:?}");
    label_burst("last");
    assert_eq!(
        send(&api, Method::Delete, &format!("{WIDGETS}/w"), &Value::Null).0,
        200
    );
    assert_eq!(send(&api, Method::Delete, CRD, &Value::Null).0, 200);
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    let (_, ended) = poll_watch(&mut wa);
    assert!(ended, "its own CRD's deletion ends it");
    drop(hold);
}

// ---------------------------------------------------------------------------
// P1-5 / P1-6: regenerating a bundled CRD path keeps every `$ref` resolvable
// and replaces every template of the endpoint
// ---------------------------------------------------------------------------

pub(crate) const V3: &str = "/openapi/v3/apis/coordination.k8s.io/v1";
pub(crate) const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases";
pub(crate) const WIDGETS_NS: &str = "/apis/coordination.k8s.io/v1/namespaces/{namespace}/widgets";

/// `widgets.coordination.k8s.io/v1` (no `/scale`), served while the v2 and
/// v3 bundle documents are captured; then it gains `/scale` (live only).
pub(crate) fn captured() -> (ApiPipeline<MvccCacher>, Value, Value) {
    let api = api();
    let mut c = named_crd("coordination.k8s.io", "widgets", "widget", "Widget");
    c["spec"]["versions"][0]["subresources"] = json!({"status": {}});
    let (code, b) = send(&api, Method::Post, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    let v2 = openapi(&api, "/openapi/v2");
    let v3 = openapi(&api, V3);
    (api, v2, v3)
}

fn install(api: &ApiPipeline<MvccCacher>, v2: Value, v3: Value) {
    let bundle = json!({
        "openapi_v2": v2,
        "openapi_v3": { "apis/coordination.k8s.io/v1": v3 }
    });
    api.catalog().set_openapi_bundle(Some(
        OpenApiBundle::from_json(&serde_json::to_vec(&bundle).unwrap()).unwrap(),
    ));
    // The CRD gains `/scale`: its paths are regenerated.
    let url = format!("{CRDS}/widgets.coordination.k8s.io");
    let (_, mut cur) = get_json(api, &url, JSON);
    cur["spec"]["versions"][0]["subresources"] =
        crd()["spec"]["versions"][0]["subresources"].clone();
    let (code, b) = send(api, Method::Put, &url, &cur);
    assert_eq!(code, 200, "{b}");
}

/// The exact `paths` key of `p` in `doc` (with or without the leading `/`).
pub(crate) fn path_key(doc: &Value, p: &str) -> String {
    let paths = doc["paths"].as_object().unwrap();
    [p, p.trim_start_matches('/')]
        .into_iter()
        .find(|k| paths.contains_key(*k))
        .unwrap_or_else(|| panic!("no path {p}"))
        .to_owned()
}

/// RFC 6901 escaping of one token.
pub(crate) fn esc(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// Resolves a local `$ref` (`#/...`, percent-decoded, `~`-unescaped).
pub(crate) fn resolve<'d>(doc: &'d Value, r: &str) -> Option<&'d Value> {
    let frag = r.strip_prefix('#')?;
    let mut bytes = Vec::new();
    let b = frag.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            bytes.push(b[i]);
            i += 1;
        }
    }
    let ptr = String::from_utf8(bytes).ok()?;
    let mut cur = doc;
    for tok in ptr.strip_prefix('/')?.split('/') {
        let tok = tok.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(m) => m.get(&tok)?,
            Value::Array(a) => a.get(tok.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Every local `$ref` of `doc` that does not resolve.
pub(crate) fn dangling(doc: &Value) -> Vec<String> {
    fn walk(v: &Value, doc: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    match x {
                        Value::String(r) if k == "$ref" => {
                            if r.starts_with('#') && resolve(doc, r).is_none() {
                                out.push(r.clone());
                            }
                        }
                        _ => walk(x, doc, out),
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, doc, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(doc, doc, &mut out);
    out
}

#[test]
fn regenerating_a_bundled_crd_path_keeps_refs_of_retained_operations() {
    let (api, mut v2, mut v3) = captured();
    // A bundled Lease operation's `429` response is a `$ref` to the one of
    // the (to be regenerated) Widget list operation.
    for (doc, too_many) in [
        (&mut v2, json!({"description": "Too many widgets (v2)"})),
        (&mut v3, json!({"description": "Too many widgets (v3)"})),
    ] {
        let (wk, lk) = (path_key(doc, WIDGETS_NS), path_key(doc, LEASES));
        doc["paths"][&wk]["get"]["responses"]["429"] = too_many;
        let r = format!("#/paths/{}/get/responses/429", esc(&wk));
        doc["paths"][&lk]["get"]["responses"]["429"] = json!({ "$ref": r });
        // And a parameter `$ref` through a percent-encoded pointer.
        let enc = esc(&wk).replace('{', "%7B").replace('}', "%7D");
        doc["paths"][&wk]["get"]["parameters"] = json!([{"name": "widgetOnly", "in": "query", "type": "string",
                    "schema": {"type": "string"}}]);
        let p = format!("#/paths/{enc}/get/parameters/0");
        let lease_params = doc["paths"][&lk]["get"]["parameters"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut lp = lease_params;
        lp.push(json!({ "$ref": p }));
        doc["paths"][&lk]["get"]["parameters"] = Value::Array(lp);
    }
    install(&api, v2, v3);

    for (doc, want) in [
        (openapi(&api, "/openapi/v2"), "Too many widgets (v2)"),
        (openapi(&api, V3), "Too many widgets (v3)"),
    ] {
        assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
        let lk = path_key(&doc, LEASES);
        let r = doc["paths"][&lk]["get"]["responses"]["429"]["$ref"]
            .as_str()
            .unwrap();
        assert!(!r.starts_with("#/paths/"), "{r}");
        assert_eq!(resolve(&doc, r).unwrap()["description"], want, "{r}");
        let params = doc["paths"][&lk]["get"]["parameters"].as_array().unwrap();
        let p = params.last().unwrap()["$ref"].as_str().unwrap();
        assert_eq!(resolve(&doc, p).unwrap()["name"], "widgetOnly", "{p}");
        // The Widget paths themselves were regenerated (live `/scale`).
        assert!(path(&doc, &format!("{WIDGETS_NS}/{{name}}/scale")).is_some());
    }
}

#[test]
fn a_bundled_crd_path_with_another_namespace_parameter_name_is_replaced() {
    let (api, v2, v3) = captured();
    // The bundle spells the namespace parameter `{ns}`.
    let rename = |doc: Value| -> Value {
        let mut doc = doc;
        let paths = doc["paths"].as_object().unwrap().clone();
        let renamed = paths
            .into_iter()
            .map(|(k, v)| {
                let k = if k.contains("/widgets") {
                    k.replace("{namespace}", "{ns}")
                } else {
                    k
                };
                (k, v)
            })
            .collect();
        doc["paths"] = Value::Object(renamed);
        doc
    };
    let (v2, v3) = (rename(v2), rename(v3));
    assert!(
        v2["paths"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.contains("{ns}/widgets"))
    );
    install(&api, v2, v3);

    for doc in [openapi(&api, "/openapi/v2"), openapi(&api, V3)] {
        let keys: Vec<&String> = doc["paths"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.contains("/widgets"))
            .collect();
        assert!(
            keys.iter().all(|k| !k.contains("{ns}")),
            "duplicate {{ns}} templates survived: {keys:?}"
        );
        let collection = keys
            .iter()
            .filter(|k| k.trim_start_matches('/') == WIDGETS_NS.trim_start_matches('/'))
            .count();
        assert_eq!(collection, 1, "{keys:?}");
        assert!(path(&doc, &format!("{WIDGETS_NS}/{{name}}/scale")).is_some());
        assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
    }
}

// ---------------------------------------------------------------------------
// P1-7: `/status` list correlation through an older version is linear
// ---------------------------------------------------------------------------

#[test]
fn status_list_correlation_of_thousands_of_items_keeps_storage_only_fields() {
    const N: usize = 4096;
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
    let ab = "/apis/example.com/v1beta1/namespaces/default/widgets/a";
    let mut v1 = get_json(&api, &a1, JSON).1;
    let conditions: Vec<Value> = (0..N)
        .map(|i| json!({"type": format!("c{i}"), "status": "True", "detail": format!("d{i}")}))
        .collect();
    let events: Vec<Value> = (0..N)
        .map(|i| json!({"reason": format!("r{i}"), "detail": format!("e{i}")}))
        .collect();
    v1["status"] = json!({"phase": "Pending", "conditions": conditions, "events": events});
    let (code, b) = send(&api, Method::Put, &format!("{a1}/status"), &v1);
    assert_eq!(code, 200, "{}", b["message"]);

    // The older client reverses the map-keyed list and drops the first
    // positional item (the list changes length: declared-field matching).
    let started = std::time::Instant::now();
    let mut beta = get_json(&api, ab, JSON).1;
    let mut conds = beta["status"]["conditions"].as_array().unwrap().clone();
    assert_eq!(conds.len(), N);
    assert!(conds.iter().all(|c| c.get("detail").is_none()));
    conds.reverse();
    beta["status"]["conditions"] = Value::Array(conds);
    let evs = beta["status"]["events"].as_array().unwrap()[1..].to_vec();
    beta["status"]["events"] = Value::Array(evs);
    beta["status"]["phase"] = json!("Ready");
    let (code, b) = send(&api, Method::Put, &format!("{ab}/status"), &beta);
    assert_eq!(code, 200, "{}", b["message"]);
    let took = started.elapsed();

    let v1 = get_json(&api, &a1, JSON).1;
    assert_eq!(v1["status"]["phase"], "Ready");
    let conds = v1["status"]["conditions"].as_array().unwrap();
    assert_eq!(conds.len(), N);
    for (pos, c) in conds.iter().enumerate() {
        let i = N - 1 - pos;
        assert_eq!(
            c,
            &json!({"type": format!("c{i}"), "status": "True", "detail": format!("d{i}")}),
            "condition at {pos}"
        );
    }
    let evs = v1["status"]["events"].as_array().unwrap();
    assert_eq!(evs.len(), N - 1);
    for (pos, e) in evs.iter().enumerate() {
        let i = pos + 1;
        assert_eq!(
            e,
            &json!({"reason": format!("r{i}"), "detail": format!("e{i}")}),
            "event at {pos}"
        );
    }
    assert!(
        took < std::time::Duration::from_secs(20),
        "a {N}-item /status write took {took:?}"
    );
}
