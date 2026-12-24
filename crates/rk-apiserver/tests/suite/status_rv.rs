//! Since v1.38 a completed DELETE, a binding and an eviction report the
//! revision they wrote (`generic/registry/store.go` `finalizeDelete` /
//! `deleteWithoutFinalizers`, `pkg/registry/core/pod/storage/{storage,eviction}.go`),
//! ported from upstream `store_test.go` `TestUpdateEmptyFinalizersRV` and
//! `TestStorePendingGracefulDeleteRV`.

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of, rev};
use crate::crd::{WIDGETS, api, create_crd, widget};

type Api = ApiPipeline<MvccCacher>;

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const PODS: &str = "/api/v1/namespaces/default/pods";

fn req(a: &Api, m: Method, path: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, path, body))
}

fn post(a: &Api, path: &str, body: &Value) -> Value {
    let (code, o) = req(a, Method::Post, path, body);
    assert_eq!(code, 201, "{path}: {o}");
    o
}

fn get(a: &Api, path: &str) -> Value {
    let (code, o) = req(a, Method::Get, path, &Value::Null);
    assert_eq!(code, 200, "{path}: {o}");
    o
}

fn rv(o: &Value) -> u64 {
    let raw = o["metadata"]["resourceVersion"].as_str();
    raw.unwrap_or_else(|| panic!("no resourceVersion: {o}"))
        .parse()
        .unwrap()
}

/// `Status{Success}` at the store's current revision, the write just made.
fn assert_success_at_head(a: &Api, o: &Value) {
    assert_eq!(o["kind"], "Status", "{o}");
    assert_eq!(o["status"], "Success", "{o}");
    assert_eq!(rv(o), rev(a).0, "{o}");
}

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}})
}

fn pod(name: &str, node: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
           "spec": {"nodeName": node, "containers": [{"name": "c", "image": "i"}]}})
}

fn binding(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": name},
           "target": {"kind": "Node", "name": "n1"}})
}

fn eviction(name: &str, grace: i64) -> Value {
    json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": name},
           "deleteOptions": {"gracePeriodSeconds": grace}})
}

#[test]
fn a_delete_status_carries_the_revision_of_the_removal() {
    let a = api();
    create_crd(&a);
    for (coll, obj) in [(CMS, cm("x")), (WIDGETS, widget("x", 1))] {
        let created = post(&a, coll, &obj);
        let path = format!("{coll}/x");
        // A dry run removes nothing: the stored revision.
        let (code, dry) = req(
            &a,
            Method::Delete,
            &format!("{path}?dryRun=All"),
            &Value::Null,
        );
        assert_eq!((code, &dry["kind"]), (200, &json!("Status")), "{dry}");
        assert_eq!(rv(&dry), rv(&created), "{dry}");
        let (code, o) = req(&a, Method::Delete, &path, &Value::Null);
        assert_eq!(code, 200, "{o}");
        assert_success_at_head(&a, &o);
        assert!(rv(&o) > rv(&created), "{o}");
    }
}

/// `TestUpdateEmptyFinalizersRV`: the PUT that clears the last finalizer
/// returns its own changes at the revision of the removal.
#[test]
fn clearing_the_last_finalizer_returns_the_removal_revision() {
    let a = api();
    create_crd(&a);
    for (coll, mut obj) in [(CMS, cm("x")), (WIDGETS, widget("x", 1))] {
        obj["metadata"]["finalizers"] = json!(["foo.com/x"]);
        post(&a, coll, &obj);
        let path = format!("{coll}/x");
        let (code, mut held) = req(&a, Method::Delete, &path, &Value::Null);
        assert_eq!(code, 200, "{held}");
        assert!(held["metadata"]["deletionTimestamp"].is_string(), "{held}");
        assert_eq!(rv(&held), rv(&get(&a, &path)), "{held}");
        let before = rv(&held);
        held["metadata"]["finalizers"] = json!([]);
        held["metadata"]["labels"] = json!({"last": "words"});
        let (code, dry) = req(&a, Method::Put, &format!("{path}?dryRun=All"), &held);
        assert_eq!(code, 200, "{dry}");
        assert_eq!(rv(&dry), before, "a dry run removes nothing: {dry}");
        let (code, o) = req(&a, Method::Put, &path, &held);
        assert_eq!(code, 200, "{o}");
        assert_eq!(o["metadata"]["finalizers"], Value::Null, "{o}");
        assert_eq!(o["metadata"]["labels"]["last"], "words", "{o}");
        assert!(rv(&o) > before, "{o}");
        assert_eq!(rv(&o), rev(&a).0, "{o}");
        assert_eq!(req(&a, Method::Get, &path, &Value::Null).0, 404);
    }
}

/// `TestStorePendingGracefulDeleteRV`: a repeated graceful DELETE returns
/// the terminating Pod at its stored revision.
#[test]
fn a_pending_graceful_delete_keeps_the_stored_revision() {
    let a = api();
    post(&a, PODS, &pod("p", "n1"));
    let path = format!("{PODS}/p");
    let grace = json!({"gracePeriodSeconds": 30});
    let (code, first) = req(&a, Method::Delete, &path, &grace);
    assert_eq!(code, 200, "{first}");
    let stored = get(&a, &path);
    assert!(stored["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(rv(&first), rv(&stored), "{first}");
    let (code, again) = req(&a, Method::Delete, &path, &grace);
    assert_eq!((code, &again["kind"]), (200, &json!("Pod")), "{again}");
    assert_eq!(rv(&again), rv(&stored), "{again}");
}

#[test]
fn a_binding_status_carries_the_bound_pods_revision() {
    // The legacy collection is opt-in.
    let a = api().with_legacy_core_apis(std::sync::Arc::new(Vec::new));
    let legacy = "/api/v1/namespaces/default/bindings";
    for (name, path) in [
        ("p1", format!("{PODS}/p1/binding")),
        ("p2", legacy.to_owned()),
    ] {
        let created = post(&a, PODS, &pod(name, ""));
        let dry = post(&a, &format!("{path}?dryRun=All"), &binding(name));
        assert_eq!(rv(&dry), rv(&created), "{path}: {dry}");
        let bound = post(&a, &path, &binding(name));
        assert_success_at_head(&a, &bound);
        let stored = get(&a, &format!("{PODS}/{name}"));
        assert_eq!(stored["spec"]["nodeName"], "n1");
        assert_eq!(rv(&bound), rv(&stored), "{path}: {bound}");
    }
}

#[test]
fn an_eviction_status_carries_the_revision_of_the_delete() {
    let a = api();
    // Graceful: the Pod is still there, terminating.
    post(&a, PODS, &pod("p1", "n1"));
    let o = post(&a, &format!("{PODS}/p1/eviction"), &eviction("p1", 30));
    assert_success_at_head(&a, &o);
    let stored = get(&a, &format!("{PODS}/p1"));
    assert!(stored["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(rv(&o), rv(&stored), "{o}");
    // Evicted again while terminating: nothing but the stored revision.
    let again = post(&a, &format!("{PODS}/p1/eviction"), &eviction("p1", 30));
    let stored = get(&a, &format!("{PODS}/p1"));
    assert_eq!(rv(&again), rv(&stored), "{again}");
    // Immediate: the Pod is gone.
    post(&a, PODS, &pod("p2", "n1"));
    let o = post(&a, &format!("{PODS}/p2/eviction"), &eviction("p2", 0));
    assert_success_at_head(&a, &o);
    let gone = format!("{PODS}/p2");
    assert_eq!(req(&a, Method::Get, &gone, &Value::Null).0, 404);
}
