//! REST-level v1.37 semantics over `ApiPipeline<MvccCacher>`.

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::RestReply;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, drain, esc, json_of};

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req(api: &ApiPipeline<MvccCacher>, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(api, m, p, &body))
}

fn cm(name: &str, tier: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "labels": {"tier": tier}}, "data": {"k": name}})
}

const CMS: &str = "/api/v1/namespaces/ns/configmaps";

#[test]
fn crud_cas_dry_run_and_generate_name() {
    let a = api();
    let (c, o) = req(&a, Method::Post, CMS, cm("a", "fe"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["metadata"]["namespace"], "ns");
    assert_eq!(o["kind"], "ConfigMap");
    let rv = o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(rv.len(), 13, "fixed-width RV");
    assert!(o["metadata"]["uid"].as_str().unwrap().len() == 36);
    assert_eq!(req(&a, Method::Post, CMS, cm("a", "fe")).0, 409);

    // dryRun create does not persist.
    let (c, o) = req(
        &a,
        Method::Post,
        &format!("{CMS}?dryRun=All"),
        cm("dry", "fe"),
    );
    assert_eq!(c, 201, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/dry"), Value::Null).0,
        404
    );

    // generateName.
    let (c, o) = req(
        &a,
        Method::Post,
        CMS,
        json!({"metadata": {"generateName": "gen-"}}),
    );
    assert_eq!(c, 201);
    assert!(o["metadata"]["name"].as_str().unwrap().starts_with("gen-"));

    // CAS update.
    let mut upd = cm("a", "be");
    upd["metadata"]["resourceVersion"] = json!(rv);
    let (c, o) = req(&a, Method::Put, &format!("{CMS}/a"), upd.clone());
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["labels"]["tier"], "be");
    let (c, o) = req(&a, Method::Put, &format!("{CMS}/a"), upd);
    assert_eq!(c, 409);
    assert_eq!(o["reason"], "Conflict");

    // Name mismatch / namespace mismatch.
    assert_eq!(
        req(&a, Method::Put, &format!("{CMS}/zz"), cm("a", "fe")).0,
        400
    );
    let mut wrong_ns = cm("x", "fe");
    wrong_ns["metadata"]["namespace"] = json!("other");
    assert_eq!(req(&a, Method::Post, CMS, wrong_ns).0, 400);

    // Kind mismatch.
    let (c, _) = req(
        &a,
        Method::Post,
        CMS,
        json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"}}),
    );
    assert_eq!(c, 400);

    // Validation (bad name).
    let (c, o) = req(
        &a,
        Method::Post,
        CMS,
        json!({"metadata": {"name": "Bad_Name"}}),
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(o["reason"], "Invalid");

    // Delete returns a Status for configmaps.
    let (c, o) = req(&a, Method::Delete, &format!("{CMS}/a"), Value::Null);
    assert_eq!(c, 200);
    assert_eq!(o["kind"], "Status");
    assert_eq!(o["status"], "Success");
    assert_eq!(o["details"]["kind"], "configmaps");
    assert_eq!(
        req(&a, Method::Delete, &format!("{CMS}/a"), Value::Null).0,
        404
    );
}

#[test]
fn list_selectors_paging_and_continue() {
    let a = api();
    for (i, n) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        let tier = if i % 2 == 0 { "fe" } else { "be" };
        assert_eq!(req(&a, Method::Post, CMS, cm(n, tier)).0, 201);
    }
    assert_eq!(
        req(
            &a,
            Method::Post,
            "/api/v1/namespaces/other/configmaps",
            cm("z", "fe")
        )
        .0,
        201
    );

    let (c, l) = req(
        &a,
        Method::Get,
        &format!("{CMS}?labelSelector={}", esc("tier=fe")),
        Value::Null,
    );
    assert_eq!(c, 200);
    assert_eq!(l["kind"], "ConfigMapList");
    assert_eq!(l["items"].as_array().unwrap().len(), 3);
    // All namespaces.
    let (_, l) = req(&a, Method::Get, "/api/v1/configmaps", Value::Null);
    assert_eq!(l["items"].as_array().unwrap().len(), 6);
    // Field selector.
    let (_, l) = req(
        &a,
        Method::Get,
        &format!(
            "/api/v1/configmaps?fieldSelector={}",
            esc("metadata.namespace=other")
        ),
        Value::Null,
    );
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    let (c, o) = req(
        &a,
        Method::Get,
        &format!("{CMS}?fieldSelector={}", esc("spec.nope=x")),
        Value::Null,
    );
    assert_eq!(c, 400, "{o}");
    // Bad label selector.
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{CMS}?labelSelector={}", esc("a in (")),
            Value::Null
        )
        .0,
        400
    );

    // Paging.
    let (_, p1) = req(&a, Method::Get, &format!("{CMS}?limit=2"), Value::Null);
    let names = |l: &Value| -> Vec<String> {
        l["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["metadata"]["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(names(&p1), ["a", "b"]);
    assert_eq!(p1["metadata"]["remainingItemCount"], 3);
    let tok = p1["metadata"]["continue"].as_str().unwrap().to_owned();
    // Writes between pages do not affect the snapshot.
    assert_eq!(req(&a, Method::Post, CMS, cm("bb", "fe")).0, 201);
    let (_, p2) = req(
        &a,
        Method::Get,
        &format!("{CMS}?limit=2&continue={}", esc(&tok)),
        Value::Null,
    );
    assert_eq!(names(&p2), ["c", "d"]);
    let tok = p2["metadata"]["continue"].as_str().unwrap().to_owned();
    let (_, p3) = req(
        &a,
        Method::Get,
        &format!("{CMS}?limit=2&continue={}", esc(&tok)),
        Value::Null,
    );
    assert_eq!(names(&p3), ["e"]);
    assert!(p3["metadata"].get("continue").is_none_or(|c| c == ""));
    assert_eq!(
        p1["metadata"]["resourceVersion"],
        p3["metadata"]["resourceVersion"]
    );
    // Garbage continue token.
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{CMS}?continue=garbage"),
            Value::Null
        )
        .0,
        400
    );
    // Expired continue after compaction.
    let (_, p1) = req(&a, Method::Get, &format!("{CMS}?limit=1"), Value::Null);
    let tok = p1["metadata"]["continue"].as_str().unwrap().to_owned();
    assert_eq!(req(&a, Method::Post, CMS, cm("late", "fe")).0, 201);
    let cur = rk_store_api::KvStore::current_revision(a.store());
    rk_dst::block_on(rk_store_api::KvStore::compact(a.store(), cur)).unwrap();
    let (c, o) = req(
        &a,
        Method::Get,
        &format!("{CMS}?limit=1&continue={}", esc(&tok)),
        Value::Null,
    );
    assert_eq!(c, 410, "{o}");
    assert_eq!(o["reason"], "Expired");

    // RV semantics: too-large RV → 504, Exact needs an RV (422 ListOptions).
    let (c, _) = req(
        &a,
        Method::Get,
        &format!("{CMS}?resourceVersion=9999999999999&resourceVersionMatch=NotOlderThan"),
        Value::Null,
    );
    assert_eq!(c, 504);
    assert_eq!(
        req(
            &a,
            Method::Get,
            &format!("{CMS}?resourceVersionMatch=Exact"),
            Value::Null
        )
        .0,
        422
    );
}

fn pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": {"app": "x"}},
           "spec": {"containers": [{"name": "c", "image": "busybox"}]}})
}

const PODS: &str = "/api/v1/namespaces/ns/pods";

#[test]
fn graceful_deletion_finalizers_and_preconditions() {
    let a = api();
    // Bound pod with a grace period → deletionTimestamp, object returned, still present.
    let mut p = pod("p");
    p["spec"]["nodeName"] = json!("n1");
    p["spec"]["terminationGracePeriodSeconds"] = json!(30);
    let (c, o) = req(&a, Method::Post, PODS, p);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["status"]["phase"], "Pending");
    assert_eq!(o["status"]["qosClass"], "BestEffort");
    let uid = o["metadata"]["uid"].as_str().unwrap().to_owned();

    // Wrong uid precondition.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p"),
        json!({"preconditions": {"uid": "nope"}}),
    );
    assert_eq!(c, 409, "{o}");
    // Wrong RV precondition.
    let (c, _) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p"),
        json!({"preconditions": {"resourceVersion": "1"}}),
    );
    assert_eq!(c, 409);
    // Invalid options.
    let (c, _) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p"),
        json!({"propagationPolicy": "Sideways"}),
    );
    assert_eq!(c, 422);

    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p"),
        json!({"preconditions": {"uid": uid}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["kind"], "Pod");
    assert!(o["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(o["metadata"]["deletionGracePeriodSeconds"], 30);
    let (c, _) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert_eq!(c, 200);
    // Force delete with grace 0.
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p?gracePeriodSeconds=0"),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{PODS}/p"), Value::Null).0,
        404
    );

    // Finalizers keep the object; removing the last finalizer deletes it.
    let mut c1 = cm("fin", "fe");
    c1["metadata"]["finalizers"] = json!(["example.com/hold"]);
    assert_eq!(req(&a, Method::Post, CMS, c1).0, 201);
    let (c, o) = req(&a, Method::Delete, &format!("{CMS}/fin"), Value::Null);
    assert_eq!(c, 200);
    assert_eq!(o["kind"], "ConfigMap");
    assert!(o["metadata"]["deletionTimestamp"].is_string());
    // Spec changes are still allowed; adding finalizers is forbidden.
    let mut held = o.clone();
    held["metadata"]["finalizers"] = json!(["example.com/hold", "example.com/new"]);
    assert_eq!(req(&a, Method::Put, &format!("{CMS}/fin"), held).0, 422);
    let mut released = o;
    released["metadata"]["finalizers"] = json!([]);
    let (c, o) = req(&a, Method::Put, &format!("{CMS}/fin"), released);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/fin"), Value::Null).0,
        404
    );

    // Orphan / foreground propagation add GC finalizers.
    assert_eq!(req(&a, Method::Post, CMS, cm("orph", "fe")).0, 201);
    let (c, o) = req(
        &a,
        Method::Delete,
        &format!("{CMS}/orph?propagationPolicy=Foreground"),
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["finalizers"], json!(["foregroundDeletion"]));

    // dryRun delete keeps the object.
    assert_eq!(req(&a, Method::Post, CMS, cm("keep", "fe")).0, 201);
    assert_eq!(
        req(
            &a,
            Method::Delete,
            &format!("{CMS}/keep?dryRun=All"),
            Value::Null
        )
        .0,
        200
    );
    assert_eq!(
        req(&a, Method::Get, &format!("{CMS}/keep"), Value::Null).0,
        200
    );
}

#[test]
fn delete_collection_and_namespace_lifecycle() {
    let a = api();
    for (n, t) in [("a", "fe"), ("b", "be"), ("c", "fe")] {
        assert_eq!(req(&a, Method::Post, CMS, cm(n, t)).0, 201);
    }
    let (c, l) = req(
        &a,
        Method::Delete,
        &format!("{CMS}?labelSelector={}", esc("tier=fe")),
        Value::Null,
    );
    assert_eq!(c, 200, "{l}");
    assert_eq!(l["kind"], "ConfigMapList");
    assert_eq!(l["items"].as_array().unwrap().len(), 2);
    let (_, l) = req(&a, Method::Get, CMS, Value::Null);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);

    // Namespace: create → Active; delete → Terminating with spec.finalizers kubernetes.
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"metadata": {"name": "ns1"}}),
    );
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["status"]["phase"], "Active");
    assert_eq!(o["spec"]["finalizers"], json!(["kubernetes"]));
    assert_eq!(
        o["metadata"]["labels"]["kubernetes.io/metadata.name"],
        "ns1"
    );
    let (c, o) = req(&a, Method::Delete, "/api/v1/namespaces/ns1", Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["phase"], "Terminating");
    assert!(o["metadata"]["deletionTimestamp"].is_string());
    // Still present while spec.finalizers are pending.
    let (c, o) = req(&a, Method::Delete, "/api/v1/namespaces/ns1", Value::Null);
    assert_eq!(c, 200);
    assert_eq!(o["kind"], "Namespace");
    // namespaces/finalize clears spec.finalizers; the next delete removes it.
    let mut fin = o.clone();
    fin["spec"]["finalizers"] = json!([]);
    // With no finalizers left, the finalize update itself deletes the
    // namespace (`ShouldDeleteDuringUpdate`).
    let (c, o) = req(&a, Method::Put, "/api/v1/namespaces/ns1/finalize", fin);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, "/api/v1/namespaces/ns1", Value::Null).0,
        404
    );
}

#[test]
fn status_scale_and_patch() {
    let a = api();
    let d = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d"},
        "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "d"}},
                 "template": {"metadata": {"labels": {"app": "d"}}, "spec": {"containers": [{"name": "c", "image": "nginx"}]}}}});
    let deps = "/apis/apps/v1/namespaces/ns/deployments";
    let (c, o) = req(&a, Method::Post, deps, d);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["metadata"]["generation"], 1);
    // Defaults applied.
    assert_eq!(o["spec"]["strategy"]["type"], "RollingUpdate");
    assert_eq!(o["spec"]["revisionHistoryLimit"], 10);

    let (c, s) = req(&a, Method::Get, &format!("{deps}/d/scale"), Value::Null);
    assert_eq!(c, 200, "{s}");
    assert_eq!(s["kind"], "Scale");
    assert_eq!(s["spec"]["replicas"], 2);
    assert_eq!(s["status"]["selector"], "app=d");
    let mut s2 = s.clone();
    s2["spec"]["replicas"] = json!(5);
    let (c, s3) = req(&a, Method::Put, &format!("{deps}/d/scale"), s2);
    assert_eq!(c, 200, "{s3}");
    assert_eq!(s3["spec"]["replicas"], 5);
    let (_, o) = req(&a, Method::Get, &format!("{deps}/d"), Value::Null);
    assert_eq!(o["spec"]["replicas"], 5);
    assert_eq!(o["metadata"]["generation"], 2);

    // Status update ignores spec changes and does not bump generation.
    let mut st = o.clone();
    st["spec"]["replicas"] = json!(9);
    st["status"] = json!({"replicas": 5, "observedGeneration": 2});
    let (c, o2) = req(&a, Method::Put, &format!("{deps}/d/status"), st);
    assert_eq!(c, 200, "{o2}");
    assert_eq!(o2["spec"]["replicas"], 5);
    assert_eq!(o2["status"]["replicas"], 5);
    assert_eq!(o2["metadata"]["generation"], 2);
    // Main update ignores status.
    let mut m = o2.clone();
    m["status"] = json!({"replicas": 0});
    let (_, o3) = req(&a, Method::Put, &format!("{deps}/d"), m);
    assert_eq!(o3["status"]["replicas"], 5);

    // Merge patch.
    let (c, p) = req(
        &a,
        Method::Patch,
        &format!("{deps}/d"),
        json!({"metadata": {"labels": {"x": "y"}}}),
    );
    assert_eq!(c, 200, "{p}");
    assert_eq!(p["metadata"]["labels"]["x"], "y");
    // JSON patch.
    let raw = br#"[{"op":"replace","path":"/spec/replicas","value":1}]"#;
    let (c, p) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{deps}/d"),
        raw,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(c, 200, "{p}");
    assert_eq!(p["spec"]["replicas"], 1);
    // Failing JSON patch test op → 422.
    let raw = br#"[{"op":"test","path":"/spec/replicas","value":7}]"#;
    let (c, _) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{deps}/d"),
        raw,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(c, 422);
    // Apply patch without a fieldManager → 422 (`ValidatePatchOptions`).
    let (c, _) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{deps}/d"),
        b"{}",
        "application/apply-patch+yaml",
        "application/json",
    ));
    assert_eq!(c, 422);
    // Patch missing object → 404.
    assert_eq!(
        req(&a, Method::Patch, &format!("{deps}/nope"), json!({})).0,
        404
    );
    // Unknown subresource → 404.
    assert_eq!(
        req(&a, Method::Get, &format!("{deps}/d/binding"), Value::Null).0,
        404
    );
}

#[test]
fn negotiation_tables_partials_and_protobuf() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a", "fe")).0, 201);
    let get = |accept: &str| match call_raw(&a, Method::Get, &format!("{CMS}/a"), &[], "", accept) {
        RestReply::Response(r) => r,
        other => panic!("{other:?}"),
    };
    let r = get("application/vnd.kubernetes.protobuf");
    assert_eq!(r.code, 200);
    assert!(
        r.content_type
            .starts_with("application/vnd.kubernetes.protobuf")
    );
    assert_eq!(r.body.get(..4), Some(&b"k8s\0"[..]));

    let r = get("application/json;as=Table;v=v1;g=meta.k8s.io");
    assert_eq!(r.code, 200);
    let t: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(t["kind"], "Table");
    assert!(
        t["columnDefinitions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "Name")
    );

    let r = get("application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io");
    let t: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(t["kind"], "PartialObjectMetadata");
    assert!(t.get("data").is_none());

    let r = match call_raw(
        &a,
        Method::Get,
        CMS,
        &[],
        "",
        "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io",
    ) {
        RestReply::Response(r) => r,
        other => panic!("{other:?}"),
    };
    let t: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(t["kind"], "PartialObjectMetadataList");

    // 406 / 415.
    assert_eq!(get("application/yaml-nope").code, 406);
    let (c, _) = json_of(call_raw(
        &a,
        Method::Post,
        CMS,
        b"x",
        "text/plain",
        "application/json",
    ));
    assert_eq!(c, 415);
    // Strict field validation rejects unknown fields; Warn surfaces warnings.
    let body = br#"{"metadata":{"name":"w"},"bogus":1}"#;
    let (c, o) = json_of(call_raw(
        &a,
        Method::Post,
        &format!("{CMS}?fieldValidation=Strict"),
        body,
        "application/json",
        "application/json",
    ));
    assert_eq!(c, 400, "{o}");
    match call_raw(
        &a,
        Method::Post,
        &format!("{CMS}?fieldValidation=Warn"),
        body,
        "application/json",
        "application/json",
    ) {
        RestReply::Response(r) => {
            assert_eq!(r.code, 201);
            assert!(
                r.warnings.iter().any(|w| w.contains("bogus")),
                "{:?}",
                r.warnings
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn watch_semantics_rest() {
    let a = api();
    let (_, o) = req(&a, Method::Post, CMS, cm("a", "fe"));
    let rv0 = o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(req(&a, Method::Post, CMS, cm("b", "be")).0, 201);
    let mut upd = cm("a", "be");
    upd["metadata"]["resourceVersion"] = json!(rv0);
    assert_eq!(req(&a, Method::Put, &format!("{CMS}/a"), upd).0, 200);

    // RV watch with selector: `a` leaves tier=fe → DELETED with the old object.
    let p = format!(
        "{CMS}?watch=true&resourceVersion={rv0}&labelSelector={}",
        esc("tier=fe")
    );
    let ev = drain(call(&a, Method::Get, &p, &Value::Null)).unwrap();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].kind, "DELETED");
    assert_eq!(ev[0].object["metadata"]["labels"]["tier"], "fe");

    // WatchList: ADDED × 2 + initial-events-end bookmark.
    let p = format!(
        "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan"
    );
    let ev = drain(call(&a, Method::Get, &p, &Value::Null)).unwrap();
    let kinds: Vec<&str> = ev.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["ADDED", "ADDED", "BOOKMARK"]);
    assert_eq!(
        ev[2].object["metadata"]["annotations"]["k8s.io/initial-events-end"],
        "true"
    );

    // sendInitialEvents without the required options → 422.
    let (c, o) = drain(call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&sendInitialEvents=true"),
        &Value::Null,
    ))
    .unwrap_err();
    assert_eq!(c, 422, "{o}");
    // Compacted RV → ERROR 410 event.
    let cur = rk_store_api::KvStore::current_revision(a.store());
    rk_dst::block_on(rk_store_api::KvStore::compact(a.store(), cur)).unwrap();
    let ev = drain(call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&resourceVersion={rv0}"),
        &Value::Null,
    ))
    .unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind, "ERROR");
    assert_eq!(ev[0].object["code"], 410);
}

#[test]
fn routing_discovery_and_health() {
    let a = api();
    assert_eq!(
        req(
            &a,
            Method::Get,
            "/api/v1/namespaces/ns/nonsense",
            Value::Null
        )
        .0,
        404
    );
    // Namespaced kind without a namespace for a named GET → 404.
    assert_eq!(req(&a, Method::Get, "/api/v1/pods/x", Value::Null).0, 404);
    // Cluster-scoped kind in a namespace → 404.
    assert_eq!(
        req(
            &a,
            Method::Get,
            "/api/v1/namespaces/ns/nodes/x",
            Value::Null
        )
        .0,
        404
    );
    let (c, v) = req(&a, Method::Get, "/version", Value::Null);
    assert_eq!(c, 200);
    assert_eq!(v["gitVersion"], "v1.37.3");
    let (c, v) = req(&a, Method::Get, "/api", Value::Null);
    assert_eq!(c, 200);
    assert_eq!(v["versions"], json!(["v1"]));
    let (_, v) = req(&a, Method::Get, "/apis", Value::Null);
    assert!(
        v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "apps")
    );
    let (_, v) = req(&a, Method::Get, "/apis/apps/v1", Value::Null);
    assert!(
        v["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "deployments/scale")
    );
    let (_, v) = req(&a, Method::Get, "/apis/policy", Value::Null);
    assert_eq!(v["preferredVersion"]["groupVersion"], "policy/v1");
    for p in [
        "/healthz",
        "/livez",
        "/readyz",
        "/readyz?verbose",
        "/livez/ping",
    ] {
        match call(&a, Method::Get, p, &Value::Null) {
            RestReply::Response(r) => assert_eq!(r.code, 200, "{p}"),
            other => panic!("{other:?}"),
        }
    }
    a.begin_shutdown();
    match call(&a, Method::Get, "/readyz", &Value::Null) {
        RestReply::Response(r) => assert_eq!(r.code, 500),
        other => panic!("{other:?}"),
    }
    match call(&a, Method::Get, "/livez", &Value::Null) {
        RestReply::Response(r) => assert_eq!(r.code, 200),
        other => panic!("{other:?}"),
    }
}

#[test]
fn authorizer_denies_with_upstream_message() {
    struct DenySecrets;
    impl rk_apiserver::Authorizer for DenySecrets {
        fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
            if a.resource == "secrets" {
                rk_apiserver::Decision::Deny(String::new())
            } else {
                rk_apiserver::Decision::Allow
            }
        }
    }
    let a = ApiPipeline::new(MvccCacher::new()).with_authorizer(DenySecrets);
    let (c, o) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/ns/secrets/s",
        Value::Null,
    );
    assert_eq!(c, 403, "{o}");
    assert_eq!(o["reason"], "Forbidden");
    assert!(
        o["message"]
            .as_str()
            .unwrap()
            .contains("cannot get resource \"secrets\""),
        "{o}"
    );
    assert_eq!(
        req(
            &a,
            Method::Get,
            "/api/v1/namespaces/ns/configmaps/x",
            Value::Null
        )
        .0,
        404
    );
}

#[test]
fn encoder_scratch_is_reused_and_shrinks() {
    let a = api();
    // A ~200 KiB ConfigMap forces the scratch past 64 KiB; it is shrunk on reset.
    let big = "x".repeat(200 * 1024);
    let body = json!({"metadata": {"name": "big"}, "data": {"k": big}});
    assert_eq!(req(&a, Method::Post, CMS, body).0, 201);
    let r = call_raw(
        &a,
        Method::Get,
        &format!("{CMS}/big"),
        &[],
        "",
        "application/vnd.kubernetes.protobuf",
    );
    assert!(matches!(r, RestReply::Response(ref r) if r.code == 200));
    assert!(rk_apiserver::rest::scratch_capacity() <= 64 * 1024);
}
