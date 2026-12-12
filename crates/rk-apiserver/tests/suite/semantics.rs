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
fn json_patch_root_replace_validates_type_meta_and_decode_as_422() {
    let a = api();
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "jp"}, "data": {"k": "v1"}}),
    );
    assert_eq!(c, 201, "{created}");
    let orig_uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!orig_uid.is_empty());

    let path = format!("{CMS}/jp");
    let json_patch = |body: &[u8]| {
        json_of(call_raw(
            &a,
            Method::Patch,
            &path,
            body,
            "application/json-patch+json",
            "application/json",
        ))
    };

    // Root replace with mismatched kind -> 422 Invalid; stored data untouched.
    let (c, err) = json_patch(
        br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"NoSuchKind","metadata":{"name":"jp"}}}]"#,
    );
    assert_eq!(c, 422, "{err}");
    assert_eq!(err["reason"], "Invalid", "{err}");
    let (c, cur) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200);
    assert_eq!(cur["data"]["k"], "v1", "{cur}");

    // Root replace with mismatched apiVersion -> 422 Invalid; stored data untouched.
    let (c, err) = json_patch(
        br#"[{"op":"replace","path":"","value":{"apiVersion":"apps/v1","kind":"ConfigMap","metadata":{"name":"jp"}}}]"#,
    );
    assert_eq!(c, 422, "{err}");
    assert_eq!(err["reason"], "Invalid", "{err}");

    // Root replace with JSON array `[]` -> 422 Invalid (not 400); stored data untouched.
    let (c, err) = json_patch(br#"[{"op":"replace","path":"","value":[]}]"#);
    assert_eq!(c, 422, "{err}");
    assert_eq!(err["reason"], "Invalid", "{err}");
    let (c, cur) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200);
    assert_eq!(cur["data"]["k"], "v1", "{cur}");

    // Patched field with wrong JSON type -> 422 Invalid (matching upstream patch.go:349).
    let (c, err) = json_patch(br#"[{"op":"replace","path":"/data","value":123}]"#);
    assert_eq!(c, 422, "{err}");
    assert_eq!(err["reason"], "Invalid", "{err}");

    // Malformed patch syntax itself stays 400 BadRequest.
    let (c, err) = json_patch(b"{bad");
    assert_eq!(c, 400, "{err}");
    assert_eq!(err["reason"], "BadRequest", "{err}");

    // Valid root replace with matching GVK -> 200 OK, retains original metadata.uid.
    let (c, replaced) = json_patch(
        br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp"},"data":{"k":"v2"}}}]"#,
    );
    assert_eq!(c, 200, "{replaced}");
    assert_eq!(replaced["data"]["k"], "v2", "{replaced}");
    assert_eq!(replaced["metadata"]["uid"], orig_uid, "{replaced}");
    let (c, cur) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200);
    assert_eq!(cur["data"]["k"], "v2", "{cur}");
    assert_eq!(cur["metadata"]["uid"], orig_uid, "{cur}");
}

#[test]
fn patch_api_version_missing_empty_or_null_returns_400() {
    let a = api();
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "av-check"}, "data": {"k": "orig"}}),
    );
    assert_eq!(c, 201, "{created}");
    let path = format!("{CMS}/av-check");
    let patch_with = |ct: &str, body: &[u8]| {
        json_of(call_raw(
            &a,
            Method::Patch,
            &path,
            body,
            ct,
            "application/json",
        ))
    };

    // JSON-patch root replacement with missing, empty, or null apiVersion -> 400 BadRequest.
    let jp_cases: &[(&str, &[u8])] = &[
        (
            "missing",
            br#"[{"op":"replace","path":"","value":{"kind":"ConfigMap","metadata":{"name":"av-check"},"data":{"k":"overwritten"}}}]"#,
        ),
        (
            "empty",
            br#"[{"op":"replace","path":"","value":{"apiVersion":"","kind":"ConfigMap","metadata":{"name":"av-check"},"data":{"k":"overwritten"}}}]"#,
        ),
        (
            "null",
            br#"[{"op":"replace","path":"","value":{"apiVersion":null,"kind":"ConfigMap","metadata":{"name":"av-check"},"data":{"k":"overwritten"}}}]"#,
        ),
    ];
    for (label, body) in jp_cases {
        let (c, err) = patch_with("application/json-patch+json", body);
        assert_eq!(c, 400, "json-patch apiVersion={label}: {err}");
        assert_eq!(
            err["reason"], "BadRequest",
            "json-patch apiVersion={label}: {err}"
        );
        let (gc, cur) = req(&a, Method::Get, &path, Value::Null);
        assert_eq!(gc, 200);
        assert_eq!(
            cur["data"]["k"], "orig",
            "apiVersion={label} must not mutate: {cur}"
        );
    }

    // Merge-patch clearing or emptying apiVersion -> 400 BadRequest, stored data untouched.
    let mp_cases: &[(&str, &[u8])] = &[
        ("empty", br#"{"apiVersion":"","data":{"k":"overwritten"}}"#),
        ("null", br#"{"apiVersion":null,"data":{"k":"overwritten"}}"#),
    ];
    for (label, body) in mp_cases {
        let (c, err) = patch_with("application/merge-patch+json", body);
        assert_eq!(c, 400, "merge-patch apiVersion={label}: {err}");
        assert_eq!(
            err["reason"], "BadRequest",
            "merge-patch apiVersion={label}: {err}"
        );
        let (gc, cur) = req(&a, Method::Get, &path, Value::Null);
        assert_eq!(gc, 200);
        assert_eq!(
            cur["data"]["k"], "orig",
            "merge apiVersion={label} must not mutate: {cur}"
        );
    }
}

#[test]
fn patch_kind_missing_empty_null_succeeds_and_mismatched_returns_422() {
    let a = api();
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "kind-check"}, "data": {"k": "v0"}}),
    );
    assert_eq!(c, 201, "{created}");
    let path = format!("{CMS}/kind-check");
    let patch_with = |ct: &str, body: &[u8]| {
        json_of(call_raw(
            &a,
            Method::Patch,
            &path,
            body,
            ct,
            "application/json",
        ))
    };

    // Missing, empty, or null kind with valid apiVersion -> 200 OK with canonical kind.
    let ok_cases: &[(&str, &str, &[u8], &str)] = &[
        (
            "jp-missing",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","metadata":{"name":"kind-check"},"data":{"k":"v1"}}}]"#,
            "v1",
        ),
        (
            "jp-empty",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"","metadata":{"name":"kind-check"},"data":{"k":"v2"}}}]"#,
            "v2",
        ),
        (
            "jp-null",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":null,"metadata":{"name":"kind-check"},"data":{"k":"v3"}}}]"#,
            "v3",
        ),
        (
            "mp-null",
            "application/merge-patch+json",
            br#"{"kind":null,"data":{"k":"v4"}}"#,
            "v4",
        ),
    ];
    for (label, ct, body, want) in ok_cases {
        let (c, out) = patch_with(ct, body);
        assert_eq!(c, 200, "{label}: {out}");
        assert_eq!(out["apiVersion"], "v1", "{label}: {out}");
        assert_eq!(out["kind"], "ConfigMap", "{label}: {out}");
        assert_eq!(out["data"]["k"], *want, "{label}: {out}");
    }

    // Mismatched non-empty kind -> 422 Invalid (even if apiVersion is omitted), stored data untouched.
    let bad_cases: &[(&str, &str, &[u8])] = &[
        (
            "jp-mismatch",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"Secret","metadata":{"name":"kind-check"},"data":{"k":"bad"}}}]"#,
        ),
        (
            "jp-mismatch-no-av",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"","value":{"kind":"NoSuchKind","metadata":{"name":"kind-check"},"data":{"k":"bad"}}}]"#,
        ),
        (
            "mp-mismatch",
            "application/merge-patch+json",
            br#"{"kind":"NoSuchKind","data":{"k":"bad"}}"#,
        ),
    ];
    for (label, ct, body) in bad_cases {
        let (c, err) = patch_with(ct, body);
        assert_eq!(c, 422, "{label}: {err}");
        assert_eq!(err["reason"], "Invalid", "{label}: {err}");
        let (gc, cur) = req(&a, Method::Get, &path, Value::Null);
        assert_eq!(gc, 200);
        assert_eq!(cur["data"]["k"], "v4", "{label} must not mutate: {cur}");
    }
}

#[test]
fn patch_decode_errors_do_not_disclose_stored_secret_or_configmap_data() {
    let a = api();
    let secrets = "/api/v1/namespaces/ns/secrets";
    let secret_b64 = "c3VwZXItc2VjcmV0LXRva2VuLXZhbHVl";
    let (c, created) = req(
        &a,
        Method::Post,
        secrets,
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "creds"},
            "data": {"db_password_key": secret_b64}
        }),
    );
    assert_eq!(c, 201, "{created}");
    let secret_path = format!("{secrets}/creds");

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "smp-bad-labels",
            "application/strategic-merge-patch+json",
            br#"{"metadata":{"labels":123}}"#,
        ),
        (
            "merge-bad-labels",
            "application/merge-patch+json",
            br#"{"metadata":{"labels":123}}"#,
        ),
        (
            "json-bad-labels",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"/metadata/labels","value":123}]"#,
        ),
        (
            "json-bad-kind",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"/kind","value":"NoSuchKind"}]"#,
        ),
    ];
    for (label, ct, body) in cases {
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            &secret_path,
            body,
            ct,
            "application/json",
        ));
        assert_eq!(c, 422, "{label}: {err}");
        assert_eq!(err["reason"], "Invalid", "{label}: {err}");
        let raw_err = err.to_string();
        assert!(
            !raw_err.contains("db_password_key") && !raw_err.contains(secret_b64),
            "{label} leaked stored Secret data in 422 response: {raw_err}"
        );
    }

    // Same guarantee for ConfigMap unrelated stored data.
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "cm-private"},
            "data": {"private_cm_key": "private-cm-sentinel"}
        }),
    );
    assert_eq!(c, 201, "{created}");
    let cm_path = format!("{CMS}/cm-private");
    for (label, ct, body) in cases {
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            &cm_path,
            body,
            ct,
            "application/json",
        ));
        assert_eq!(c, 422, "{label}: {err}");
        let raw_err = err.to_string();
        assert!(
            !raw_err.contains("private_cm_key") && !raw_err.contains("private-cm-sentinel"),
            "{label} leaked stored ConfigMap data in 422 response: {raw_err}"
        );
    }
}

#[test]
fn strategic_merge_patch_accepts_mismatched_type_meta_and_returns_canonical() {
    let a = api();
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "smp-tm"}, "data": {"k": "v1"}}),
    );
    assert_eq!(c, 201, "{created}");
    let path = format!("{CMS}/smp-tm");

    let (c, out) = json_of(call_raw(
        &a,
        Method::Patch,
        &path,
        br#"{"apiVersion":"apps/v1","kind":"Deployment","data":{"k":"v2"}}"#,
        "application/strategic-merge-patch+json",
        "application/json",
    ));
    assert_eq!(c, 200, "SMP with mismatched GVK should succeed: {out}");
    assert_eq!(out["apiVersion"], "v1", "{out}");
    assert_eq!(out["kind"], "ConfigMap", "{out}");
    assert_eq!(out["data"]["k"], "v2", "{out}");

    // Stored object has canonical TypeMeta and updated data.
    let (c, cur) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200);
    assert_eq!(cur["apiVersion"], "v1", "{cur}");
    assert_eq!(cur["kind"], "ConfigMap", "{cur}");
    assert_eq!(cur["data"]["k"], "v2", "{cur}");
}

#[test]
fn patch_cleared_api_version_strict_returns_422_and_default_returns_400() {
    let a = api();
    let (c, created) = req(
        &a,
        Method::Post,
        CMS,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "cm-av-strict"},
            "data": {"secret_key": "cm-strict-sentinel"}
        }),
    );
    assert_eq!(c, 201, "{created}");
    let path = format!("{CMS}/cm-av-strict");
    let mp = "application/merge-patch+json";
    let clear_av = br#"{"apiVersion":null,"data":{"k":"overwritten"}}"#;

    // Default (Warn) and Ignore validation return 400 BadRequest.
    for target in [path.as_str(), &format!("{path}?fieldValidation=Ignore")] {
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            target,
            clear_av,
            mp,
            "application/json",
        ));
        assert_eq!(c, 400, "target={target}: {err}");
        assert_eq!(err["reason"], "BadRequest", "target={target}: {err}");
    }

    // fieldValidation=Strict returns 422 Invalid citing only submitted patch bytes (no stored leak).
    let (c, err) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{path}?fieldValidation=Strict"),
        clear_av,
        mp,
        "application/json",
    ));
    assert_eq!(c, 422, "Strict cleared apiVersion expected 422: {err}");
    assert_eq!(err["reason"], "Invalid", "{err}");
    let raw_err = err.to_string();
    assert!(
        !raw_err.contains("cm-strict-sentinel") && !raw_err.contains("secret_key"),
        "Strict cleared apiVersion leaked stored ConfigMap data: {raw_err}"
    );

    // Stored ConfigMap remains intact.
    let (c, cur) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200);
    assert_eq!(cur["data"]["secret_key"], "cm-strict-sentinel", "{cur}");
    assert!(cur["data"].get("k").is_none(), "{cur}");

    // Built-in Deployment /scale JSON patch root replace with omitted apiVersion is
    // rejected: 400 BadRequest under Ignore/Warn and 422 Invalid under Strict.
    let deps = "/apis/apps/v1/namespaces/ns/deployments";
    let (c, dep) = req(
        &a,
        Method::Post,
        deps,
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "dep-scale-av"},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": "dep-scale-av"}},
                "template": {
                    "metadata": {"labels": {"app": "dep-scale-av"}},
                    "spec": {"containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        }),
    );
    assert_eq!(c, 201, "{dep}");
    let scale_path = format!("{deps}/dep-scale-av/scale");
    let scale_omit_av = br#"[{"op":"replace","path":"","value":{"kind":"Scale","metadata":{"name":"dep-scale-av"},"spec":{"replicas":4}}}]"#;
    for (label, target, want_code, want_reason) in [
        (
            "Ignore",
            format!("{scale_path}?fieldValidation=Ignore"),
            400,
            "BadRequest",
        ),
        (
            "Warn",
            format!("{scale_path}?fieldValidation=Warn"),
            400,
            "BadRequest",
        ),
        (
            "Strict",
            format!("{scale_path}?fieldValidation=Strict"),
            422,
            "Invalid",
        ),
    ] {
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            &target,
            scale_omit_av,
            "application/json-patch+json",
            "application/json",
        ));
        assert_eq!(
            c, want_code,
            "Deployment /scale missing apiVersion ({label}) expected {want_code}: {err}"
        );
        assert_eq!(
            err["reason"], want_reason,
            "Deployment /scale missing apiVersion ({label}): {err}"
        );
    }
    let (c, cur_scale) = req(&a, Method::Get, &scale_path, Value::Null);
    assert_eq!(c, 200, "{cur_scale}");
    assert_eq!(cur_scale["spec"]["replicas"], 2, "{cur_scale}");
}

#[test]
fn event_core_v1_patch_accepts_events_k8s_io_v1_root_replace() {
    let a = api();
    let core_events = "/api/v1/namespaces/ns/events";
    let v1_events = "/apis/events.k8s.io/v1/namespaces/ns/events";
    let (c, created) = req(
        &a,
        Method::Post,
        core_events,
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "ev-convert", "namespace": "ns"},
            "involvedObject": {"kind": "Pod", "name": "p1", "namespace": "ns"},
            "reason": "Started",
            "message": "initial core message",
            "type": "Normal",
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingComponent": "my-ctrl",
            "reportingInstance": "my-inst",
            "action": "Start"
        }),
    );
    assert_eq!(c, 201, "{created}");

    // Root replace with events.k8s.io/v1 Event at core v1 endpoint -> 200 OK in core v1 form.
    let (c, out) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{core_events}/ev-convert"),
        br#"[{"op":"replace","path":"","value":{"apiVersion":"events.k8s.io/v1","kind":"Event","metadata":{"name":"ev-convert","namespace":"ns"},"regarding":{"kind":"Pod","name":"p1","namespace":"ns"},"reason":"Started","note":"updated via events.k8s.io/v1","type":"Normal","eventTime":"2026-01-01T00:00:00.000000Z","reportingController":"my-ctrl","reportingInstance":"my-inst","action":"Start"}}]"#,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(
        c, 200,
        "events.k8s.io/v1 root replace at core v1 endpoint expected 200: {out}"
    );
    assert_eq!(out["apiVersion"], "v1", "{out}");
    assert_eq!(out["kind"], "Event", "{out}");
    assert_eq!(out["message"], "updated via events.k8s.io/v1", "{out}");
    assert_eq!(out["involvedObject"]["name"], "p1", "{out}");
    assert_eq!(out["reportingComponent"], "my-ctrl", "{out}");

    let (c, got) = req(
        &a,
        Method::Get,
        &format!("{core_events}/ev-convert"),
        Value::Null,
    );
    assert_eq!(c, 200);
    assert_eq!(got["message"], "updated via events.k8s.io/v1", "{got}");

    // Reverse: core v1 Event root replace at events.k8s.io/v1 endpoint (updating series) -> 200 OK.
    let (c, out_v1) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{v1_events}/ev-convert"),
        br#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-convert","namespace":"ns"},"involvedObject":{"kind":"Pod","name":"p1","namespace":"ns"},"reason":"Started","message":"updated via events.k8s.io/v1","type":"Normal","eventTime":"2026-01-01T00:00:00.000000Z","reportingComponent":"my-ctrl","reportingInstance":"my-inst","action":"Start","series":{"count":2,"lastObservedTime":"2026-01-01T00:01:00.000000Z"}}}]"#,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(
        c, 200,
        "core v1 root replace at events.k8s.io/v1 endpoint expected 200: {out_v1}"
    );
    assert_eq!(out_v1["apiVersion"], "events.k8s.io/v1", "{out_v1}");
    assert_eq!(out_v1["kind"], "Event", "{out_v1}");
    assert_eq!(out_v1["note"], "updated via events.k8s.io/v1", "{out_v1}");
    assert_eq!(out_v1["series"]["count"], 2, "{out_v1}");
}

#[test]
fn patch_copy_from_stored_secret_never_leaks_in_422_status() {
    let a = api();
    let secrets = "/api/v1/namespaces/ns/secrets";
    let sentinel_b64 = "c2VudGluZWwtc2VjcmV0LWNvcHktcjQ=";
    let sentinel_key = "secret";
    let (c, created) = req(
        &a,
        Method::Post,
        secrets,
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "creds-copy"},
            "data": {sentinel_key: sentinel_b64, "sentinel_key_name_r4": sentinel_b64}
        }),
    );
    assert_eq!(c, 201, "{created}");
    let secret_path = format!("{secrets}/creds-copy");
    let jp = "application/json-patch+json";

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "copy-into-kind",
            &secret_path,
            br#"[{"op":"copy","from":"/data/secret","path":"/kind"}]"#,
        ),
        (
            "copy-into-apiVersion",
            &secret_path,
            br#"[{"op":"copy","from":"/data/secret","path":"/apiVersion"}]"#,
        ),
        (
            "copy-into-bad-labels-type",
            &secret_path,
            br#"[{"op":"copy","from":"/data/secret","path":"/metadata/labels"}]"#,
        ),
        (
            "copy-into-bad-timestamp",
            &secret_path,
            br#"[{"op":"copy","from":"/data/secret","path":"/metadata/creationTimestamp"}]"#,
        ),
        (
            "copy-data-into-metadata-strict",
            &format!("{secret_path}?fieldValidation=Strict"),
            br#"[{"op":"copy","from":"/data","path":"/metadata"}]"#,
        ),
    ];
    for (label, target, body) in cases {
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            target,
            body,
            jp,
            "application/json",
        ));
        assert_eq!(c, 422, "{label} expected 422 Invalid, got {c}: {err}");
        assert_eq!(err["reason"], "Invalid", "{label}: {err}");
        let raw_err = err.to_string();
        assert!(
            !raw_err.contains(sentinel_b64) && !raw_err.contains("sentinel_key_name_r4"),
            "{label} leaked stored Secret value/key in 422 Status: {raw_err}"
        );
    }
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

#[test]
fn events_k8s_io_v1_cohabits_with_core_v1() {
    let a = api();
    let v1_events = "/api/v1/namespaces/ns/events";
    let ev1_events = "/apis/events.k8s.io/v1/namespaces/ns/events";

    // 1. Create an events.k8s.io/v1 Event and read it via BOTH events.k8s.io/v1 and core/v1.
    let ev1_body = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": "cm1.ev1"},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "reportingController": "skew.rustkube.dev/test",
        "reportingInstance": "inst-1",
        "action": "Testing",
        "reason": "SkewTest",
        "note": "hello from events v1",
        "type": "Normal",
        "regarding": {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "name": "cm1",
            "namespace": "ns",
            "uid": "uid-cm1"
        }
    });
    let (c, created) = req(&a, Method::Post, ev1_events, ev1_body);
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["apiVersion"], "events.k8s.io/v1");
    assert_eq!(created["note"], "hello from events v1");

    // Readable via core/v1 with involvedObject.name field selector.
    let (c, core_list) = req(
        &a,
        Method::Get,
        &format!("{v1_events}?fieldSelector=involvedObject.name=cm1,involvedObject.kind=ConfigMap"),
        Value::Null,
    );
    assert_eq!(c, 200, "{core_list}");
    assert_eq!(core_list["apiVersion"], "v1");
    assert_eq!(core_list["kind"], "EventList");
    let items = core_list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{core_list}");
    assert_eq!(items[0]["reason"], "SkewTest");
    assert_eq!(items[0]["message"], "hello from events v1");
    assert_eq!(items[0]["reportingComponent"], "skew.rustkube.dev/test");
    assert_eq!(items[0]["involvedObject"]["name"], "cm1");
    let (c, core_get) = req(
        &a,
        Method::Get,
        &format!("{v1_events}/cm1.ev1"),
        Value::Null,
    );
    assert_eq!(c, 200, "{core_get}");
    assert_eq!(core_get["apiVersion"], "v1");
    assert_eq!(core_get["kind"], "Event");

    // Readable via events.k8s.io/v1 with regarding.* + type field selectors.
    let (c, v1_list) = req(
        &a,
        Method::Get,
        &format!(
            "{ev1_events}?fieldSelector=regarding.name=cm1,regarding.kind=ConfigMap,type=Normal"
        ),
        Value::Null,
    );
    assert_eq!(c, 200, "{v1_list}");
    assert_eq!(v1_list["items"].as_array().unwrap().len(), 1, "{v1_list}");
    let (c, warn_list) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}?fieldSelector=regarding.name=cm1,type=Warning"),
        Value::Null,
    );
    assert_eq!(c, 200, "{warn_list}");
    assert!(
        warn_list["items"].as_array().unwrap().is_empty(),
        "{warn_list}"
    );

    // 2. Start a watch on events.k8s.io/v1 filtering by regarding.name=dep1, then emit a core/v1 Event.
    let rv_now = core_list["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let core_body = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"name": "dep1.scale1"},
        "involvedObject": {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "name": "dep1",
            "namespace": "ns",
            "uid": "uid-dep1"
        },
        "reason": "ScalingReplicaSet",
        "message": "Scaled up replica set dep1-abc from 0 to 2",
        "source": {"component": "deployment-controller"},
        "reportingComponent": "deployment-controller",
        "type": "Normal"
    });
    let (c, core_created) = req(&a, Method::Post, v1_events, core_body);
    assert_eq!(c, 201, "{core_created}");

    let watched = drain(call(
        &a,
        Method::Get,
        &format!(
            "{ev1_events}?watch=true&resourceVersion={rv_now}&fieldSelector=regarding.name=dep1"
        ),
        &Value::Null,
    ))
    .unwrap();
    assert_eq!(watched.len(), 1, "{watched:?}");
    assert_eq!(watched[0].kind, "ADDED");
    assert_eq!(watched[0].object["apiVersion"], "events.k8s.io/v1");
    assert_eq!(watched[0].object["reason"], "ScalingReplicaSet");
    assert_eq!(
        watched[0].object["note"],
        "Scaled up replica set dep1-abc from 0 to 2"
    );
    assert_eq!(watched[0].object["regarding"]["name"], "dep1");

    // 3. Server-side Table on events.k8s.io/v1 exposes standard Event columns.
    let r = call_raw(
        &a,
        Method::Get,
        ev1_events,
        &[],
        "",
        "application/json;as=Table;g=meta.k8s.io;v=v1",
    );
    let RestReply::Response(resp) = r else {
        panic!("expected table response");
    };
    assert_eq!(resp.code, 200);
    let tbl: Value = serde_json::from_slice(&resp.body).unwrap();
    let cols: Vec<&str> = tbl["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(
        cols.contains(&"Reason") && cols.contains(&"Message"),
        "{cols:?}"
    );
    assert_eq!(tbl["rows"].as_array().unwrap().len(), 2);
}

/// PA-4: SSA across the cohabiting `Event` groups. Upstream's field
/// manager cannot convert a managed-fields entry of the other group
/// (`structured-merge-diff/v6/merge/update.go:96-116`,
/// `IsMissingVersionError` -> `delete(managers, manager)`), so a write
/// through one group drops the other group's managers instead of reporting
/// conflicts, and entries are never re-versioned on read.
#[test]
fn events_ssa_cross_group_drops_other_group_managers() {
    let a = api();
    let v1_item = "/api/v1/namespaces/ns/events/ssa-ev";
    let ev1_item = "/apis/events.k8s.io/v1/namespaces/ns/events/ssa-ev";
    let ssa = |path: &str, body: Value| {
        let raw = serde_json::to_vec(&body).unwrap();
        json_of(call_raw(
            &a,
            Method::Patch,
            path,
            &raw,
            "application/apply-patch+yaml",
            "application/json",
        ))
    };
    let managers = |obj: &Value| -> Vec<(String, String, String)> {
        obj["metadata"]["managedFields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["manager"].as_str().unwrap().to_owned(),
                    e["operation"].as_str().unwrap().to_owned(),
                    e["apiVersion"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let owned =
        |mgr: &str, api_version: &str| (mgr.to_owned(), "Apply".to_owned(), api_version.to_owned());

    // 1. Manager A applies via events.k8s.io/v1.
    let (c, created) = ssa(
        &format!("{ev1_item}?fieldManager=mgr-a"),
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": "ssa-ev", "namespace": "ns", "labels": {"l": "1"}},
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingController": "ssa.rustkube.dev/a",
            "reportingInstance": "inst-a",
            "action": "Testing",
            "reason": "CrossVersion",
            "note": "a",
            "type": "Normal",
            "regarding": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm-ssa", "namespace": "ns"}
        }),
    );
    assert_eq!(c, 201, "{created}");

    // 2. Read through core/v1: the entry keeps its apiVersion and field names.
    let (c, core_get) = req(&a, Method::Get, v1_item, Value::Null);
    assert_eq!(c, 200, "{core_get}");
    assert_eq!(managers(&core_get), [owned("mgr-a", "events.k8s.io/v1")]);
    let fields = &core_get["metadata"]["managedFields"][0]["fieldsV1"];
    assert!(
        fields.get("f:note").is_some() && fields.get("f:message").is_none(),
        "{fields}"
    );

    // 3. Manager B applies an overlapping label via core/v1 without force:
    //    no conflict, A's events.k8s.io/v1 entry is dropped.
    let (c, applied) = ssa(
        &format!("{v1_item}?fieldManager=mgr-b"),
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "ssa-ev", "namespace": "ns", "labels": {"l": "2"}},
            "message": "b"
        }),
    );
    assert_eq!(c, 200, "{applied}");
    assert_eq!(applied["metadata"]["labels"]["l"], "2");
    assert_eq!(managers(&applied), [owned("mgr-b", "v1")]);

    // 4. Reverse direction: A applies via events.k8s.io/v1 without force.
    let (c, applied) = ssa(
        &format!("{ev1_item}?fieldManager=mgr-a"),
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": "ssa-ev", "namespace": "ns", "labels": {"l": "3"}}
        }),
    );
    assert_eq!(c, 200, "{applied}");
    assert_eq!(applied["metadata"]["labels"]["l"], "3");
    assert_eq!(managers(&applied), [owned("mgr-a", "events.k8s.io/v1")]);

    // 5. A non-apply write (merge patch) through core/v1 drops it too.
    let (c, patched) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{v1_item}?fieldManager=mgr-c"),
        br#"{"metadata":{"labels":{"m":"1"}}}"#,
        "application/merge-patch+json",
        "application/json",
    ));
    assert_eq!(c, 200, "{patched}");
    let got = managers(&patched);
    assert_eq!(
        got,
        [("mgr-c".to_owned(), "Update".to_owned(), "v1".to_owned())],
        "{patched}"
    );
}

#[test]
fn events_legacy_prefix_fallback_reads_pre_upgrade_keys() {
    use bytes::Bytes;
    use rk_api_core::ObjectReference;
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_dst::block_on;
    use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};

    let a = api();
    let v1_events = "/api/v1/namespaces/ns/events";
    let ev1_events = "/apis/events.k8s.io/v1/namespaces/ns/events";

    // Seed two pre-upgrade events.k8s.io/v1 entries directly under the legacy
    // `/registry/events.k8s.io/events/` prefix using legacy EventV1 protobuf encoding.
    for (name, note) in [
        ("legacy-a", "pre-upgrade alpha"),
        ("legacy-b", "pre-upgrade beta"),
    ] {
        let legacy_ev = EventV1 {
            type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-{name}"),
                ..ObjectMeta::default()
            },
            event_time: MicroTime::from_unix(1_700_000_000, 0),
            reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
            reporting_instance: "inst-0".to_owned(),
            action: "LegacyAction".to_owned(),
            reason: "LegacyReason".to_owned(),
            regarding: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-legacy".to_owned(),
                namespace: "ns".to_owned(),
                uid: "uid-cm-legacy".to_owned(),
                ..ObjectReference::default()
            },
            note: note.to_owned(),
            type_: "Normal".to_owned(),
            ..EventV1::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&legacy_ev, &mut raw).unwrap();
        let req_txn = TxnRequest {
            key: Bytes::from(format!("/registry/events.k8s.io/events/ns/{name}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from(raw),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        };
        block_on(a.store().txn(req_txn)).unwrap();
    }

    // Also create a unified post-upgrade Event under `/registry/events/ns/unified-c`.
    let (c, _) = req(
        &a,
        Method::Post,
        v1_events,
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "unified-c"},
            "involvedObject": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm-legacy", "namespace": "ns"},
            "reason": "UnifiedReason",
            "message": "post-upgrade gamma",
            "type": "Normal"
        }),
    );
    assert_eq!(c, 201);

    // 1. GET works from BOTH events.k8s.io/v1 and core/v1.
    let (c, g1) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}/legacy-a"),
        Value::Null,
    );
    assert_eq!(c, 200, "{g1}");
    assert_eq!(g1["note"], "pre-upgrade alpha");
    let (c, g2) = req(
        &a,
        Method::Get,
        &format!("{v1_events}/legacy-a"),
        Value::Null,
    );
    assert_eq!(c, 200, "{g2}");
    assert_eq!(g2["message"], "pre-upgrade alpha");
    assert_eq!(g2["involvedObject"]["name"], "cm-legacy");

    // 2. LIST returns both pre-upgrade legacy keys and unified keys from BOTH versions.
    let (c, list_v1) = req(&a, Method::Get, v1_events, Value::Null);
    assert_eq!(c, 200, "{list_v1}");
    let names_v1: Vec<&str> = list_v1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names_v1, vec!["legacy-a", "legacy-b", "unified-c"]);

    // Paginated LIST across merged primary + legacy keys works with limit=1.
    let (c, page1) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}?limit=1"),
        Value::Null,
    );
    assert_eq!(c, 200, "{page1}");
    assert_eq!(page1["items"][0]["metadata"]["name"], "legacy-a");
    let tok = page1["metadata"]["continue"].as_str().unwrap();
    let (c, page2) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}?limit=1&continue={}", esc(tok)),
        Value::Null,
    );
    assert_eq!(c, 200, "{page2}");
    assert_eq!(page2["items"][0]["metadata"]["name"], "legacy-b");

    // 3. Updating a legacy Event migrates it cleanly to `/registry/events/` with no duplicate.
    let mut updated = g2.clone();
    updated["message"] = json!("migrated alpha");
    let (c, after_upd) = req(&a, Method::Put, &format!("{v1_events}/legacy-a"), updated);
    assert_eq!(c, 200, "{after_upd}");
    assert_eq!(after_upd["message"], "migrated alpha");
    let (c, list_after) = req(&a, Method::Get, v1_events, Value::Null);
    assert_eq!(c, 200, "{list_after}");
    assert_eq!(list_after["items"].as_array().unwrap().len(), 3);

    // 4. Deleting a legacy Event removes it cleanly.
    let (c, _) = req(
        &a,
        Method::Delete,
        &format!("{ev1_events}/legacy-b"),
        Value::Null,
    );
    assert_eq!(c, 200);
    let (c, _) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}/legacy-b"),
        Value::Null,
    );
    assert_eq!(c, 404);
}

#[test]
fn events_core_source_field_selector_falls_back_to_reporting_controller() {
    let a = api();
    let v1_events = "/api/v1/namespaces/ns/events";
    let ev1_events = "/apis/events.k8s.io/v1/namespaces/ns/events";

    // Event created via events.k8s.io/v1 (empty legacy `source.component`, non-empty `reportingController`).
    let (c, created) = req(
        &a,
        Method::Post,
        ev1_events,
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": "ev-fallback"},
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingController": "ctrl.rustkube.dev/fallback",
            "reportingInstance": "inst-1",
            "action": "Check",
            "reason": "FallbackSource",
            "note": "reportingController fallback",
            "type": "Normal",
            "regarding": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm-src", "namespace": "ns"}
        }),
    );
    assert_eq!(c, 201, "{created}");

    // Event created via core/v1 with explicit `source.component` and distinct `reportingComponent`.
    let (c, created2) = req(
        &a,
        Method::Post,
        v1_events,
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "ev-explicit"},
            "involvedObject": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm-src", "namespace": "ns"},
            "reason": "ExplicitSource",
            "message": "explicit source wins",
            "source": {"component": "legacy-kubelet"},
            "reportingComponent": "other-reporter",
            "type": "Normal"
        }),
    );
    assert_eq!(c, 201, "{created2}");

    // `source=ctrl.rustkube.dev/fallback` must match `ev-fallback` via reportingController fallback.
    let (c, list_fb) = req(
        &a,
        Method::Get,
        &format!(
            "{v1_events}?fieldSelector={}",
            esc("source=ctrl.rustkube.dev/fallback")
        ),
        Value::Null,
    );
    assert_eq!(c, 200, "{list_fb}");
    let items_fb = list_fb["items"].as_array().unwrap();
    assert_eq!(items_fb.len(), 1, "{list_fb}");
    assert_eq!(items_fb[0]["metadata"]["name"], "ev-fallback");

    // `source=legacy-kubelet` matches `ev-explicit`; `source=other-reporter` does NOT override non-empty source.component.
    let (c, list_exp) = req(
        &a,
        Method::Get,
        &format!("{v1_events}?fieldSelector=source=legacy-kubelet"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list_exp}");
    let items_exp = list_exp["items"].as_array().unwrap();
    assert_eq!(items_exp.len(), 1, "{list_exp}");
    assert_eq!(items_exp[0]["metadata"]["name"], "ev-explicit");

    let (c, list_other) = req(
        &a,
        Method::Get,
        &format!("{v1_events}?fieldSelector=source=other-reporter"),
        Value::Null,
    );
    assert_eq!(c, 200, "{list_other}");
    assert!(
        list_other["items"].as_array().unwrap().is_empty(),
        "{list_other}"
    );
}

#[test]
fn events_watch_covers_primary_and_legacy_with_precedence() {
    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_apiserver::{WatchItem, WatchParams};
    use rk_dst::block_on;
    use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};

    let a = api();
    let v1_events = "/api/v1/namespaces/ns/events";

    let put_legacy = |name: &str, note: &str| {
        let ev = EventV1 {
            type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-leg-{name}"),
                ..ObjectMeta::default()
            },
            event_time: MicroTime::from_unix(1_700_000_000, 0),
            reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
            reporting_instance: "inst-0".to_owned(),
            action: "WatchTest".to_owned(),
            reason: "LegacyReason".to_owned(),
            regarding: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-w".to_owned(),
                namespace: "ns".to_owned(),
                ..ObjectReference::default()
            },
            note: note.to_owned(),
            type_: "Normal".to_owned(),
            ..EventV1::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
        block_on(a.store().txn(TxnRequest {
            key: Bytes::from(format!("/registry/events.k8s.io/events/ns/{name}")),
            expect: ExpectRev::Any,
            op: WriteOp::Put {
                value: Bytes::from(raw),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();
    };

    // Seed: primary-only, legacy-only (delete target), legacy-only (migrate target), and shadowed.
    put_legacy("ev-legacy-del", "legacy to delete");
    put_legacy("ev-legacy-mig", "legacy to migrate");
    put_legacy("ev-shadow", "stale shadowed legacy");

    for (name, msg) in [
        ("ev-primary", "primary only"),
        ("ev-shadow", "primary wins"),
    ] {
        let (c, resp) = req(
            &a,
            Method::Post,
            v1_events,
            json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": name},
                "involvedObject": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm-w", "namespace": "ns"},
                "reason": "PrimaryReason",
                "message": msg,
                "type": "Normal"
            }),
        );
        // For ev-shadow, create would 409 because legacy exists; seed primary directly.
        if name == "ev-primary" {
            assert_eq!(c, 201, "{resp}");
        }
    }
    // Seed primary key for ev-shadow alongside existing legacy key to simulate pre-upgrade shadow.
    let shadow_primary = CoreEvent {
        type_meta: TypeMeta::new("v1", "Event"),
        metadata: ObjectMeta {
            name: "ev-shadow".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-pri-ev-shadow".to_owned(),
            ..ObjectMeta::default()
        },
        involved_object: ObjectReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "cm-w".to_owned(),
            namespace: "ns".to_owned(),
            ..ObjectReference::default()
        },
        reason: "PrimaryReason".to_owned(),
        message: "primary wins".to_owned(),
        type_: "Normal".to_owned(),
        ..CoreEvent::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&shadow_primary, &mut raw).unwrap();
    block_on(a.store().txn(TxnRequest {
        key: Bytes::from_static(b"/registry/events/ns/ev-shadow"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(raw),
            ttl_secs: Some(3600),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();

    // Verify LIST sees all 4 logical Events with primary winning on ev-shadow.
    let (c, list_v1) = req(&a, Method::Get, v1_events, Value::Null);
    assert_eq!(c, 200, "{list_v1}");
    let list_names: Vec<&str> = list_v1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        list_names,
        vec!["ev-legacy-del", "ev-legacy-mig", "ev-primary", "ev-shadow"]
    );
    let list_rv = list_v1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. WatchList (`sendInitialEvents=true`) must emit all 4 logical Events as ADDED + bookmark.
    let mut wl = block_on(a.watch::<CoreEvent>(
        "ns",
        &WatchParams {
            send_initial_events: Some(true),
            allow_bookmarks: true,
            ..WatchParams::default()
        },
    ))
    .unwrap();
    let mut added = Vec::new();
    let mut saw_end_bookmark = false;
    while let Some(item) = wl.try_next() {
        match item {
            WatchItem::Added(ev) => added.push((ev.metadata.name, ev.message)),
            WatchItem::Bookmark {
                initial_events_end: true,
                ..
            } => {
                saw_end_bookmark = true;
                break;
            }
            other => panic!("unexpected initial watch item: {other:?}"),
        }
    }
    assert!(saw_end_bookmark, "expected initial-events-end bookmark");
    assert_eq!(
        added,
        vec![
            ("ev-legacy-del".to_owned(), "legacy to delete".to_owned()),
            ("ev-legacy-mig".to_owned(), "legacy to migrate".to_owned()),
            ("ev-primary".to_owned(), "primary only".to_owned()),
            ("ev-shadow".to_owned(), "primary wins".to_owned()),
        ]
    );

    // Also open a live subscribe watch starting at `list_rv` (no initial snapshot).
    let mut live = block_on(a.watch::<CoreEvent>(
        "ns",
        &WatchParams {
            resource_version: list_rv,
            ..WatchParams::default()
        },
    ))
    .unwrap();

    // 2. Deleting a legacy-only Event emits DELETED on both watches.
    let (c, _) = req(
        &a,
        Method::Delete,
        &format!("{v1_events}/ev-legacy-del"),
        Value::Null,
    );
    assert_eq!(c, 200);
    for w in [&mut wl, &mut live] {
        match w.try_next() {
            Some(WatchItem::Deleted(ev)) => assert_eq!(ev.metadata.name, "ev-legacy-del"),
            other => panic!("expected Deleted(ev-legacy-del), got {other:?}"),
        }
        assert_eq!(w.try_next(), None);
    }

    // 3. Migrating a legacy-only Event via PUT emits MODIFIED (NOT Added + Deleted).
    let (c, mut mig) = req(
        &a,
        Method::Get,
        &format!("{v1_events}/ev-legacy-mig"),
        Value::Null,
    );
    assert_eq!(c, 200);
    mig["message"] = json!("migrated to primary");
    let (c, put_resp) = req(&a, Method::Put, &format!("{v1_events}/ev-legacy-mig"), mig);
    assert_eq!(c, 200, "{put_resp}");
    for w in [&mut wl, &mut live] {
        match w.try_next() {
            Some(WatchItem::Modified(ev)) => {
                assert_eq!(ev.metadata.name, "ev-legacy-mig");
                assert_eq!(ev.message, "migrated to primary");
            }
            other => panic!("expected Modified(ev-legacy-mig), got {other:?}"),
        }
        assert_eq!(
            w.try_next(),
            None,
            "migration must not emit extra Added/Deleted"
        );
    }

    // 4. Directly deleting the shadowed legacy key while primary still exists is suppressed.
    block_on(a.store().txn(TxnRequest::delete(
        Bytes::from_static(b"/registry/events.k8s.io/events/ns/ev-shadow"),
        None,
    )))
    .unwrap();
    assert_eq!(wl.try_next(), None);
    assert_eq!(live.try_next(), None);

    // 5. Re-seed shadowed legacy key, then atomic DELETE via REST emits ONE DELETED.
    put_legacy("ev-shadow", "shadowed again");
    assert_eq!(wl.try_next(), None);
    assert_eq!(live.try_next(), None);
    let (c, _) = req(
        &a,
        Method::Delete,
        &format!("{v1_events}/ev-shadow"),
        Value::Null,
    );
    assert_eq!(c, 200);
    for w in [&mut wl, &mut live] {
        match w.try_next() {
            Some(WatchItem::Deleted(ev)) => {
                assert_eq!(ev.metadata.name, "ev-shadow");
                assert_eq!(ev.message, "primary wins");
            }
            other => panic!("expected single Deleted(ev-shadow), got {other:?}"),
        }
        assert_eq!(w.try_next(), None);
    }
}

#[test]
fn events_atomic_delete_removes_primary_and_shadowed_legacy_key() {
    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_dst::block_on;
    use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};

    let a = api();
    let v1_events = "/api/v1/namespaces/ns/events";
    let ev1_events = "/apis/events.k8s.io/v1/namespaces/ns/events";

    let seed_both = |name: &str| {
        let leg = EventV1 {
            type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-leg-{name}"),
                ..ObjectMeta::default()
            },
            event_time: MicroTime::from_unix(1_700_000_000, 0),
            reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
            reporting_instance: "inst-0".to_owned(),
            action: "ShadowDel".to_owned(),
            reason: "ShadowReason".to_owned(),
            regarding: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-del".to_owned(),
                namespace: "ns".to_owned(),
                ..ObjectReference::default()
            },
            note: "shadowed legacy copy".to_owned(),
            type_: "Normal".to_owned(),
            ..EventV1::default()
        };
        let mut raw_leg = Vec::new();
        rk_wire::encode_protobuf(&leg, &mut raw_leg).unwrap();
        block_on(a.store().txn(TxnRequest {
            key: Bytes::from(format!("/registry/events.k8s.io/events/ns/{name}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from(raw_leg),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();

        let pri = CoreEvent {
            type_meta: TypeMeta::new("v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-pri-{name}"),
                ..ObjectMeta::default()
            },
            involved_object: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-del".to_owned(),
                namespace: "ns".to_owned(),
                ..ObjectReference::default()
            },
            reason: "PrimaryReason".to_owned(),
            message: "primary copy".to_owned(),
            type_: "Normal".to_owned(),
            ..CoreEvent::default()
        };
        let mut raw_pri = Vec::new();
        rk_wire::encode_protobuf(&pri, &mut raw_pri).unwrap();
        block_on(a.store().txn(TxnRequest {
            key: Bytes::from(format!("/registry/events/ns/{name}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from(raw_pri),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();
    };

    // Single DELETE must remove both primary and shadowed legacy atomically (no resurrection).
    seed_both("ev-shadow-1");
    let (c, del) = req(
        &a,
        Method::Delete,
        &format!("{v1_events}/ev-shadow-1"),
        Value::Null,
    );
    assert_eq!(c, 200, "{del}");
    let (c, g1) = req(
        &a,
        Method::Get,
        &format!("{v1_events}/ev-shadow-1"),
        Value::Null,
    );
    assert_eq!(
        c, 404,
        "shadowed legacy Event must not resurrect on core/v1 GET: {g1}"
    );
    let (c, g2) = req(
        &a,
        Method::Get,
        &format!("{ev1_events}/ev-shadow-1"),
        Value::Null,
    );
    assert_eq!(
        c, 404,
        "shadowed legacy Event must not resurrect on events.k8s.io/v1 GET: {g2}"
    );

    // deletecollection must also delete both primary and shadowed legacy without resurrection.
    seed_both("ev-shadow-2");
    seed_both("ev-shadow-3");
    let (c, dc) = req(&a, Method::Delete, v1_events, Value::Null);
    assert_eq!(c, 200, "{dc}");
    let (c, after_list) = req(&a, Method::Get, v1_events, Value::Null);
    assert_eq!(c, 200, "{after_list}");
    assert!(
        after_list["items"].as_array().unwrap().is_empty(),
        "deletecollection left resurrected Events: {after_list}"
    );
}

#[test]
fn events_get_snapshot_consistent_across_concurrent_migration() {
    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_dst::block_on;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{
        BatchOp, BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage,
        Revision, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MigrateOnPrimaryMissStore {
        inner: MvccCacher,
        primary_key: Bytes,
        legacy_key: Bytes,
        migrated_value: Bytes,
        armed: AtomicBool,
        fired: AtomicBool,
    }

    impl KvStore for MigrateOnPrimaryMissStore {
        type Watch = <MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            let res = self.inner.get(key, at).await?;
            if at.is_none()
                && key == self.primary_key.as_ref()
                && res.0.is_none()
                && self.armed.swap(false, Ordering::AcqRel)
            {
                // Deterministically interleave atomic migration (delete legacy + put primary)
                // between the primary-key miss at `res.1` and the subsequent legacy read.
                let batch = BatchTxnRequest::new(vec![
                    BatchOp {
                        key: self.primary_key.clone(),
                        op: WriteOp::Put {
                            value: self.migrated_value.clone(),
                            ttl_secs: Some(3600),
                            rv_offset: None,
                        },
                        expect: ExpectRev::Absent,
                    },
                    BatchOp {
                        key: self.legacy_key.clone(),
                        op: WriteOp::Delete,
                        expect: ExpectRev::Any,
                    },
                ]);
                self.inner.batch_txn(batch).await?;
                self.fired.store(true, Ordering::Release);
            }
            Ok(res)
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.inner.list_page(prefix, start_after, limit, at).await
        }

        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }

        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }

        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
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

    let inner = MvccCacher::new();
    let legacy_ev = EventV1 {
        type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
        metadata: ObjectMeta {
            name: "ev-race".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-ev-race".to_owned(),
            ..ObjectMeta::default()
        },
        event_time: MicroTime::from_unix(1_700_000_000, 0),
        reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
        reporting_instance: "inst-0".to_owned(),
        action: "Race".to_owned(),
        reason: "RaceReason".to_owned(),
        regarding: ObjectReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "cm-r".to_owned(),
            namespace: "ns".to_owned(),
            ..ObjectReference::default()
        },
        note: "before migration".to_owned(),
        type_: "Normal".to_owned(),
        ..EventV1::default()
    };
    let mut raw_leg = Vec::new();
    rk_wire::encode_protobuf(&legacy_ev, &mut raw_leg).unwrap();
    block_on(inner.txn(TxnRequest {
        key: Bytes::from_static(b"/registry/events.k8s.io/events/ns/ev-race"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(raw_leg),
            ttl_secs: Some(3600),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();

    let migrated_ev = CoreEvent {
        type_meta: TypeMeta::new("v1", "Event"),
        metadata: ObjectMeta {
            name: "ev-race".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-ev-race".to_owned(),
            ..ObjectMeta::default()
        },
        involved_object: legacy_ev.regarding.clone(),
        reason: "RaceReason".to_owned(),
        message: "after migration".to_owned(),
        type_: "Normal".to_owned(),
        ..CoreEvent::default()
    };
    let mut raw_mig = Vec::new();
    rk_wire::encode_protobuf(&migrated_ev, &mut raw_mig).unwrap();

    let store = MigrateOnPrimaryMissStore {
        inner,
        primary_key: Bytes::from_static(b"/registry/events/ns/ev-race"),
        legacy_key: Bytes::from_static(b"/registry/events.k8s.io/events/ns/ev-race"),
        migrated_value: Bytes::from(raw_mig),
        armed: AtomicBool::new(false),
        fired: AtomicBool::new(false),
    };
    let p = ApiPipeline::new(store);

    // 1. Before migration: GET returns 200 with pre-migration message.
    let before = block_on(p.get::<CoreEvent>("ns", "ev-race", "")).unwrap();
    assert_eq!(before.message, "before migration");

    // 2. During migration (interleaved right after primary miss): GET MUST still return 200!
    p.store().armed.store(true, Ordering::Release);
    let during = block_on(p.get::<CoreEvent>("ns", "ev-race", "")).unwrap();
    assert!(
        p.store().fired.load(Ordering::Acquire),
        "interleaved migration hook must have fired"
    );
    assert_eq!(during.message, "before migration");

    // 3. After migration: GET returns 200 with migrated primary message.
    let after = block_on(p.get::<CoreEvent>("ns", "ev-race", "")).unwrap();
    assert_eq!(after.message, "after migration");
}

#[test]
fn events_paginated_list_across_primary_and_legacy_is_linear() {
    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_apiserver::ListParams;
    use rk_dst::block_on;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision,
        StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: MvccCacher,
        list_calls: AtomicUsize,
        entries_scanned: AtomicUsize,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MvccCacher::new(),
                list_calls: AtomicUsize::new(0),
                entries_scanned: AtomicUsize::new(0),
            }
        }

        fn reset(&self) {
            self.list_calls.store(0, Ordering::SeqCst);
            self.entries_scanned.store(0, Ordering::SeqCst);
        }
    }

    impl KvStore for CountingStore {
        type Watch = <MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.inner.get(key, at).await
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            let page = self.inner.list_page(prefix, start_after, limit, at).await?;
            self.list_calls.fetch_add(1, Ordering::Relaxed);
            self.entries_scanned
                .fetch_add(page.entries.len(), Ordering::Relaxed);
            Ok(page)
        }

        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }

        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }

        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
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

    let p = ApiPipeline::new(CountingStore::new());
    let put_raw = |key: String, raw: Vec<u8>| {
        block_on(p.store().txn(TxnRequest {
            key: Bytes::from(key),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from(raw),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();
    };
    let make_primary = |name: &str, msg: &str| {
        let ev = CoreEvent {
            type_meta: TypeMeta::new("v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-p-{name}"),
                ..ObjectMeta::default()
            },
            involved_object: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-p".to_owned(),
                namespace: "ns".to_owned(),
                ..ObjectReference::default()
            },
            reason: "Primary".to_owned(),
            message: msg.to_owned(),
            type_: "Normal".to_owned(),
            ..CoreEvent::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
        raw
    };
    let make_legacy = |name: &str, note: &str| {
        let ev = EventV1 {
            type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-l-{name}"),
                ..ObjectMeta::default()
            },
            event_time: MicroTime::from_unix(1_700_000_000, 0),
            reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
            reporting_instance: "inst-0".to_owned(),
            action: "Page".to_owned(),
            reason: "Legacy".to_owned(),
            regarding: ObjectReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm-p".to_owned(),
                namespace: "ns".to_owned(),
                ..ObjectReference::default()
            },
            note: note.to_owned(),
            type_: "Normal".to_owned(),
            ..EventV1::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
        raw
    };

    // Seed 200 primary Events, 20 shadowed duplicates in legacy, and 5 legacy-only Events.
    let mut expected: Vec<(String, String)> = Vec::new();
    for i in 0..200 {
        let name = format!("ev-{i:03}");
        let msg = format!("primary-{i:03}");
        put_raw(
            format!("/registry/events/ns/{name}"),
            make_primary(&name, &msg),
        );
        expected.push((name.clone(), msg));
        if i < 20 {
            put_raw(
                format!("/registry/events.k8s.io/events/ns/{name}"),
                make_legacy(&name, "stale-shadowed-legacy"),
            );
        }
    }
    for name in [
        "ev-000-leg",
        "ev-050-leg",
        "ev-100-leg",
        "ev-150-leg",
        "ev-200-leg",
    ] {
        let note = format!("legacy-only-{name}");
        put_raw(
            format!("/registry/events.k8s.io/events/ns/{name}"),
            make_legacy(name, &note),
        );
        expected.push((name.to_owned(), note));
    }
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(expected.len(), 205);

    for page_limit in [1_i64, 7_i64] {
        p.store().reset();
        let mut got: Vec<(String, String)> = Vec::new();
        let mut token = String::new();
        let mut pages = 0usize;
        loop {
            let (meta, items) = block_on(p.list::<CoreEvent>(
                "ns",
                &ListParams {
                    limit: page_limit,
                    continue_token: token.clone(),
                    ..ListParams::default()
                },
            ))
            .unwrap();
            pages += 1;
            assert!(
                items.len() <= usize::try_from(page_limit).unwrap(),
                "page exceeded limit"
            );
            for ev in items {
                got.push((ev.metadata.name, ev.message));
            }
            if meta.continue_.is_empty() {
                break;
            }
            token = meta.continue_;
            assert!(pages <= 250, "pagination did not terminate");
        }
        assert_eq!(got, expected, "mismatch for limit={page_limit}");
        let scanned = p.store().entries_scanned.load(Ordering::SeqCst);
        // O(N^2) full rescan would scan > 40,000 entries at limit=1; bounded two-way merge
        // stays O(N) (< 1,200 entries even including shadowed duplicates).
        assert!(
            scanned < 1_200,
            "expected O(N) entries scanned for limit={page_limit}, got {scanned}"
        );
    }

    // Edge case: 1 primary Event + 1 legacy Event with limit=1 must pin the snapshot lease
    // on page 1 so page 2 succeeds instead of returning 410 Expired.
    let small = ApiPipeline::new(CountingStore::new());
    block_on(small.store().txn(TxnRequest {
        key: Bytes::from_static(b"/registry/events/ns/only-a"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(make_primary("only-a", "pri-a")),
            ttl_secs: Some(3600),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();
    block_on(small.store().txn(TxnRequest {
        key: Bytes::from_static(b"/registry/events.k8s.io/events/ns/only-b"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(make_legacy("only-b", "leg-b")),
            ttl_secs: Some(3600),
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();
    let (m1, i1) = block_on(small.list::<CoreEvent>(
        "ns",
        &ListParams {
            limit: 1,
            ..ListParams::default()
        },
    ))
    .unwrap();
    assert_eq!(i1.len(), 1);
    assert_eq!(i1[0].metadata.name, "only-a");
    assert!(!m1.continue_.is_empty());
    let (m2, i2) = block_on(small.list::<CoreEvent>(
        "ns",
        &ListParams {
            limit: 1,
            continue_token: m1.continue_,
            ..ListParams::default()
        },
    ))
    .unwrap();
    assert_eq!(i2.len(), 1);
    assert_eq!(i2[0].metadata.name, "only-b");
    assert!(m2.continue_.is_empty());
}

/// PA-4: stored `managedFields` of both `Event` groups are served verbatim
/// through either endpoint; same-group ownership still conflicts, while a
/// write drops the other group's entries.
#[test]
fn events_managed_fields_verbatim_and_same_group_conflicts() {
    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_meta::{FieldsV1, ManagedFieldsEntry, ObjectMeta, Time, TypeMeta};
    use rk_dst::block_on;
    use rk_store_api::{KvStore, TxnRequest};

    let a = api();
    let v1_item = "/api/v1/namespaces/ns/events/ev-labels";
    let ev1_item = "/apis/events.k8s.io/v1/namespaces/ns/events/ev-labels";
    let entry = |api_version: &str, secs: i64, fields: &str| ManagedFieldsEntry {
        manager: "orig-mgr".to_owned(),
        operation: "Update".to_owned(),
        api_version: api_version.to_owned(),
        time: Some(Time::from_unix_seconds(secs)),
        fields_type: "FieldsV1".to_owned(),
        fields_v1: Some(FieldsV1::new(fields.as_bytes().to_vec())),
        subresource: String::new(),
    };
    let seeded_entries = vec![
        entry(
            "events.k8s.io/v1",
            1_700_000_100,
            r#"{"f:metadata":{"f:labels":{}},"f:note":{}}"#,
        ),
        entry(
            "v1",
            1_700_000_200,
            r#"{"f:metadata":{"f:labels":{"f:a":{}}},"f:reason":{}}"#,
        ),
    ];
    let seeded = CoreEvent {
        type_meta: TypeMeta::new("v1", "Event"),
        metadata: ObjectMeta {
            name: "ev-labels".to_owned(),
            namespace: "ns".to_owned(),
            uid: "uid-ev-labels".to_owned(),
            labels: Some([("a".to_owned(), "1".to_owned())].into_iter().collect()),
            managed_fields: seeded_entries,
            ..ObjectMeta::default()
        },
        involved_object: ObjectReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "cm-l".to_owned(),
            namespace: "ns".to_owned(),
            ..ObjectReference::default()
        },
        reason: "Seeded".to_owned(),
        message: "seeded note".to_owned(),
        type_: "Normal".to_owned(),
        ..CoreEvent::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&seeded, &mut raw).unwrap();
    block_on(a.store().txn(TxnRequest::create(
        Bytes::from_static(b"/registry/events/ns/ev-labels"),
        Bytes::from(raw),
    )))
    .unwrap();

    let versions = |obj: &Value| -> Vec<String> {
        obj["metadata"]["managedFields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                format!(
                    "{}@{}",
                    e["manager"].as_str().unwrap(),
                    e["apiVersion"].as_str().unwrap()
                )
            })
            .collect()
    };
    for item in [v1_item, ev1_item] {
        let (c, got) = req(&a, Method::Get, item, Value::Null);
        assert_eq!(c, 200, "{got}");
        assert_eq!(
            versions(&got),
            ["orig-mgr@events.k8s.io/v1", "orig-mgr@v1"],
            "{item}: {got}"
        );
        let mf = &got["metadata"]["managedFields"];
        assert_eq!(
            mf[0]["fieldsV1"],
            json!({"f:metadata": {"f:labels": {}}, "f:note": {}})
        );
        assert_eq!(
            mf[1]["fieldsV1"],
            json!({"f:metadata": {"f:labels": {"f:a": {}}}, "f:reason": {}})
        );
    }

    let ssa = |url: &str, body: Value| -> (u16, Value) {
        let bytes = serde_json::to_vec(&body).unwrap();
        json_of(call_raw(
            &a,
            Method::Patch,
            url,
            &bytes,
            "application/apply-patch+yaml",
            "application/json",
        ))
    };
    // orig-mgr's core/v1 entry owns `labels.a`: a non-force core/v1 SSA
    // changing it conflicts, naming the same-group manager.
    let (c, conflict) = ssa(
        &format!("{v1_item}?fieldManager=other-mgr"),
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "ev-labels", "namespace": "ns", "labels": {"a": "2"}},
        }),
    );
    assert_eq!(c, 409, "{conflict}");
    assert_eq!(
        conflict["message"],
        "Apply failed with 1 conflict: conflict with \"orig-mgr\" using v1: .metadata.labels.a",
        "{conflict}"
    );

    // A non-force core/v1 SSA of an unrelated field succeeds and drops only
    // the events.k8s.io/v1 entry.
    let (c, applied) = ssa(
        &format!("{v1_item}?fieldManager=other-mgr"),
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": "ev-labels", "namespace": "ns"},
            "action": "Other"
        }),
    );
    assert_eq!(c, 200, "{applied}");
    assert_eq!(
        versions(&applied),
        ["other-mgr@v1", "orig-mgr@v1"],
        "{applied}"
    );
}

/// R3 P1-2..P1-5: dual-prefix Event WATCH atomicity, error propagation and
/// `O(1)` subscribe, plus the P1-4 fresh-LIST snapshot pin.
mod events_dual_prefix {
    use core::task::{Context, Poll};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use rk_api_core::{Event as CoreEvent, ObjectReference};
    use rk_api_events::Event as EventV1;
    use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
    use rk_apiserver::{ApiPipeline, ListParams, WatchItem, WatchParams};
    use rk_dst::block_on;
    use rk_mvcc_cacher::{MvccCacher, MvccConfig};
    use rk_store_api::{
        BatchOp, BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision,
        StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
    };

    const PRIMARY: &str = "/registry/events/ns/";
    const LEGACY: &str = "/registry/events.k8s.io/events/ns/";

    fn regarding() -> ObjectReference {
        ObjectReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "cm".to_owned(),
            namespace: "ns".to_owned(),
            ..ObjectReference::default()
        }
    }

    fn primary_raw(name: &str, msg: &str) -> Bytes {
        let ev = CoreEvent {
            type_meta: TypeMeta::new("v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-pri-{name}"),
                ..ObjectMeta::default()
            },
            involved_object: regarding(),
            reason: "PrimaryReason".to_owned(),
            message: msg.to_owned(),
            type_: "Normal".to_owned(),
            ..CoreEvent::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
        Bytes::from(raw)
    }

    fn legacy_raw(name: &str, note: &str) -> Bytes {
        let ev = EventV1 {
            type_meta: TypeMeta::new("events.k8s.io/v1", "Event"),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "ns".to_owned(),
                uid: format!("uid-leg-{name}"),
                ..ObjectMeta::default()
            },
            event_time: MicroTime::from_unix(1_700_000_000, 0),
            reporting_controller: "legacy.rustkube.dev/ctrl".to_owned(),
            reporting_instance: "inst-0".to_owned(),
            action: "Legacy".to_owned(),
            reason: "LegacyReason".to_owned(),
            regarding: regarding(),
            note: note.to_owned(),
            type_: "Normal".to_owned(),
            ..EventV1::default()
        };
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&ev, &mut raw).unwrap();
        Bytes::from(raw)
    }

    fn pkey(name: &str) -> String {
        format!("{PRIMARY}{name}")
    }

    fn lkey(name: &str) -> String {
        format!("{LEGACY}{name}")
    }

    fn put<S: KvStore>(s: &S, key: String, value: Bytes) -> Revision {
        block_on(s.txn(TxnRequest::put(key, value)))
            .unwrap()
            .committed_rev()
            .unwrap()
    }

    fn batch<S: KvStore>(s: &S, ops: Vec<BatchOp>) {
        block_on(s.batch_txn(BatchTxnRequest::new(ops))).unwrap();
    }

    fn watch_at<S: KvStore>(
        p: &ApiPipeline<S>,
        rev: Revision,
    ) -> rk_apiserver::KindWatch<CoreEvent, S::Watch> {
        block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                resource_version: rev.get().to_string(),
                ..WatchParams::default()
            },
        ))
        .unwrap()
    }

    /// Drives `w` through `polls` non-blocking polls (each `None` is one
    /// `Pending`), returning every delivered item.
    fn poll_items<W: WatchCursor>(
        w: &mut rk_apiserver::KindWatch<CoreEvent, W>,
        polls: usize,
    ) -> Vec<WatchItem<CoreEvent>> {
        (0..polls).filter_map(|_| w.try_next()).collect()
    }

    /// `(event type, name, message)` of one delivered watch item.
    type Seen = (&'static str, String, String);

    fn kind_name_msg(items: &[WatchItem<CoreEvent>]) -> Vec<Seen> {
        items
            .iter()
            .map(|i| match i {
                WatchItem::Added(e) => ("ADDED", e.metadata.name.clone(), e.message.clone()),
                WatchItem::Modified(e) => ("MODIFIED", e.metadata.name.clone(), e.message.clone()),
                WatchItem::Deleted(e) => ("DELETED", e.metadata.name.clone(), e.message.clone()),
                other => panic!("unexpected watch item: {other:?}"),
            })
            .collect()
    }

    fn ev(kind: &'static str, name: &str, msg: &str) -> Seen {
        (kind, name.to_owned(), msg.to_owned())
    }

    type ProbeHook = Box<dyn FnOnce(&MvccCacher) + Send>;

    /// [`MvccCacher`] wrapper counting reads, optionally running a hook right
    /// after the legacy-prefix probe of a LIST, and optionally holding back
    /// one prefix's watch events (`Pending`) until `release` is set.
    struct HookStore {
        inner: MvccCacher,
        lists: AtomicUsize,
        watch_lists: AtomicUsize,
        gets: AtomicUsize,
        after_legacy_probe: Mutex<Option<ProbeHook>>,
        defer_prefix: Mutex<Option<Vec<u8>>>,
        release: Arc<AtomicBool>,
    }

    impl HookStore {
        fn new(inner: MvccCacher) -> Self {
            Self {
                inner,
                lists: AtomicUsize::new(0),
                watch_lists: AtomicUsize::new(0),
                gets: AtomicUsize::new(0),
                after_legacy_probe: Mutex::new(None),
                defer_prefix: Mutex::new(None),
                release: Arc::new(AtomicBool::new(false)),
            }
        }

        /// `(list_page, watch_list, get)` call counts.
        fn counts(&self) -> (usize, usize, usize) {
            (
                self.lists.load(Ordering::SeqCst),
                self.watch_lists.load(Ordering::SeqCst),
                self.gets.load(Ordering::SeqCst),
            )
        }

        fn reset(&self) {
            self.lists.store(0, Ordering::SeqCst);
            self.watch_lists.store(0, Ordering::SeqCst);
            self.gets.store(0, Ordering::SeqCst);
        }

        /// Wraps a cursor; only live `subscribe` cursors defer (`live`).
        fn wrap(&self, inner: <MvccCacher as KvStore>::Watch, live: bool) -> ReorderWatch {
            ReorderWatch {
                inner,
                defer: live
                    .then(|| self.defer_prefix.lock().unwrap().clone())
                    .flatten(),
                deferred: VecDeque::new(),
                release: Arc::clone(&self.release),
                last_rev: None,
                last_from_inner: false,
            }
        }
    }

    /// Delivers events whose key starts with `defer` only after every other
    /// ready event, and only once `release` is set: until then the companion
    /// event of an atomic batch stays "in flight" (`Pending`).
    struct ReorderWatch {
        inner: <MvccCacher as KvStore>::Watch,
        defer: Option<Vec<u8>>,
        deferred: VecDeque<WatchEvent>,
        release: Arc<AtomicBool>,
        /// Revision of the last delivered event.
        last_rev: Option<Revision>,
        /// The last delivered event came straight from `inner`.
        last_from_inner: bool,
    }

    impl WatchCursor for ReorderWatch {
        fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
            loop {
                match self.inner.poll_event(cx) {
                    Poll::Ready(Ok(ev)) => {
                        let hold = self
                            .defer
                            .as_deref()
                            .is_some_and(|d| ev.key().is_some_and(|k| k.starts_with(d)));
                        if hold {
                            self.deferred.push_back(ev);
                            continue;
                        }
                        self.last_rev = Some(ev.rev());
                        self.last_from_inner = true;
                        return Poll::Ready(Ok(ev));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => break,
                }
            }
            if !self.release.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            match self.deferred.pop_front() {
                Some(ev) => {
                    self.last_rev = Some(ev.rev());
                    self.last_from_inner = false;
                    Poll::Ready(Ok(ev))
                }
                None => Poll::Pending,
            }
        }

        /// Honest end-of-revision signal: a held-back event of the same
        /// revision means the revision is not complete yet.
        fn rev_has_more(&self) -> bool {
            (self.last_from_inner && self.inner.rev_has_more())
                || self
                    .deferred
                    .iter()
                    .any(|ev| Some(ev.rev()) == self.last_rev)
        }
    }

    impl KvStore for HookStore {
        type Watch = ReorderWatch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(key, at).await
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.lists.fetch_add(1, Ordering::SeqCst);
            let page = self.inner.list_page(prefix, start_after, limit, at).await?;
            if prefix.starts_with(b"/registry/events.k8s.io/") {
                let hook = self.after_legacy_probe.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook(&self.inner);
                }
            }
            Ok(page)
        }

        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }

        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }

        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe(prefix, from_rev)
                .map(|w| self.wrap(w, true))
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.watch_lists.fetch_add(1, Ordering::SeqCst);
            self.inner.watch_list(prefix).map(|w| self.wrap(w, false))
        }

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
                .map(|w| self.wrap(w, true))
        }
    }

    /// Polls `w` while the deferred half is held back, then again after
    /// releasing it: `(before_release, after_release)`.
    fn held_then_released(
        s: &HookStore,
        w: &mut rk_apiserver::KindWatch<CoreEvent, ReorderWatch>,
    ) -> (Vec<Seen>, Vec<Seen>) {
        s.release.store(false, Ordering::SeqCst);
        let before = kind_name_msg(&poll_items(w, 6));
        s.release.store(true, Ordering::SeqCst);
        let after = kind_name_msg(&poll_items(w, 6));
        s.release.store(false, Ordering::SeqCst);
        (before, after)
    }

    /// An atomic dual delete of a shadowed Event emits exactly one `DELETED`
    /// whichever half arrives first, and only once the revision is complete
    /// (never while the other half is still `Pending`); likewise one
    /// `MODIFIED` for an atomic migration, and a primary-only delete falls
    /// back to the live legacy copy.
    #[test]
    fn events_watch_atomic_dual_ops_are_order_independent_across_pending() {
        let none = Vec::<Seen>::new;
        for defer in [LEGACY, PRIMARY] {
            let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
            *p.store().defer_prefix.lock().unwrap() = Some(defer.as_bytes().to_vec());
            let s = p.store();
            put(
                s,
                lkey("ev-sh"),
                legacy_raw("ev-sh", "shadowed legacy copy"),
            );
            put(s, pkey("ev-sh"), primary_raw("ev-sh", "primary copy"));
            put(s, lkey("ev-keep"), legacy_raw("ev-keep", "legacy keep"));
            put(s, pkey("ev-keep"), primary_raw("ev-keep", "primary keep"));
            put(s, lkey("ev-mig"), legacy_raw("ev-mig", "legacy mig"));
            let mut w = watch_at(&p, s.current_revision());

            // Atomic dual delete of the shadowed Event.
            batch(
                s,
                vec![
                    BatchOp::delete(pkey("ev-sh")),
                    BatchOp::delete(lkey("ev-sh")),
                ],
            );
            // Nothing while either half is held back; one DELETED of the
            // visible (primary) copy once the revision completes.
            let deleted = vec![ev("DELETED", "ev-sh", "primary copy")];
            assert_eq!(
                held_then_released(s, &mut w),
                (none(), deleted),
                "defer={defer}"
            );

            // Primary-only delete while the legacy copy lives on: MODIFIED
            // back to it, then its own delete is a plain DELETED.
            put_delete(s, &pkey("ev-keep"));
            let (b, a) = held_then_released(s, &mut w);
            assert_eq!(
                [b, a].concat(),
                vec![ev("MODIFIED", "ev-keep", "legacy keep")],
                "defer={defer}"
            );
            put_delete(s, &lkey("ev-keep"));
            let (b, a) = held_then_released(s, &mut w);
            assert_eq!(
                [b, a].concat(),
                vec![ev("DELETED", "ev-keep", "legacy keep")],
                "defer={defer}"
            );

            // Atomic migration (legacy delete + primary create): one MODIFIED.
            batch(
                s,
                vec![
                    BatchOp::delete(lkey("ev-mig")),
                    BatchOp::put(pkey("ev-mig"), primary_raw("ev-mig", "migrated")),
                ],
            );
            let modified = vec![ev("MODIFIED", "ev-mig", "migrated")];
            assert_eq!(
                held_then_released(s, &mut w),
                (none(), modified),
                "defer={defer}"
            );
        }
    }

    /// R4 P1-1: atomically deleting both copies at `R` with the legacy delete
    /// delivered first and the primary delete held `Pending` must not advance
    /// progress to `R` (a periodic bookmark there would make a reconnecting
    /// client miss `DELETED` forever); releasing the primary delete emits the
    /// one `DELETED` and only then reaches `R`.
    #[test]
    fn events_watch_progress_never_passes_a_pending_half_of_a_revision() {
        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let s = p.store();
        put(s, lkey("ev-sh"), legacy_raw("ev-sh", "shadowed legacy"));
        put(s, pkey("ev-sh"), primary_raw("ev-sh", "primary copy"));
        let start = s.current_revision();
        *s.defer_prefix.lock().unwrap() = Some(PRIMARY.as_bytes().to_vec());
        let mut w = watch_at(&p, start);
        *s.defer_prefix.lock().unwrap() = None;

        batch(
            s,
            vec![
                BatchOp::delete(pkey("ev-sh")),
                BatchOp::delete(lkey("ev-sh")),
            ],
        );
        let r = s.current_revision();
        s.release.store(false, Ordering::SeqCst);
        assert_eq!(poll_items(&mut w, 6), Vec::new());
        assert!(
            w.last_revision() < r,
            "progress {} must stay below the incomplete revision {r}",
            w.last_revision()
        );

        // A client reconnecting from the bookmarkable progress still sees
        // the DELETED.
        let mut resumed = watch_at(&p, w.last_revision());
        assert_eq!(
            kind_name_msg(&poll_items(&mut resumed, 4)),
            vec![ev("DELETED", "ev-sh", "primary copy")]
        );

        s.release.store(true, Ordering::SeqCst);
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 6)),
            vec![ev("DELETED", "ev-sh", "primary copy")]
        );
        assert_eq!(w.last_revision(), r);
    }

    /// R4 P1-2: one atomic batch on a legacy-only Event that puts, then
    /// deletes, the primary copy and deletes the legacy copy commits a single
    /// transition: `DELETED(legacy)`, with no intermediate state. Repeated
    /// writes of one key in a batch likewise collapse to their final state.
    #[test]
    fn events_watch_coalesces_repeated_writes_within_one_revision() {
        let p = ApiPipeline::new(MvccCacher::new());
        let s = p.store();
        put(s, lkey("ev-x"), legacy_raw("ev-x", "legacy only"));
        let mut w = block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                resource_version: s.current_revision().get().to_string(),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
        ))
        .unwrap();
        batch(
            s,
            vec![
                BatchOp::put(pkey("ev-x"), primary_raw("ev-x", "temporary")),
                BatchOp::delete(pkey("ev-x")),
                BatchOp::delete(lkey("ev-x")),
            ],
        );
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 6)),
            vec![ev("DELETED", "ev-x", "legacy only")]
        );
        assert_eq!(w.last_revision(), s.current_revision());

        batch(
            s,
            vec![
                BatchOp::put(pkey("ev-y"), primary_raw("ev-y", "first")),
                BatchOp::put(pkey("ev-y"), primary_raw("ev-y", "final")),
                BatchOp::put(lkey("ev-z"), legacy_raw("ev-z", "legacy z")),
                BatchOp::put(pkey("ev-z"), primary_raw("ev-z", "primary z")),
            ],
        );
        // Mid-revision (one of its two transitions delivered) no progress
        // bookmark may be offered: it would trail the delivered event.
        let first = poll_items(&mut w, 1);
        assert!(!w.bookmarks_allowed());
        assert!(w.last_revision() < s.current_revision());
        let rest = poll_items(&mut w, 6);
        assert_eq!(
            kind_name_msg(&[first, rest].concat()),
            vec![
                ev("ADDED", "ev-y", "final"),
                ev("ADDED", "ev-z", "primary z")
            ]
        );
        assert!(w.bookmarks_allowed());
        assert_eq!(w.last_revision(), s.current_revision());
    }

    /// R4 P1-3: a namespaced Event watch registers both exact prefixes with
    /// the store, so Events of other namespaces never charge (or overflow)
    /// its bounded queue.
    #[test]
    fn events_namespaced_watch_is_never_overflowed_by_other_namespaces() {
        let p = ApiPipeline::new(MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 1,
            ..MvccConfig::default()
        }));
        let s = p.store();
        let mut w = watch_at(&p, s.current_revision());
        batch(
            s,
            vec![
                BatchOp::put(
                    "/registry/events/other/ev-1".to_owned(),
                    primary_raw("ev-1", "elsewhere"),
                ),
                BatchOp::put(
                    "/registry/events/other/ev-2".to_owned(),
                    primary_raw("ev-2", "elsewhere"),
                ),
                BatchOp::put(
                    "/registry/events.k8s.io/events/other/ev-3".to_owned(),
                    legacy_raw("ev-3", "elsewhere"),
                ),
            ],
        );
        put(s, pkey("ev-mine"), primary_raw("ev-mine", "mine"));
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 4)),
            vec![ev("ADDED", "ev-mine", "mine")]
        );
        assert_eq!(s.stats().watch_overflows, 0);
    }

    /// R4 P1-4: a fresh LIST whose (non-empty) legacy probe revision is
    /// compacted before the merged primary read re-probes (bounded) instead
    /// of failing with `410 Expired`.
    #[test]
    fn events_fresh_merged_list_reprobes_when_probe_revision_is_compacted() {
        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let s = p.store();
        put(s, lkey("ev-a"), legacy_raw("ev-a", "a"));
        let r = s.current_revision();
        *s.after_legacy_probe.lock().unwrap() = Some(Box::new(|inner: &MvccCacher| {
            let next = inner
                .txn_sync(TxnRequest::put(pkey("ev-b"), primary_raw("ev-b", "b")))
                .unwrap()
                .committed_rev()
                .unwrap();
            inner.compact_sync(next);
        }));

        let (meta, items) = block_on(p.list::<CoreEvent>("ns", &ListParams::default()))
            .expect("fresh LIST must re-probe, not 410");
        assert!(s.after_legacy_probe.lock().unwrap().is_none());
        assert_eq!(s.compacted_revision().get(), r.get() + 1);
        let names: Vec<&str> = items.iter().map(|e| e.metadata.name.as_str()).collect();
        assert_eq!(names, vec!["ev-a", "ev-b"]);
        assert_eq!(meta.resource_version.parse::<u64>().unwrap(), r.get() + 1);
    }

    /// R4 P1-5: resuming an Event watch from before 1,024 primary creates
    /// (no legacy keys) resolves every absent legacy companion with a
    /// key-indexed `O(1)` historical read: zero history deltas examined.
    #[test]
    fn events_watch_resume_before_many_creates_never_scans_history() {
        const N: usize = 1024;
        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let s = p.store();
        let from = s.current_revision();
        for i in 0..N {
            let name = format!("ev-{i:04}");
            put(s, pkey(&name), primary_raw(&name, "seed"));
        }
        s.reset();
        let examined = s.inner.stats().history_deltas_examined;
        let mut w = watch_at(&p, from);
        let items = poll_items(&mut w, N + 4);
        assert_eq!(items.len(), N);
        assert!(items.iter().all(|i| matches!(i, WatchItem::Added(_))));
        assert_eq!(w.last_revision(), s.current_revision());
        assert_eq!(s.counts(), (0, 0, N), "one companion read per create");
        assert_eq!(
            s.inner.stats().history_deltas_examined - examined,
            0,
            "absent companions must not scan retained history"
        );
    }

    fn put_delete<S: KvStore>(s: &S, key: &str) {
        block_on(s.txn(TxnRequest::delete(Bytes::from(key.to_owned()), None))).unwrap();
    }

    /// P1-3: exhausted WatchList snapshot slots fail `sendInitialEvents`
    /// (and the RV-unset initial listing) cleanly, while a plain subscribe
    /// needs no slot and still honours primary precedence.
    #[test]
    fn events_watch_propagates_watchlist_slot_exhaustion_and_subscribe_needs_none() {
        let p = ApiPipeline::new(MvccCacher::with_config(MvccConfig {
            max_watchlist_snapshots: 1,
            ..MvccConfig::default()
        }));
        let s = p.store();
        put(s, lkey("ev-sh"), legacy_raw("ev-sh", "stale legacy"));
        put(s, pkey("ev-sh"), primary_raw("ev-sh", "primary wins"));

        let hog = s.watch_list(b"/registry/configmaps/").unwrap();
        // Move the head off the hog's pinned revision (cursors there would
        // share its snapshot), so every WatchList below needs a new one.
        put(
            s,
            "/unrelated/advance-head".to_owned(),
            Bytes::from_static(b"x"),
        );
        for params in [
            WatchParams {
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
            WatchParams::default(),
        ] {
            let err = block_on(p.watch::<CoreEvent>("ns", &params))
                .expect_err("WatchList must not fall back without a snapshot slot");
            assert_eq!(err.code(), 503, "{err:?}");
        }

        let mut live = block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                send_initial_events: Some(false),
                ..WatchParams::default()
            },
        ))
        .unwrap();
        put(s, lkey("ev-sh"), legacy_raw("ev-sh", "stale legacy v2"));
        assert_eq!(
            live.try_next(),
            None,
            "shadowed legacy update must be suppressed"
        );
        put(s, pkey("ev-sh"), primary_raw("ev-sh", "primary v2"));
        put(s, lkey("ev-only"), legacy_raw("ev-only", "legacy only"));
        assert_eq!(
            kind_name_msg(&poll_items(&mut live, 4)),
            vec![
                ev("MODIFIED", "ev-sh", "primary v2"),
                ev("ADDED", "ev-only", "legacy only"),
            ]
        );

        // Once the slot frees up, WatchList merges both prefixes in key
        // order with primary precedence.
        drop(hog);
        let mut wl = block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
        ))
        .unwrap();
        let mut initial = Vec::new();
        loop {
            match wl.try_next() {
                Some(WatchItem::Bookmark {
                    initial_events_end: true,
                    ..
                }) => break,
                Some(item) => initial.push(item),
                None => panic!("initial-events-end bookmark missing: {initial:?}"),
            }
        }
        assert_eq!(
            kind_name_msg(&initial),
            vec![
                ev("ADDED", "ev-only", "legacy only"),
                ev("ADDED", "ev-sh", "primary v2"),
            ]
        );
    }

    /// P1-5: subscribing never lists, never takes a WatchList snapshot and
    /// reads nothing; live events cost at most one companion point read.
    #[test]
    fn events_subscribe_is_constant_memory_and_never_scans() {
        const N: usize = 500;
        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let s = p.store();
        for i in 0..N {
            let name = format!("ev-{i:04}");
            put(s, pkey(&name), primary_raw(&name, "seed"));
        }
        s.reset();

        let mut w = watch_at(&p, s.current_revision());
        assert_eq!(s.counts(), (0, 0, 0), "subscribe must not scan or read");
        assert_eq!(w.try_next(), None);

        put(s, pkey("ev-new"), primary_raw("ev-new", "fresh"));
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 3)),
            vec![ev("ADDED", "ev-new", "fresh")]
        );
        assert_eq!(s.counts(), (0, 0, 1), "one legacy point read per create");

        put(s, pkey("ev-0001"), primary_raw("ev-0001", "updated"));
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 3)),
            vec![ev("MODIFIED", "ev-0001", "updated")]
        );
        assert_eq!(s.counts(), (0, 0, 1), "updates need no companion read");

        // Another namespace shares the common watch prefix: filtered by key,
        // no read, no item.
        put(
            s,
            "/registry/events/other/ev-x".to_owned(),
            primary_raw("ev-x", "elsewhere"),
        );
        assert_eq!(poll_items(&mut w, 3), Vec::new());
        assert_eq!(s.counts(), (0, 0, 1));

        // WatchList takes exactly ONE snapshot slot and lists nothing.
        s.reset();
        let mut wl = block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
        ))
        .unwrap();
        let mut added = 0;
        loop {
            match wl.try_next() {
                Some(WatchItem::Added(_)) => added += 1,
                Some(WatchItem::Bookmark {
                    initial_events_end: true,
                    ..
                }) => break,
                other => panic!("unexpected initial item: {other:?}"),
            }
        }
        assert_eq!(added, N + 1);
        assert_eq!(s.counts(), (0, 1, 0));
    }

    /// P1-4: a legacy-only Event committed between an EMPTY legacy probe at
    /// `R` and the primary read is never hidden behind a later list RV: the
    /// LIST is served at `R`, and a watch resumed from it sees the Event.
    #[test]
    fn events_list_pins_primary_read_at_empty_legacy_probe_revision() {
        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let s = p.store();
        let r = put(s, pkey("ev-a"), primary_raw("ev-a", "a"));
        *s.after_legacy_probe.lock().unwrap() = Some(Box::new(|inner: &MvccCacher| {
            inner
                .txn_sync(TxnRequest::put(
                    lkey("ev-late"),
                    legacy_raw("ev-late", "late"),
                ))
                .unwrap();
        }));

        let (meta, items) = block_on(p.list::<CoreEvent>("ns", &ListParams::default())).unwrap();
        assert!(
            s.after_legacy_probe.lock().unwrap().is_none(),
            "the probe hook must have fired"
        );
        assert_eq!(s.current_revision().get(), r.get() + 1);
        let names: Vec<&str> = items.iter().map(|e| e.metadata.name.as_str()).collect();
        assert_eq!(names, vec!["ev-a"]);
        assert_eq!(
            meta.resource_version.parse::<u64>().unwrap(),
            r.get(),
            "LIST must be served at the legacy probe snapshot revision"
        );

        let mut w = block_on(p.watch::<CoreEvent>(
            "ns",
            &WatchParams {
                resource_version: meta.resource_version.clone(),
                ..WatchParams::default()
            },
        ))
        .unwrap();
        assert_eq!(
            kind_name_msg(&poll_items(&mut w, 3)),
            vec![ev("ADDED", "ev-late", "late")]
        );

        // The next fresh LIST includes it (merged path).
        let (_, items) = block_on(p.list::<CoreEvent>("ns", &ListParams::default())).unwrap();
        let names: Vec<&str> = items.iter().map(|e| e.metadata.name.as_str()).collect();
        assert_eq!(names, vec!["ev-a", "ev-late"]);
    }

    /// Astra R1 P1: a buffered/reordering cursor (`ReorderWatch`) holding the
    /// first event of a new revision `R` returns `Poll::Pending` with
    /// `rev_has_more() == false`. Neither `KindWatch` nor `CrWatch` may emit
    /// `BOOKMARK R` on an idle tick until the held event has been delivered.
    #[test]
    fn buffered_cursor_kind_watch_never_bookmarks_past_held_event() {
        use rk_apiserver::pipeline::rv_string;
        use rk_apiserver::rest::RestReply;
        use rk_wire::{EventType, Method};
        use serde_json::{Value, json};

        let p = ApiPipeline::new(HookStore::new(MvccCacher::new()));
        let cms = "/api/v1/namespaces/default/configmaps";
        let (c, _) = crate::common::json_of(crate::common::call(
            &p,
            Method::Post,
            cms,
            &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "seed"}}),
        ));
        assert_eq!(c, 201);
        let r0 = p.store().current_revision();
        let r0_str = rv_string(r0);

        // Hold back all live events on default ConfigMaps across bookmark ticks.
        *p.store().defer_prefix.lock().unwrap() = Some(b"/registry/configmaps/default/".to_vec());
        p.store().release.store(false, Ordering::SeqCst);

        let RestReply::Watch(mut w) = crate::common::call(
            &p,
            Method::Get,
            &format!("{cms}?watch=true&resourceVersion={r0_str}&allowWatchBookmarks=true"),
            &Value::Null,
        ) else {
            panic!("expected ConfigMap watch");
        };

        let (c, _) = crate::common::json_of(crate::common::call(
            &p,
            Method::Post,
            cms,
            &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "held"}}),
        ));
        assert_eq!(c, 201);
        let r1 = p.store().watch_progress_revision();
        assert!(r1 > r0);

        // First and second bookmark ticks see `Poll::Pending` + `rev_has_more() == false`
        // while `ReorderWatch` buffers the event at `r1`: must NOT advance to `r1`.
        for _ in 0..2 {
            let b = w
                .stream
                .progress_bookmark_at(r1)
                .expect("event-only bookmark");
            assert_eq!(b.event, EventType::Bookmark);
            assert_eq!(
                b.resource_version, r0_str,
                "buffered cursor must never emit BOOKMARK {r1:?} before delivering held event"
            );
        }

        // Release the held event: next tick delivers it, then bookmarks reach `r1`.
        p.store().release.store(true, Ordering::SeqCst);
        let ev = w
            .stream
            .progress_bookmark_at(r1)
            .expect("held event delivered");
        assert_eq!(ev.event, EventType::Added);
        assert_eq!(ev.resource_version, rv_string(r1));
        let body: Value = serde_json::from_slice(&ev.body).unwrap();
        assert_eq!(body["metadata"]["name"], "held");

        let b_after = w
            .stream
            .progress_bookmark_at(r1)
            .expect("bookmark after delivery");
        assert_eq!(b_after.event, EventType::Bookmark);
        assert_eq!(b_after.resource_version, rv_string(r1));
    }

    /// Astra R1 P1 (CRD watch): `CrWatch` with a buffered cursor (`ReorderWatch`)
    /// holding the first event of revision `R` must not emit `BOOKMARK R` across
    /// ticks until the held CR event is delivered.
    #[test]
    fn buffered_cursor_cr_watch_never_bookmarks_past_held_event() {
        use rk_apiserver::pipeline::rv_string;
        use rk_apiserver::rest::RestReply;
        use rk_wire::{EventType, Method};
        use serde_json::{Value, json};

        let p = ApiPipeline::new(HookStore::new(MvccCacher::new())).with_crds();
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com",
                "scope": "Namespaced",
                "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                        "spec": {"type": "object", "properties": {"size": {"type": "integer"}}}
                    }}}
                }]
            }
        });
        let (c, b) = crate::common::json_of(crate::common::call(
            &p,
            Method::Post,
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &crd,
        ));
        assert_eq!(c, 201, "{b}");

        let items = "/apis/example.com/v1/namespaces/default/widgets";
        let widget = |name: &str| {
            json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": name, "namespace": "default"},
                "spec": {"size": 1}
            })
        };
        let (c, _) = crate::common::json_of(crate::common::call(
            &p,
            Method::Post,
            items,
            &widget("seed"),
        ));
        assert_eq!(c, 201);
        let r0 = p.store().current_revision();
        let r0_str = rv_string(r0);

        *p.store().defer_prefix.lock().unwrap() =
            Some(b"/registry/crds/example.com/widgets/default/".to_vec());
        p.store().release.store(false, Ordering::SeqCst);

        let RestReply::Watch(mut w) = crate::common::call(
            &p,
            Method::Get,
            &format!("{items}?watch=true&resourceVersion={r0_str}&allowWatchBookmarks=true"),
            &Value::Null,
        ) else {
            panic!("expected CR watch");
        };

        let (c, _) = crate::common::json_of(crate::common::call(
            &p,
            Method::Post,
            items,
            &widget("held"),
        ));
        assert_eq!(c, 201);
        let r1 = p.store().watch_progress_revision();
        assert!(r1 > r0);

        for _ in 0..2 {
            let b = w
                .stream
                .progress_bookmark_at(r1)
                .expect("event-only bookmark");
            assert_eq!(b.event, EventType::Bookmark);
            assert_eq!(
                b.resource_version, r0_str,
                "CrWatch with buffered cursor must never emit BOOKMARK {r1:?} before delivery"
            );
        }

        p.store().release.store(true, Ordering::SeqCst);
        let ev = w
            .stream
            .progress_bookmark_at(r1)
            .expect("held CR delivered");
        assert_eq!(ev.event, EventType::Added);
        assert_eq!(ev.resource_version, rv_string(r1));
        let body: Value = serde_json::from_slice(&ev.body).unwrap();
        assert_eq!(body["metadata"]["name"], "held");

        let b_after = w
            .stream
            .progress_bookmark_at(r1)
            .expect("bookmark after CR delivery");
        assert_eq!(b_after.event, EventType::Bookmark);
        assert_eq!(b_after.resource_version, rv_string(r1));
    }
}

mod r2_audit_batch4 {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use std::sync::{Arc, Condvar, Mutex};
    use std::task::Wake;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use rk_apiserver::ApiPipeline;
    use rk_apiserver::rest::RestReply;
    use rk_dst::block_on;
    use rk_mvcc_cacher::{MvccCacher, MvccConfig, MvccWatch};
    use rk_store_api::{
        BatchOp, BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision,
        StoreError, TxnOutcome, TxnRequest,
    };
    use rk_wire::{EventType, Method};
    use serde_json::{Value, json};

    use crate::common::{call, call_raw, json_of};

    const DEPLOYS: &str = "/apis/apps/v1/namespaces/ns/deployments";
    const CMS: &str = "/api/v1/namespaces/ns/configmaps";
    const SECRETS: &str = "/api/v1/namespaces/ns/secrets";
    const EVENTS: &str = "/api/v1/namespaces/ns/events";
    const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    const WIDGETS: &str = "/apis/example.com/v1/namespaces/ns/widgets";

    fn widget_crd() -> Value {
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com",
                "names": {
                    "plural": "widgets",
                    "singular": "widget",
                    "kind": "Widget",
                    "listKind": "WidgetList"
                },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                        "spec": {"type": "object", "properties": {"n": {"type": "integer"}}}
                    }}}
                }]
            }
        })
    }

    /// Minimal non-Tokio executor backed by a Condvar so we can test `WaitFresh`
    /// with zero Tokio runtime present on the thread.
    struct SignalWaker(Mutex<bool>, Condvar);
    impl Wake for SignalWaker {
        fn wake(self: Arc<Self>) {
            *self.0.lock().unwrap() = true;
            self.1.notify_all();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            *self.0.lock().unwrap() = true;
            self.1.notify_all();
        }
    }

    fn poll_non_tokio<T>(
        mut f: impl FnMut(&mut Context<'_>) -> Poll<T>,
        limit: Duration,
    ) -> Option<T> {
        let sig = Arc::new(SignalWaker(Mutex::new(false), Condvar::new()));
        let waker = Waker::from(Arc::clone(&sig));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + limit;
        loop {
            if let Poll::Ready(v) = f(&mut cx) {
                return Some(v);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let mut g = sig.0.lock().unwrap();
            if !*g {
                let (ng, _) = sig.1.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            *g = false;
        }
    }

    /// Store wrapper that injects a concurrent write on a chosen `get` call
    /// (for P1-3 `/scale` PATCH race retry testing).
    struct ScaleRaceStore {
        inner: MvccCacher,
        target_key: Vec<u8>,
        armed: AtomicBool,
        gets: AtomicUsize,
        bump_on_get: usize,
    }

    impl KvStore for ScaleRaceStore {
        type Watch = MvccWatch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.inner.read_index().await
        }
        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            if at.is_none()
                && self.armed.load(Ordering::SeqCst)
                && key == self.target_key.as_slice()
            {
                let n = self.gets.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.bump_on_get {
                    // Simulate a concurrent controller update landing between
                    // `merge_scale_patch` and `update_scale`.
                    if let Ok((Some(entry), _)) = self.inner.get_sync(key, None) {
                        self.inner
                            .txn_sync(TxnRequest::put(entry.key.clone(), entry.value.clone()))
                            .unwrap();
                    }
                }
            }
            self.inner.get(key, at).await
        }
        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.inner.list_page(prefix, start_after, limit, at).await
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }
        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }
        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<MvccWatch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }
        fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<MvccWatch, StoreError> {
            self.inner.watch_list_prefixes(prefixes)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<MvccWatch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    #[test]
    fn r2_p1_3_builtin_scale_patch_retries_storage_race() {
        let store = ScaleRaceStore {
            inner: MvccCacher::new(),
            target_key: b"/registry/deployments/ns/web".to_vec(),
            armed: AtomicBool::new(false),
            gets: AtomicUsize::new(0),
            bump_on_get: 2,
        };
        let a = ApiPipeline::new(store);
        let deploy = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "web"}},
                "template": {
                    "metadata": {"labels": {"app": "web"}},
                    "spec": {"containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        });
        let (c, created) = json_of(call(&a, Method::Post, DEPLOYS, &deploy));
        assert_eq!(c, 201, "{created}");
        let rv_before = created["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_owned();

        // Arm the race: 1st get is `merge_scale_patch`, 2nd get is `update_scale`.
        a.store().gets.store(0, Ordering::SeqCst);
        a.store().armed.store(true, Ordering::SeqCst);
        let (c, out) = json_of(call_raw(
            &a,
            Method::Patch,
            &format!("{DEPLOYS}/web/scale"),
            br#"{"spec":{"replicas":3}}"#,
            "application/merge-patch+json",
            "application/json",
        ));
        a.store().armed.store(false, Ordering::SeqCst);
        assert_eq!(
            c, 200,
            "unpinned /scale PATCH must retry concurrent storage race: {out}"
        );
        assert_eq!(out["spec"]["replicas"], 3);
        assert!(
            a.store().gets.load(Ordering::SeqCst) >= 3,
            "expected retry after injected race"
        );

        // A genuinely stale client RV must still be rejected with 409 even after retry.
        a.store().gets.store(0, Ordering::SeqCst);
        a.store().armed.store(true, Ordering::SeqCst);
        let stale_body =
            json!({"metadata": {"resourceVersion": rv_before}, "spec": {"replicas": 5}})
                .to_string();
        let (c, err) = json_of(call_raw(
            &a,
            Method::Patch,
            &format!("{DEPLOYS}/web/scale"),
            stale_body.as_bytes(),
            "application/merge-patch+json",
            "application/json",
        ));
        a.store().armed.store(false, Ordering::SeqCst);
        assert_eq!(
            c, 409,
            "stale client RV on /scale PATCH must fail 409: {err}"
        );
    }

    /// Store wrapper simulating a lagging Raft replica whose `read_index()`
    /// returns a leader revision ahead of the local `current_revision()`.
    struct LaggingReplicaStore {
        inner: MvccCacher,
        leader_ahead: AtomicU64,
        read_index_calls: AtomicUsize,
        /// `read_index()` fails (no confirmed leader) while set.
        fail_read_index: AtomicBool,
    }

    impl KvStore for LaggingReplicaStore {
        type Watch = MvccWatch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        async fn read_index(&self) -> Result<Revision, StoreError> {
            self.read_index_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_read_index.load(Ordering::SeqCst) {
                return Err(StoreError::Transient(
                    "linearizable read barrier failed (no confirmed leader)",
                ));
            }
            let local = self.inner.current_revision().get();
            Ok(Revision(local + self.leader_ahead.load(Ordering::SeqCst)))
        }
        async fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> Result<(Option<KvEntry>, Revision), StoreError> {
            self.inner.get(key, at).await
        }
        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> Result<ListPage, StoreError> {
            self.inner.list_page(prefix, start_after, limit, at).await
        }
        async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
            self.inner.txn(req).await
        }
        async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
            self.inner.batch_txn(req).await
        }
        async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
            self.inner.compact(rev).await
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
            self.inner.watch_list(prefix)
        }
        fn subscribe_prefixes(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<MvccWatch, StoreError> {
            self.inner.subscribe_prefixes(prefixes, from_rev)
        }
        fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<MvccWatch, StoreError> {
            self.inner.watch_list_prefixes(prefixes)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<MvccWatch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    #[test]
    fn r2_p1_4_watchlist_empty_rv_uses_read_index_not_stale_local() {
        let store = LaggingReplicaStore {
            inner: MvccCacher::new(),
            leader_ahead: AtomicU64::new(0),
            read_index_calls: AtomicUsize::new(0),
            fail_read_index: AtomicBool::new(false),
        };
        let a = ApiPipeline::new(store).with_crds();
        assert_eq!(json_of(call(&a, Method::Post, CRDS, &widget_crd())).0, 201);
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                CMS,
                &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "old-cm"}}),
            ))
            .0,
            201
        );
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                WIDGETS,
                &json!({"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "old-w"}}),
            ))
            .0,
            201
        );

        let mut cx = Context::from_waker(Waker::noop());

        // Built-in & CRD WatchList with empty RV (both with and without bookmarks)
        // must call read_index() and wait until the lagging replica catches up.
        for (path, obj_body, expected_name) in [
            (
                CMS,
                json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "new-cm-nb"}}),
                "new-cm-nb",
            ),
            (
                WIDGETS,
                json!({"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "new-w-nb"}}),
                "new-w-nb",
            ),
        ] {
            for allow_bm in [false, true] {
                let name = if allow_bm {
                    format!("{expected_name}-bm")
                } else {
                    expected_name.to_owned()
                };
                let mut body = obj_body.clone();
                body["metadata"]["name"] = json!(name);

                a.store().leader_ahead.store(1, Ordering::SeqCst);
                let before_calls = a.store().read_index_calls.load(Ordering::SeqCst);
                let bm_q = if allow_bm {
                    "&allowWatchBookmarks=true"
                } else {
                    ""
                };
                let RestReply::Watch(mut w) = call(
                    &a,
                    Method::Get,
                    &format!(
                        "{path}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan{bm_q}"
                    ),
                    &Value::Null,
                ) else {
                    panic!("expected Watch for {path}");
                };
                assert!(
                    a.store().read_index_calls.load(Ordering::SeqCst) > before_calls,
                    "empty-RV WatchList must call read_index() (path={path}, bm={allow_bm})"
                );
                assert!(
                    matches!(w.stream.poll_out(&mut cx), Poll::Pending),
                    "must wait for lagging replica to reach read_index() before snapshot"
                );
                assert!(!w.stream.initial_events_done());

                // Replica applies the leader write; now the snapshot opens and includes it!
                a.store().leader_ahead.store(0, Ordering::SeqCst);
                assert_eq!(json_of(call(&a, Method::Post, path, &body)).0, 201);

                let mut names = Vec::new();
                while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
                    if ev.event == EventType::Added {
                        let o: Value = serde_json::from_slice(&ev.body).unwrap();
                        names.push(o["metadata"]["name"].as_str().unwrap().to_owned());
                    }
                }
                assert!(
                    names.contains(&name),
                    "snapshot must include object committed at read_index() ({name}): {names:?}"
                );
            }
        }

        // Explicit resourceVersion="0" must NOT call read_index() and serves local snapshot at once.
        a.store().leader_ahead.store(5, Ordering::SeqCst);
        let before_zero = a.store().read_index_calls.load(Ordering::SeqCst);
        let RestReply::Watch(mut w0) = call(
            &a,
            Method::Get,
            &format!(
                "{CMS}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion=0"
            ),
            &Value::Null,
        ) else {
            panic!("expected Watch for RV=0");
        };
        assert_eq!(
            a.store().read_index_calls.load(Ordering::SeqCst),
            before_zero,
            "explicit RV=0 must not call read_index()"
        );
        let mut saw = 0usize;
        while let Poll::Ready(Some(ev)) = w0.stream.poll_out(&mut cx) {
            if ev.event == EventType::Added {
                saw += 1;
            }
        }
        assert!(
            saw >= 1,
            "RV=0 WatchList must stream local snapshot immediately"
        );
    }

    /// A [`LaggingReplicaStore`] pipeline with the widget CRD and one
    /// ConfigMap, core Event, and Widget already stored.
    fn lagging_api_seeded() -> ApiPipeline<LaggingReplicaStore> {
        let store = LaggingReplicaStore {
            inner: MvccCacher::new(),
            leader_ahead: AtomicU64::new(0),
            read_index_calls: AtomicUsize::new(0),
            fail_read_index: AtomicBool::new(false),
        };
        let a = ApiPipeline::new(store).with_crds();
        assert_eq!(json_of(call(&a, Method::Post, CRDS, &widget_crd())).0, 201);
        for (path, body) in [
            (CMS, plain_watch_body(CMS, "seed")),
            (EVENTS, plain_watch_body(EVENTS, "seed")),
            (WIDGETS, plain_watch_body(WIDGETS, "seed")),
        ] {
            assert_eq!(json_of(call(&a, Method::Post, path, &body)).0, 201);
        }
        a
    }

    /// A minimal valid object named `name` for collection `path`.
    fn plain_watch_body(path: &str, name: &str) -> Value {
        match path {
            CMS => json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}}),
            EVENTS => json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": name},
                "involvedObject": {"kind": "Pod", "name": "p", "namespace": "ns"},
                "message": "ok"
            }),
            _ => json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": name}
            }),
        }
    }

    /// P1 cutover (HA watch-RV regression): a plain watch (`sendInitialEvents`
    /// unset) with `resourceVersion` omitted or `""` is "start at most recent"
    /// and must obtain a linearizable `read_index()` revision before opening
    /// its initial snapshot — a replica restarted after `kill -9` (local state
    /// below what the cluster served) must not stream `ADDED` events at a
    /// stale revision. Covers a single-prefix built-in (ConfigMap), the
    /// dual-prefix core Event, and a custom resource.
    #[test]
    fn p1_cutover_plain_watch_unset_rv_uses_read_index_not_stale_local() {
        let a = lagging_api_seeded();
        let mut cx = Context::from_waker(Waker::noop());
        for (i, path) in [CMS, EVENTS, WIDGETS].into_iter().enumerate() {
            for (j, (rv_q, bm_q)) in [
                ("", ""),
                ("&resourceVersion=", ""),
                ("", "&allowWatchBookmarks=true"),
                ("&resourceVersion=", "&allowWatchBookmarks=true"),
            ]
            .into_iter()
            .enumerate()
            {
                let name = format!("caught-up-{i}-{j}");
                a.store().leader_ahead.store(1, Ordering::SeqCst);
                let before = a.store().read_index_calls.load(Ordering::SeqCst);
                let target = format!("{path}?watch=true{rv_q}{bm_q}");
                let RestReply::Watch(mut w) = call(&a, Method::Get, &target, &Value::Null) else {
                    panic!("expected Watch for {target}");
                };
                assert!(
                    a.store().read_index_calls.load(Ordering::SeqCst) > before,
                    "unset-RV plain watch must call read_index() ({target})"
                );
                assert!(
                    matches!(w.stream.poll_out(&mut cx), Poll::Pending),
                    "unset-RV plain watch must not open a stale local snapshot ({target})"
                );
                assert!(!w.stream.initial_events_done(), "{target}");

                // The replica applies the leader's write: the snapshot opens
                // at (or past) the linearizable revision and includes it.
                a.store().leader_ahead.store(0, Ordering::SeqCst);
                let body = plain_watch_body(path, &name);
                assert_eq!(json_of(call(&a, Method::Post, path, &body)).0, 201);

                let mut added = Vec::new();
                while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
                    let o: Value = serde_json::from_slice(&ev.body).unwrap();
                    assert_ne!(
                        o["metadata"]["annotations"]["k8s.io/initial-events-end"], "true",
                        "legacy watch must never emit initial-events-end ({target})"
                    );
                    if ev.event == EventType::Added {
                        added.push(o["metadata"]["name"].as_str().unwrap().to_owned());
                    }
                }
                assert!(
                    added.iter().any(|x| x == "seed") && added.contains(&name),
                    "initial ADDED must include pre-existing and caught-up objects \
                     ({target}): {added:?}"
                );
            }
        }
    }

    /// `resourceVersion=0` ("any") still serves the local snapshot at once and
    /// never calls `read_index()` — even when the barrier would fail.
    #[test]
    fn p1_cutover_plain_watch_rv0_serves_local_without_read_index() {
        let a = lagging_api_seeded();
        a.store().leader_ahead.store(5, Ordering::SeqCst);
        a.store().fail_read_index.store(true, Ordering::SeqCst);
        let mut cx = Context::from_waker(Waker::noop());
        for path in [CMS, EVENTS, WIDGETS] {
            let before = a.store().read_index_calls.load(Ordering::SeqCst);
            let target = format!("{path}?watch=true&resourceVersion=0");
            let RestReply::Watch(mut w) = call(&a, Method::Get, &target, &Value::Null) else {
                panic!("expected Watch for {target}");
            };
            assert_eq!(
                a.store().read_index_calls.load(Ordering::SeqCst),
                before,
                "RV=0 must not call read_index() ({target})"
            );
            let mut added = 0usize;
            while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
                if ev.event == EventType::Added {
                    added += 1;
                }
            }
            assert!(added >= 1, "RV=0 must stream local state ({target})");
        }
    }

    /// A failed `read_index()` on an unset-RV watch is a retryable `503` (via
    /// `ApiError::store`), never a silent downgrade to the stale local
    /// snapshot — with `sendInitialEvents` unset, `true`, or `false`.
    #[test]
    fn p1_cutover_unset_rv_watch_read_index_failure_is_503() {
        let a = lagging_api_seeded();
        a.store().fail_read_index.store(true, Ordering::SeqCst);
        for path in [CMS, EVENTS, WIDGETS] {
            for q in [
                "",
                "&resourceVersion=",
                "&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
                "&sendInitialEvents=false&resourceVersionMatch=NotOlderThan",
            ] {
                let target = format!("{path}?watch=true{q}");
                let (code, body) = json_of(call(&a, Method::Get, &target, &Value::Null));
                assert_eq!(code, 503, "{target}: {body}");
                assert_eq!(body["reason"], "ServiceUnavailable", "{target}: {body}");
            }
        }
    }

    #[test]
    fn filtered_stream_yields_and_wakes_without_skipping_a_revision() {
        use rk_apiserver::kind::ApiKind;

        let a = ApiPipeline::new(MvccCacher::new());
        let open = || {
            let RestReply::Watch(w) = call(
                &a,
                Method::Get,
                "/api/v1/pods?watch=true&sendInitialEvents=false&resourceVersionMatch=NotOlderThan&fieldSelector=spec.nodeName%3Dlocal&allowWatchBookmarks=true",
                &Value::Null,
            ) else {
                panic!("expected Pod watch");
            };
            w.stream
        };
        let mut stream = open();
        let mut tick = open();
        // A single atomic revision with just the final entry assigned here.
        let ops = (0..=48).map(|i| {
            let mut pod = rk_api_core::Pod::default();
            pod.metadata.name = format!("p-{i:02}");
            pod.metadata.namespace = "ns".into();
            pod.spec.node_name = if i == 48 { "local" } else { "remote" }.into();
            let mut bytes = Vec::new();
            pod.encode_for_storage(&mut bytes).unwrap();
            BatchOp::put(format!("/registry/pods/ns/{}", pod.metadata.name), bytes)
        });
        let rev = block_on(a.store().batch_txn(BatchTxnRequest::new(ops.collect())))
            .unwrap()
            .rev;
        let sig = Arc::new(SignalWaker(Mutex::new(false), Condvar::new()));
        let waker = Waker::from(Arc::clone(&sig));
        let mut cx = Context::from_waker(&waker);
        for w in [&mut stream, &mut tick] {
            *sig.0.lock().unwrap() = false;
            assert!(w.poll_out(&mut cx).is_pending());
            assert!(*sig.0.lock().unwrap(), "must resume without another write");
            assert!(w.progress_bookmark().is_none(), "inside an atomic revision");
        }
        let item = poll_non_tokio(|cx| stream.poll_out(cx), Duration::from_secs(2))
            .expect("self-wake")
            .expect("selected pod");
        // A synchronous progress tick must still drain queued work before
        // offering a bookmark, even across multiple async poll budgets.
        for event in [item, tick.progress_bookmark_at(rev).unwrap()] {
            assert_eq!(event.event, EventType::Added);
            assert_eq!(
                event.resource_version,
                rk_apiserver::pipeline::rv_string(rev)
            );
            let obj: Value = serde_json::from_slice(&event.body).unwrap();
            assert_eq!(obj["metadata"]["name"], "p-48");
        }
        assert!(stream.poll_out(&mut cx).is_pending());
        assert_eq!(
            stream.progress_bookmark().unwrap().resource_version,
            rk_apiserver::pipeline::rv_string(rev)
        );
    }

    #[test]
    fn r2_p1_5_future_rv_watch_survives_oversized_batch_below_min_rev() {
        let store = MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 2,
            ..MvccConfig::default()
        });
        let a = ApiPipeline::new(store).with_crds();
        assert_eq!(json_of(call(&a, Method::Post, CRDS, &widget_crd())).0, 201);

        let mut cx = Context::from_waker(Waker::noop());

        // 1. Single-prefix (ConfigMap), 2. Dual-prefix (Event), 3. CRD (Widget).
        let target = a.store().current_revision().get() + 2;

        let RestReply::Watch(mut w_cm) = call(
            &a,
            Method::Get,
            &format!("{CMS}?watch=true&resourceVersion={target}"),
            &Value::Null,
        ) else {
            panic!("expected CM watch");
        };
        let RestReply::Watch(mut w_ev) = call(
            &a,
            Method::Get,
            &format!("{EVENTS}?watch=true&resourceVersion={target}"),
            &Value::Null,
        ) else {
            panic!("expected Event dual-prefix watch");
        };
        let RestReply::Watch(mut w_cr) = call(
            &a,
            Method::Get,
            &format!("{WIDGETS}?watch=true&resourceVersion={target}"),
            &Value::Null,
        ) else {
            panic!("expected CRD watch");
        };

        // Commit ONE atomic batch strictly below `target` (at `cur + 1`) with 5
        // matching keys per prefix (> watch_queue_capacity = 2).
        let mut ops = Vec::new();
        for i in 0..5 {
            ops.push(BatchOp::put(
                Bytes::from(format!("/registry/configmaps/ns/pre-{i}")),
                Bytes::from_static(b"{}"),
            ));
            ops.push(BatchOp::put(
                Bytes::from(format!("/registry/events/ns/pre-{i}")),
                Bytes::from_static(b"{}"),
            ));
            ops.push(BatchOp::put(
                Bytes::from(format!("/registry/example.com/widgets/ns/pre-{i}")),
                Bytes::from_static(b"{}"),
            ));
        }
        let batch_res = block_on(a.store().batch_txn(BatchTxnRequest::new(ops))).unwrap();
        assert!(batch_res.rev.get() < target);

        // None of the watches may fail with 410 Gone!
        assert!(matches!(w_cm.stream.poll_out(&mut cx), Poll::Pending));
        assert!(matches!(w_ev.stream.poll_out(&mut cx), Poll::Pending));
        assert!(matches!(w_cr.stream.poll_out(&mut cx), Poll::Pending));

        // Advance to == target (still suppressed).
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                SECRETS,
                &json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "at-target"}}),
            ))
            .0,
            201
        );
        assert_eq!(a.store().current_revision().get(), target);

        // Now commit one eligible write (> target) for each watch and confirm delivery.
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                CMS,
                &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "after-cm"}}),
            ))
            .0,
            201
        );
        let Poll::Ready(Some(cm_ev)) = w_cm.stream.poll_out(&mut cx) else {
            panic!("CM watch should deliver eligible event after oversized pre-floor batch");
        };
        assert_eq!(cm_ev.event, EventType::Added);
        let cm_o: Value = serde_json::from_slice(&cm_ev.body).unwrap();
        assert_eq!(cm_o["metadata"]["name"], "after-cm");

        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                EVENTS,
                &json!({
                    "apiVersion": "v1",
                    "kind": "Event",
                    "metadata": {"name": "after-ev"},
                    "involvedObject": {"kind": "Pod", "name": "p", "namespace": "ns"},
                    "message": "ok"
                }),
            ))
            .0,
            201
        );
        let Poll::Ready(Some(ev_ev)) = w_ev.stream.poll_out(&mut cx) else {
            panic!(
                "Event dual watch should deliver eligible event after oversized pre-floor batch"
            );
        };
        assert_eq!(ev_ev.event, EventType::Added);
        let ev_o: Value = serde_json::from_slice(&ev_ev.body).unwrap();
        assert_eq!(ev_o["metadata"]["name"], "after-ev");

        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                WIDGETS,
                &json!({"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "after-w"}}),
            ))
            .0,
            201
        );
        let Poll::Ready(Some(cr_ev)) = w_cr.stream.poll_out(&mut cx) else {
            panic!("CRD watch should deliver eligible event after oversized pre-floor batch");
        };
        assert_eq!(cr_ev.event, EventType::Added);
        let cr_o: Value = serde_json::from_slice(&cr_ev.body).unwrap();
        assert_eq!(cr_o["metadata"]["name"], "after-w");
    }

    #[test]
    fn r2_p1_6_wait_fresh_works_without_tokio_time_driver() {
        // Part A: Tokio runtime built WITHOUT `.enable_time()` must NOT panic on WaitFresh.
        let a = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let target = a.store().current_revision().get() + 1;
        let RestReply::Watch(mut w) = call(
            &a,
            Method::Get,
            &format!(
                "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target}"
            ),
            &Value::Null,
        ) else {
            panic!("expected WatchList");
        };
        let writer = Arc::clone(&a);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            // Write on an UNRELATED prefix so the watched prefix stays idle
            // and WaitFresh must rely on its own alarm to observe the bump.
            let _ = json_of(call(
                &writer,
                Method::Post,
                SECRETS,
                &json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "bump-no-time"}}),
            ));
        });
        let rt_no_time = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let ev = rt_no_time.block_on(core::future::poll_fn(|cx| w.stream.poll_out(cx)));
        t.join().unwrap();
        let ev = ev.expect("WaitFresh should emit bookmark once unrelated write reaches target");
        assert_eq!(ev.event, EventType::Bookmark);
        assert!(ev.initial_events_end);

        // Part B: Pure non-Tokio executor (no Tokio runtime at all) must wake and
        // resolve WaitFresh on an idle prefix without hanging!
        let target2 = a.store().current_revision().get() + 1;
        let RestReply::Watch(mut w2) = call(
            &a,
            Method::Get,
            &format!(
                "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target2}"
            ),
            &Value::Null,
        ) else {
            panic!("expected WatchList");
        };
        let writer2 = Arc::clone(&a);
        let t2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            let _ = json_of(call(
                &writer2,
                Method::Post,
                SECRETS,
                &json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "bump-non-tokio"}}),
            ));
        });
        let ev2 = poll_non_tokio(|cx| w2.stream.poll_out(cx), Duration::from_secs(2))
            .expect("WaitFresh must wake on a non-Tokio executor without hanging")
            .expect("expected initial-events-end bookmark");
        t2.join().unwrap();
        assert_eq!(ev2.event, EventType::Bookmark);
        assert!(ev2.initial_events_end);
    }

    /// R3 P1-2: direct public `ApiPipeline::watch` must obtain the linearizable
    /// `read_index()` barrier for empty-RV `sendInitialEvents` watches on a
    /// lagging replica, while preserving explicit `"0"` as local-snapshot-only.
    #[test]
    fn r3_p1_2_public_api_pipeline_watch_uses_read_index_on_lagging_replica() {
        use rk_api_core::ConfigMap;
        use rk_apiserver::{WatchItem, WatchParams};

        let store = LaggingReplicaStore {
            inner: MvccCacher::new(),
            leader_ahead: AtomicU64::new(0),
            read_index_calls: AtomicUsize::new(0),
            fail_read_index: AtomicBool::new(false),
        };
        let a = ApiPipeline::new(store);
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                CMS,
                &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "seed-cm"}}),
            ))
            .0,
            201
        );

        let mut cx = Context::from_waker(Waker::noop());

        // 1. Empty-RV sendInitialEvents=true via direct `ApiPipeline::watch` must
        // call read_index() and wait for the lagging replica before snapshotting.
        a.store().leader_ahead.store(1, Ordering::SeqCst);
        let before = a.store().read_index_calls.load(Ordering::SeqCst);
        let mut w = block_on(a.watch::<ConfigMap>(
            "ns",
            &WatchParams {
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
        ))
        .expect("direct ApiPipeline::watch");
        assert!(
            a.store().read_index_calls.load(Ordering::SeqCst) > before,
            "direct ApiPipeline::watch with empty RV must call read_index()"
        );
        assert!(
            w.is_waiting_fresh(),
            "direct ApiPipeline::watch must wait for lagging replica to catch up"
        );
        assert!(matches!(w.poll_item(&mut cx), Poll::Pending));

        // Replica catches up -> snapshot opens and includes the newly applied object.
        a.store().leader_ahead.store(0, Ordering::SeqCst);
        assert_eq!(
            json_of(call(
                &a,
                Method::Post,
                CMS,
                &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "fresh-cm"}}),
            ))
            .0,
            201
        );
        let mut names = Vec::new();
        let mut saw_end = false;
        while let Poll::Ready(Some(item)) = w.poll_item(&mut cx) {
            match item {
                WatchItem::Added(cm) => names.push(cm.metadata.name),
                WatchItem::Bookmark {
                    initial_events_end: true,
                    ..
                } => {
                    saw_end = true;
                    break;
                }
                other => panic!("unexpected item: {other:?}"),
            }
        }
        assert!(saw_end, "expected initial-events-end bookmark");
        assert!(
            names.iter().any(|n| n == "fresh-cm"),
            "snapshot must include object committed at read_index(): {names:?}"
        );

        // 2. Explicit resourceVersion="0" must stay local-snapshot-only (no read_index).
        a.store().leader_ahead.store(5, Ordering::SeqCst);
        let before_zero = a.store().read_index_calls.load(Ordering::SeqCst);
        let mut w0 = block_on(a.watch::<ConfigMap>(
            "ns",
            &WatchParams {
                resource_version: "0".to_owned(),
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
        ))
        .expect("direct ApiPipeline::watch RV=0");
        assert_eq!(
            a.store().read_index_calls.load(Ordering::SeqCst),
            before_zero,
            "explicit RV=0 must not call read_index()"
        );
        assert!(!w0.is_waiting_fresh());
        let mut saw_zero_end = false;
        while let Poll::Ready(Some(item)) = w0.poll_item(&mut cx) {
            if matches!(
                item,
                WatchItem::Bookmark {
                    initial_events_end: true,
                    ..
                }
            ) {
                saw_zero_end = true;
                break;
            }
        }
        assert!(
            saw_zero_end,
            "RV=0 WatchList must serve local snapshot immediately"
        );
    }
}

mod pod_validation_r2 {
    use bytes::Bytes;
    use rk_api_apps::Deployment;
    use rk_api_core::Pod;
    use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision, registry};
    use rk_client_api::Identity;
    use rk_dst::block_on;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{KvStore, TxnRequest};
    use rk_wire::{Method, encode_protobuf};
    use serde_json::{Value, json};

    use crate::common::{call_as, json_of};

    fn rest_call(
        api: &ApiPipeline<MvccCacher>,
        id: &Identity,
        method: Method,
        target: &str,
        content_type: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let bytes = body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default();
        let ct = content_type.unwrap_or(if bytes.is_empty() {
            ""
        } else {
            "application/json"
        });
        json_of(call_as(api, id, method, target, &bytes, ct))
    }

    fn seed_ns(api: &ApiPipeline<MvccCacher>, name: &str) {
        let id = Identity::new("system:admin");
        let (code, body) = rest_call(
            api,
            &id,
            Method::Post,
            "/api/v1/namespaces",
            None,
            Some(json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}})),
        );
        assert_eq!(code, 201, "{body}");
    }

    /// P1-1: pre-existing Pod and Deployment stored with `hostUsers: false` +
    /// PVC `volumeDevice` accept image-only PUT updates while POST create fails.
    #[test]
    fn p1_1_legacy_host_users_volume_device_image_update_succeeds() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        let pod_json = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "legacy-pod", "namespace": "default"},
            "spec": {
                "hostUsers": false,
                "restartPolicy": "Always",
                "dnsPolicy": "ClusterFirst",
                "terminationGracePeriodSeconds": 30,
                "volumes": [{"name": "blk", "persistentVolumeClaim": {"claimName": "pvc-blk"}}],
                "containers": [{
                    "name": "app",
                    "image": "nginx:1.27",
                    "imagePullPolicy": "IfNotPresent",
                    "terminationMessagePath": "/dev/termination-log",
                    "terminationMessagePolicy": "File",
                    "volumeDevices": [{"name": "blk", "devicePath": "/dev/xvda"}]
                }]
            }
        });
        let (code, body) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(pod_json.clone()),
        );
        assert_eq!(code, 422, "create must reject: {body}");

        // Seed the pre-upgrade Pod directly in storage.
        let mut stored_pod: Pod = rk_wire::decode_json(
            &serde_json::to_vec(&pod_json).unwrap(),
            &Default::default(),
            &mut Vec::new(),
        )
        .unwrap();
        stored_pod.metadata.uid = "11111111-1111-1111-1111-111111111111".into();
        stored_pod.metadata.generation = 1;
        let mut raw = Vec::new();
        encode_protobuf(&stored_pod, &mut raw).unwrap();
        block_on(api.store().txn(TxnRequest::put(
            Bytes::from(registry::PODS.key("default", "legacy-pod")),
            Bytes::from(raw),
        )))
        .unwrap();

        let (code, mut cur_pod) = rest_call(
            &api,
            &id,
            Method::Get,
            "/api/v1/namespaces/default/pods/legacy-pod",
            None,
            None,
        );
        assert_eq!(code, 200, "{cur_pod}");
        cur_pod["spec"]["containers"][0]["image"] = json!("nginx:1.28");
        let (code, updated) = rest_call(
            &api,
            &id,
            Method::Put,
            "/api/v1/namespaces/default/pods/legacy-pod",
            None,
            Some(cur_pod),
        );
        assert_eq!(code, 200, "image-only update must succeed: {updated}");
        assert_eq!(updated["spec"]["containers"][0]["image"], "nginx:1.28");

        // Same for Deployment template stored before upgrade.
        let deploy_json = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "legacy-dep", "namespace": "default"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "a"}},
                "template": {
                    "metadata": {"labels": {"app": "a"}},
                    "spec": {
                        "hostUsers": false,
                        "restartPolicy": "Always",
                        "dnsPolicy": "ClusterFirst",
                        "terminationGracePeriodSeconds": 30,
                        "volumes": [{"name": "blk", "persistentVolumeClaim": {"claimName": "pvc-blk"}}],
                        "containers": [{
                            "name": "app",
                            "image": "nginx:1.27",
                            "imagePullPolicy": "IfNotPresent",
                            "terminationMessagePath": "/dev/termination-log",
                            "terminationMessagePolicy": "File",
                            "volumeDevices": [{"name": "blk", "devicePath": "/dev/xvda"}]
                        }]
                    }
                }
            }
        });
        let (code, body) = rest_call(
            &api,
            &id,
            Method::Post,
            "/apis/apps/v1/namespaces/default/deployments",
            None,
            Some(deploy_json.clone()),
        );
        assert_eq!(code, 422, "deployment create must reject: {body}");

        let mut stored_dep: Deployment = rk_wire::decode_json(
            &serde_json::to_vec(&deploy_json).unwrap(),
            &Default::default(),
            &mut Vec::new(),
        )
        .unwrap();
        rk_api_apps::defaults::apply_defaults_deployment(&mut stored_dep);
        stored_dep.metadata.uid = "22222222-2222-2222-2222-222222222222".into();
        stored_dep.metadata.generation = 1;
        let mut raw_dep = Vec::new();
        encode_protobuf(&stored_dep, &mut raw_dep).unwrap();
        block_on(api.store().txn(TxnRequest::put(
            Bytes::from(registry::DEPLOYMENTS.key("default", "legacy-dep")),
            Bytes::from(raw_dep),
        )))
        .unwrap();

        let (code, mut cur_dep) = rest_call(
            &api,
            &id,
            Method::Get,
            "/apis/apps/v1/namespaces/default/deployments/legacy-dep",
            None,
            None,
        );
        assert_eq!(code, 200, "{cur_dep}");
        cur_dep["spec"]["template"]["spec"]["containers"][0]["image"] = json!("nginx:1.28");
        let (code, updated_dep) = rest_call(
            &api,
            &id,
            Method::Put,
            "/apis/apps/v1/namespaces/default/deployments/legacy-dep",
            None,
            Some(cur_dep),
        );
        assert_eq!(
            code, 200,
            "deployment image-only update must succeed: {updated_dep}"
        );
        assert_eq!(
            updated_dep["spec"]["template"]["spec"]["containers"][0]["image"],
            "nginx:1.28"
        );
    }

    /// P1-2: Pod create merges `matchLabelKeys` from `metadata.labels` into
    /// `labelSelector.matchExpressions` before validation.
    #[test]
    fn p1_2_pod_create_merges_topology_match_label_keys() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        // Empty selector + pod label `rev=one` -> 201 and stored object carries
        // merged `rev In [one]` expression.
        let (code, created) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "tsc-merge", "namespace": "default", "labels": {"rev": "one"}},
                "spec": {
                    "containers": [{"name": "app", "image": "busybox:1.36"}],
                    "topologySpreadConstraints": [{
                        "maxSkew": 1,
                        "topologyKey": "topology.kubernetes.io/zone",
                        "whenUnsatisfiable": "DoNotSchedule",
                        "labelSelector": {},
                        "matchLabelKeys": ["rev"]
                    }]
                }
            })),
        );
        assert_eq!(code, 201, "{created}");
        assert_eq!(
            created["spec"]["topologySpreadConstraints"][0]["labelSelector"]["matchExpressions"],
            json!([{"key": "rev", "operator": "In", "values": ["one"]}]),
            "{created}"
        );

        // Selector already has `matchLabels.rev: one` -> merge creates duplicate
        // key and returns 422 at `spec.topologySpreadConstraints[0][0]`.
        let (code, err) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "tsc-dup", "namespace": "default", "labels": {"rev": "one"}},
                "spec": {
                    "containers": [{"name": "app", "image": "busybox:1.36"}],
                    "topologySpreadConstraints": [{
                        "maxSkew": 1,
                        "topologyKey": "topology.kubernetes.io/zone",
                        "whenUnsatisfiable": "DoNotSchedule",
                        "labelSelector": {"matchLabels": {"rev": "one"}},
                        "matchLabelKeys": ["rev"]
                    }]
                }
            })),
        );
        assert_eq!(code, 422, "{err}");
        assert_eq!(
            err["details"]["causes"][0]["field"], "spec.topologySpreadConstraints[0][0]",
            "{err}"
        );
    }

    struct SubresourceAuthz;
    impl Authorizer for SubresourceAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            match a.identity.username.as_str() {
                "system:admin" => Decision::Allow,
                // Only has `update`/`patch` on main `pods`, NOT `pods/ephemeralcontainers`.
                "pod-only" if a.resource == "pods" && a.subresource.is_empty() => Decision::Allow,
                // Has `get`/`update`/`patch` specifically on `pods/ephemeralcontainers`.
                "debugger"
                    if a.resource == "pods"
                        && a.subresource == "ephemeralcontainers"
                        && matches!(a.verb, "get" | "update" | "patch") =>
                {
                    Decision::Allow
                }
                _ => Decision::Deny("forbidden".into()),
            }
        }
    }

    /// P1-4: `pods/ephemeralcontainers` discovery, GET/PUT/PATCH, strategy
    /// isolation, validation, immutability, and subresource RBAC.
    #[test]
    fn p1_4_ephemeral_containers_subresource_rest_and_authz() {
        let api = ApiPipeline::new(MvccCacher::new()).with_authorizer(SubresourceAuthz);
        let admin = Identity::new("system:admin");
        let pod_only = Identity::new("pod-only");
        let debugger = Identity::new("debugger");
        seed_ns(&api, "default");

        // Discovery lists `pods/ephemeralcontainers` with get/patch/update.
        let (code, disc) = rest_call(&api, &admin, Method::Get, "/api/v1", None, None);
        assert_eq!(code, 200, "{disc}");
        let eph = disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "pods/ephemeralcontainers")
            .expect("pods/ephemeralcontainers must appear in /api/v1 discovery");
        assert_eq!(eph["kind"], "Pod");
        assert_eq!(eph["namespaced"], true);
        assert_eq!(eph["verbs"], json!(["get", "patch", "update"]));

        // Create Pod `x`.
        let (code, pod) = rest_call(
            &api,
            &admin,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "x", "namespace": "default", "labels": {"tier": "app"}},
                "spec": {"containers": [{"name": "app", "image": "nginx:1.27"}]}
            })),
        );
        assert_eq!(code, 201, "{pod}");
        assert_eq!(pod["metadata"]["generation"], 1);

        let eph_path = "/api/v1/namespaces/default/pods/x/ephemeralcontainers";

        // GET succeeds for debugger, 403 for pod-only.
        let (code, got) = rest_call(&api, &debugger, Method::Get, eph_path, None, None);
        assert_eq!(code, 200, "{got}");
        let (code, _) = rest_call(&api, &pod_only, Method::Get, eph_path, None, None);
        assert_eq!(code, 403);

        // PUT with valid debug container + attempted unrelated changes (dropped
        // by strategy) -> 403 for pod-only, 200 for debugger with generation 2.
        let mut put_body = got.clone();
        put_body["metadata"]["labels"]["tier"] = json!("tampered");
        put_body["spec"]["containers"][0]["image"] = json!("nginx:tampered");
        put_body["spec"]["ephemeralContainers"] = json!([{
            "name": "dbg1",
            "image": "busybox:1.36",
            "targetContainerName": "app"
        }]);
        let (code, _) = rest_call(
            &api,
            &pod_only,
            Method::Put,
            eph_path,
            None,
            Some(put_body.clone()),
        );
        assert_eq!(code, 403);

        let (code, updated) =
            rest_call(&api, &debugger, Method::Put, eph_path, None, Some(put_body));
        assert_eq!(code, 200, "{updated}");
        assert_eq!(updated["metadata"]["generation"], 2);
        assert_eq!(updated["metadata"]["labels"]["tier"], "app");
        assert_eq!(updated["spec"]["containers"][0]["image"], "nginx:1.27");
        assert_eq!(updated["spec"]["ephemeralContainers"][0]["name"], "dbg1");

        // Invalid Downward API fieldPath inside ephemeral container -> 422.
        let mut bad_put = updated.clone();
        bad_put["spec"]["ephemeralContainers"] = json!([
            updated["spec"]["ephemeralContainers"][0].clone(),
            {
                "name": "dbg-bad",
                "image": "busybox:1.36",
                "env": [{"name": "X", "valueFrom": {"fieldRef": {"fieldPath": "spec.bogus"}}}]
            }
        ]);
        let (code, err) = rest_call(&api, &debugger, Method::Put, eph_path, None, Some(bad_put));
        assert_eq!(code, 422, "{err}");
        assert_eq!(
            err["details"]["causes"][0]["field"],
            "spec.ephemeralContainers[1].env[0].valueFrom.fieldRef.fieldPath",
            "{err}"
        );

        // Strategic merge PATCH adding a second debug container -> 200.
        let (code, patched) = rest_call(
            &api,
            &debugger,
            Method::Patch,
            eph_path,
            Some("application/strategic-merge-patch+json"),
            Some(json!({
                "spec": {
                    "ephemeralContainers": [{
                        "name": "dbg2",
                        "image": "busybox:1.36",
                        "targetContainerName": "app"
                    }]
                }
            })),
        );
        assert_eq!(code, 200, "{patched}");
        assert_eq!(patched["metadata"]["generation"], 3);
        assert_eq!(
            patched["spec"]["ephemeralContainers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Modifying existing ephemeral container -> 422 Forbidden.
        let mut mutate_old = patched.clone();
        mutate_old["spec"]["ephemeralContainers"][0]["image"] = json!("alpine:3");
        let (code, err) = rest_call(
            &api,
            &debugger,
            Method::Put,
            eph_path,
            None,
            Some(mutate_old),
        );
        assert_eq!(code, 422, "{err}");
        assert_eq!(
            err["details"]["causes"][0]["field"], "spec.ephemeralContainers",
            "{err}"
        );

        // POST/DELETE on `/ephemeralcontainers` -> 405 Method Not Allowed.
        let (code, _) = rest_call(&api, &admin, Method::Post, eph_path, None, Some(json!({})));
        assert_eq!(code, 405);
        let (code, _) = rest_call(&api, &admin, Method::Delete, eph_path, None, None);
        assert_eq!(code, 405);
    }

    /// P2-2: JSON `securityContext.supplementalGroups: []` on a Windows pod is
    /// decoded as present-but-empty and rejected with 422, while `null`/omitted
    /// is accepted.
    #[test]
    fn p2_2_windows_supplemental_groups_empty_json_rest() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        let (code, err) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "win-empty-sg", "namespace": "default"},
                "spec": {
                    "os": {"name": "windows"},
                    "securityContext": {"supplementalGroups": []},
                    "containers": [{"name": "app", "image": "mcr.microsoft.com/windows/nanoserver:ltsc2022"}]
                }
            })),
        );
        assert_eq!(code, 422, "{err}");
        assert_eq!(
            err["details"]["causes"][0]["field"], "spec.securityContext.supplementalGroups",
            "{err}"
        );

        let (code, ok) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "win-null-sg", "namespace": "default"},
                "spec": {
                    "os": {"name": "windows"},
                    "securityContext": {"supplementalGroups": null},
                    "containers": [{"name": "app", "image": "mcr.microsoft.com/windows/nanoserver:ltsc2022"}]
                }
            })),
        );
        assert_eq!(code, 201, "{ok}");
    }

    /// R4 P1-1: SSA apply to `/pods/x/ephemeralcontainers` matches live upstream
    /// Kubernetes v1.37.3 `managedFields`: because `EphemeralContainersREST`
    /// (`pkg/registry/core/pod/storage/storage.go:110-111, 395-422`) implements
    /// neither `ResetFieldsStrategy` nor `ResetFieldsFilterStrategy`, upstream's
    /// handler installer applies no reset filter (ignoring `strategy.go:359`), so
    /// the `debugger` manager's `fieldsV1` records both `f:spec.f:containers` and
    /// `f:spec.f:ephemeralContainers`.
    #[test]
    fn r4_p1_1_ephemeral_containers_ssa_managed_fields_matches_live_upstream() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        let (code, created) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods?fieldManager=creator",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "ssa-eph", "namespace": "default"},
                "spec": {
                    "containers": [{"name": "app", "image": "busybox:1.36"}]
                }
            })),
        );
        assert_eq!(code, 201, "{created}");

        let (code, applied) = rest_call(
            &api,
            &id,
            Method::Patch,
            "/api/v1/namespaces/default/pods/ssa-eph/ephemeralcontainers?fieldManager=debugger",
            Some("application/apply-patch+yaml"),
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "ssa-eph", "namespace": "default"},
                "spec": {
                    "containers": [{"name": "app", "image": "busybox:1.36"}],
                    "ephemeralContainers": [{"name": "dbg", "image": "busybox:1.36"}]
                }
            })),
        );
        assert_eq!(code, 200, "{applied}");

        let mf = applied["metadata"]["managedFields"]
            .as_array()
            .expect("managedFields array");
        let dbg_entry = mf
            .iter()
            .find(|e| e["manager"] == "debugger" && e["subresource"] == "ephemeralcontainers")
            .unwrap_or_else(|| panic!("missing debugger managedFields entry: {mf:?}"));
        assert_eq!(dbg_entry["operation"], "Apply");
        assert_eq!(dbg_entry["apiVersion"], "v1");
        assert_eq!(
            dbg_entry["fieldsV1"],
            json!({
                "f:spec": {
                    "f:containers": {
                        "k:{\"name\":\"app\"}": {
                            ".": {},
                            "f:image": {},
                            "f:name": {}
                        }
                    },
                    "f:ephemeralContainers": {
                        "k:{\"name\":\"dbg\"}": {
                            ".": {},
                            "f:image": {},
                            "f:name": {}
                        }
                    }
                }
            }),
            "debugger fieldsV1 must match live upstream v1.37.3, got: {dbg_entry}"
        );
    }

    /// R3 P1-2: changing omitted `supplementalGroups` to `[]` (or omitted
    /// `nodeSelector` to `{}`) on PUT does not falsely bump `metadata.generation`
    /// on Pod, Deployment, ReplicaSet, DaemonSet, or StatefulSet.
    #[test]
    fn r3_p1_2_no_false_generation_bump_for_empty_supplemental_groups() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        // 1. Pod
        let (code, mut pod) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "gen-pod", "namespace": "default"},
                "spec": {
                    "containers": [{"name": "app", "image": "busybox:1.36"}]
                }
            })),
        );
        assert_eq!(code, 201, "{pod}");
        assert_eq!(pod["metadata"]["generation"], 1);
        pod["spec"]["securityContext"]["supplementalGroups"] = json!([]);
        let (code, pod_after) = rest_call(
            &api,
            &id,
            Method::Put,
            "/api/v1/namespaces/default/pods/gen-pod",
            None,
            Some(pod),
        );
        assert_eq!(code, 200, "{pod_after}");
        assert_eq!(
            pod_after["metadata"]["generation"], 1,
            "Pod generation must stay 1 on supplementalGroups: []"
        );

        // 2. Deployment, ReplicaSet, DaemonSet, StatefulSet
        let workloads: [(&str, &str, Value); 4] = [
            (
                "/apis/apps/v1/namespaces/default/deployments",
                "/apis/apps/v1/namespaces/default/deployments/gen-dep",
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "gen-dep", "namespace": "default"},
                    "spec": {
                        "selector": {"matchLabels": {"app": "gen"}},
                        "template": {
                            "metadata": {"labels": {"app": "gen"}},
                            "spec": {"containers": [{"name": "app", "image": "busybox:1.36"}]}
                        }
                    }
                }),
            ),
            (
                "/apis/apps/v1/namespaces/default/replicasets",
                "/apis/apps/v1/namespaces/default/replicasets/gen-rs",
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "metadata": {"name": "gen-rs", "namespace": "default"},
                    "spec": {
                        "selector": {"matchLabels": {"app": "gen"}},
                        "template": {
                            "metadata": {"labels": {"app": "gen"}},
                            "spec": {"containers": [{"name": "app", "image": "busybox:1.36"}]}
                        }
                    }
                }),
            ),
            (
                "/apis/apps/v1/namespaces/default/daemonsets",
                "/apis/apps/v1/namespaces/default/daemonsets/gen-ds",
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "DaemonSet",
                    "metadata": {"name": "gen-ds", "namespace": "default"},
                    "spec": {
                        "selector": {"matchLabels": {"app": "gen"}},
                        "template": {
                            "metadata": {"labels": {"app": "gen"}},
                            "spec": {"containers": [{"name": "app", "image": "busybox:1.36"}]}
                        }
                    }
                }),
            ),
            (
                "/apis/apps/v1/namespaces/default/statefulsets",
                "/apis/apps/v1/namespaces/default/statefulsets/gen-sts",
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "StatefulSet",
                    "metadata": {"name": "gen-sts", "namespace": "default"},
                    "spec": {
                        "serviceName": "gen-svc",
                        "selector": {"matchLabels": {"app": "gen"}},
                        "template": {
                            "metadata": {"labels": {"app": "gen"}},
                            "spec": {"containers": [{"name": "app", "image": "busybox:1.36"}]}
                        }
                    }
                }),
            ),
        ];

        for (create_path, item_path, body) in workloads {
            let (code, mut obj) = rest_call(&api, &id, Method::Post, create_path, None, Some(body));
            assert_eq!(code, 201, "{create_path}: {obj}");
            assert_eq!(obj["metadata"]["generation"], 1);
            obj["spec"]["template"]["spec"]["securityContext"]["supplementalGroups"] = json!([]);
            obj["spec"]["template"]["spec"]["nodeSelector"] = json!({});
            let (code, after) = rest_call(&api, &id, Method::Put, item_path, None, Some(obj));
            assert_eq!(code, 200, "{item_path}: {after}");
            assert_eq!(
                after["metadata"]["generation"], 1,
                "{item_path} generation must stay 1 on empty supplementalGroups/nodeSelector"
            );
        }
    }

    /// R3 P2-a & P2-b: explicitly empty forbidden lists on `/ephemeralcontainers`
    /// return 422 Forbidden, and default-disabled `bindMountOptions` is dropped
    /// by the ephemeral strategy before persistence.
    #[test]
    fn r3_p2_a_and_p2_b_ephemeral_empty_lists_and_drop_disabled_fields() {
        let api = ApiPipeline::new(MvccCacher::new());
        let id = Identity::new("system:admin");
        seed_ns(&api, "default");

        let (code, pod) = rest_call(
            &api,
            &id,
            Method::Post,
            "/api/v1/namespaces/default/pods",
            None,
            Some(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "eph-lists", "namespace": "default"},
                "spec": {
                    "volumes": [{"name": "v", "emptyDir": {}}],
                    "containers": [{"name": "app", "image": "busybox:1.36"}]
                }
            })),
        );
        assert_eq!(code, 201, "{pod}");

        // P2-a: explicitly empty ports / resizePolicy / restartPolicyRules -> 422 Forbidden.
        let mut bad = pod.clone();
        bad["spec"]["ephemeralContainers"] = json!([{
            "name": "dbg",
            "image": "busybox:1.36",
            "ports": [],
            "resizePolicy": [],
            "restartPolicyRules": []
        }]);
        let (code, err) = rest_call(
            &api,
            &id,
            Method::Put,
            "/api/v1/namespaces/default/pods/eph-lists/ephemeralcontainers",
            None,
            Some(bad),
        );
        assert_eq!(code, 422, "{err}");
        let causes = err["details"]["causes"].as_array().expect("causes");
        for field in [
            "spec.ephemeralContainers[0].ports",
            "spec.ephemeralContainers[0].resizePolicy",
            "spec.ephemeralContainers[0].restartPolicyRules",
        ] {
            assert!(
                causes
                    .iter()
                    .any(|c| c["reason"] == "FieldValueForbidden" && c["field"] == field),
                "missing Forbidden for {field}: {err}"
            );
        }

        // P2-b: `bindMountOptions` on ephemeral container volumeMount is dropped.
        let mut good = pod;
        good["spec"]["ephemeralContainers"] = json!([{
            "name": "dbg",
            "image": "busybox:1.36",
            "volumeMounts": [{
                "name": "v",
                "mountPath": "/mnt",
                "bindMountOptions": ["ro"]
            }]
        }]);
        let (code, saved) = rest_call(
            &api,
            &id,
            Method::Put,
            "/api/v1/namespaces/default/pods/eph-lists/ephemeralcontainers",
            None,
            Some(good),
        );
        assert_eq!(code, 200, "{saved}");
        assert!(
            saved["spec"]["ephemeralContainers"][0]["volumeMounts"][0]
                .get("bindMountOptions")
                .is_none(),
            "bindMountOptions must be dropped by ephemeral strategy: {saved}"
        );
    }
}
