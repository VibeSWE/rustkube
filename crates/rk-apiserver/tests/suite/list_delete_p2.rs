//! Round-2 audit P2 list / delete divergences (LS7, LS8, LS10, DL6) against
//! upstream `kube-apiserver` v1.37.3 responses.

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};
use crate::crd::{WIDGETS, create_crd, widget};

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req<S: rk_store_api::KvStore>(
    api: &ApiPipeline<S>,
    m: Method,
    p: &str,
    body: Value,
) -> (u16, Value) {
    json_of(call(api, m, p, &body))
}

fn req_accept(api: &ApiPipeline<MvccCacher>, m: Method, p: &str, accept: &str) -> (u16, Value) {
    let id = Identity::new("system:admin").with_group("system:masters");
    let reply = block_on(api.handle(&RestRequest {
        method: m,
        target: p,
        accept,
        content_type: "",
        body: &[],
        identity: &id,
        user_agent: "kubectl/v1.37.3",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    let RestReply::Response(r) = reply else {
        panic!("unexpected streaming reply for {p}");
    };
    let v = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    (r.code, v)
}

/// `(code, reason, message)` of a `400`-style Status reply.
fn fail(api: &ApiPipeline<MvccCacher>, p: &str) -> (u16, String, String) {
    let (c, s) = req(api, Method::Get, p, Value::Null);
    assert_eq!(s["kind"], "Status", "{p}: {s}");
    (
        c,
        s["reason"].as_str().unwrap_or_default().to_owned(),
        s["message"].as_str().unwrap_or_default().to_owned(),
    )
}

fn bad_request(msg: &str) -> (u16, String, String) {
    (400, "BadRequest".to_owned(), msg.to_owned())
}

const DEFAULT_ONLY: &str =
    "is not a known field selector: only \"metadata.name\", \"metadata.namespace\"";

/// LS7: field-label acceptance is upstream's per-kind conversion func
/// (`pkg/apis/core/v1/conversion.go`, `runtime/conversion.go:30-39`).
#[test]
fn ls7_field_label_acceptance_matches_upstream_conversion_funcs() {
    let a = api();
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/ns/configmaps",
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm1"}}),
    );
    assert_eq!(c, 201, "{o}");
    // The field label is not trimmed.
    assert_eq!(
        fail(
            &a,
            "/api/v1/namespaces/ns/configmaps?fieldSelector=%20metadata.name%3Dcm1"
        ),
        bad_request(&format!("\" metadata.name\" {DEFAULT_ONLY}"))
    );
    assert_eq!(
        fail(
            &a,
            "/api/v1/namespaces/ns/configmaps?fieldSelector=metadata.name%3Dn1,%20metadata.namespace%3Dls-g"
        ),
        bad_request(&format!("\" metadata.namespace\" {DEFAULT_ONLY}"))
    );
    // Namespace and Node conversion funcs do not list `metadata.namespace`.
    for p in ["/api/v1/namespaces", "/api/v1/nodes"] {
        assert_eq!(
            fail(&a, &format!("{p}?fieldSelector=metadata.namespace%3D")),
            bad_request("field label not supported: metadata.namespace"),
            "{p}"
        );
    }
    // apps/v1 ReplicaSet has only the default func.
    assert_eq!(
        fail(
            &a,
            "/apis/apps/v1/namespaces/ns/replicasets?fieldSelector=status.replicas%3D0"
        ),
        bad_request(&format!("\"status.replicas\" {DEFAULT_ONLY}"))
    );
    // Still accepted: `metadata.namespace` on default-func cluster-scoped
    // kinds, RC `status.replicas`, Pod `metadata.namespace`.
    for p in [
        "/apis/rbac.authorization.k8s.io/v1/clusterroles?fieldSelector=metadata.namespace%3D",
        "/api/v1/namespaces/ns/replicationcontrollers?fieldSelector=status.replicas%3D0",
        "/api/v1/pods?fieldSelector=metadata.namespace%3Dns",
        "/api/v1/namespaces/ns/configmaps?fieldSelector=metadata.name%3Dcm1",
    ] {
        let (c, l) = req(&a, Method::Get, p, Value::Null);
        assert_eq!(c, 200, "{p}: {l}");
    }
    let (_, l) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/ns/configmaps?fieldSelector=metadata.name%3Dcm1",
        Value::Null,
    );
    assert_eq!(l["items"].as_array().map(Vec::len), Some(1), "{l}");
}

/// LS8: selector error text of upstream `labels.Parse`,
/// `fields.ParseSelector` and the field label conversion funcs.
#[test]
fn ls8_selector_errors_match_upstream_text() {
    let a = api();
    let cases: &[(&str, &str)] = &[
        (
            "/api/v1/namespaces/ns/pods?labelSelector=env%20in%20prod",
            "unable to parse requirement: found 'prod' expected: '('",
        ),
        (
            "/api/v1/namespaces/ns/configmaps?labelSelector=env%3Dprod,",
            "found '', expected: identifier after ','",
        ),
        (
            "/api/v1/namespaces/ns/pods?fieldSelector=bogus%3D1",
            "field label not supported: bogus",
        ),
        (
            "/api/v1/persistentvolumes?fieldSelector=name%3Dx",
            "\"name\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\"",
        ),
        (
            "/api/v1/namespaces/ns/configmaps?fieldSelector=nonsense",
            "invalid selector: 'nonsense'; can't understand 'nonsense'",
        ),
        (
            "/api/v1/namespaces/ns/configmaps?fieldSelector=a%3Db%3Dc",
            "invalid field selector: unescaped character in value: 61",
        ),
        // LS8 R3: field-selector terms are sorted before validation (`fields/selector.go:432`).
        (
            "/api/v1/pods?fieldSelector=z,a",
            "invalid selector: 'z,a'; can't understand 'a'",
        ),
        (
            "/api/v1/pods?fieldSelector=z,a%3Db%3Dc",
            "invalid field selector: unescaped character in value: 61",
        ),
        // LS8 R3: continue-token decode error matches upstream wrapped decoder error (`interfaces.go:375`).
        (
            "/api/v1/configmaps?continue=abc",
            "invalid continue token: continue key is not valid: invalid character 'i' looking for beginning of value",
        ),
        // LS8 R3: non-printing Unicode is quoted with `\uXXXX` (`field/errors.go:131`).
        (
            "/api/v1/pods?labelSelector=k%3Da%E2%80%8Bb",
            "unable to parse requirement: values[0][k]: Invalid value: \"a\\u200bb\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
        ),
    ];
    for (p, msg) in cases {
        assert_eq!(fail(&a, p), bad_request(msg), "{p}");
    }
    // Watches share the parser.
    assert_eq!(
        fail(
            &a,
            "/api/v1/namespaces/ns/pods?watch=true&labelSelector=env%20in%20prod"
        ),
        bad_request("unable to parse requirement: found 'prod' expected: '('")
    );
    // LS8 R3: `resourceVersionMatch=Bogus` returns 422 with ListOptions envelope,
    // structured cause, and `""` in supported values (`validation.go:41`).
    let (c, s) = req(
        &a,
        Method::Get,
        "/api/v1/configmaps?resourceVersion=1&resourceVersionMatch=Bogus",
        Value::Null,
    );
    assert_eq!(c, 422, "{s}");
    assert_eq!(s["reason"], "Invalid", "{s}");
    assert_eq!(
        s["message"],
        "ListOptions.meta.k8s.io \"\" is invalid: resourceVersionMatch: Unsupported value: \"Bogus\": supported values: \"Exact\", \"NotOlderThan\", \"\"",
        "{s}"
    );
    assert_eq!(s["details"]["group"], "meta.k8s.io", "{s}");
    assert_eq!(s["details"]["kind"], "ListOptions", "{s}");
    assert_eq!(
        s["details"]["causes"][0],
        json!({
            "reason": "FieldValueNotSupported",
            "message": "Unsupported value: \"Bogus\": supported values: \"Exact\", \"NotOlderThan\", \"\"",
            "field": "resourceVersionMatch"
        }),
        "{s}"
    );
    // LS8 R3: `as=PartialObjectMetadata` on a list returns 406 naming the list type
    // (`endpoints/handlers/response.go:418`), and `as=PartialObjectMetadataList` on
    // a single object returns 406 naming the object type (`response.go:438`).
    let (c, s) = req_accept(
        &a,
        Method::Get,
        "/api/v1/configmaps",
        "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1",
    );
    assert_eq!(c, 406, "{s}");
    assert_eq!(s["reason"], "NotAcceptable", "{s}");
    assert_eq!(
        s["message"],
        "you requested PartialObjectMetadata, but the requested object is a list (*core.ConfigMapList)",
        "{s}"
    );
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/ns/configmaps",
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "pm1"}}),
    );
    assert_eq!(c, 201, "{o}");
    let (c, s) = req_accept(
        &a,
        Method::Get,
        "/api/v1/namespaces/ns/configmaps/pm1",
        "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
    );
    assert_eq!(c, 406, "{s}");
    assert_eq!(s["reason"], "NotAcceptable", "{s}");
    assert_eq!(
        s["message"],
        "you requested PartialObjectMetadataList, but the requested object is not a list (*core.ConfigMap)",
        "{s}"
    );
}

/// LS10: `namespaces` is only served at the cluster path, empty path segments
/// (`//`) are 404, and extra segments after `/status` or `/finalize` are 404.
#[test]
fn ls10_namespaces_under_a_namespace_is_404() {
    let a = api();
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ls-a"}}),
    );
    assert_eq!(c, 201, "{o}");
    for p in [
        "/api/v1/namespaces/ls-a/namespaces",
        "/api/v1/namespaces/ls-a/namespaces/ls-a",
        "/api/v1/namespaces/ls-a/namespaces/ls-a/status",
        "/api/v1/watch/namespaces/ls-a/namespaces",
        "/api/v1/namespaces/ls-a/nodes",
        // LS10 R3 (`installer.go:503,534`):
        "/api/v1/namespaces//nodes",
        "/api/v1/namespaces/ls-a/status/extra",
        "/api/v1/namespaces/ls-a/finalize/extra",
    ] {
        let (c, s) = req(&a, Method::Get, p, Value::Null);
        assert_eq!(c, 404, "{p}: {s}");
        assert_eq!(s["reason"], "NotFound", "{p}: {s}");
    }
    // B1 integration note: nested `/namespaces/{ns}/namespaces/{x}` is 404 for DELETE too.
    for p in [
        "/api/v1/namespaces/review/namespaces/x",
        "/api/v1/namespaces/ls-a/namespaces/ls-a",
    ] {
        let (c, s) = req(&a, Method::Delete, p, Value::Null);
        assert_eq!(c, 404, "DELETE {p}: {s}");
        assert_eq!(s["reason"], "NotFound", "DELETE {p}: {s}");
    }
    // B1 integration note: DELETECOLLECTION does not trim fieldSelector keys (`delete.go:249`).
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/review/configmaps",
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}}),
    );
    assert_eq!(c, 201, "{o}");
    let (c, s) = req(
        &a,
        Method::Delete,
        "/api/v1/namespaces/review/configmaps?fieldSelector=%20metadata.name%3Dx",
        Value::Null,
    );
    assert_eq!(c, 400, "{s}");
    assert_eq!(s["reason"], "BadRequest", "{s}");
    assert_eq!(
        s["message"],
        format!("\" metadata.name\" {DEFAULT_ONLY}"),
        "{s}"
    );
    // Object `x` must still exist after the rejected deletecollection.
    let (c, _) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/review/configmaps/x",
        Value::Null,
    );
    assert_eq!(c, 200);

    // Ordinary namespace GET, `/status` GET, and `/finalize` PUT retain their routes.
    for p in [
        "/api/v1/namespaces",
        "/api/v1/namespaces/ls-a",
        "/api/v1/namespaces/ls-a/status",
    ] {
        let (c, s) = req(&a, Method::Get, p, Value::Null);
        assert_eq!(c, 200, "{p}: {s}");
    }
    let (c, fin) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ls-a/finalize",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ls-a"}}),
    );
    assert_eq!(c, 200, "{fin}");
}

/// DL6: `DELETE` returns the deleted object stamped with the delete
/// transaction's `resourceVersion` (`etcd3/store.go:462`) for every store
/// upstream builds with `ReturnDeletedObject: true`, and a `Status` otherwise
/// (including custom resources).
#[test]
fn dl6_delete_reply_matches_upstream_return_deleted_object() {
    let a = api();
    let objects: &[(&str, &str, Value)] = &[
        (
            "/api/v1/namespaces/ns/serviceaccounts",
            "ServiceAccount",
            json!({"apiVersion": "v1", "kind": "ServiceAccount",
                   "metadata": {"name": "u1", "labels": {"x": "1"}}}),
        ),
        (
            "/api/v1/namespaces/ns/resourcequotas",
            "ResourceQuota",
            json!({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "u1"},
                   "spec": {"hard": {"pods": "1"}}}),
        ),
        (
            "/api/v1/namespaces/ns/podtemplates",
            "PodTemplate",
            json!({"apiVersion": "v1", "kind": "PodTemplate", "metadata": {"name": "u1"},
                   "template": {"metadata": {"labels": {"a": "b"}},
                                "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}),
        ),
        (
            "/api/v1/namespaces/ns/persistentvolumeclaims",
            "PersistentVolumeClaim",
            json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "u1"},
                   "spec": {"accessModes": ["ReadWriteOnce"],
                            "resources": {"requests": {"storage": "1Gi"}}}}),
        ),
        (
            "/api/v1/persistentvolumes",
            "PersistentVolume",
            json!({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "u1"},
                   "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"],
                            "hostPath": {"path": "/tmp/u1"}}}),
        ),
        (
            "/api/v1/namespaces/ns/pods",
            "Pod",
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "u1"},
                   "spec": {"containers": [{"name": "c", "image": "busybox"}]}}),
        ),
        (
            "/api/v1/namespaces/ns/services",
            "Service",
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "u1"},
                   "spec": {"ports": [{"port": 80}]}}),
        ),
        (
            "/api/v1/namespaces/ns/configmaps",
            "Status",
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "u1"}}),
        ),
    ];
    for (coll, want_kind, body) in objects {
        let (c, o) = req(&a, Method::Post, coll, body.clone());
        assert_eq!(c, 201, "{coll}: {o}");
        let pre_rv: u64 = o["metadata"]["resourceVersion"]
            .as_str()
            .expect("create rv")
            .parse()
            .unwrap();
        // Dry-run DELETE keeps the pre-delete revision without removing the object.
        if *want_kind != "Status" {
            let (c, dry) = req(
                &a,
                Method::Delete,
                &format!("{coll}/u1?dryRun=All"),
                Value::Null,
            );
            assert_eq!(c, 200, "{coll} dryRun: {dry}");
            assert_eq!(dry["kind"], *want_kind, "{coll} dryRun: {dry}");
            let dry_rv: u64 = dry["metadata"]["resourceVersion"]
                .as_str()
                .expect("dryRun rv")
                .parse()
                .unwrap();
            assert_eq!(dry_rv, pre_rv, "{coll} dryRun should keep pre-delete rv");
        }
        let (c, d) = req(&a, Method::Delete, &format!("{coll}/u1"), Value::Null);
        assert_eq!(c, 200, "{coll}: {d}");
        assert_eq!(d["kind"], *want_kind, "{coll}: {d}");
        if *want_kind == "Status" {
            assert_eq!(d["status"], "Success", "{d}");
            assert_eq!(d["details"]["name"], "u1", "{d}");
        } else {
            assert_eq!(d["metadata"]["name"], "u1", "{d}");
            // P1 DL6 (`etcd3/store.go:462`): immediate DELETE stamps the
            // returned object with the delete transaction's revision (> pre-delete).
            let del_rv: u64 = d["metadata"]["resourceVersion"]
                .as_str()
                .expect("delete rv")
                .parse()
                .unwrap();
            assert!(
                del_rv > pre_rv,
                "{coll}: DELETE returned stale resourceVersion {del_rv} (pre-delete was {pre_rv})"
            );
        }
    }

    // Custom resources: `Status{Success}` naming group and plural.
    let a = crate::crd::api();
    create_crd(&a);
    let (c, o) = req(&a, Method::Post, WIDGETS, widget("w1", 1));
    assert_eq!(c, 201, "{o}");
    let (c, d) = req(&a, Method::Delete, &format!("{WIDGETS}/w1"), Value::Null);
    assert_eq!(c, 200, "{d}");
    assert_eq!(d["kind"], "Status", "{d}");
    assert_eq!(d["status"], "Success", "{d}");
    assert_eq!(
        (
            &d["details"]["name"],
            &d["details"]["group"],
            &d["details"]["kind"]
        ),
        (&json!("w1"), &json!("example.com"), &json!("widgets")),
        "{d}"
    );
    assert_eq!(d["details"]["uid"], o["metadata"]["uid"], "{d}");
}

/// R4 P1 (`registry/generic/registry/store.go:1431` `DeleteCollection`):
/// collection DELETE returns items as originally listed (snapshot RV <= list
/// snapshot RV), NOT re-stamped with each item's post-delete transaction RV,
/// for both built-ins (including `ReturnDeletedObject: true` and `false`) and
/// custom resources; named DELETE still stamps the delete transaction RV.
#[test]
fn dl6_collection_delete_returns_listed_snapshot_items_for_builtin_and_cr() {
    let a = crate::crd::api();
    create_crd(&a);

    let parse_rv = |v: &Value| -> u64 {
        v["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_else(|| panic!("missing resourceVersion in {v}"))
            .parse()
            .unwrap()
    };

    // Built-in ConfigMaps (`ReturnDeletedObject: false`) and ServiceAccounts (`true`).
    let collections: &[(&str, Value, Value)] = &[
        (
            "/api/v1/namespaces/ns/configmaps",
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "dc-1"}, "data": {"k": "1"}}),
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "dc-2"}, "data": {"k": "2"}}),
        ),
        (
            "/api/v1/namespaces/ns/serviceaccounts",
            json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "sa-1"}}),
            json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "sa-2"}}),
        ),
        (WIDGETS, widget("w-dc-1", 1), widget("w-dc-2", 2)),
    ];

    for (coll, first, second) in collections {
        let (c1, o1) = req(&a, Method::Post, coll, first.clone());
        assert_eq!(c1, 201, "{coll} first: {o1}");
        let (c2, o2) = req(&a, Method::Post, coll, second.clone());
        assert_eq!(c2, 201, "{coll} second: {o2}");
        let mut expected_rvs = std::collections::BTreeMap::new();
        expected_rvs.insert(
            o1["metadata"]["name"].as_str().unwrap().to_owned(),
            parse_rv(&o1),
        );
        expected_rvs.insert(
            o2["metadata"]["name"].as_str().unwrap().to_owned(),
            parse_rv(&o2),
        );

        let (cd, list) = req(&a, Method::Delete, coll, Value::Null);
        assert_eq!(cd, 200, "DELETE {coll}: {list}");
        let list_rv = parse_rv(&list);
        let items = list["items"].as_array().expect("items array");
        assert_eq!(items.len(), 2, "DELETE {coll}: {list}");
        for item in items {
            let name = item["metadata"]["name"].as_str().unwrap();
            let item_rv = parse_rv(item);
            let pre_rv = expected_rvs[name];
            assert_eq!(
                item_rv, pre_rv,
                "{coll}/{name}: DeleteCollection must return originally listed RV {pre_rv}, got {item_rv} (list RV {list_rv})"
            );
            assert!(
                item_rv <= list_rv,
                "{coll}/{name}: item RV {item_rv} must not exceed list snapshot RV {list_rv}"
            );
        }

        // Confirm all items were actually removed from storage.
        let (cg, after) = req(&a, Method::Get, coll, Value::Null);
        assert_eq!(cg, 200, "GET {coll}: {after}");
        assert!(
            after["items"].as_array().unwrap().is_empty(),
            "{coll}: expected empty collection after DeleteCollection: {after}"
        );
    }
}

/// R5 P1-4 (`registry/generic/registry/store.go:1353,1431`):
/// when a listed item is concurrently deleted before `DeleteCollection`'s
/// per-item delete runs (so per-item delete gets `404 NotFound`), upstream
/// ignores the `NotFound` and still includes every originally listed item in
/// the reply — for both built-ins and custom resources.
/// Deterministic zero-sleep race via `FaultStore::hook` on `list_page`.
#[test]
fn dl6_collection_delete_includes_concurrently_deleted_items_builtin_and_cr() {
    use std::sync::Arc;

    let fs = crate::r4::FaultStore::default();
    let a = ApiPipeline::new(fs.clone()).with_crds();
    let peer = Arc::new(ApiPipeline::new(fs.inner.clone()).with_crds());
    create_crd(&a);

    let parse_rv = |v: &Value| -> u64 {
        v["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_else(|| panic!("missing resourceVersion in {v}"))
            .parse()
            .unwrap()
    };

    let cases: &[(&str, &str, &str, Value, Value)] = &[
        (
            "/api/v1/namespaces/ns/configmaps",
            "/registry/configmaps/ns/",
            "/api/v1/namespaces/ns/configmaps/race-1",
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "race-1"}, "data": {"k": "1"}}),
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "race-2"}, "data": {"k": "2"}}),
        ),
        (
            WIDGETS,
            "/registry/crds/example.com/widgets/default/",
            "/apis/example.com/v1/namespaces/default/widgets/w-race-1",
            widget("w-race-1", 1),
            widget("w-race-2", 2),
        ),
    ];

    for (coll, list_prefix, race_item_path, first, second) in cases {
        let (c1, o1) = req(&a, Method::Post, coll, first.clone());
        assert_eq!(c1, 201, "{coll} first: {o1}");
        let (c2, o2) = req(&a, Method::Post, coll, second.clone());
        assert_eq!(c2, 201, "{coll} second: {o2}");
        let rv1 = parse_rv(&o1);
        let rv2 = parse_rv(&o2);
        let name1 = o1["metadata"]["name"].as_str().unwrap().to_owned();
        let name2 = o2["metadata"]["name"].as_str().unwrap().to_owned();

        // Delete the first item synchronously right after `list_page` returns,
        // so `DeleteCollection`'s per-item delete deterministically hits 404.
        let peer_c = Arc::clone(&peer);
        let del_path = (*race_item_path).to_owned();
        fs.hook((*list_prefix).to_owned(), move || {
            let (dc, db) = req(&peer_c, Method::Delete, &del_path, Value::Null);
            assert_eq!(dc, 200, "concurrent delete {del_path}: {db}");
        });

        let (cd, list) = req(&a, Method::Delete, coll, Value::Null);
        assert_eq!(cd, 200, "DELETE {coll}: {list}");
        assert_eq!(
            fs.hooks_left(),
            0,
            "{coll}: list_page race hook must have fired"
        );
        let list_rv = parse_rv(&list);
        let items = list["items"].as_array().expect("items array");
        let got: std::collections::BTreeMap<String, u64> = items
            .iter()
            .map(|it| {
                (
                    it["metadata"]["name"].as_str().unwrap().to_owned(),
                    parse_rv(it),
                )
            })
            .collect();
        assert_eq!(
            got.len(),
            2,
            "{coll}: DeleteCollection must still return concurrently-deleted item (got {got:?})"
        );
        assert_eq!(got[&name1], rv1, "{coll}/{name1} snapshot RV");
        assert_eq!(got[&name2], rv2, "{coll}/{name2} snapshot RV");
        assert!(
            rv1 <= list_rv && rv2 <= list_rv,
            "{coll}: list_rv={list_rv}"
        );
    }
}
