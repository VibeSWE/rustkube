//! Round-2 audit P2 list / delete divergences (LS7, LS8, LS10, DL6) against
//! upstream `kube-apiserver` v1.37.3 responses.

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};
use crate::crd::{WIDGETS, create_crd, widget};

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req(api: &ApiPipeline<MvccCacher>, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(api, m, p, &body))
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
}

/// LS10: `namespaces` is only served at the cluster path.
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
    ] {
        let (c, s) = req(&a, Method::Get, p, Value::Null);
        assert_eq!(c, 404, "{p}: {s}");
        assert_eq!(s["reason"], "NotFound", "{p}: {s}");
    }
    for p in [
        "/api/v1/namespaces",
        "/api/v1/namespaces/ls-a",
        "/api/v1/namespaces/ls-a/status",
    ] {
        let (c, s) = req(&a, Method::Get, p, Value::Null);
        assert_eq!(c, 200, "{p}: {s}");
    }
}

/// DL6: `DELETE` returns the deleted object exactly for the stores upstream
/// builds with `ReturnDeletedObject: true`, and a `Status` otherwise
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
            "/api/v1/namespaces/ns/configmaps",
            "Status",
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "u1"}}),
        ),
    ];
    for (coll, want_kind, body) in objects {
        let (c, o) = req(&a, Method::Post, coll, body.clone());
        assert_eq!(c, 201, "{coll}: {o}");
        let (c, d) = req(&a, Method::Delete, &format!("{coll}/u1"), Value::Null);
        assert_eq!(c, 200, "{coll}: {d}");
        assert_eq!(d["kind"], *want_kind, "{coll}: {d}");
        if *want_kind == "Status" {
            assert_eq!(d["status"], "Success", "{d}");
            assert_eq!(d["details"]["name"], "u1", "{d}");
        } else {
            assert_eq!(d["metadata"]["name"], "u1", "{d}");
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
