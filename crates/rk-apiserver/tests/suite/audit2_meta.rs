//! Regression tests for the round-2 upstream-correctness audit batch
//! A2-P2-META (object metadata and workload bookkeeping), each pinned to the
//! status code and body upstream v1.37.3 returns:
//!
//! * WV8 / DL8 / EK3: `metadata.finalizers` names follow
//!   `pkg/apis/core/validation` (`validateKubeFinalizerName`) on core-flavour
//!   kinds, and the apimachinery rules only on generic ones (Lease);
//! * WV9 / DL11: a PUT body `metadata.uid` is a storage UID precondition
//!   (409), not an immutable-field error (422, still PATCH's answer);
//! * DL14: `ControllerRevision` validation;
//! * WV6: StatefulSet `volumeClaimTemplates[]` carry `apiVersion` / `kind`;
//! * WV5 / DL12: DaemonSet `deprecated.daemonset.template.generation`.

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};

type Api = ApiPipeline<MvccCacher>;

fn api() -> Api {
    ApiPipeline::new(MvccCacher::new())
}

fn req(a: &Api, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(a, m, p, &body))
}

fn merge_patch(a: &Api, p: &str, body: &Value) -> (u16, Value) {
    json_of(call_raw(
        a,
        Method::Patch,
        p,
        body.to_string().as_bytes(),
        "application/merge-patch+json",
        "application/json",
    ))
}

/// `(field, message)` of every `details.causes[]` entry.
fn causes(o: &Value) -> Vec<(String, String)> {
    o["details"]["causes"]
        .as_array()
        .map(|cs| {
            cs.iter()
                .map(|c| {
                    (
                        c["field"].as_str().unwrap_or("").to_owned(),
                        c["message"].as_str().unwrap_or("").to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

const CMS: &str = "/api/v1/namespaces/ns/configmaps";
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";
const DSS: &str = "/apis/apps/v1/namespaces/ns/daemonsets";
const STSS: &str = "/apis/apps/v1/namespaces/ns/statefulsets";
const CRS: &str = "/apis/apps/v1/namespaces/ns/controllerrevisions";
const NOT_STANDARD: &str = "name is neither a standard finalizer name nor is it fully qualified";

fn cm(name: &str, finalizers: &Value) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "finalizers": finalizers}})
}

#[test]
fn unqualified_non_standard_finalizers_are_rejected_on_core_kinds() {
    let a = api();
    // Upstream: apimachinery `ValidateFinalizers` at `metadata.finalizers`,
    // then `validateKubeFinalizerName` per index.
    let (c, o) = req(
        &a,
        Method::Post,
        CMS,
        cm(
            "a",
            &json!(["foo", "bad finalizer", "x.io/ok", "kubernetes", "orphan"]),
        ),
    );
    assert_eq!(c, 422, "{o}");
    let got = causes(&o);
    assert_eq!(got.len(), 3, "{o}");
    assert_eq!(got[0].0, "metadata.finalizers");
    assert!(
        got[0]
            .1
            .starts_with(r#"Invalid value: "bad finalizer": name part must consist"#)
    );
    assert_eq!(
        got[1],
        (
            "metadata.finalizers[0]".to_owned(),
            format!(r#"Invalid value: "foo": {NOT_STANDARD}"#)
        )
    );
    assert_eq!(
        got[2],
        (
            "metadata.finalizers[1]".to_owned(),
            format!(r#"Invalid value: "bad finalizer": {NOT_STANDARD}"#)
        )
    );
    // Standard and qualified names are fine.
    let (c, o) = req(
        &a,
        Method::Post,
        CMS,
        cm("b", &json!(["kubernetes", "x.io/a"])),
    );
    assert_eq!(c, 201, "{o}");

    // Update: `ValidateObjectMetaUpdate` and `ValidateConfigMap` both report
    // the name; declarative-validation filtering keeps one cause.
    let (_, mut b) = req(&a, Method::Get, &format!("{CMS}/b"), Value::Null);
    b["metadata"]["finalizers"] = json!(["foo"]);
    let (c, o) = req(&a, Method::Put, &format!("{CMS}/b"), b.clone());
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        o["message"],
        format!(
            r#"ConfigMap "b" is invalid: metadata.finalizers[0]: Invalid value: "foo": {NOT_STANDARD}"#
        )
    );
    assert_eq!(causes(&o).len(), 1, "{o}");
    b["metadata"]["finalizers"] = json!(["bad finalizer"]);
    let (c, o) = req(&a, Method::Put, &format!("{CMS}/b"), b.clone());
    assert_eq!(c, 422, "{o}");
    let fields: Vec<String> = causes(&o).into_iter().map(|(f, _)| f).collect();
    assert_eq!(
        fields,
        ["metadata.finalizers", "metadata.finalizers[0]"],
        "{o}"
    );
    // PATCH reaches the same validation.
    let (c, o) = merge_patch(
        &a,
        &format!("{CMS}/b"),
        &json!({"metadata": {"finalizers": ["foo"]}}),
    );
    assert_eq!(c, 422, "{o}");

    // Deleting an object, then dropping its finalizers, still works.
    let (c, _) = req(&a, Method::Delete, &format!("{CMS}/b"), Value::Null);
    assert_eq!(c, 200);
    let (c, o) = merge_patch(
        &a,
        &format!("{CMS}/b"),
        &json!({"metadata": {"finalizers": null}}),
    );
    assert_eq!(c, 200, "{o}");
}

#[test]
fn generic_kinds_keep_apimachinery_finalizer_rules() {
    // coordination validation calls the apimachinery `ValidateObjectMeta`:
    // an unqualified name is accepted there.
    let a = api();
    let (c, o) = req(
        &a,
        Method::Post,
        LEASES,
        json!({"metadata": {"name": "l", "finalizers": ["foo"]}}),
    );
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["metadata"]["finalizers"], json!(["foo"]));
    let (c, o) = merge_patch(
        &a,
        &format!("{LEASES}/l"),
        &json!({"metadata": {"labels": {"a": "b"}}}),
    );
    assert_eq!(c, 200, "{o}");
}

#[test]
fn put_uid_mismatch_is_a_uid_precondition_conflict() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("m", &json!([]))).0, 201);
    let (_, live) = req(&a, Method::Get, &format!("{CMS}/m"), Value::Null);
    let uid = live["metadata"]["uid"].as_str().unwrap().to_owned();
    let want = |pre: &str, have: &str| {
        format!(
            "Operation cannot be fulfilled on configmaps \"m\": StorageError: invalid object, Code: 4, Key: /registry/configmaps/ns/m, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {pre}, UID in object meta: {have}"
        )
    };
    let mut o = live.clone();
    o["metadata"]["uid"] = json!("00000000-0000-0000-0000-000000000000");
    let (c, st) = req(&a, Method::Put, &format!("{CMS}/m"), o.clone());
    assert_eq!(c, 409, "{st}");
    assert_eq!(st["reason"], "Conflict");
    assert_eq!(
        st["message"],
        want("00000000-0000-0000-0000-000000000000", &uid)
    );
    assert_eq!(st["details"], json!({"name": "m", "kind": "configmaps"}));
    // The precondition is checked before the resourceVersion and before
    // the unconditional-update path.
    o["metadata"]["resourceVersion"] = json!("1");
    let (c, st) = req(&a, Method::Put, &format!("{CMS}/m"), o.clone());
    assert_eq!(
        (c, st["message"].clone()),
        (
            409,
            json!(want("00000000-0000-0000-0000-000000000000", &uid))
        )
    );
    o["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    o["metadata"]["uid"] = json!("x");
    let (c, st) = req(&a, Method::Put, &format!("{CMS}/m"), o);
    assert_eq!((c, st["message"].clone()), (409, json!(want("x", &uid))));
    // The matching uid (or none) still updates.
    let (c, st) = req(&a, Method::Put, &format!("{CMS}/m"), live.clone());
    assert_eq!(c, 200, "{st}");
    // PATCH carries no precondition: the uid change is an immutable field.
    let (c, st) = merge_patch(
        &a,
        &format!("{CMS}/m"),
        &json!({"metadata": {"uid": "zzz"}}),
    );
    assert_eq!(c, 422, "{st}");
    assert_eq!(
        st["message"],
        r#"ConfigMap "m" is invalid: metadata.uid: Invalid value: "zzz": field is immutable"#
    );
    // Create-on-update compares against the empty object.
    let (c, st) = req(
        &a,
        Method::Put,
        "/api/v1/namespaces/ns/endpoints/newep",
        json!({"metadata": {"name": "newep", "uid": "abc"}}),
    );
    assert_eq!(c, 409, "{st}");
    assert_eq!(
        st["message"],
        "Operation cannot be fulfilled on endpoints \"newep\": StorageError: invalid object, Code: 4, Key: /registry/services/endpoints/ns/newep, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: abc, UID in object meta: "
    );
    // A missing object without create-on-update stays 404.
    let (c, _) = req(
        &a,
        Method::Put,
        &format!("{CMS}/nope"),
        json!({"metadata": {"name": "nope", "uid": "zzz"}}),
    );
    assert_eq!(c, 404);
}

fn ds(name: &str, generation: Option<&str>) -> Value {
    let mut meta = json!({"name": name});
    if let Some(g) = generation {
        meta["annotations"] = json!({"deprecated.daemonset.template.generation": g});
    }
    json!({"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": meta,
           "spec": {"selector": {"matchLabels": {"a": "b"}},
                    "template": {"metadata": {"labels": {"a": "b"}},
                                 "spec": {"containers": [{"name": "c", "image": "nginx"}]}}}})
}

fn template_generation(o: &Value) -> Value {
    o["metadata"]["annotations"]["deprecated.daemonset.template.generation"].clone()
}

#[test]
fn daemonset_template_generation_annotation() {
    let a = api();
    for (name, ann, want) in [
        ("d0", None, "1"),
        ("d5", Some("5"), "5"),
        ("dz", Some("0"), "1"),
        ("dn", Some("-3"), "1"),
        ("d7", Some("007"), "7"),
    ] {
        let (c, o) = req(&a, Method::Post, DSS, ds(name, ann));
        assert_eq!(c, 201, "{o}");
        assert_eq!(template_generation(&o), want, "{name}");
    }
    for bad in ["abc", ""] {
        let (c, o) = req(&a, Method::Post, DSS, ds("dbad", Some(bad)));
        assert_eq!(c, 400, "{o}");
        assert_eq!(
            o["message"],
            format!(
                "DaemonSet in version \"v1\" cannot be handled as a DaemonSet: strconv.ParseInt: parsing {bad:?}: invalid syntax"
            )
        );
    }
    let path = format!("{DSS}/d5");
    // The request's value is ignored on update.
    let (_, mut o) = req(&a, Method::Get, &path, Value::Null);
    o["metadata"]["annotations"]["deprecated.daemonset.template.generation"] = json!("99");
    let (c, o) = req(&a, Method::Put, &path, o);
    assert_eq!(c, 200, "{o}");
    assert_eq!(template_generation(&o), "5");
    // A template change bumps it (and the generation).
    let mut o = o;
    o["spec"]["template"]["spec"]["containers"][0]["image"] = json!("nginx:2");
    o["metadata"]["annotations"]["deprecated.daemonset.template.generation"] = json!("1");
    let (c, o) = req(&a, Method::Put, &path, o);
    assert_eq!(c, 200, "{o}");
    assert_eq!(template_generation(&o), "6");
    assert_eq!(o["metadata"]["generation"], 2);
    // `/status` keeps it but adopts the other metadata.
    let mut s = o;
    s["metadata"]["annotations"]["deprecated.daemonset.template.generation"] = json!("77");
    s["metadata"]["annotations"]["x"] = json!("y");
    let (c, s) = req(&a, Method::Put, &format!("{path}/status"), s);
    assert_eq!(c, 200, "{s}");
    assert_eq!(
        s["metadata"]["annotations"],
        json!({"deprecated.daemonset.template.generation": "6", "x": "y"})
    );
    // A merge patch cannot move it either.
    let (c, o) = merge_patch(
        &a,
        &path,
        &json!({"metadata": {"annotations": {"deprecated.daemonset.template.generation": null}}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(template_generation(&o), "6");
    // The `/status` uid precondition applies too (apps group in details).
    let (_, mut o) = req(&a, Method::Get, &format!("{DSS}/d0"), Value::Null);
    o["metadata"]["uid"] = json!("zzz");
    let (c, st) = req(&a, Method::Put, &format!("{DSS}/d0/status"), o);
    assert_eq!(c, 409, "{st}");
    assert_eq!(
        st["details"],
        json!({"name": "d0", "group": "apps", "kind": "daemonsets"})
    );
    assert!(
        st["message"]
            .as_str()
            .unwrap()
            .starts_with("Operation cannot be fulfilled on daemonsets.apps \"d0\": StorageError: invalid object, Code: 4, Key: /registry/daemonsets/ns/d0, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: zzz, UID in object meta: "),
        "{st}"
    );
}

#[test]
fn statefulset_volume_claim_templates_carry_type_meta() {
    let a = api();
    let pvc = |name: &str| {
        json!({"metadata": {"name": name},
               "spec": {"accessModes": ["ReadWriteOnce"],
                        "resources": {"requests": {"storage": "1Gi"}}}})
    };
    let mut odd = pvc("data");
    odd["apiVersion"] = json!("foo/v9");
    odd["kind"] = json!("Bar");
    let sts = json!({"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "s"},
        "spec": {"selector": {"matchLabels": {"a": "b"}}, "serviceName": "s",
                 "template": {"metadata": {"labels": {"a": "b"}},
                              "spec": {"containers": [{"name": "c", "image": "nginx"}]}},
                 "volumeClaimTemplates": [odd, pvc("d2")]}});
    let (c, o) = req(&a, Method::Post, STSS, sts);
    assert_eq!(c, 201, "{o}");
    let (_, got) = req(&a, Method::Get, &format!("{STSS}/s"), Value::Null);
    for o in [&o, &got] {
        for t in o["spec"]["volumeClaimTemplates"].as_array().unwrap() {
            assert_eq!(t["apiVersion"], "v1", "{t}");
            assert_eq!(t["kind"], "PersistentVolumeClaim", "{t}");
        }
    }
    // The templates are immutable, but their type meta is not compared.
    let mut upd = got;
    for t in upd["spec"]["volumeClaimTemplates"].as_array_mut().unwrap() {
        t.as_object_mut().unwrap().remove("apiVersion");
        t.as_object_mut().unwrap().remove("kind");
    }
    let (c, o) = req(&a, Method::Put, &format!("{STSS}/s"), upd);
    assert_eq!(c, 200, "{o}");
}

#[test]
fn controller_revision_is_validated() {
    let a = api();
    let cr = |name: &str, data: Option<Value>| {
        let mut o = json!({"apiVersion": "apps/v1", "kind": "ControllerRevision",
                           "metadata": {"name": name}, "revision": 1});
        if let Some(d) = data {
            o["data"] = d;
        }
        o
    };
    for (name, data, want) in [
        ("u1", None, "data: Required value: data is mandatory"),
        (
            "u2",
            Some(Value::Null),
            "data: Required value: data is mandatory",
        ),
        (
            "u3",
            Some(json!([])),
            "data: Required value: data must be a valid JSON object",
        ),
        (
            "u4",
            Some(json!("x")),
            "data: Required value: data must be a valid JSON object",
        ),
        (
            "u5",
            Some(json!(5)),
            "data: Required value: data must be a valid JSON object",
        ),
    ] {
        let (c, o) = req(&a, Method::Post, CRS, cr(name, data));
        assert_eq!(c, 422, "{o}");
        assert_eq!(
            o["message"],
            format!("ControllerRevision.apps {name:?} is invalid: {want}")
        );
    }
    let mut neg = cr("u6", Some(json!({"a": 1})));
    neg["revision"] = json!(-1);
    let (c, o) = req(&a, Method::Post, CRS, neg);
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        o["message"],
        r#"ControllerRevision.apps "u6" is invalid: revision: Invalid value: -1: must be greater than or equal to 0"#
    );
    assert_eq!(
        req(&a, Method::Post, CRS, cr("empty", Some(json!({})))).0,
        201
    );
    assert_eq!(
        req(&a, Method::Post, CRS, cr("ok", Some(json!({"a": 1})))).0,
        201
    );
    let (_, live) = req(&a, Method::Get, &format!("{CRS}/ok"), Value::Null);
    let mut o = live.clone();
    o["data"] = json!({"a": 2});
    let (c, st) = req(&a, Method::Put, &format!("{CRS}/ok"), o);
    assert_eq!(c, 422, "{st}");
    assert_eq!(
        st["message"],
        r#"ControllerRevision.apps "ok" is invalid: data: Invalid value: {"a":2}: field is immutable"#
    );
    let mut o = live;
    o["metadata"]["labels"] = json!({"x": "y"});
    assert_eq!(req(&a, Method::Put, &format!("{CRS}/ok"), o).0, 200);
}
