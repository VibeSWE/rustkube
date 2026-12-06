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

use bytes::Bytes;
use rk_api_apps::DaemonSet;
use rk_api_core::core_v1::{Container, PodSpec, PodTemplateSpec};
use rk_api_meta::{LabelSelector, ObjectMeta, Time};
use rk_apiserver::ApiPipeline;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};
use crate::crd::{WIDGETS, api as crd_api, create_crd, widget};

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

#[test]
fn cr_put_uid_mismatch_is_a_uid_precondition_conflict() {
    let a = crd_api();
    create_crd(&a);
    let (c, _) = req(&a, Method::Post, WIDGETS, widget("w1", 2));
    assert_eq!(c, 201);
    let path = format!("{WIDGETS}/w1");
    let (_, live) = req(&a, Method::Get, &path, Value::Null);
    let uid = live["metadata"]["uid"].as_str().unwrap().to_owned();
    let want = |pre: &str, have: &str| {
        format!(
            "Operation cannot be fulfilled on widgets.example.com \"w1\": StorageError: invalid object, Code: 4, Key: /registry/crds/example.com/widgets/default/w1, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {pre}, UID in object meta: {have}"
        )
    };

    // Main CR PUT with wrong uid -> 409 Conflict UID precondition.
    let mut bad = live.clone();
    bad["metadata"]["uid"] = json!("00000000-0000-0000-0000-000000000000");
    let (c, st) = req(&a, Method::Put, &path, bad.clone());
    assert_eq!(c, 409, "{st}");
    assert_eq!(st["reason"], "Conflict");
    assert_eq!(
        st["message"],
        want("00000000-0000-0000-0000-000000000000", &uid)
    );
    assert_eq!(
        st["details"],
        json!({"name": "w1", "group": "example.com", "kind": "widgets"})
    );

    // Precondition runs before stale-RV and missing-RV checks.
    bad["metadata"]["resourceVersion"] = json!("1");
    let (c, st) = req(&a, Method::Put, &path, bad.clone());
    assert_eq!(
        (c, st["message"].clone()),
        (
            409,
            json!(want("00000000-0000-0000-0000-000000000000", &uid))
        )
    );
    bad["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    bad["metadata"]["uid"] = json!("wrong-uid");
    let (c, st) = req(&a, Method::Put, &path, bad);
    assert_eq!(
        (c, st["message"].clone()),
        (409, json!(want("wrong-uid", &uid)))
    );

    // `/status` PUT enforces the same UID precondition.
    let mut status_bad = live.clone();
    status_bad["metadata"]["uid"] = json!("status-wrong");
    status_bad["status"] = json!({"phase": "Ready"});
    let (c, st) = req(&a, Method::Put, &format!("{path}/status"), status_bad);
    assert_eq!(
        (c, st["message"].clone()),
        (409, json!(want("status-wrong", &uid)))
    );

    // `/scale` PUT enforces the same UID precondition.
    let (c, st) = req(
        &a,
        Method::Put,
        &format!("{path}/scale"),
        json!({
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": {"name": "w1", "namespace": "default", "uid": "scale-wrong"},
            "spec": {"replicas": 4}
        }),
    );
    assert_eq!(
        (c, st["message"].clone()),
        (409, json!(want("scale-wrong", &uid)))
    );

    // Matching UID and empty UID still update cleanly.
    let (c, updated) = req(&a, Method::Put, &path, live);
    assert_eq!(c, 200, "{updated}");
    let mut no_uid = updated;
    no_uid["metadata"].as_object_mut().unwrap().remove("uid");
    no_uid["spec"]["size"] = json!(5);
    let (c, st) = req(&a, Method::Put, &path, no_uid);
    assert_eq!(c, 200, "{st}");

    // Missing CR with wrong UID stays 404 (AllowCreateOnUpdate = false).
    let (c, _) = req(
        &a,
        Method::Put,
        &format!("{WIDGETS}/missing"),
        json!({"apiVersion": "example.com/v1", "kind": "Widget",
               "metadata": {"name": "missing", "uid": "zzz", "resourceVersion": "1"},
               "spec": {"size": 1}}),
    );
    assert_eq!(c, 404);

    // PATCH carries no UID precondition: changing metadata.uid is 422 immutable.
    let (c, st) = merge_patch(&a, &path, &json!({"metadata": {"uid": "zzz"}}));
    assert_eq!(c, 422, "{st}");
    assert_eq!(
        st["message"],
        r#"Widget.example.com "w1" is invalid: metadata.uid: Invalid value: "zzz": field is immutable"#
    );
}

#[test]
fn daemonset_patch_unparsable_template_generation_rejected() {
    let a = api();
    let (c, _) = req(&a, Method::Post, DSS, ds("pbad", Some("3")));
    assert_eq!(c, 201);
    let path = format!("{DSS}/pbad");

    // Merge PATCH and JSON PATCH -> 422 Invalid on field "patch"
    // (upstream `jsonPatcher.applyPatchToCurrentObject`, `patch.go:349-358`).
    for bad in ["abc", "", "99999999999999999999"] {
        let (c, st) = merge_patch(
            &a,
            &path,
            &json!({"metadata": {"annotations": {"deprecated.daemonset.template.generation": bad}}}),
        );
        assert_eq!(c, 422, "merge {bad:?}: {st}");
        assert_eq!(st["reason"], "Invalid");
        let got = causes(&st);
        assert_eq!(got.len(), 1, "{st}");
        assert_eq!(got[0].0, "patch");
        assert!(
            got[0]
                .1
                .contains(&format!("strconv.ParseInt: parsing {bad:?}:")),
            "{st}"
        );
    }

    let jpatch = json!([
        {"op": "replace", "path": "/metadata/annotations/deprecated.daemonset.template.generation", "value": "abc"}
    ]);
    let (c, st) = json_of(call_raw(
        &a,
        Method::Patch,
        &path,
        jpatch.to_string().as_bytes(),
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(c, 422, "{st}");
    assert_eq!(st["reason"], "Invalid");
    assert_eq!(causes(&st)[0].0, "patch");
    assert!(
        causes(&st)[0]
            .1
            .contains(r#"strconv.ParseInt: parsing "abc": invalid syntax"#),
        "{st}"
    );

    // `/status` merge PATCH also rejects an unparsable annotation with 422.
    let (c, st) = merge_patch(
        &a,
        &format!("{path}/status"),
        &json!({"metadata": {"annotations": {"deprecated.daemonset.template.generation": "abc"}}}),
    );
    assert_eq!(c, 422, "{st}");
    assert_eq!(st["reason"], "Invalid");

    // Strategic Merge PATCH -> 500 raw conversion error
    // (upstream `smpPatcher.applyPatchToCurrentObject`, `patch.go:472-475`).
    let smp =
        json!({"metadata": {"annotations": {"deprecated.daemonset.template.generation": "abc"}}});
    let (c, st) = json_of(call_raw(
        &a,
        Method::Patch,
        &path,
        smp.to_string().as_bytes(),
        "application/strategic-merge-patch+json",
        "application/json",
    ));
    assert_eq!(c, 500, "{st}");
    assert_eq!(
        st["message"],
        r#"strconv.ParseInt: parsing "abc": invalid syntax"#
    );

    // Server-Side Apply -> 500 conversion error
    // (upstream `structuredMergeManager.Apply`, `structuredmerge.go:177-180`).
    let ssa = json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {
            "name": "pbad",
            "namespace": "ns",
            "annotations": {"deprecated.daemonset.template.generation": "abc"}
        }
    });
    let (c, st) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{path}?fieldManager=tester&force=true"),
        ssa.to_string().as_bytes(),
        "application/apply-patch+yaml",
        "application/json",
    ));
    assert_eq!(c, 500, "{st}");
    assert!(
        st["message"]
            .as_str()
            .unwrap()
            .contains(r#"strconv.ParseInt: parsing "abc": invalid syntax"#),
        "{st}"
    );

    // Stored DaemonSet is untouched after all rejected patches.
    let (c, got) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(template_generation(&got), "3");
}

#[test]
fn daemonset_template_generation_uses_semantic_equality() {
    let a = api();
    let mut body = ds("dsem", None);
    body["spec"]["template"]["spec"]["containers"][0]["resources"] = json!({
        "requests": {"cpu": "1000m"},
        "limits": {"memory": "1Gi"}
    });
    let (c, created) = req(&a, Method::Post, DSS, body);
    assert_eq!(c, 201, "{created}");
    assert_eq!(template_generation(&created), "1");
    assert_eq!(created["metadata"]["generation"], 1);

    // Semantically equivalent PUT ("1000m" == "1", "1Gi" == "1024Mi",
    // nil vs empty annotations/nodeSelector) must NOT bump templateGeneration
    // or metadata.generation.
    let path = format!("{DSS}/dsem");
    let mut equiv = created;
    equiv["spec"]["template"]["metadata"]["annotations"] = json!({});
    equiv["spec"]["template"]["spec"]["nodeSelector"] = json!({});
    equiv["spec"]["template"]["spec"]["containers"][0]["resources"] = json!({
        "requests": {"cpu": "1"},
        "limits": {"memory": "1024Mi"}
    });
    let (c, out) = req(&a, Method::Put, &path, equiv);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "1");
    assert_eq!(out["metadata"]["generation"], 1);

    // Real quantity change bumps both templateGeneration and metadata.generation.
    let mut changed = out;
    changed["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"] =
        json!("500m");
    let (c, out) = req(&a, Method::Put, &path, changed);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "2");
    assert_eq!(out["metadata"]["generation"], 2);
}

#[test]
fn legacy_daemonset_without_template_generation_annotation() {
    let a = api();
    let labels = [("a".to_owned(), "b".to_owned())];
    let mut legacy = DaemonSet {
        metadata: ObjectMeta {
            name: "leg".to_owned(),
            namespace: "ns".to_owned(),
            uid: "11111111-1111-1111-1111-111111111111".to_owned(),
            generation: 1,
            creation_timestamp: Time::from_unix_seconds(1_700_000_000),
            annotations: None,
            ..ObjectMeta::default()
        },
        spec: rk_api_apps::apps_v1::DaemonSetSpec {
            selector: Some(Box::new(LabelSelector {
                match_labels: Some(labels.clone().into()),
                ..LabelSelector::default()
            })),
            template: PodTemplateSpec {
                metadata: ObjectMeta {
                    labels: Some(labels.into()),
                    ..ObjectMeta::default()
                },
                spec: PodSpec {
                    containers: Some(vec![Container {
                        name: "c".to_owned(),
                        image: "nginx".to_owned(),
                        ..Container::default()
                    }]),
                    ..PodSpec::default()
                },
            },
            ..rk_api_apps::apps_v1::DaemonSetSpec::default()
        },
        ..DaemonSet::default()
    };
    rk_api_apps::defaults::apply_defaults_daemon_set(&mut legacy);
    assert!(legacy.metadata.annotations.is_none());

    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&legacy, &mut raw).unwrap();
    block_on(a.store().txn(TxnRequest {
        key: Bytes::from_static(b"/registry/daemonsets/ns/leg"),
        expect: ExpectRev::Absent,
        op: WriteOp::Put {
            value: Bytes::from(raw),
            ttl_secs: None,
            rv_offset: None,
        },
        return_flags: TxnReturnFlags {
            return_prev: false,
            return_current: false,
        },
    }))
    .unwrap();

    let path = format!("{DSS}/leg");
    // GET surfaces "0" (Convert_v1_DaemonSet_To_apps_DaemonSet reads missing
    // as 0, Convert_apps_DaemonSet_To_v1_DaemonSet always writes it).
    let (c, mut got) = req(&a, Method::Get, &path, Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(template_generation(&got), "0");

    // PUT without template change keeps "0" (even if client sends "99"),
    // matching upstream PrepareForUpdate (strategy.go:93, 106-113).
    got["metadata"]["annotations"]["deprecated.daemonset.template.generation"] = json!("99");
    let (c, out) = req(&a, Method::Put, &path, got);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "0");
    assert_eq!(out["metadata"]["generation"], 1);

    // `/status` PUT keeps "0".
    let mut st_upd = out;
    st_upd["metadata"]["annotations"]["deprecated.daemonset.template.generation"] = json!("77");
    let (c, out) = req(&a, Method::Put, &format!("{path}/status"), st_upd);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "0");

    // Non-template spec change bumps metadata.generation but keeps "0".
    let mut spec_upd = out;
    spec_upd["spec"]["minReadySeconds"] = json!(5);
    let (c, out) = req(&a, Method::Put, &path, spec_upd);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "0");
    assert_eq!(out["metadata"]["generation"], 2);

    // Template change bumps 0 -> "1" and metadata.generation 2 -> 3.
    let mut tpl_upd = out;
    tpl_upd["spec"]["template"]["spec"]["containers"][0]["image"] = json!("nginx:2");
    let (c, out) = req(&a, Method::Put, &path, tpl_upd);
    assert_eq!(c, 200, "{out}");
    assert_eq!(template_generation(&out), "1");
    assert_eq!(out["metadata"]["generation"], 3);
}
