//! Regression tests for the Astra 6.2 R2 server-side apply findings over the
//! REST layer (the pure structured-merge-diff regressions — duplicate
//! associative-list groups, `Scale` ownership mapping, timestamps and the
//! escaped `managedFields: []` detection — live in `rk-ssa`'s unit tests).
//!
//! Read / write races reuse the R1 [`GetHookStore`]: a one-shot "concurrent
//! writer" runs right after the apply's read of the object.

use std::collections::BTreeMap;

use rk_apiserver::{ApiPipeline, registry};
use rk_dst::block_on;
use rk_store_api::{KvStore, TxnOutcome, TxnRequest};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::r4::{all_reservations, svc};
use crate::ssa_r1::{
    DEPLOYMENT, DEPS, GetHookStore, MERGE, QUOTAS, SVCS, api, apply, entry, get, managed, send,
    send_json,
};

const CMS: &str = crate::ssa_r1::CMS;

fn rv_of(o: &Value) -> u64 {
    o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Arms `store` so a label PATCH by `labeler` lands on `target` right after
/// the apply's read of `key`; returns the revision that write produces.
fn race_label_patch(store: &GetHookStore, key: String, target: String) -> u64 {
    let next = store.inner.current_revision().0 + 1;
    let side = ApiPipeline::new(store.inner.clone());
    store.arm(key, move || {
        let r = send_json(
            &side,
            Method::Patch,
            &format!("{target}?fieldManager=labeler"),
            &json!({"metadata": {"labels": {"extra": "x"}}}),
        );
        assert_eq!(r.code, 200, "{}", r.body);
        assert_eq!(rv_of(&r.body), next, "the racing write's revision");
    });
    next
}

// ---------------------------------------------------------------------------
// [P1-1] An explicit resourceVersion is checked against the merge input
// ---------------------------------------------------------------------------

#[test]
fn p1_1_explicit_rv_matching_a_racing_write_is_a_conflict() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let cfg = |x: &str, rv: u64| {
        format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  resourceVersion: \"{rv}\"\ndata:\n  x: \"{x}\"\n"
        )
    };
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"1\"\n",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    // The apply reads rev N; the configuration names N+1, which the racing
    // label update produces before the write: never written over it.
    let next = race_label_patch(
        &store,
        registry::CONFIGMAPS.key("ns", "cm"),
        format!("{CMS}/cm"),
    );
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), &cfg("2", next));
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    let o = get(&api, &format!("{CMS}/cm"));
    assert_eq!(o["data"]["x"], "1", "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
    // The configuration naming the revision it is applied to is written.
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        &cfg("3", rv_of(&o)),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "3");
    assert_eq!(r.body["metadata"]["labels"]["extra"], "x");
}

#[test]
fn p1_1_scale_explicit_rv_matching_a_racing_write_is_a_conflict() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let next = race_label_patch(
        &store,
        registry::DEPLOYMENTS.key("ns", "deployment"),
        format!("{DEPS}/deployment"),
    );
    let scale = |rv: u64| {
        format!(
            r#"{{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{{"name":"deployment","resourceVersion":"{rv}"}},"spec":{{"replicas":5}}}}"#
        )
    };
    let target = format!("{DEPS}/deployment/scale?fieldManager=scaler&force=true");
    let r = apply(&api, &target, &scale(next));
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 409, "{}", r.body);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["spec"]["replicas"], 1, "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
    let r = apply(&api, &target, &scale(rv_of(&o)));
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["spec"]["replicas"], 5, "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
}

// ---------------------------------------------------------------------------
// [P1-2] Finalizing a Service through `/status` releases its reservations
// ---------------------------------------------------------------------------

#[test]
fn p1_2_status_finalization_releases_service_reservations() {
    let api = api();
    let mut s = svc("f", "NodePort");
    s["metadata"]["finalizers"] = json!(["example.com/hold"]);
    s["spec"]["ports"][0]["nodePort"] = json!(30111);
    let r = send_json(&api, Method::Post, SVCS, &s);
    assert_eq!(r.code, 201, "{}", r.body);
    let ip = r.body["spec"]["clusterIP"].as_str().unwrap().to_owned();
    assert_eq!(
        all_reservations(&api).len(),
        2,
        "{:?}",
        all_reservations(&api)
    );
    let r = send(&api, Method::Delete, &format!("{SVCS}/f"), b"", "");
    assert!(r.code == 200 || r.code == 202, "{} {}", r.code, r.body);
    assert!(get(&api, &format!("{SVCS}/f"))["metadata"]["deletionTimestamp"].is_string());
    // Clearing the last finalizer through `/status` deletes the Service.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{SVCS}/f/status"),
        &json!({"metadata": {"finalizers": null}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        send(&api, Method::Get, &format!("{SVCS}/f"), b"", "").code,
        404
    );
    assert_eq!(
        all_reservations(&api),
        Vec::<String>::new(),
        "the ClusterIP and NodePort reservations leaked"
    );
    // Both values are immediately reusable.
    let mut n = svc("n", "NodePort");
    n["spec"]["clusterIP"] = json!(ip);
    n["spec"]["ports"][0]["nodePort"] = json!(30111);
    let r = send_json(&api, Method::Post, SVCS, &n);
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["spec"]["clusterIP"], ip.as_str());
}

// ---------------------------------------------------------------------------
// [P2-3] A metadata-only `/scale` apply claims nothing on the parent
// ---------------------------------------------------------------------------

#[test]
fn p2_3_metadata_only_scale_apply_does_not_claim_replicas() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=b"),
        r#"{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"deployment","annotations":{"x":"y"}}}"#,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let mf = managed(&get(&api, &format!("{DEPS}/deployment")));
    assert!(mf.iter().all(|e| e["manager"] != "b"), "{mf:?}");
    let t = &entry(&mf, "apply_test", "Apply")["fieldsV1"];
    assert!(t["f:spec"].get("f:replicas").is_some(), "{t}");
}

// ---------------------------------------------------------------------------
// [P2-4] A `/scale` apply naming another namespace is a `400`
// ---------------------------------------------------------------------------

#[test]
fn p2_4_scale_apply_with_a_mismatched_namespace_is_rejected() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let scale = |ns: &str| {
        format!(
            r#"{{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{{"name":"deployment","namespace":"{ns}"}},"spec":{{"replicas":3}}}}"#
        )
    };
    let target = format!("{DEPS}/deployment/scale?fieldManager=s&force=true");
    let r = apply(&api, &target, &scale("other"));
    assert_eq!(r.code, 400, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "the namespace of the provided object does not match the namespace sent on the request"
    );
    assert_eq!(
        get(&api, &format!("{DEPS}/deployment"))["spec"]["replicas"],
        1
    );
    let r = apply(&api, &target, &scale("ns"));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 3);
}

// ---------------------------------------------------------------------------
// [P2-5] Upstream `/status` writable-metadata strategies
// ---------------------------------------------------------------------------

#[test]
fn p2_5_resource_quota_status_keeps_annotations_and_resets_spec() {
    let api = api();
    let q = json!({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q"},
        "spec": {"hard": {"pods": "10"}}});
    let r = send_json(&api, Method::Post, QUOTAS, &q);
    assert_eq!(r.code, 201, "{}", r.body);
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{QUOTAS}/q/status?fieldManager=st"),
        &json!({"metadata": {"annotations": {"a": "b"}, "labels": {"l": "x"}},
            "spec": {"hard": {"pods": "99"}}, "status": {"hard": {"pods": "10"}}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{QUOTAS}/q"));
    assert_eq!(o["metadata"]["annotations"]["a"], "b", "{o}");
    assert_eq!(o["metadata"]["labels"]["l"], "x", "{o}");
    assert_eq!(o["spec"]["hard"]["pods"], "10", "{o}");
    assert_eq!(o["status"]["hard"]["pods"], "10", "{o}");
}

#[test]
fn p2_5_deployment_status_keeps_annotations_and_resets_labels() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=m"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: deployment\n  labels:\n    keep: me\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: nginx\n  template:\n    metadata:\n      labels:\n        app: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: nginx\n",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{DEPS}/deployment/status?fieldManager=st"),
        &json!({"metadata": {"annotations": {"a": "b"}, "labels": {"keep": null, "l": "x"}},
            "spec": {"replicas": 9}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["metadata"]["annotations"]["a"], "b", "{o}");
    assert_eq!(o["metadata"]["labels"], json!({"keep": "me"}), "{o}");
    assert_eq!(o["spec"]["replicas"], 1, "{o}");
}

// ---------------------------------------------------------------------------
// [P2-8] Any JSON spelling of `managedFields: []` resets ownership
// ---------------------------------------------------------------------------

#[test]
fn p2_8_unicode_escaped_empty_managed_fields_resets() {
    let api = api();
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm"}, "data": {"x": "1"}});
    assert_eq!(send_json(&api, Method::Post, CMS, &cm).code, 201);
    assert!(!managed(&get(&api, &format!("{CMS}/cm"))).is_empty());
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/cm"),
        br#"{"metadata":{"managed\u0046ields":[]}}"#,
        MERGE,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(managed(&r.body).is_empty(), "{}", r.body);
    // The same through PUT.
    let cm2 = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm2"}, "data": {"x": "1"}});
    assert_eq!(send_json(&api, Method::Post, CMS, &cm2).code, 201);
    let o = get(&api, &format!("{CMS}/cm2"));
    let body = format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm2","resourceVersion":"{}","managed\u0046ields":[]}},"data":{{"x":"2"}}}}"#,
        rv_of(&o)
    );
    let r = send(
        &api,
        Method::Put,
        &format!("{CMS}/cm2"),
        body.as_bytes(),
        crate::ssa_r1::JSON,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(managed(&r.body).is_empty(), "{}", r.body);
}

// ---------------------------------------------------------------------------
// [P2-9] First `/scale` takeover carries the parent's (absent) timestamp
// ---------------------------------------------------------------------------

#[test]
fn p2_9_first_scale_takeover_has_no_parent_timestamp() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let owner_time = entry(
        &managed(&get(&api, &format!("{DEPS}/deployment"))),
        "apply_test",
        "Apply",
    )["time"]
        .clone();
    assert!(owner_time.is_string());
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale&force=true"),
        crate::ssa_r1::SCALE5,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let mf = managed(&get(&api, &format!("{DEPS}/deployment")));
    // `scalehandler.go`: a brand-new parent manager has no prior time.
    assert!(
        entry(&mf, "apply_scale", "Apply").get("time").is_none(),
        "{mf:?}"
    );
    assert_eq!(entry(&mf, "apply_test", "Apply")["time"], owner_time);
}

// ---------------------------------------------------------------------------
// [R3 P1-1] Non-apply PATCH (main + `/scale`) checks explicit RV against read
//           rev and pins CAS write to read rev
// ---------------------------------------------------------------------------

#[test]
fn r3_p1_non_apply_patch_explicit_rv_matching_racing_write_conflicts() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm"}, "data": {"x": "1"}});
    let r = send_json(&api, Method::Post, CMS, &cm);
    assert_eq!(r.code, 201, "{}", r.body);
    let orig_rv = rv_of(&r.body);
    // The merge PATCH reads rev N; a concurrent writer adds label `extra: x`
    // at N+1. A patch naming `resourceVersion: N+1` must conflict rather than
    // overwriting N+1 with an object assembled at N.
    let next = race_label_patch(
        &store,
        registry::CONFIGMAPS.key("ns", "cm"),
        format!("{CMS}/cm"),
    );
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=patcher"),
        &json!({"metadata": {"resourceVersion": next.to_string()}, "data": {"x": "2"}}),
    );
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    let o = get(&api, &format!("{CMS}/cm"));
    assert_eq!(o["data"]["x"], "1", "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
    // A patch naming the stale rev N also conflicts (never overwrites N+1).
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=patcher"),
        &json!({"metadata": {"resourceVersion": orig_rv.to_string()}, "data": {"x": "2"}}),
    );
    assert_eq!(r.code, 409, "{}", r.body);
    // A patch without an explicit resourceVersion retries on a race and
    // merges cleanly onto the concurrent write.
    let side = ApiPipeline::new(store.inner.clone());
    store.arm(registry::CONFIGMAPS.key("ns", "cm"), move || {
        let r = send_json(
            &side,
            Method::Patch,
            &format!("{CMS}/cm?fieldManager=labeler2"),
            &json!({"metadata": {"labels": {"extra2": "y"}}}),
        );
        assert_eq!(r.code, 200, "{}", r.body);
    });
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=patcher"),
        &json!({"data": {"x": "3"}}),
    );
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "3");
    assert_eq!(r.body["metadata"]["labels"]["extra"], "x");
    assert_eq!(r.body["metadata"]["labels"]["extra2"], "y");
}

#[test]
fn r3_p1_scale_non_apply_patch_explicit_rv_matching_racing_write_conflicts() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let next = race_label_patch(
        &store,
        registry::DEPLOYMENTS.key("ns", "deployment"),
        format!("{DEPS}/deployment"),
    );
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{DEPS}/deployment/scale?fieldManager=scaler"),
        &json!({"metadata": {"resourceVersion": next.to_string()}, "spec": {"replicas": 5}}),
    );
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["spec"]["replicas"], 1, "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
    // Patching with the current revision succeeds and preserves the concurrent label.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{DEPS}/deployment/scale?fieldManager=scaler"),
        &json!({"metadata": {"resourceVersion": rv_of(&o).to_string()}, "spec": {"replicas": 5}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["spec"]["replicas"], 5, "{o}");
    assert_eq!(o["metadata"]["labels"]["extra"], "x", "{o}");
}

// ---------------------------------------------------------------------------
// [R3 P2-2] Existing `/scale` owner reapplying metadata-only retains parent entry
// ---------------------------------------------------------------------------

#[test]
fn r3_p2_scale_owner_metadata_only_reapply_retains_parent_entry() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=s&force=true"),
        r#"{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"deployment"},"spec":{"replicas":3}}"#,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    // Reapply `/scale` with only a metadata annotation: `scalehandler.go:127`
    // retains `s`'s parent entry because `s` is still present in Scale fields.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=s"),
        r#"{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"deployment","annotations":{"note":"ok"}}}"#,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let mf = managed(&get(&api, &format!("{DEPS}/deployment")));
    let se = entry(&mf, "s", "Apply");
    assert_eq!(se["subresource"], "scale");
    assert_eq!(se["fieldsV1"], json!({"f:spec": {"f:replicas": {}}}));
}

// ---------------------------------------------------------------------------
// [R3 P2-3] Pod and Namespace `/status` preserve writable metadata.annotations
// ---------------------------------------------------------------------------

#[test]
fn r3_p2_pod_and_namespace_status_preserve_annotations_and_ownership() {
    let api = api();
    let pods = "/api/v1/namespaces/ns/pods";
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "p",
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "ReplicaSet",
                "name": "rs",
                "uid": "11111111-1111-1111-1111-111111111111"
            }]
        },
        "spec": {
            "containers": [{"name": "c", "image": "busybox"}]
        }
    });
    let r = send_json(&api, Method::Post, pods, &pod);
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{pods}/p/status?fieldManager=reviewer"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  annotations:\n    review: ok\n  ownerReferences: []\nspec:\n  nodeName: hijacked\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p"));
    assert_eq!(o["metadata"]["annotations"]["review"], "ok", "{o}");
    assert!(o["spec"].get("nodeName").is_none(), "{o}");
    assert_eq!(o["metadata"]["ownerReferences"][0]["name"], "rs", "{o}");
    let mf = managed(&o);
    let e = entry(&mf, "reviewer", "Apply");
    assert_eq!(e["subresource"], "status");
    assert_eq!(
        e["fieldsV1"],
        json!({"f:metadata": {"f:annotations": {"f:review": {}}}})
    );

    let nss = "/api/v1/namespaces";
    let ns = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "review-ns"}});
    let r = send_json(&api, Method::Post, nss, &ns);
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{nss}/review-ns/status?fieldManager=reviewer"),
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: review-ns\n  annotations:\n    review: ok\nspec:\n  finalizers: []\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{nss}/review-ns"));
    assert_eq!(o["metadata"]["annotations"]["review"], "ok", "{o}");
    assert_eq!(o["spec"]["finalizers"], json!(["kubernetes"]), "{o}");
    let mf = managed(&o);
    let e = entry(&mf, "reviewer", "Apply");
    assert_eq!(e["subresource"], "status");
    assert_eq!(
        e["fieldsV1"],
        json!({"f:metadata": {"f:annotations": {"f:review": {}}}})
    );
}

// ---------------------------------------------------------------------------
// [R4 P2-2] Pod `/status` runs Pod-specific annotation-update validation
// ---------------------------------------------------------------------------

#[test]
fn r4_p2_pod_status_validates_pod_specific_annotation_updates() {
    let api = api();
    let pods = "/api/v1/namespaces/ns/pods";
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p-cost"},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]}
    });
    let r = send_json(&api, Method::Post, pods, &pod);
    assert_eq!(r.code, 201, "{}", r.body);

    // Merge PATCH setting an invalid pod-deletion-cost must fail with 422
    // and leave annotations unchanged.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{pods}/p-cost/status?fieldManager=st"),
        &json!({
            "metadata": {
                "annotations": {"controller.kubernetes.io/pod-deletion-cost": "invalid"}
            }
        }),
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(r.body["reason"], "Invalid");
    let o = get(&api, &format!("{pods}/p-cost"));
    assert!(
        o["metadata"]["annotations"]
            .get("controller.kubernetes.io/pod-deletion-cost")
            .is_none(),
        "{o}"
    );

    // SSA apply setting an invalid pod-deletion-cost must also fail with 422
    // and leave annotations unchanged.
    let r = apply(
        &api,
        &format!("{pods}/p-cost/status?fieldManager=ssa-st"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p-cost\n  annotations:\n    controller.kubernetes.io/pod-deletion-cost: invalid\n",
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(r.body["reason"], "Invalid");
    let o = get(&api, &format!("{pods}/p-cost"));
    assert!(
        o["metadata"]["annotations"]
            .get("controller.kubernetes.io/pod-deletion-cost")
            .is_none(),
        "{o}"
    );

    // Adding the immutable mirror-pod annotation via `/status` is also rejected.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{pods}/p-cost/status?fieldManager=st"),
        &json!({
            "metadata": {
                "annotations": {"kubernetes.io/config.mirror": "mirror-hash"}
            }
        }),
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(r.body["reason"], "Invalid");

    // Valid 32-bit integer deletion-cost succeeds via both merge PATCH and SSA.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{pods}/p-cost/status?fieldManager=st"),
        &json!({
            "metadata": {
                "annotations": {"controller.kubernetes.io/pod-deletion-cost": "10"}
            }
        }),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p-cost"));
    assert_eq!(
        o["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"], "10",
        "{o}"
    );

    let r = apply(
        &api,
        &format!("{pods}/p-cost/status?fieldManager=ssa-st&force=true"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p-cost\n  annotations:\n    controller.kubernetes.io/pod-deletion-cost: \"-5\"\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p-cost"));
    assert_eq!(
        o["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"], "-5",
        "{o}"
    );
}

// ---------------------------------------------------------------------------
// [R3 P2-4] Explicit resourceVersion compared as parsed u64 (`"007" == 7`)
// ---------------------------------------------------------------------------

#[test]
fn r3_p2_leading_zero_resource_version_parsed_as_u64() {
    let api = api();
    let cm_cfg = |x: &str, rv: Option<&str>| match rv {
        Some(rv) => format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  resourceVersion: \"{rv}\"\ndata:\n  x: \"{x}\"\n"
        ),
        None => {
            format!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"{x}\"\n")
        }
    };
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        &cm_cfg("0", None),
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let cur_rv = rv_of(&r.body);
    let padded_cur = format!("00{cur_rv}");
    let padded_next = format!("00{}", cur_rv + 1);
    let plus_cur = format!("+{cur_rv}");
    // Mismatched (`00<rv+1>`), signed (`+<rv>`), and unparseable (`abc`) RVs
    // conflict; leading-zero `00<rv>` parses equal as `u64` and succeeds.
    for bad in [padded_next.as_str(), plus_cur.as_str(), "abc"] {
        let r = apply(
            &api,
            &format!("{CMS}/cm?fieldManager=m1"),
            &cm_cfg("bad", Some(bad)),
        );
        assert_eq!(r.code, 409, "{bad}: {}", r.body);
    }
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        &cm_cfg("ok-apply", Some(&padded_cur)),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "ok-apply");
    let cur_rv = rv_of(&r.body);
    // Non-apply merge PATCH also accepts leading-zero RV and rejects mismatch.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=p"),
        &json!({"metadata": {"resourceVersion": format!("00{}", cur_rv + 1)}, "data": {"x": "no"}}),
    );
    assert_eq!(r.code, 409, "{}", r.body);
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=p"),
        &json!({"metadata": {"resourceVersion": format!("00{cur_rv}")}, "data": {"x": "ok-patch"}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "ok-patch");

    // `/scale` apply and `/scale` merge PATCH with leading-zero resourceVersion.
    let api2 = crate::ssa_r1::api();
    let r = apply(
        &api2,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let dep_rv = rv_of(&r.body);
    let scale_target = format!("{DEPS}/deployment/scale?fieldManager=scaler&force=true");
    let scale_body = |rv: &str, reps: i32| {
        format!(
            r#"{{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{{"name":"deployment","resourceVersion":"{rv}"}},"spec":{{"replicas":{reps}}}}}"#
        )
    };
    let r = apply(
        &api2,
        &scale_target,
        &scale_body(&format!("00{}", dep_rv + 1), 4),
    );
    assert_eq!(r.code, 409, "{}", r.body);
    let r = apply(&api2, &scale_target, &scale_body(&format!("00{dep_rv}"), 4));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 4);
    let dep_rv = rv_of(&get(&api2, &format!("{DEPS}/deployment")));
    let r = send_json(
        &api2,
        Method::Patch,
        &format!("{DEPS}/deployment/scale?fieldManager=scaler2"),
        &json!({"metadata": {"resourceVersion": format!("00{}", dep_rv + 1)}, "spec": {"replicas": 6}}),
    );
    assert_eq!(r.code, 409, "{}", r.body);
    let r = send_json(
        &api2,
        Method::Patch,
        &format!("{DEPS}/deployment/scale?fieldManager=scaler2"),
        &json!({"metadata": {"resourceVersion": format!("00{dep_rv}")}, "spec": {"replicas": 6}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 6);
}

// ---------------------------------------------------------------------------
// [R4 P2-1] Non-apply PATCH clearing resourceVersion never triggers
//           create-on-update on a concurrently deleted Lease (or Endpoints)
// ---------------------------------------------------------------------------

#[test]
fn r4_p2_non_apply_patch_on_concurrently_deleted_lease_never_recreates() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let leases = "/apis/coordination.k8s.io/v1/namespaces/ns/leases";
    let endpoints = "/api/v1/namespaces/ns/endpoints";

    let arm_delete = |store: &GetHookStore, key: String, target: String| {
        let side = ApiPipeline::new(store.inner.clone());
        store.arm(key, move || {
            let r = send(&side, Method::Delete, &target, b"", "");
            assert_eq!(r.code, 200, "{}", r.body);
        });
    };

    // (1) Merge PATCH clearing metadata.resourceVersion (null and "") on a
    // Lease deleted between patch read and update read must return 422 and
    // must NOT recreate the Lease via create-on-update.
    for (name, clear_rv) in [("l-null", Value::Null), ("l-empty", json!(""))] {
        let lease = json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": name},
            "spec": {"holderIdentity": "h1"}
        });
        let r = send_json(&api, Method::Post, leases, &lease);
        assert_eq!(r.code, 201, "{}", r.body);

        let target = format!("{leases}/{name}");
        arm_delete(&store, registry::LEASES.key("ns", name), target.clone());
        let r = send_json(
            &api,
            Method::Patch,
            &format!("{target}?fieldManager=patcher"),
            &json!({
                "metadata": {"resourceVersion": clear_rv},
                "spec": {"holderIdentity": "h2"}
            }),
        );
        assert!(!store.armed(), "concurrent delete never ran for {name}");
        assert_eq!(r.code, 422, "{name}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "{name}: {}", r.body);
        assert_eq!(
            send(&api, Method::Get, &target, b"", "").code,
            404,
            "Lease {name} must not have been recreated"
        );
    }

    // (2) Normal merge PATCH on a Lease deleted between patch read and update
    // read must return 404 (never 200 with a newly created Lease / UID).
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "l-normal"},
        "spec": {"holderIdentity": "h1"}
    });
    let r = send_json(&api, Method::Post, leases, &lease);
    assert_eq!(r.code, 201, "{}", r.body);
    let target = format!("{leases}/l-normal");
    arm_delete(
        &store,
        registry::LEASES.key("ns", "l-normal"),
        target.clone(),
    );
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{target}?fieldManager=patcher"),
        &json!({"spec": {"holderIdentity": "h2"}}),
    );
    assert!(!store.armed(), "concurrent delete never ran for l-normal");
    assert_eq!(r.code, 404, "{}", r.body);
    assert_eq!(
        send(&api, Method::Get, &target, b"", "").code,
        404,
        "Lease l-normal must not have been recreated"
    );

    // (3) Even on a kind with both create_on_update=true AND
    // unconditional_update=true (Endpoints), clearing resourceVersion in a
    // merge PATCH while concurrently deleted stays pinned to read_rev and
    // returns 404 instead of recreating with a new UID.
    let ep = json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "ep-del"}
    });
    let r = send_json(&api, Method::Post, endpoints, &ep);
    assert_eq!(r.code, 201, "{}", r.body);
    let ep_target = format!("{endpoints}/ep-del");
    arm_delete(
        &store,
        registry::ENDPOINTS.key("ns", "ep-del"),
        ep_target.clone(),
    );
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{ep_target}?fieldManager=patcher"),
        &json!({"metadata": {"resourceVersion": null, "labels": {"a": "b"}}}),
    );
    assert!(!store.armed(), "concurrent delete never ran for ep-del");
    assert_eq!(r.code, 404, "{}", r.body);
    assert_eq!(
        send(&api, Method::Get, &ep_target, b"", "").code,
        404,
        "Endpoints ep-del must not have been recreated"
    );
}

// ---------------------------------------------------------------------------
// [R5 P2-1] Strict `pod-deletion-cost` integer grammar (`helpers.go:529`)
// ---------------------------------------------------------------------------

#[test]
fn r5_p2_pod_deletion_cost_strict_grammar_create_update_and_status() {
    let api = api();
    let pods = "/api/v1/namespaces/ns/pods";

    // Pod create must reject "+10" and "008" with 422.
    for bad in ["+10", "008"] {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "p-bad-create",
                "annotations": {"controller.kubernetes.io/pod-deletion-cost": bad}
            },
            "spec": {"containers": [{"name": "c", "image": "busybox"}]}
        });
        let r = send_json(&api, Method::Post, pods, &pod);
        assert_eq!(r.code, 422, "create {bad}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "create {bad}: {}", r.body);
    }

    // Create a clean Pod and verify update (merge PATCH + PUT) and `/status`
    // (merge PATCH + SSA) all reject "+10" and "008" with 422.
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p-strict"},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]}
    });
    let r = send_json(&api, Method::Post, pods, &pod);
    assert_eq!(r.code, 201, "{}", r.body);

    for bad in ["+10", "008"] {
        // Pod merge PATCH update.
        let r = send_json(
            &api,
            Method::Patch,
            &format!("{pods}/p-strict?fieldManager=upd"),
            &json!({
                "metadata": {
                    "annotations": {"controller.kubernetes.io/pod-deletion-cost": bad}
                }
            }),
        );
        assert_eq!(r.code, 422, "pod patch {bad}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "pod patch {bad}: {}", r.body);

        // Pod PUT update.
        let mut full = get(&api, &format!("{pods}/p-strict"));
        full["metadata"]["annotations"] =
            json!({"controller.kubernetes.io/pod-deletion-cost": bad});
        let r = send_json(
            &api,
            Method::Put,
            &format!("{pods}/p-strict?fieldManager=upd"),
            &full,
        );
        assert_eq!(r.code, 422, "pod put {bad}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "pod put {bad}: {}", r.body);

        // Pod `/status` merge PATCH.
        let r = send_json(
            &api,
            Method::Patch,
            &format!("{pods}/p-strict/status?fieldManager=st"),
            &json!({
                "metadata": {
                    "annotations": {"controller.kubernetes.io/pod-deletion-cost": bad}
                }
            }),
        );
        assert_eq!(r.code, 422, "status patch {bad}: {}", r.body);
        assert_eq!(
            r.body["reason"], "Invalid",
            "status patch {bad}: {}",
            r.body
        );

        // Pod `/status` SSA apply.
        let r = apply(
            &api,
            &format!("{pods}/p-strict/status?fieldManager=ssa-st"),
            &format!(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p-strict\n  annotations:\n    controller.kubernetes.io/pod-deletion-cost: \"{bad}\"\n"
            ),
        );
        assert_eq!(r.code, 422, "status apply {bad}: {}", r.body);
        assert_eq!(
            r.body["reason"], "Invalid",
            "status apply {bad}: {}",
            r.body
        );

        let o = get(&api, &format!("{pods}/p-strict"));
        assert!(
            o["metadata"]["annotations"]
                .get("controller.kubernetes.io/pod-deletion-cost")
                .is_none(),
            "{bad}: {o}"
        );
    }

    // Canonical integer values still succeed.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{pods}/p-strict/status?fieldManager=st"),
        &json!({
            "metadata": {
                "annotations": {"controller.kubernetes.io/pod-deletion-cost": "0"}
            }
        }),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p-strict"));
    assert_eq!(
        o["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"], "0",
        "{o}"
    );
}

// ---------------------------------------------------------------------------
// [R5 P2-2] Pre-existing invalid `pod-deletion-cost` allows `/status` updates
//           (`pkg/api/pod/util.go:498`, `validation.go:6169`)
// ---------------------------------------------------------------------------

#[test]
fn r5_p2_pod_status_allows_preexisting_invalid_deletion_cost() {
    let api = api();
    let pods = "/api/v1/namespaces/ns/pods";

    // Create a Pod normally so it has realistic defaults/UID, then rewrite the
    // stored protobuf object to simulate a pre-existing invalid annotation.
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p-legacy"},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]}
    });
    let r = send_json(&api, Method::Post, pods, &pod);
    assert_eq!(r.code, 201, "{}", r.body);

    let key = registry::PODS.key("ns", "p-legacy");
    let (entry, _) = block_on(api.store().get(key.as_bytes(), None)).unwrap();
    let entry = entry.expect("stored pod");
    let mut stored: rk_api_core::Pod =
        rk_wire::decode_protobuf(&entry.value, &rk_wire::DecodeOptions::default()).unwrap();
    stored
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "controller.kubernetes.io/pod-deletion-cost".to_owned(),
            "invalid".to_owned(),
        );
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&stored, &mut raw).unwrap();
    let res = block_on(api.store().txn(TxnRequest::put(key.into_bytes(), raw))).unwrap();
    assert!(matches!(res, TxnOutcome::Committed { .. }));

    // Confirm the stored invalid annotation is visible.
    let o = get(&api, &format!("{pods}/p-legacy"));
    assert_eq!(
        o["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"], "invalid",
        "{o}"
    );

    // PATCH `/status` updating phase must succeed with 200.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{pods}/p-legacy/status?fieldManager=kubelet"),
        &json!({"status": {"phase": "Running"}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p-legacy"));
    assert_eq!(o["status"]["phase"], "Running", "{o}");
    assert_eq!(
        o["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"], "invalid",
        "{o}"
    );

    // SSA `/status` updating phase also succeeds with 200.
    let r = apply(
        &api,
        &format!("{pods}/p-legacy/status?fieldManager=kubelet-ssa&force=true"),
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p-legacy\nstatus:\n  phase: Succeeded\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{pods}/p-legacy"));
    assert_eq!(o["status"]["phase"], "Succeeded", "{o}");

    // A fresh Pod without the annotation trying to set "invalid", "+10", or
    // "008" via `/status` still returns 422.
    let fresh = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p-fresh"},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]}
    });
    let r = send_json(&api, Method::Post, pods, &fresh);
    assert_eq!(r.code, 201, "{}", r.body);
    for bad in ["invalid", "+10", "008"] {
        let r = send_json(
            &api,
            Method::Patch,
            &format!("{pods}/p-fresh/status?fieldManager=st"),
            &json!({
                "metadata": {
                    "annotations": {"controller.kubernetes.io/pod-deletion-cost": bad}
                }
            }),
        );
        assert_eq!(r.code, 422, "fresh {bad}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "fresh {bad}: {}", r.body);
    }
}

// ---------------------------------------------------------------------------
// [R6 P2] Pre-existing invalid `pod-deletion-cost` on Deployment template
//         allows replica PATCH / SSA while fresh create stays 422 Invalid
//         (`pkg/registry/apps/deployment/strategy.go:131`, `pkg/api/pod/util.go:498`)
// ---------------------------------------------------------------------------

#[test]
fn r6_p2_deployment_template_update_compat_for_legacy_pod_deletion_cost() {
    let api = api();

    // Fresh Deployment create with "+10" or "008" on the pod template must
    // still be rejected with 422 Invalid.
    for bad in ["+10", "008"] {
        let dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "d-bad-create"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "nginx"}},
                "template": {
                    "metadata": {
                        "labels": {"app": "nginx"},
                        "annotations": {"controller.kubernetes.io/pod-deletion-cost": bad}
                    },
                    "spec": {"containers": [{"name": "nginx", "image": "nginx"}]}
                }
            }
        });
        let r = send_json(&api, Method::Post, DEPS, &dep);
        assert_eq!(r.code, 422, "create {bad}: {}", r.body);
        assert_eq!(r.body["reason"], "Invalid", "create {bad}: {}", r.body);
    }

    // Create a clean Deployment, then seed its stored protobuf template with
    // pre-existing "+10" pod-deletion-cost (accepted prior to strict grammar).
    let dep = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "d-legacy"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "nginx"}},
            "template": {
                "metadata": {"labels": {"app": "nginx"}},
                "spec": {"containers": [{"name": "nginx", "image": "nginx"}]}
            }
        }
    });
    let r = send_json(&api, Method::Post, DEPS, &dep);
    assert_eq!(r.code, 201, "{}", r.body);

    let key = registry::DEPLOYMENTS.key("ns", "d-legacy");
    let (entry, _) = block_on(api.store().get(key.as_bytes(), None)).unwrap();
    let entry = entry.expect("stored deployment");
    let mut stored: rk_api_apps::Deployment =
        rk_wire::decode_protobuf(&entry.value, &rk_wire::DecodeOptions::default()).unwrap();
    stored
        .spec
        .template
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "controller.kubernetes.io/pod-deletion-cost".to_owned(),
            "+10".to_owned(),
        );
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&stored, &mut raw).unwrap();
    let res = block_on(api.store().txn(TxnRequest::put(key.into_bytes(), raw))).unwrap();
    assert!(matches!(res, TxnOutcome::Committed { .. }));

    // Replica-only merge PATCH must succeed with 200 OK.
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{DEPS}/d-legacy?fieldManager=scaler"),
        &json!({"spec": {"replicas": 2}}),
    );
    assert_eq!(r.code, 200, "merge patch: {}", r.body);
    let o = get(&api, &format!("{DEPS}/d-legacy"));
    assert_eq!(o["spec"]["replicas"], 2, "{o}");
    assert_eq!(
        o["spec"]["template"]["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"],
        "+10",
        "{o}"
    );

    // SSA apply updating replicas to 3 must also succeed with 200 OK.
    let r = apply(
        &api,
        &format!("{DEPS}/d-legacy?fieldManager=ssa-scaler&force=true"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d-legacy\nspec:\n  replicas: 3\n",
    );
    assert_eq!(r.code, 200, "ssa apply: {}", r.body);
    let o = get(&api, &format!("{DEPS}/d-legacy"));
    assert_eq!(o["spec"]["replicas"], 3, "{o}");
    assert_eq!(
        o["spec"]["template"]["metadata"]["annotations"]["controller.kubernetes.io/pod-deletion-cost"],
        "+10",
        "{o}"
    );

    // A clean Deployment without pre-existing invalid annotation still rejects
    // introducing "+10" via merge PATCH.
    let clean = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "d-clean"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "nginx"}},
            "template": {
                "metadata": {"labels": {"app": "nginx"}},
                "spec": {"containers": [{"name": "nginx", "image": "nginx"}]}
            }
        }
    });
    let r = send_json(&api, Method::Post, DEPS, &clean);
    assert_eq!(r.code, 201, "{}", r.body);
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{DEPS}/d-clean?fieldManager=upd"),
        &json!({
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {"controller.kubernetes.io/pod-deletion-cost": "+10"}
                    }
                }
            }
        }),
    );
    assert_eq!(r.code, 422, "clean patch: {}", r.body);
    assert_eq!(r.body["reason"], "Invalid", "clean patch: {}", r.body);
}
