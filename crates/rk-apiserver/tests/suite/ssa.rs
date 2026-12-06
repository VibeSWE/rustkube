//! Server-side apply and `managedFields` tracking over the REST layer
//! (`application/apply-patch+yaml`, field ownership, conflicts, `force`,
//! create-on-apply RBAC, `dryRun`, `fieldValidation`, option validation,
//! tracking on every write path, JSON + protobuf round trips).

use rk_api_core::ConfigMap;
use rk_apiserver::rest::{RestReply, RestRequest, RestResponse};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::{DecodeOptions, Method, WireFormat};
use serde_json::{Value, json};

const CMS: &str = "/api/v1/namespaces/ns/configmaps";
const DEPS: &str = "/apis/apps/v1/namespaces/ns/deployments";
const APPLY: &str = "application/apply-patch+yaml";

struct Reply {
    code: u16,
    body: Value,
    warnings: Vec<String>,
    raw: RestResponse,
}

fn send_as(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
    content_type: &str,
    user_agent: &str,
) -> Reply {
    let reply = block_on(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type,
        body,
        identity: id,
        user_agent,
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    let RestReply::Response(r) = reply else {
        panic!("unexpected streaming reply");
    };
    Reply {
        code: r.code,
        body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        warnings: r.warnings.clone(),
        raw: r,
    }
}

fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

fn send(
    api: &ApiPipeline<MvccCacher>,
    method: Method,
    target: &str,
    body: &[u8],
    ct: &str,
) -> Reply {
    send_as(
        api,
        &admin(),
        method,
        target,
        body,
        ct,
        "kubectl/v1.37.3 (linux/amd64)",
    )
}

fn apply(api: &ApiPipeline<MvccCacher>, target: &str, yaml: &str) -> Reply {
    send(api, Method::Patch, target, yaml.as_bytes(), APPLY)
}

fn managed(o: &Value) -> Vec<Value> {
    o["metadata"]["managedFields"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn entry<'a>(mf: &'a [Value], manager: &str, op: &str) -> &'a Value {
    mf.iter()
        .find(|e| e["manager"] == manager && e["operation"] == op)
        .unwrap_or_else(|| panic!("no {manager}/{op} in {mf:?}"))
}

const CM_YAML: &str = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  labels:\n    app: web\ndata:\n  x: \"1\"\n  z: \"2\"\n";

#[test]
fn apply_creates_then_conflicts_and_force_transfers() {
    let api = ApiPipeline::new(MvccCacher::new());
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), CM_YAML);
    assert_eq!(r.code, 201, "{}", r.body);
    let mf = managed(&r.body);
    assert_eq!(mf.len(), 1, "{mf:?}");
    let e = entry(&mf, "m1", "Apply");
    assert_eq!(e["apiVersion"], "v1");
    assert_eq!(e["fieldsType"], "FieldsV1");
    assert!(e["time"].is_string());
    assert_eq!(
        e["fieldsV1"],
        json!({"f:data": {"f:x": {}, "f:z": {}}, "f:metadata": {"f:labels": {"f:app": {}}}})
    );
    assert_eq!(r.body["data"], json!({"x": "1", "z": "2"}));
    // Re-applying the same configuration is a no-op (200, same RV).
    let rv = r.body["metadata"]["resourceVersion"].clone();
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), CM_YAML);
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["metadata"]["resourceVersion"], rv);
    // A different manager changing x conflicts.
    let other = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"9\"\n";
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m2"), other);
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"m1\": .data.x"
    );
    assert_eq!(
        r.body["details"]["causes"],
        json!([{"reason": "FieldManagerConflict", "message": "conflict with \"m1\"", "field": ".data.x"}])
    );
    // force=true transfers ownership.
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m2&force=true"), other);
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "9");
    let mf = managed(&r.body);
    assert_eq!(
        entry(&mf, "m2", "Apply")["fieldsV1"],
        json!({"f:data": {"f:x": {}}})
    );
    assert_eq!(
        entry(&mf, "m1", "Apply")["fieldsV1"],
        json!({"f:data": {"f:z": {}}, "f:metadata": {"f:labels": {"f:app": {}}}})
    );
    // m1 drops z and the label: both pruned (nobody else owns them).
    let slim = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n";
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), slim);
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"], json!({"x": "9"}));
    assert!(r.body["metadata"]["labels"].is_null(), "{}", r.body);
    assert!(managed(&r.body).iter().all(|e| e["manager"] != "m1"));
}

#[test]
fn non_apply_writes_are_tracked_and_steal_from_appliers() {
    let api = ApiPipeline::new(MvccCacher::new());
    // POST: manager defaults to the User-Agent prefix.
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "a"}, "data": {"k": "v"}});
    let r = send(
        &api,
        Method::Post,
        CMS,
        &serde_json::to_vec(&cm).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let mf = managed(&r.body);
    let e = entry(&mf, "kubectl", "Update");
    assert_eq!(e["apiVersion"], "v1");
    assert_eq!(e["fieldsV1"], json!({"f:data": {".": {}, "f:k": {}}}));
    // PUT with an explicit fieldManager.
    let mut upd = r.body.clone();
    upd["data"]["k2"] = json!("v2");
    upd["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("managedFields");
    let r = send(
        &api,
        Method::Put,
        &format!("{CMS}/a?fieldManager=editor"),
        &serde_json::to_vec(&upd).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let mf = managed(&r.body);
    assert_eq!(
        entry(&mf, "editor", "Update")["fieldsV1"],
        json!({"f:data": {"f:k2": {}}})
    );
    assert_eq!(
        entry(&mf, "kubectl", "Update")["fieldsV1"],
        json!({"f:data": {".": {}, "f:k": {}}})
    );
    // Apply x, then a merge patch by another manager changes it: the next
    // apply of x conflicts with the patcher.
    let y = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  k: v\n";
    assert_eq!(
        apply(&api, &format!("{CMS}/a?fieldManager=ssa&force=true"), y).code,
        200
    );
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/a?fieldManager=patcher"),
        br#"{"data":{"k":"changed"}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let r = apply(&api, &format!("{CMS}/a?fieldManager=ssa"), y);
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"patcher\" using v1: .data.k"
    );
}

#[test]
fn status_and_scale_writes_are_isolated() {
    let api = ApiPipeline::new(MvccCacher::new());
    let d = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  replicas: 1\n  selector:\n    matchLabels: {app: a}\n  template:\n    metadata:\n      labels: {app: a}\n    spec:\n      containers:\n      - name: app\n        image: nginx\n        ports:\n        - containerPort: 80\n";
    let r = apply(&api, &format!("{DEPS}/d?fieldManager=kubectl"), d);
    assert_eq!(r.code, 201, "{}", r.body);
    let e = entry(&managed(&r.body), "kubectl", "Apply").clone();
    assert_eq!(
        e["fieldsV1"]["f:spec"]["f:template"]["f:spec"]["f:containers"],
        json!({"k:{\"name\":\"app\"}": {".": {}, "f:image": {}, "f:name": {},
            "f:ports": {"k:{\"containerPort\":80,\"protocol\":\"TCP\"}": {".": {}, "f:containerPort": {}}}}})
    );
    // Status write: owns only status, under the `status` subresource.
    let mut st = r.body.clone();
    st["status"] = json!({"replicas": 1, "observedGeneration": 1});
    st["spec"]["replicas"] = json!(7);
    let r = send(
        &api,
        Method::Put,
        &format!("{DEPS}/d/status?fieldManager=kcm"),
        &serde_json::to_vec(&st).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 1);
    let mf = managed(&r.body);
    let s = entry(&mf, "kcm", "Update");
    assert_eq!(s["subresource"], "status");
    assert_eq!(
        s["fieldsV1"],
        json!({"f:status": {"f:observedGeneration": {}, "f:replicas": {}}})
    );
    assert_eq!(entry(&mf, "kubectl", "Apply")["fieldsV1"], e["fieldsV1"]);
    // Scale write: `spec.replicas` moves to (hpa, Update, scale).
    let scale = json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
        "metadata": {"name": "d", "namespace": "ns"}, "spec": {"replicas": 3}});
    let r = send(
        &api,
        Method::Put,
        &format!("{DEPS}/d/scale?fieldManager=hpa"),
        &serde_json::to_vec(&scale).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let r = send(&api, Method::Get, &format!("{DEPS}/d"), b"", "");
    let mf = managed(&r.body);
    let h = entry(&mf, "hpa", "Update");
    assert_eq!(h["subresource"], "scale");
    assert_eq!(h["apiVersion"], "apps/v1");
    assert_eq!(h["fieldsV1"], json!({"f:spec": {"f:replicas": {}}}));
    // PA-7: upstream `ScaleHandler.ToParent` leaves `/scale` Update entries
    // without a `time` (status / main-resource entries keep theirs).
    assert!(h.get("time").is_none(), "{h}");
    assert!(entry(&mf, "kcm", "Update").get("time").is_some());
    // Same for a merge patch through `/scale`, also by a repeat manager.
    for (mgr, replicas) in [("hpa2", 4), ("hpa", 5)] {
        let r = send(
            &api,
            Method::Patch,
            &format!("{DEPS}/d/scale?fieldManager={mgr}"),
            format!(r#"{{"spec":{{"replicas":{replicas}}}}}"#).as_bytes(),
            "application/merge-patch+json",
        );
        assert_eq!(r.code, 200, "{}", r.body);
        let r = send(&api, Method::Get, &format!("{DEPS}/d"), b"", "");
        let mf = managed(&r.body);
        let h = entry(&mf, mgr, "Update");
        assert_eq!(h["subresource"], "scale");
        assert!(h.get("time").is_none(), "{mgr}: {h}");
    }
    let scale = json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
        "metadata": {"name": "d", "namespace": "ns"}, "spec": {"replicas": 3}});
    let r = send(
        &api,
        Method::Put,
        &format!("{DEPS}/d/scale?fieldManager=hpa"),
        &serde_json::to_vec(&scale).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    // The applier lost replicas: re-applying replicas=1 conflicts.
    let r = apply(&api, &format!("{DEPS}/d?fieldManager=kubectl"), d);
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"hpa\" with subresource \"scale\" using apps/v1: .spec.replicas"
    );
}

#[test]
fn options_and_body_validation() {
    let api = ApiPipeline::new(MvccCacher::new());
    let r = apply(&api, &format!("{CMS}/cm"), CM_YAML);
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "PatchOptions.meta.k8s.io \"\" is invalid: fieldManager: Required value: is required for apply patch"
    );
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?force=true"),
        b"{}",
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "PatchOptions.meta.k8s.io \"\" is invalid: force: Forbidden: may not be specified for non-apply patch"
    );
    let long = "m".repeat(129);
    let cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"z"}}"#;
    let r = send(
        &api,
        Method::Post,
        &format!("{CMS}?fieldManager={long}"),
        cm,
        "application/json",
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .starts_with("CreateOptions.meta.k8s.io")
    );
    // Anchors / aliases / tags fail closed.
    for bad in [
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata: &d\n  a: b\nbinaryData: *d\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: !!str cm\n",
    ] {
        let r = apply(&api, &format!("{CMS}/cm?fieldManager=m"), bad);
        assert_eq!(r.code, 400, "{}", r.body);
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .starts_with("error decoding YAML: ")
        );
    }
    // Wrong kind, unknown field, managedFields in the configuration.
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m"),
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: cm\n",
    );
    assert_eq!(r.code, 400, "{}", r.body);
    assert_eq!(r.body["message"], "invalid object type: /v1, Kind=Secret");
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\nbogus: 1\n",
    );
    assert_eq!(r.code, 500, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "failed to create typed patch object (/cm; /v1, Kind=ConfigMap): .bogus: field not declared in schema"
    );
    // The name must match the URL.
    let r = apply(&api, &format!("{CMS}/other?fieldManager=m"), CM_YAML);
    assert_eq!(r.code, 400, "{}", r.body);
    // CBOR apply stays unsupported.
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=m"),
        b"",
        "application/apply-patch+cbor",
    );
    assert_eq!(r.code, 415, "{}", r.body);
}

#[test]
fn duplicate_keys_follow_field_validation() {
    let api = ApiPipeline::new(MvccCacher::new());
    let dup =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: \"1\"\n  a: \"2\"\n";
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m&fieldValidation=Strict"),
        dup,
    );
    assert_eq!(r.code, 400, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "error strict decoding YAML: error converting YAML to JSON: yaml: unmarshal errors:\n  line 7: key \"a\" already set in map"
    );
    assert_eq!(
        send(&api, Method::Get, &format!("{CMS}/cm"), b"", "").code,
        404
    );
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m"), dup);
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["data"]["a"], "2");
    assert_eq!(
        r.warnings,
        vec!["line 7: key \"a\" already set in map".to_owned()]
    );
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m&fieldValidation=Ignore"),
        dup,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(r.warnings.is_empty());
}

#[test]
fn dry_run_and_json_bodies() {
    let api = ApiPipeline::new(MvccCacher::new());
    let body =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm"},"data":{"a":"1"}}"#;
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m&dryRun=All"), body);
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        entry(&managed(&r.body), "m", "Apply")["fieldsV1"],
        json!({"f:data": {"f:a": {}}})
    );
    assert_eq!(
        send(&api, Method::Get, &format!("{CMS}/cm"), b"", "").code,
        404
    );
    assert_eq!(
        apply(&api, &format!("{CMS}/cm?fieldManager=m"), body).code,
        201
    );
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m&dryRun=All"),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm"},"data":{"a":"2"}}"#,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["a"], "2");
    let r = send(&api, Method::Get, &format!("{CMS}/cm"), b"", "");
    assert_eq!(r.body["data"]["a"], "1");
}

#[test]
fn managed_fields_survive_protobuf() {
    let api = ApiPipeline::new(MvccCacher::new());
    assert_eq!(
        apply(&api, &format!("{CMS}/cm?fieldManager=m1"), CM_YAML).code,
        201
    );
    let r = block_on(api.handle(&RestRequest {
        method: Method::Get,
        target: &format!("{CMS}/cm"),
        accept: "application/vnd.kubernetes.protobuf",
        content_type: "",
        body: b"",
        identity: &admin(),
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    let RestReply::Response(r) = r else {
        panic!("unexpected reply");
    };
    assert_eq!(r.code, 200);
    let mut warnings = Vec::new();
    let cm: ConfigMap = rk_wire::decode(
        &r.body,
        WireFormat::Protobuf,
        &DecodeOptions::default(),
        &mut warnings,
    )
    .unwrap();
    let mf = &cm.metadata.managed_fields;
    assert_eq!(mf.len(), 1);
    assert_eq!(mf[0].manager, "m1");
    assert_eq!(mf[0].operation, "Apply");
    assert_eq!(
        mf[0].fields_v1.as_ref().unwrap().raw(),
        br#"{"f:data":{"f:x":{},"f:z":{}},"f:metadata":{"f:labels":{"f:app":{}}}}"#
    );
    // And through a protobuf PUT body (an unchanged object is a no-op).
    let mut body = Vec::new();
    rk_wire::encode_protobuf(&cm, &mut body).unwrap();
    let rr = send(
        &api,
        Method::Put,
        &format!("{CMS}/cm"),
        &body,
        "application/vnd.kubernetes.protobuf",
    );
    assert_eq!(rr.code, 200, "{}", rr.body);
    assert_eq!(entry(&managed(&rr.body), "m1", "Apply")["manager"], "m1");
    let _ = rr.raw;
}

/// Allows `patch` everywhere, `create` only for `creator`.
struct PatchOnly;

impl Authorizer for PatchOnly {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb == "patch"
            || a.verb == "get"
            || (a.verb == "create" && a.identity.username == "creator")
        {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

#[test]
fn create_on_apply_requires_create() {
    let api = ApiPipeline::new(MvccCacher::new()).with_authorizer(PatchOnly);
    let alice = Identity::new("alice");
    let r = send_as(
        &api,
        &alice,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=m"),
        CM_YAML.as_bytes(),
        APPLY,
        "",
    );
    assert_eq!(r.code, 403, "{}", r.body);
    let creator = Identity::new("creator");
    let r = send_as(
        &api,
        &creator,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=m"),
        CM_YAML.as_bytes(),
        APPLY,
        "",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    // Updating an existing object needs only `patch`.
    let r = send_as(
        &api,
        &alice,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=m"),
        CM_YAML.as_bytes(),
        APPLY,
        "",
    );
    assert_eq!(r.code, 200, "{}", r.body);
}

#[test]
fn empty_user_agent_defaults_to_unknown_manager_and_conflict() {
    let api = ApiPipeline::new(MvccCacher::new());
    let body =
        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"noua"},"data":{"a":"1"}}"#;
    let r = send_as(
        &api,
        &admin(),
        Method::Post,
        CMS,
        body,
        "application/json",
        "",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let mf = managed(&r.body);
    assert_eq!(mf.len(), 1, "{mf:?}");
    assert_eq!(mf[0]["manager"], "unknown");
    assert_eq!(mf[0]["operation"], "Update");
    assert!(mf[0]["time"].as_str().is_some_and(|t| !t.is_empty()));

    // Non-printable-only UA prefix also collapses to `"unknown"`.
    let body2 =
        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"badua"},"data":{"a":"1"}}"#;
    let r2 = send_as(
        &api,
        &admin(),
        Method::Post,
        CMS,
        body2,
        "application/json",
        "\u{7}/1.0",
    );
    assert_eq!(r2.code, 201, "{}", r2.body);
    assert_eq!(managed(&r2.body)[0]["manager"], "unknown");

    // SSA conflict names `"unknown"` instead of `""`.
    let conflict = apply(
        &api,
        &format!("{CMS}/noua?fieldManager=other"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: noua\ndata:\n  a: \"2\"\n",
    );
    assert_eq!(conflict.code, 409, "{}", conflict.body);
    let msg = conflict.body["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(r#"conflict with "unknown" using v1: .data.a"#),
        "unexpected conflict message: {msg}"
    );
}

#[test]
fn deployment_status_revision_keeps_generation_and_names_manager() {
    let api = ApiPipeline::new(MvccCacher::new());
    let create_body = serde_json::to_vec(&json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "web" } },
            "template": {
                "metadata": { "labels": { "app": "web" } },
                "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
            }
        }
    }))
    .unwrap();
    let created = send_as(
        &api,
        &admin(),
        Method::Post,
        &format!("{DEPS}?fieldManager=kubectl-create"),
        &create_body,
        "application/json",
        "kubectl/v1.37.3",
    );
    assert_eq!(created.code, 201, "{}", created.body);
    assert_eq!(created.body["metadata"]["generation"], 1);

    let mut status_update = created.body.clone();
    status_update["metadata"]["annotations"] = json!({
        "deployment.kubernetes.io/revision": "1"
    });
    status_update["status"] = json!({ "observedGeneration": 1 });
    let put_body = serde_json::to_vec(&status_update).unwrap();
    let updated = send_as(
        &api,
        &admin(),
        Method::Put,
        &format!("{DEPS}/web/status"),
        &put_body,
        "application/json",
        "kube-controller-manager/v1.37.3",
    );
    assert_eq!(updated.code, 200, "{}", updated.body);
    assert_eq!(updated.body["metadata"]["generation"], 1);
    assert_eq!(updated.body["status"]["observedGeneration"], 1);
    assert_eq!(
        updated.body["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
        "1"
    );
    let mf = managed(&updated.body);
    let kcm = mf
        .iter()
        .find(|e| e["manager"] == "kube-controller-manager" && e["subresource"] == "status")
        .unwrap_or_else(|| panic!("missing kube-controller-manager status entry in {mf:?}"));
    assert_eq!(kcm["operation"], "Update");
    assert!(kcm["time"].as_str().is_some_and(|t| !t.is_empty()));
    assert!(
        mf.iter()
            .all(|e| e["manager"] != "kube-controller-manager" || e["subresource"] == "status"),
        "controller must not own main resource fields: {mf:?}"
    );

    let conflict = apply(
        &api,
        &format!("{DEPS}/web?fieldManager=me"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    deployment.kubernetes.io/revision: \"7\"\n",
    );
    assert_eq!(conflict.code, 409, "{}", conflict.body);
    let msg = conflict.body["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(
            r#"conflict with "kube-controller-manager" with subresource "status" using apps/v1: .metadata.annotations.deployment.kubernetes.io/revision"#
        ),
        "unexpected conflict message: {msg}"
    );
}
