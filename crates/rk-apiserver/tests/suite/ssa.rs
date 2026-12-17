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
    let mut upd = r.body;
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
    let mut st = r.body;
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
    // Unknown aliases and custom tags fail closed (standard YAML 1.1 tags and
    // bounded anchors/aliases are supported).
    for bad in [
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: *missing\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: !custom cm\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata: *missing\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: !unknown cm\n",
    ] {
        let r = apply(&api, &format!("{CMS}/cm?fieldManager=m"), bad);
        assert_eq!(r.code, 400, "{}", r.body);
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .starts_with("error decoding YAML: "),
            "{}",
            r.body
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
fn apply_aliases_and_standard_tags_before_typed_validation() {
    let api = ApiPipeline::new(MvccCacher::new());
    let target = format!("{CMS}/cm?fieldManager=m");
    // The aliased value is invalid base64. Expanding it explicitly must
    // produce the same typed error, after YAML decoding has succeeded.
    let invalid = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata: &d\n  a: b\nbinaryData: *d\n";
    let alias = apply(&api, &target, invalid);
    let explicit = apply(
        &api,
        &target,
        &invalid.replace("&d", "").replace("*d", "\n  a: b"),
    );
    assert_eq!(alias.code, 400, "{}", alias.body);
    assert_eq!(explicit.code, 400, "{}", explicit.body);
    assert_eq!(alias.body["message"], explicit.body["message"]);
    assert!(
        !alias.body["message"]
            .as_str()
            .unwrap()
            .starts_with("error decoding YAML: ")
    );

    let valid = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: !!str cm\n  labels: &tags\n    version: !!str 42\ndata: *tags\n";
    let applied = apply(&api, &target, valid);
    assert_eq!(applied.code, 201, "{}", applied.body);
    assert_eq!(applied.body["metadata"]["labels"]["version"], "42");
    assert_eq!(applied.body["data"]["version"], "42");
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

    let mut status_update = created.body;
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

/// PA-7 R3 (`Deployment storage.go:438`, `skipnonapplied.go:60`,
/// `managedfields.go:202`):
/// 1. Across every scale-capable kind (Deployment, ReplicaSet, StatefulSet,
///    ReplicationController, and CR `/scale`), when the parent has
///    `managedFields` but NO owner of `spec.replicas`, a `/scale` PATCH/PUT
///    must NOT acquire `spec.replicas` (projected Scale managedFields is empty,
///    so `skipNonAppliedManager.Update` skips tracking).
/// 2. When an earlier timestamped `Update` manager owns `spec.replicas` and
///    another field, `/scale` PATCH strips `spec.replicas` from that manager
///    and places timeless `hpa` BEFORE the timestamped `Update` manager.
#[test]
fn pa7_scale_unowned_skip_and_timeless_ordering_all_kinds() {
    let api = crate::crd::api();
    crate::crd::create_crd(&api);
    let cases: &[(&str, &str, &str, Value)] = &[
        (
            "Deployment",
            "/apis/apps/v1/namespaces/ns/deployments",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: u1\nspec:\n  selector:\n    matchLabels:\n      app: a\n  template:\n    metadata:\n      labels:\n        app: a\n    spec:\n      containers:\n      - name: c\n        image: busybox\n",
            json!({
                "apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "o1"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "a"}},
                    "template": {"metadata": {"labels": {"app": "a"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}
                }
            }),
        ),
        (
            "ReplicaSet",
            "/apis/apps/v1/namespaces/ns/replicasets",
            "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata:\n  name: u1\nspec:\n  selector:\n    matchLabels:\n      app: a\n  template:\n    metadata:\n      labels:\n        app: a\n    spec:\n      containers:\n      - name: c\n        image: busybox\n",
            json!({
                "apiVersion": "apps/v1", "kind": "ReplicaSet",
                "metadata": {"name": "o1"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "a"}},
                    "template": {"metadata": {"labels": {"app": "a"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}
                }
            }),
        ),
        (
            "StatefulSet",
            "/apis/apps/v1/namespaces/ns/statefulsets",
            "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: u1\nspec:\n  serviceName: svc\n  selector:\n    matchLabels:\n      app: a\n  template:\n    metadata:\n      labels:\n        app: a\n    spec:\n      containers:\n      - name: c\n        image: busybox\n",
            json!({
                "apiVersion": "apps/v1", "kind": "StatefulSet",
                "metadata": {"name": "o1"},
                "spec": {
                    "serviceName": "svc",
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "a"}},
                    "template": {"metadata": {"labels": {"app": "a"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}
                }
            }),
        ),
        (
            "ReplicationController",
            "/api/v1/namespaces/ns/replicationcontrollers",
            "apiVersion: v1\nkind: ReplicationController\nmetadata:\n  name: u1\nspec:\n  selector:\n    app: a\n  template:\n    metadata:\n      labels:\n        app: a\n    spec:\n      containers:\n      - name: c\n        image: busybox\n",
            json!({
                "apiVersion": "v1", "kind": "ReplicationController",
                "metadata": {"name": "o1"},
                "spec": {
                    "replicas": 1,
                    "selector": {"app": "a"},
                    "template": {"metadata": {"labels": {"app": "a"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}
                }
            }),
        ),
        (
            "CustomResource",
            crate::crd::WIDGETS,
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: u1\nspec:\n  color: blue\n",
            json!({
                "apiVersion": "example.com/v1", "kind": "Widget",
                "metadata": {"name": "o1"},
                "spec": {"color": "blue", "replicas": 1}
            }),
        ),
    ];

    for (label, coll, apply_yaml, create_json) in cases {
        // 1. Unowned `spec.replicas`: SSA apply omitting replicas, then merge-patch `/scale`.
        let r = apply(&api, &format!("{coll}/u1?fieldManager=applier"), apply_yaml);
        assert_eq!(r.code, 201, "{label} apply: {}", r.body);
        let r = send(
            &api,
            Method::Patch,
            &format!("{coll}/u1/scale?fieldManager=hpa"),
            br#"{"spec":{"replicas":3}}"#,
            "application/merge-patch+json",
        );
        assert_eq!(r.code, 200, "{label} unowned scale patch: {}", r.body);
        assert_eq!(r.body["spec"]["replicas"], 3, "{label}: {}", r.body);
        let r = send(&api, Method::Get, &format!("{coll}/u1"), b"", "");
        assert_eq!(r.code, 200, "{label} get u1: {}", r.body);
        let mf = managed(&r.body);
        assert!(
            mf.iter().all(|e| e["manager"] != "hpa"),
            "{label}: `/scale` must not acquire unowned spec.replicas: {mf:?}"
        );

        // 2. Owned `spec.replicas` by earlier timestamped `Update` manager:
        //    timeless `hpa` must sort BEFORE the earlier timestamped `Update` manager.
        let r = send(
            &api,
            Method::Post,
            &format!("{coll}?fieldManager=creator"),
            &serde_json::to_vec(create_json).unwrap(),
            "application/json",
        );
        assert_eq!(r.code, 201, "{label} create o1: {}", r.body);
        let r = send(
            &api,
            Method::Patch,
            &format!("{coll}/o1/scale?fieldManager=hpa"),
            br#"{"spec":{"replicas":3}}"#,
            "application/merge-patch+json",
        );
        assert_eq!(r.code, 200, "{label} owned scale patch: {}", r.body);
        let r = send(&api, Method::Get, &format!("{coll}/o1"), b"", "");
        assert_eq!(r.code, 200, "{label} get o1: {}", r.body);
        let mf = managed(&r.body);
        let hpa_idx = mf
            .iter()
            .position(|e| e["manager"] == "hpa" && e["operation"] == "Update")
            .unwrap_or_else(|| panic!("{label}: missing hpa in {mf:?}"));
        let creator_idx = mf
            .iter()
            .position(|e| e["manager"] == "creator" && e["operation"] == "Update")
            .unwrap_or_else(|| panic!("{label}: missing creator in {mf:?}"));
        assert!(
            mf[hpa_idx].get("time").is_none(),
            "{label}: hpa must have no time: {}",
            mf[hpa_idx]
        );
        assert!(
            mf[creator_idx].get("time").is_some(),
            "{label}: creator must retain time: {}",
            mf[creator_idx]
        );
        assert!(
            hpa_idx < creator_idx,
            "{label}: timeless hpa (idx {hpa_idx}) must sort before timestamped creator (idx {creator_idx}): {mf:?}"
        );
        assert!(
            mf[creator_idx]["fieldsV1"]["f:spec"]
                .get("f:replicas")
                .is_none(),
            "{label}: creator must have lost spec.replicas: {}",
            mf[creator_idx]
        );
    }
}

/// R4 P1 (`customresource_handler.go:708`, `scalehandler.go:62-162`):
/// multi-version CRD `/scale` ownership transfer across served versions.
/// When a `v1beta1` applier owns `.spec.replicas`, a `v1` `/scale` merge patch
/// (or forced SSA apply) transfers ownership to the scale manager at `v1` and
/// strips `.spec.replicas` from the `v1beta1` entry; an unforced `v1` `/scale`
/// apply conflicts with the `v1beta1` applier; an unowned `.spec.replicas`
/// stays untracked.
#[test]
fn pa7_multiversion_cr_scale_transfers_ownership_across_versions() {
    let api = crate::crd::api();
    let mv_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.io"},
        "spec": {
            "group": "example.io",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [
                {
                    "name": "v1beta1",
                    "served": true,
                    "storage": false,
                    "subresources": {
                        "status": {},
                        "scale": {
                            "specReplicasPath": ".spec.replicas",
                            "statusReplicasPath": ".status.replicas"
                        }
                    },
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "properties": {
                                        "color": {"type": "string"},
                                        "replicas": {"type": "integer"}
                                    }
                                },
                                "status": {
                                    "type": "object",
                                    "properties": {
                                        "replicas": {"type": "integer"}
                                    }
                                }
                            }
                        }
                    }
                },
                {
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "subresources": {
                        "status": {},
                        "scale": {
                            "specReplicasPath": ".spec.replicas",
                            "statusReplicasPath": ".status.replicas"
                        }
                    },
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "properties": {
                                        "color": {"type": "string"},
                                        "replicas": {"type": "integer"}
                                    }
                                },
                                "status": {
                                    "type": "object",
                                    "properties": {
                                        "replicas": {"type": "integer"}
                                    }
                                }
                            }
                        }
                    }
                }
            ]
        }
    });
    let r = send(
        &api,
        Method::Post,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &serde_json::to_vec(&mv_crd).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 201, "create multi-version CRD: {}", r.body);

    let v1beta1 = "/apis/example.io/v1beta1/namespaces/ns/widgets";
    let v1 = "/apis/example.io/v1/namespaces/ns/widgets";

    // 1. Apply Widget via v1beta1 owning both `spec.color` and `spec.replicas`,
    //    then merge-patch `/scale` via v1 with `fieldManager=hpa`.
    let r = apply(
        &api,
        &format!("{v1beta1}/w1?fieldManager=v1beta1-applier"),
        "apiVersion: example.io/v1beta1\nkind: Widget\nmetadata:\n  name: w1\nspec:\n  color: red\n  replicas: 2\n",
    );
    assert_eq!(r.code, 201, "v1beta1 apply w1: {}", r.body);
    let r = send(
        &api,
        Method::Patch,
        &format!("{v1}/w1/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":5}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "v1 merge-patch scale: {}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 5, "{}", r.body);

    let r = send(&api, Method::Get, &format!("{v1}/w1"), b"", "");
    assert_eq!(r.code, 200, "get w1: {}", r.body);
    let mf = managed(&r.body);
    let hpa = mf
        .iter()
        .find(|e| e["manager"] == "hpa" && e["operation"] == "Update")
        .unwrap_or_else(|| {
            panic!("hpa must own spec.replicas after cross-version /scale patch: {mf:?}")
        });
    assert_eq!(hpa["apiVersion"], "example.io/v1", "{hpa}");
    assert_eq!(hpa["subresource"], "scale", "{hpa}");
    assert!(hpa.get("time").is_none(), "hpa must be timeless: {hpa}");
    assert!(
        hpa["fieldsV1"]["f:spec"].get("f:replicas").is_some(),
        "hpa must own spec.replicas: {hpa}"
    );
    let applier = mf
        .iter()
        .find(|e| e["manager"] == "v1beta1-applier" && e["operation"] == "Apply")
        .unwrap_or_else(|| panic!("v1beta1-applier must still own spec.color: {mf:?}"));
    assert_eq!(applier["apiVersion"], "example.io/v1beta1", "{applier}");
    assert!(
        applier["fieldsV1"]["f:spec"].get("f:replicas").is_none(),
        "v1beta1-applier must have lost spec.replicas: {applier}"
    );
    assert!(
        applier["fieldsV1"]["f:spec"].get("f:color").is_some(),
        "v1beta1-applier must retain spec.color: {applier}"
    );

    // 2. SSA apply on `/v1/.../scale` against a v1beta1 replicas owner:
    //    unforced conflicts (409); forced fails 500 before storage like
    //    upstream (`structuredmerge.go:166-174` + `conversion/converter.go:195`),
    //    leaving replicas and managedFields untouched.
    let r = apply(
        &api,
        &format!("{v1beta1}/w2?fieldManager=v1beta1-applier"),
        "apiVersion: example.io/v1beta1\nkind: Widget\nmetadata:\n  name: w2\nspec:\n  color: green\n  replicas: 1\n",
    );
    assert_eq!(r.code, 201, "v1beta1 apply w2: {}", r.body);
    let scale_yaml =
        "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w2\nspec:\n  replicas: 4\n";
    let conflict = apply(
        &api,
        &format!("{v1}/w2/scale?fieldManager=ssa-hpa"),
        scale_yaml,
    );
    assert_eq!(
        conflict.code, 409,
        "unforced v1 /scale apply must conflict with v1beta1 replicas owner: {}",
        conflict.body
    );
    let forced = apply(
        &api,
        &format!("{v1}/w2/scale?fieldManager=ssa-hpa&force=true"),
        scale_yaml,
    );
    assert_eq!(forced.code, 500, "forced v1 /scale apply: {}", forced.body);
    assert_eq!(forced.body["status"], "Failure", "{}", forced.body);
    assert!(
        forced.body.get("reason").is_none() || forced.body["reason"] == "",
        "untyped Go 500 must omit reason: {}",
        forced.body
    );
    assert_eq!(
        forced.body["message"],
        "failed to convert new object (/w2; autoscaling/v1, Kind=Scale) to proper version: request to convert CR to an invalid group/version: autoscaling/v1",
        "{}",
        forced.body
    );
    let r = send(&api, Method::Get, &format!("{v1}/w2"), b"", "");
    assert_eq!(r.code, 200);
    assert_eq!(
        r.body["spec"]["replicas"], 1,
        "failed CR /scale SSA must not write replicas: {}",
        r.body
    );
    let mf = managed(&r.body);
    assert!(
        mf.iter().all(|e| e["manager"] != "ssa-hpa"),
        "failed CR /scale SSA must not record ssa-hpa: {mf:?}"
    );
    let applier2 = mf
        .iter()
        .find(|e| e["manager"] == "v1beta1-applier")
        .unwrap_or_else(|| panic!("v1beta1-applier missing: {mf:?}"));
    assert!(
        applier2["fieldsV1"]["f:spec"].get("f:replicas").is_some(),
        "v1beta1-applier must retain spec.replicas after 500: {applier2}"
    );

    // 3. Unowned `spec.replicas` created via v1beta1 stays untracked on v1
    //    merge-patch `/scale`, and fails 500 on SSA `/scale` without writing.
    let r = apply(
        &api,
        &format!("{v1beta1}/w3?fieldManager=v1beta1-applier"),
        "apiVersion: example.io/v1beta1\nkind: Widget\nmetadata:\n  name: w3\nspec:\n  color: blue\n",
    );
    assert_eq!(r.code, 201, "v1beta1 apply w3: {}", r.body);
    let unowned_ssa = apply(
        &api,
        &format!("{v1}/w3/scale?fieldManager=ssa-hpa"),
        "apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: w3\nspec:\n  replicas: 9\n",
    );
    assert_eq!(unowned_ssa.code, 500, "{}", unowned_ssa.body);
    assert_eq!(
        unowned_ssa.body["message"],
        "failed to create manager for existing fields: failed to convert live object (/; autoscaling/v1, Kind=Scale) to proper version: request to convert CR to an invalid group/version: autoscaling/v1",
        "{}",
        unowned_ssa.body
    );
    let r = send(&api, Method::Get, &format!("{v1}/w3"), b"", "");
    assert!(r.body["spec"].get("replicas").is_none(), "{}", r.body);

    let r = send(
        &api,
        Method::Patch,
        &format!("{v1}/w3/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":6}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "v1 unowned scale patch: {}", r.body);
    let r = send(&api, Method::Get, &format!("{v1}/w3"), b"", "");
    let mf = managed(&r.body);
    assert!(
        mf.iter().all(|e| e["manager"] != "hpa"),
        "v1 /scale must not acquire unowned replicas: {mf:?}"
    );

    // 4. R5 P1-2 (`managedfields.go:146`, `scalehandler.go:127`):
    //    `hpa` updates through `v1beta1 /scale`, then through `v1 /scale` —
    //    `Update` manager identity includes `apiVersion`, so `hpa` is remapped
    //    to `hpa:Update:example.io/v1:scale` (and even a no-op back to v1beta1
    //    remaps to `example.io/v1beta1`).
    let r = send(
        &api,
        Method::Post,
        &format!("{v1}?fieldManager=creator"),
        &serde_json::to_vec(&json!({
            "apiVersion": "example.io/v1",
            "kind": "Widget",
            "metadata": {"name": "w4"},
            "spec": {"color": "yellow", "replicas": 1}
        }))
        .unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 201, "create w4: {}", r.body);
    let r = send(
        &api,
        Method::Patch,
        &format!("{v1beta1}/w4/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":2}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "v1beta1 scale: {}", r.body);
    let r = send(
        &api,
        Method::Patch,
        &format!("{v1}/w4/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":3}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "v1 scale: {}", r.body);
    let r = send(&api, Method::Get, &format!("{v1}/w4"), b"", "");
    let mf = managed(&r.body);
    let hpas: Vec<&Value> = mf
        .iter()
        .filter(|e| e["manager"] == "hpa" && e["operation"] == "Update")
        .collect();
    assert_eq!(hpas.len(), 1, "expected single hpa entry: {mf:?}");
    assert_eq!(
        hpas[0]["apiVersion"], "example.io/v1",
        "hpa must remap from v1beta1 to v1: {}",
        hpas[0]
    );
    assert_eq!(hpas[0]["subresource"], "scale", "{}", hpas[0]);
    assert!(hpas[0].get("time").is_none(), "{}", hpas[0]);
}

/// R5 P1-3 (`scalehandler.go:112`, `customresource_handler.go:708-725`):
/// on a `/scale` write, `managedFields` entries for a declared CRD version
/// whose `/scale` subresource is disabled are kept, while entries whose
/// `apiVersion` is no longer declared by the CRD (retired) are dropped.
#[test]
fn pa7_cr_scale_keeps_declared_noscale_version_and_drops_retired_version() {
    let api = crate::crd::api();
    let schema = json!({
        "openAPIV3Schema": {
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "color": {"type": "string"},
                        "replicas": {"type": "integer"}
                    }
                },
                "status": {
                    "type": "object",
                    "properties": {"replicas": {"type": "integer"}}
                }
            }
        }
    });
    let crd_path = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "gadgets.example.io"},
        "spec": {
            "group": "example.io",
            "scope": "Namespaced",
            "names": {"plural": "gadgets", "singular": "gadget", "kind": "Gadget"},
            "versions": [
                {
                    "name": "v1alpha1",
                    "served": true,
                    "storage": false,
                    "schema": schema
                },
                {
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "subresources": {
                        "scale": {
                            "specReplicasPath": ".spec.replicas",
                            "statusReplicasPath": ".status.replicas"
                        }
                    },
                    "schema": schema
                }
            ]
        }
    });
    let r = send(
        &api,
        Method::Post,
        crd_path,
        &serde_json::to_vec(&crd).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 201, "create CRD: {}", r.body);

    let v1alpha1 = "/apis/example.io/v1alpha1/namespaces/ns/gadgets";
    let v1 = "/apis/example.io/v1/namespaces/ns/gadgets";

    // Create via v1alpha1 (declared, no `/scale`), then claim replicas via v1.
    let r = send(
        &api,
        Method::Post,
        &format!("{v1alpha1}?fieldManager=alpha-mgr"),
        &serde_json::to_vec(&json!({
            "apiVersion": "example.io/v1alpha1",
            "kind": "Gadget",
            "metadata": {"name": "g1"},
            "spec": {"color": "blue", "replicas": 1}
        }))
        .unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 201, "create g1 via v1alpha1: {}", r.body);
    let r = apply(
        &api,
        &format!("{v1}/g1?fieldManager=v1-mgr&force=true"),
        "apiVersion: example.io/v1\nkind: Gadget\nmetadata:\n  name: g1\nspec:\n  replicas: 2\n",
    );
    assert_eq!(r.code, 200, "v1 apply g1: {}", r.body);

    // 1. While v1alpha1 is still declared (without `/scale`), a `/scale` write
    //    keeps `alpha-mgr`'s v1alpha1 entry untouched.
    let r = send(
        &api,
        Method::Patch,
        &format!("{v1}/g1/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":5}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "scale while v1alpha1 declared: {}", r.body);
    let r = send(&api, Method::Get, &format!("{v1}/g1"), b"", "");
    let mf = managed(&r.body);
    assert!(
        mf.iter()
            .any(|e| e["manager"] == "alpha-mgr" && e["apiVersion"] == "example.io/v1alpha1"),
        "declared non-scale version entry must be kept: {mf:?}"
    );
    assert!(
        mf.iter()
            .any(|e| e["manager"] == "hpa" && e["apiVersion"] == "example.io/v1"),
        "hpa must own replicas: {mf:?}"
    );

    // 2. Retire v1alpha1 from the CRD; the next `/scale` write must drop the
    //    retired `example.io/v1alpha1` entry (`scalehandler.go:112-116`).
    let cur = send(
        &api,
        Method::Get,
        &format!("{crd_path}/gadgets.example.io"),
        b"",
        "",
    );
    assert_eq!(cur.code, 200);
    let mut updated_crd = cur.body;
    let vers = updated_crd["spec"]["versions"].as_array_mut().unwrap();
    vers.retain(|v| v["name"] != "v1alpha1");
    let r = send(
        &api,
        Method::Put,
        &format!("{crd_path}/gadgets.example.io"),
        &serde_json::to_vec(&updated_crd).unwrap(),
        "application/json",
    );
    assert_eq!(r.code, 200, "retire v1alpha1: {}", r.body);

    let r = send(
        &api,
        Method::Patch,
        &format!("{v1}/g1/scale?fieldManager=hpa"),
        br#"{"spec":{"replicas":6}}"#,
        "application/merge-patch+json",
    );
    assert_eq!(r.code, 200, "scale after retiring v1alpha1: {}", r.body);
    let r = send(&api, Method::Get, &format!("{v1}/g1"), b"", "");
    let mf = managed(&r.body);
    assert!(
        mf.iter().all(|e| e["apiVersion"] != "example.io/v1alpha1"),
        "retired CRD version entry must be dropped on /scale write: {mf:?}"
    );
    assert!(
        mf.iter()
            .any(|e| e["manager"] == "hpa" && e["apiVersion"] == "example.io/v1"),
        "hpa must remain after retiring v1alpha1: {mf:?}"
    );
}

#[test]
fn apply_crd_with_polymorphic_openapi_schema_fields() {
    let api = crate::crd::api();
    let target = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.keda.sh?fieldManager=keda-installer&force=true";
    let crd_yaml = r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.keda.sh
spec:
  group: keda.sh
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
  versions:
  - name: v1alpha1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              mode:
                type: string
                default: "auto"
                enum:
                - "auto"
                - "manual"
              retries:
                type: integer
                default: 3
                enum:
                - 1
                - 3
              enabled:
                type: boolean
                default: true
              tags:
                type: array
                items:
                  type: string
              labels:
                type: object
                additionalProperties:
                  type: string
              strictMap:
                type: object
                additionalProperties: false
"#;

    let created = apply(&api, target, crd_yaml);
    assert_eq!(created.code, 201, "SSA create CRD: {}", created.body);
    let spec_props = &created.body["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]
        ["spec"]["properties"];
    assert_eq!(spec_props["mode"]["default"], json!("auto"));
    assert_eq!(spec_props["retries"]["default"], json!(3));
    assert_eq!(spec_props["enabled"]["default"], json!(true));
    assert_eq!(spec_props["tags"]["items"]["type"], json!("string"));
    assert_eq!(
        spec_props["labels"]["additionalProperties"]["type"],
        json!("string")
    );
    assert_eq!(
        spec_props["strictMap"]["additionalProperties"],
        json!(false)
    );

    // Re-applying the same CRD must succeed idempotently.
    let again = apply(&api, target, crd_yaml);
    assert_eq!(again.code, 200, "SSA re-apply CRD: {}", again.body);

    // Non-structural polymorphic branches (`items` array form, `dependencies` string array)
    // must pass SSA schema decoding and reach CRD structural validation (422 Invalid),
    // never fail earlier in SSA with a 400 type/field error.
    let non_structural_target = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/nonstruct.keda.sh?fieldManager=keda-installer&force=true";
    let non_structural_yaml = r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: nonstruct.keda.sh
spec:
  group: keda.sh
  scope: Namespaced
  names:
    plural: nonstruct
    singular: nonstruct
    kind: NonStruct
  versions:
  - name: v1alpha1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              tuple:
                type: array
                items:
                - type: string
                - type: integer
            dependencies:
              tuple:
              - tuple
"#;
    let non_structural = apply(&api, non_structural_target, non_structural_yaml);
    assert_eq!(
        non_structural.code, 422,
        "expected structural CRD validation 422 (not 400 SSA schema rejection): {}",
        non_structural.body
    );
    assert_eq!(non_structural.body["reason"], json!("Invalid"));
    let msg = non_structural.body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("forbidden in Kubernetes structural schemas"),
        "expected structural validation error, got: {msg}"
    );

    // Both OpenAPI v2 and v3 must publish untyped schemas (no "type" or "properties")
    // for apiextensions.v1 JSON and polymorphic union types, matching upstream Kubernetes.
    let v2 = send(&api, Method::Get, "/openapi/v2", b"", "");
    assert_eq!(v2.code, 200, "GET /openapi/v2");
    let v3 = send(
        &api,
        Method::Get,
        "/openapi/v3/apis/apiextensions.k8s.io/v1",
        b"",
        "",
    );
    assert_eq!(v3.code, 200, "GET /openapi/v3/apis/apiextensions.k8s.io/v1");

    for short in [
        "JSON",
        "JSONSchemaPropsOrArray",
        "JSONSchemaPropsOrBool",
        "JSONSchemaPropsOrStringArray",
    ] {
        let key = format!("io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.{short}");
        let v2_def = v2.body["definitions"]
            .get(&key)
            .unwrap_or_else(|| panic!("missing {key} in /openapi/v2"));
        assert!(
            v2_def.get("type").is_none() && v2_def.get("properties").is_none(),
            "/openapi/v2 {key} must be untyped, got: {v2_def}"
        );
        let v3_def = v3.body["components"]["schemas"]
            .get(&key)
            .unwrap_or_else(|| panic!("missing {key} in /openapi/v3"));
        assert!(
            v3_def.get("type").is_none() && v3_def.get("properties").is_none(),
            "/openapi/v3 {key} must be untyped, got: {v3_def}"
        );
    }
}
