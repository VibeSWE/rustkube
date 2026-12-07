//! `application/strategic-merge-patch+json` (and the other PATCH flavours the
//! upstream v1.37.3 `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 *
//! [Conformance]` specs send) on every `resource.k8s.io/v1` kind, through
//! the REST layer, shaped like `test/e2e/framework/conformance.TestResource`:
//!
//! * the patch body is `createPatchObject`'s (the patch plus the existing
//!   object's `apiVersion`, `kind`, `name`, `namespace` and `uid`) and is
//!   sent with `fieldValidation=Strict`;
//! * apply patches carry `fieldManager=test-apply&force=true`;
//! * spec patches go to the main resource and status patches to `/status`.
//!
//! Before the `resource.k8s.io/v1` descriptor tables were registered for
//! strategic merge (`rk_apiserver::patch::SERVED_GROUPS`) every strategic
//! merge patch here was `415 UnsupportedMediaType` and every apply patch
//! `500`.

use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_raw, json_of};
use crate::dra_r4::{Api, CLAIMS, CLASSES, NS, SLICES, TEMPLATES, api};
use crate::r4::req;

const RULES: &str = "/apis/resource.k8s.io/v1/devicetaintrules";
const SMP: &str = "application/strategic-merge-patch+json";
const APPLY: &str = "application/apply-patch+yaml";
const MERGE: &str = "application/merge-patch+json";
const JSON_PATCH: &str = "application/json-patch+json";
/// The label `TestResource` puts on every object it creates.
const E2E_LABEL: &str = "e2e-test.kubernetes.io";
/// The label the `ResourceClaim` / `ResourceClaimTemplate` patches add.
const TEST_LABEL: &str = "test.dra.example.com";

/// PATCH `target` with `body` as `content_type`, `fieldValidation=Strict`
/// (plus `fieldManager=test-apply&force=true` for apply), like
/// `TestResource`.
fn patch(a: &Api, target: &str, content_type: &str, body: &Value) -> (u16, Value) {
    let raw = serde_json::to_vec(body).unwrap();
    let mut t = format!("{target}?fieldValidation=Strict");
    if content_type == APPLY {
        t.push_str("&fieldManager=test-apply&force=true");
    }
    json_of(call_raw(
        a,
        Method::Patch,
        &t,
        &raw,
        content_type,
        "application/json",
    ))
}

/// `createPatchObject`: `data` plus the identity of `existing`.
fn patch_object(existing: &Value, data: Value) -> Value {
    let mut p = data;
    p["apiVersion"] = json!("resource.k8s.io/v1");
    p["kind"] = existing["kind"].clone();
    p["metadata"]["name"] = existing["metadata"]["name"].clone();
    if let Some(ns) = existing["metadata"]["namespace"].as_str() {
        p["metadata"]["namespace"] = json!(ns);
    }
    p["metadata"]["uid"] = existing["metadata"]["uid"].clone();
    p
}

fn create(a: &Api, collection: &str, obj: Value) -> Value {
    let (c, o) = req(
        a,
        Method::Post,
        &format!("{collection}?fieldValidation=Strict"),
        obj,
    );
    assert_eq!(c, 201, "{o}");
    assert!(o["metadata"]["uid"].as_str().is_some_and(|u| !u.is_empty()));
    o
}

/// The `kind` of a create reply (filled in when a reply drops it).
fn with_kind(mut o: Value, kind: &str) -> Value {
    if o["kind"].as_str().is_none_or(str::is_empty) {
        o["kind"] = json!(kind);
    }
    o
}

fn e2e_meta(name: &str) -> Value {
    json!({"name": name, "labels": {E2E_LABEL: "dra-smp"}})
}

fn claim(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": e2e_meta(name),
        "spec": {"devices": {"requests": [
            {"name": "req-0", "exactly": {"deviceClassName": "dra.example.com"}}
        ]}}
    })
}

fn assert_labels(o: &Value) {
    assert_eq!(o["metadata"]["labels"][E2E_LABEL], "dra-smp", "{o}");
    assert_eq!(o["metadata"]["labels"][TEST_LABEL], "test", "{o}");
}

fn assert_claim_spec(o: &Value) {
    let requests = &o["spec"]["devices"]["requests"];
    assert_eq!(requests.as_array().map(Vec::len), Some(1), "{o}");
    assert_eq!(requests[0]["name"], "req-0", "{o}");
    assert_eq!(
        requests[0]["exactly"]["deviceClassName"], "dra.example.com",
        "{o}"
    );
}

/// `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 DeviceClass`: the
/// selector list is atomic, so the patch replaces it.
#[test]
fn device_class_strategic_merge_patch() {
    let a = api();
    let created = with_kind(
        create(
            &a,
            CLASSES,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "DeviceClass",
                "metadata": e2e_meta("test-dra-smp"),
                "spec": {"selectors": [
                    {"cel": {"expression": "false"}},
                    {"cel": {"expression": "true"}}
                ]}
            }),
        ),
        "DeviceClass",
    );
    assert_eq!(created["metadata"]["generation"], 1, "{created}");
    let body = patch_object(
        &created,
        json!({"spec": {"selectors": [{"cel": {"expression": "1 == 0"}}]}}),
    );
    let (c, o) = patch(&a, &format!("{CLASSES}/test-dra-smp"), SMP, &body);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["spec"]["selectors"],
        json!([{"cel": {"expression": "1 == 0"}}]),
        "{o}"
    );
    assert_eq!(o["metadata"]["labels"][E2E_LABEL], "dra-smp", "{o}");
    assert_eq!(o["metadata"]["generation"], 2, "{o}");

    // The stored object is the patched one.
    let (c, got) = req(
        &a,
        Method::Get,
        &format!("{CLASSES}/test-dra-smp"),
        Value::Null,
    );
    assert_eq!(c, 200, "{got}");
    assert_eq!(got["spec"], o["spec"]);
}

/// `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 DeviceTaintRule`: spec
/// patch of the taint effect, then `/status` patches whose
/// `status.conditions` merge by `type`.
#[test]
fn device_taint_rule_strategic_merge_patch() {
    let a = api();
    let created = with_kind(
        create(
            &a,
            RULES,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "DeviceTaintRule",
                "metadata": e2e_meta("test-dra-smp"),
                "spec": {"taint": {"key": "testing", "effect": "None"}}
            }),
        ),
        "DeviceTaintRule",
    );
    let target = format!("{RULES}/test-dra-smp");
    let body = patch_object(
        &created,
        json!({"spec": {"taint": {"effect": "NoExecute"}}}),
    );
    let (c, o) = patch(&a, &target, SMP, &body);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["taint"]["key"], "testing", "{o}");
    assert_eq!(o["spec"]["taint"]["effect"], "NoExecute", "{o}");
    assert_eq!(o["metadata"]["generation"], 2, "{o}");

    let condition = |type_: &str, status: &str| {
        json!({
            "type": type_,
            "status": status,
            "lastTransitionTime": "2026-12-07T06:58:03Z",
            "reason": "E2E_test_running",
            "message": "This condition can be ignored."
        })
    };
    let status = format!("{target}/status");
    let body = patch_object(
        &o,
        json!({"status": {"conditions": [condition("Testing", "True")]}}),
    );
    let (c, o) = patch(&a, &status, SMP, &body);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["conditions"].as_array().map(Vec::len), Some(1));
    assert_eq!(o["status"]["conditions"][0]["type"], "Testing", "{o}");
    assert_eq!(o["status"]["conditions"][0]["status"], "True", "{o}");
    // The status patch keeps the spec.
    assert_eq!(o["spec"]["taint"]["effect"], "NoExecute", "{o}");

    // A second condition merges in; a changed one replaces its `type`.
    let body = patch_object(
        &o,
        json!({"status": {"conditions": [
            condition("Other", "True"),
            condition("Testing", "False")
        ]}}),
    );
    let (c, o) = patch(&a, &status, SMP, &body);
    assert_eq!(c, 200, "{o}");
    let conds = o["status"]["conditions"].as_array().cloned().unwrap();
    assert_eq!(conds.len(), 2, "{o}");
    let status_of = |t: &str| {
        conds
            .iter()
            .find(|c| c["type"] == t)
            .map(|c| c["status"].clone())
    };
    assert_eq!(status_of("Testing"), Some(json!("False")), "{o}");
    assert_eq!(status_of("Other"), Some(json!("True")), "{o}");

    // `$patch: delete` removes one condition by its merge key.
    let body = patch_object(
        &o,
        json!({"status": {"conditions": [{"type": "Other", "$patch": "delete"}]}}),
    );
    let (c, o) = patch(&a, &status, SMP, &body);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["conditions"].as_array().map(Vec::len), Some(1));
    assert_eq!(o["status"]["conditions"][0]["type"], "Testing", "{o}");
}

/// `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 ResourceClaim`: every
/// PATCH flavour on the main resource (labels; the spec is immutable) and
/// on `/status` (an empty allocation result).
#[test]
fn resource_claim_every_patch_type() {
    let a = api();
    let spec_patch = json!({"metadata": {"labels": {TEST_LABEL: "test"}}});
    let status_patch = json!({"status": {"allocation": {}}});
    for (name, ct) in [
        ("smp", SMP),
        ("apply", APPLY),
        ("merge", MERGE),
        ("json", JSON_PATCH),
    ] {
        let created = with_kind(create(&a, CLAIMS, claim(name)), "ResourceClaim");
        let body = if ct == JSON_PATCH {
            json!([{"op": "add", "path": "/metadata/labels/test.dra.example.com", "value": "test"}])
        } else {
            patch_object(&created, spec_patch.clone())
        };
        let (c, o) = patch(&a, &format!("{CLAIMS}/{name}"), ct, &body);
        assert_eq!(c, 200, "{ct}: {o}");
        assert_labels(&o);
        assert_claim_spec(&o);
        if ct == APPLY {
            let managers = o["metadata"]["managedFields"].as_array().cloned();
            assert!(
                managers.is_some_and(|m| m
                    .iter()
                    .any(|e| e["manager"] == "test-apply" && e["operation"] == "Apply")),
                "{o}"
            );
        }
    }

    for (name, ct) in [
        ("status-smp", SMP),
        ("status-apply", APPLY),
        ("status-merge", MERGE),
        ("status-json", JSON_PATCH),
    ] {
        let mut created = with_kind(create(&a, CLAIMS, claim(name)), "ResourceClaim");
        // `TestResource` updates the object before patching its status.
        created["metadata"]["labels"][TEST_LABEL] = json!("test");
        let (c, updated) = req(&a, Method::Put, &format!("{CLAIMS}/{name}"), created);
        assert_eq!(c, 200, "{updated}");
        let body = if ct == JSON_PATCH {
            json!([{"op": "add", "path": "/status/allocation", "value": {}}])
        } else {
            patch_object(&updated, status_patch.clone())
        };
        let (c, o) = patch(&a, &format!("{CLAIMS}/{name}/status"), ct, &body);
        assert_eq!(c, 200, "{ct}: {o}");
        assert!(o["status"]["allocation"].is_object(), "{ct}: {o}");
        assert_labels(&o);
        assert_claim_spec(&o);
        assert_eq!(o["metadata"]["namespace"], NS, "{o}");
    }
}

/// `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 ResourceClaimTemplate`.
#[test]
fn resource_claim_template_strategic_merge_patch() {
    let a = api();
    let created = with_kind(
        create(
            &a,
            TEMPLATES,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaimTemplate",
                "metadata": e2e_meta("test"),
                "spec": {"spec": {"devices": {"requests": [
                    {"name": "req-0", "exactly": {"deviceClassName": "dra.example.com"}}
                ]}}}
            }),
        ),
        "ResourceClaimTemplate",
    );
    let body = patch_object(
        &created,
        json!({"metadata": {"labels": {TEST_LABEL: "test"}}}),
    );
    let (c, o) = patch(&a, &format!("{TEMPLATES}/test"), SMP, &body);
    assert_eq!(c, 200, "{o}");
    assert_labels(&o);
    assert_eq!(
        o["spec"]["spec"]["devices"]["requests"][0]["name"], "req-0",
        "{o}"
    );
}

/// `[sig-node] [DRA] CRUD Tests resource.k8s.io/v1 ResourceSlice`: the
/// device list is atomic, so the patch replaces it.
#[test]
fn resource_slice_strategic_merge_patch() {
    let a = api();
    let created = with_kind(
        create(
            &a,
            SLICES,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceSlice",
                "metadata": e2e_meta("test-dra-smp"),
                "spec": {
                    "driver": "dra.example.com",
                    "pool": {"name": "cluster", "generation": 1, "resourceSliceCount": 1},
                    "nodeName": "no-such-node"
                }
            }),
        ),
        "ResourceSlice",
    );
    let body = patch_object(
        &created,
        json!({"spec": {"devices": [{"name": "device-0"}]}}),
    );
    let (c, o) = patch(&a, &format!("{SLICES}/test-dra-smp"), SMP, &body);
    assert_eq!(c, 200, "{o}");
    let devices = o["spec"]["devices"].as_array().cloned().unwrap_or_default();
    assert_eq!(devices.len(), 1, "{o}");
    assert_eq!(devices[0]["name"], "device-0", "{o}");
    assert_eq!(o["spec"]["driver"], "dra.example.com", "{o}");
    assert_eq!(o["spec"]["nodeName"], "no-such-node", "{o}");
    assert_eq!(o["metadata"]["generation"], 2, "{o}");

    // A second patch replaces the atomic list again.
    let body = patch_object(&o, json!({"spec": {"devices": [{"name": "device-1"}]}}));
    let (c, o) = patch(&a, &format!("{SLICES}/test-dra-smp"), SMP, &body);
    assert_eq!(c, 200, "{o}");
    let devices = o["spec"]["devices"].as_array().cloned().unwrap_or_default();
    assert_eq!(devices.len(), 1, "{o}");
    assert_eq!(devices[0]["name"], "device-1", "{o}");
}
