//! `resource.k8s.io/v1` `devicetaintrules` and `devicetaintrules/status`
//! (KEP-5055, GA and default-on in upstream v1.37.3 through
//! `DRADeviceTaintRules`), through the REST layer:
//!
//! * discovery lists both, with upstream's verbs;
//! * create resets the status, sets `metadata.generation = 1` and defaults
//!   `spec.taint.timeAdded`; GET / LIST / merge PATCH / DELETE /
//!   `deletecollection` work cluster-scoped;
//! * main updates keep the status, need `metadata.resourceVersion`
//!   (`AllowUnconditionalUpdate() == false` for `v1`), bump the generation
//!   per spec change and bump `timeAdded` when only the effect changed;
//! * `/status` writes only the status (spec and labels are kept) and is
//!   validated (`ValidateConditions`, at most 8 conditions);
//! * the upstream `ValidateDeviceTaintRule` rejections, each checked for its
//!   exact field and cause type.

use rk_wire::Method;
use serde_json::{Value, json};

use crate::dra_r4::{Api, api};
use crate::r4::req;

const RULES: &str = "/apis/resource.k8s.io/v1/devicetaintrules";
const OLD_TIME: &str = "2020-01-01T00:00:00Z";

fn rule(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "DeviceTaintRule",
        "metadata": {"name": name, "labels": {"a": "b"}},
        "spec": {
            "deviceSelector": {"driver": "gpu.example.com", "pool": "pool-a/n1", "device": "g0"},
            "taint": {"key": "example.com/broken", "value": "yes", "effect": "NoSchedule"}
        }
    })
}

fn condition(type_: &str) -> Value {
    json!({
        "type": type_,
        "status": "True",
        "reason": "PodsPendingEviction",
        "message": "1 pod needs to be evicted in 1 namespace.",
        "lastTransitionTime": "2026-01-01T00:00:00Z",
        "observedGeneration": 1
    })
}

fn create(a: &Api, obj: Value) -> Value {
    let (c, o) = req(a, Method::Post, RULES, obj);
    assert_eq!(c, 201, "{o}");
    o
}

/// The cause type of `fragment` (see `dra_r4::cause_type`).
fn cause_type(fragment: &str) -> &'static str {
    if fragment.starts_with("Required value") {
        "FieldValueRequired"
    } else if fragment.starts_with("Unsupported value") {
        "FieldValueNotSupported"
    } else if fragment.starts_with("Duplicate value") {
        "FieldValueDuplicate"
    } else if fragment.starts_with("Too many") {
        "FieldValueTooMany"
    } else {
        "FieldValueInvalid"
    }
}

fn has_cause(code: u16, o: &Value, field: &str, fragment: &str) -> bool {
    code == 422
        && o["reason"] == "Invalid"
        && o["details"]["causes"].as_array().is_some_and(|causes| {
            causes.iter().any(|c| {
                c["field"] == field
                    && c["reason"] == cause_type(fragment)
                    && c["message"].as_str().is_some_and(|m| m.contains(fragment))
            })
        })
}

#[track_caller]
fn assert_cause(code: u16, o: &Value, field: &str, fragment: &str) {
    assert!(
        has_cause(code, o, field, fragment),
        "expected 422 with cause {field}: ...{fragment}..., got {code}: {o}"
    );
}

#[test]
fn discovery_lists_devicetaintrules_and_status() {
    let a = api();
    let (c, o) = req(&a, Method::Get, "/apis/resource.k8s.io/v1", Value::Null);
    assert_eq!(c, 200, "{o}");
    let resources = o["resources"].as_array().unwrap();
    let find = |name: &str| {
        resources
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing from discovery: {o}"))
    };
    let main = find("devicetaintrules");
    assert_eq!(main["kind"], "DeviceTaintRule");
    assert_eq!(main["namespaced"], false);
    assert_eq!(main["singularName"], "devicetaintrule");
    let mut verbs: Vec<&str> = main["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    verbs.sort_unstable();
    assert_eq!(
        verbs,
        [
            "create",
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch"
        ]
    );
    let status = find("devicetaintrules/status");
    assert_eq!(status["kind"], "DeviceTaintRule");
    let mut verbs: Vec<&str> = status["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    verbs.sort_unstable();
    assert_eq!(verbs, ["get", "patch", "update"]);
}

#[test]
fn create_resets_status_and_defaults_time_added() {
    let a = api();
    let mut obj = rule("r1");
    obj["status"] = json!({"conditions": [condition("EvictionInProgress")]});
    let o = create(&a, obj);
    assert_eq!(o["metadata"]["generation"], 1, "{o}");
    assert!(
        o["status"].get("conditions").is_none(),
        "status not reset: {o}"
    );
    let added = o["spec"]["taint"]["timeAdded"].as_str().unwrap_or_default();
    assert!(
        added.ends_with('Z') && added.len() == 20,
        "timeAdded not defaulted: {o}"
    );

    // An explicit `timeAdded` is kept.
    let mut obj = rule("r2");
    obj["spec"]["taint"]["timeAdded"] = json!(OLD_TIME);
    let o = create(&a, obj);
    assert_eq!(o["spec"]["taint"]["timeAdded"], OLD_TIME);

    // GET / LIST, cluster-scoped.
    let (c, o) = req(&a, Method::Get, &format!("{RULES}/r1"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["kind"], "DeviceTaintRule");
    assert_eq!(o["apiVersion"], "resource.k8s.io/v1");
    let (c, o) = req(&a, Method::Get, RULES, Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["kind"], "DeviceTaintRuleList");
    assert_eq!(o["items"].as_array().map(Vec::len), Some(2), "{o}");

    // A namespaced path does not exist.
    let (c, _) = req(
        &a,
        Method::Get,
        "/apis/resource.k8s.io/v1/namespaces/dra/devicetaintrules",
        Value::Null,
    );
    assert_eq!(c, 404);
}

#[test]
fn update_requires_resource_version_and_tracks_generation_and_effect_time() {
    let a = api();
    let mut obj = rule("r");
    obj["spec"]["taint"]["timeAdded"] = json!(OLD_TIME);
    let stored = create(&a, obj);

    // `AllowUnconditionalUpdate() == false` for `v1`.
    let mut unconditional = stored.clone();
    unconditional["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    unconditional["spec"]["taint"]["value"] = json!("other");
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/r"), unconditional);
    assert_eq!(c, 422, "an unconditional v1 update must be rejected: {o}");

    // Key / value change: generation +1, `timeAdded` kept; status changes
    // through the main resource are dropped.
    let mut upd = stored.clone();
    upd["spec"]["taint"]["value"] = json!("other");
    upd["status"] = json!({"conditions": [condition("EvictionInProgress")]});
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/r"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["generation"], 2, "{o}");
    assert_eq!(o["spec"]["taint"]["timeAdded"], OLD_TIME, "{o}");
    assert!(o["status"].get("conditions").is_none(), "{o}");

    // Effect change with the stored `timeAdded`: bumped to now.
    let mut upd = o.clone();
    upd["spec"]["taint"]["effect"] = json!("NoExecute");
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/r"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["generation"], 3, "{o}");
    let bumped = o["spec"]["taint"]["timeAdded"].as_str().unwrap().to_owned();
    assert_ne!(
        bumped, OLD_TIME,
        "timeAdded must track the effect change: {o}"
    );

    // Effect change with a client-chosen new `timeAdded`: kept.
    let mut upd = o.clone();
    upd["spec"]["taint"]["effect"] = json!("None");
    upd["spec"]["taint"]["timeAdded"] = json!("2021-02-03T04:05:06Z");
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/r"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["taint"]["timeAdded"], "2021-02-03T04:05:06Z");
    assert_eq!(o["metadata"]["generation"], 4, "{o}");

    // A no-op update keeps the generation.
    let (c, o2) = req(&a, Method::Put, &format!("{RULES}/r"), o.clone());
    assert_eq!(c, 200, "{o2}");
    assert_eq!(o2["metadata"]["generation"], 4, "{o2}");

    // Merge PATCH of the selector.
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{RULES}/r"),
        json!({"spec": {"deviceSelector": {"device": "g1"}}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["deviceSelector"]["device"], "g1");
    assert_eq!(o["metadata"]["generation"], 5, "{o}");
}

#[test]
fn status_subresource_writes_only_status() {
    let a = api();
    let stored = create(&a, rule("r"));
    let mut upd = stored.clone();
    upd["status"] = json!({"conditions": [condition("EvictionInProgress")]});
    upd["spec"]["taint"]["key"] = json!("example.com/ignored");
    upd["metadata"]["labels"] = json!({"a": "changed"});
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/r/status"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["conditions"][0]["type"], "EvictionInProgress");
    assert_eq!(o["spec"]["taint"]["key"], "example.com/broken", "{o}");
    assert_eq!(o["metadata"]["labels"]["a"], "b", "{o}");
    assert_eq!(o["metadata"]["generation"], 1, "{o}");

    // GET /status.
    let (c, o) = req(&a, Method::Get, &format!("{RULES}/r/status"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["status"]["conditions"][0]["reason"],
        "PodsPendingEviction"
    );

    // Merge PATCH /status.
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{RULES}/r/status"),
        json!({"status": {"conditions": [condition("EvictionInProgress"), condition("Other")]}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["conditions"].as_array().map(Vec::len), Some(2));

    // Status validation.
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{RULES}/r/status"),
        json!({"status": {"conditions": [condition("A"), condition("A")]}}),
    );
    assert_cause(c, &o, "status.conditions[1]", "Duplicate value");
    let mut bad = condition("A");
    bad["status"] = json!("Maybe");
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{RULES}/r/status"),
        json!({"status": {"conditions": [bad]}}),
    );
    assert_cause(c, &o, "status.conditions[0].status", "Unsupported value");
    let nine: Vec<Value> = (0..9).map(|i| condition(&format!("T{i}"))).collect();
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{RULES}/r/status"),
        json!({"status": {"conditions": nine}}),
    );
    assert_cause(c, &o, "status.conditions", "Too many");
}

#[test]
fn delete_and_deletecollection() {
    let a = api();
    create(&a, rule("r1"));
    create(&a, rule("r2"));
    create(&a, rule("r3"));
    let (c, o) = req(&a, Method::Delete, &format!("{RULES}/r1"), Value::Null);
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Delete, RULES, Value::Null);
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Get, RULES, Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["items"].as_array().map(Vec::len), Some(0), "{o}");
}

#[test]
fn validation_rejections() {
    let a = api();
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit, &str, &str); 9] = [
        (
            "missing key",
            |o| o["spec"]["taint"]["key"] = json!(""),
            "spec.taint.key",
            "name part must be non-empty",
        ),
        (
            "bad key",
            |o| o["spec"]["taint"]["key"] = json!("-bad-"),
            "spec.taint.key",
            "name part must consist of alphanumeric characters",
        ),
        (
            "bad value",
            |o| o["spec"]["taint"]["value"] = json!("a b"),
            "spec.taint.value",
            "a valid label must be an empty string or consist of alphanumeric characters",
        ),
        (
            "missing effect",
            |o| o["spec"]["taint"]["effect"] = json!(""),
            "spec.taint.effect",
            "Required value",
        ),
        (
            "node-only effect",
            |o| o["spec"]["taint"]["effect"] = json!("PreferNoSchedule"),
            "spec.taint.effect",
            "Unsupported value: \"PreferNoSchedule\": supported values: \"NoExecute\", \"NoSchedule\", \"None\"",
        ),
        (
            "bad driver",
            |o| o["spec"]["deviceSelector"]["driver"] = json!("not_a_dns_name"),
            "spec.deviceSelector.driver",
            "a lowercase RFC 1123 subdomain",
        ),
        (
            "empty pool",
            |o| o["spec"]["deviceSelector"]["pool"] = json!(""),
            "spec.deviceSelector.pool",
            "Required value",
        ),
        (
            "bad device",
            |o| o["spec"]["deviceSelector"]["device"] = json!("UPPER"),
            "spec.deviceSelector.device",
            "a lowercase RFC 1123 label",
        ),
        (
            "bad name",
            |o| o["metadata"]["name"] = json!("Not_Valid"),
            "metadata.name",
            "a lowercase RFC 1123 subdomain",
        ),
    ];
    let mut failures = Vec::new();
    for (i, (case, edit, field, fragment)) in cases.into_iter().enumerate() {
        let mut obj = rule(&format!("case-{i}"));
        edit(&mut obj);
        let (c, o) = req(&a, Method::Post, RULES, obj);
        if !has_cause(c, &o, field, fragment) {
            failures.push(format!(
                "{case}: expected {field}: ...{fragment}..., got {c}: {o}"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");

    // A rule without a selector (matches no device) and with `effect: None`
    // is valid.
    let mut obj = rule("no-selector");
    obj["spec"]
        .as_object_mut()
        .unwrap()
        .remove("deviceSelector");
    obj["spec"]["taint"]["effect"] = json!("None");
    create(&a, obj);

    // Update: a new invalid effect is rejected.
    let stored = create(&a, rule("upd"));
    let mut upd = stored;
    upd["spec"]["taint"]["effect"] = json!("Bogus");
    let (c, o) = req(&a, Method::Put, &format!("{RULES}/upd"), upd);
    assert_cause(c, &o, "spec.taint.effect", "Unsupported value");
}
