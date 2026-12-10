//! `storagemigration.k8s.io/v1` `storageversionmigrations` and
//! `storageversionmigrations/status` (KEP-4192, GA and default-on in
//! upstream v1.37), through the REST layer:
//!
//! * discovery lists both under their own group, with upstream's verbs;
//! * create resets the status; GET / LIST / DELETE / `deletecollection`
//!   work cluster-scoped;
//! * main updates keep the status, need `metadata.resourceVersion` and never
//!   change `spec.resource`;
//! * `/status` writes only the status (spec and labels are kept) and enforces
//!   upstream's `ValidateStorageVersionMigrationStatusUpdate` rules: an
//!   immutable `status.resourceVersion` once set, exclusive / sticky terminal
//!   conditions and `Running` cleared once a terminal condition is true;
//! * a no-op rewrite by the storage version migrator always reaches the
//!   store (re-encoding / KMS re-sealing), unlike anyone else's no-op.

use rk_wire::Method;
use serde_json::{Value, json};

use crate::dra_r4::{Api, api};
use crate::r4::req;

const SVMS: &str = "/apis/storagemigration.k8s.io/v1/storageversionmigrations";

fn svm(name: &str) -> Value {
    json!({
        "apiVersion": "storagemigration.k8s.io/v1",
        "kind": "StorageVersionMigration",
        "metadata": {"name": name, "labels": {"a": "b"}},
        "spec": {"resource": {"group": "", "resource": "configmaps"}}
    })
}

fn condition(type_: &str, status: &str) -> Value {
    json!({
        "type": type_,
        "status": status,
        "reason": "StorageVersionMigrationSucceeded",
        "message": "The migration has succeeded",
        "lastTransitionTime": "2026-01-01T00:00:00Z"
    })
}

fn create(a: &Api, obj: Value) -> Value {
    let (c, o) = req(a, Method::Post, SVMS, obj);
    assert_eq!(c, 201, "{o}");
    o
}

fn status_path(name: &str) -> String {
    format!("{SVMS}/{name}/status")
}

#[track_caller]
fn assert_invalid(code: u16, o: &Value, field: &str, fragment: &str) {
    let hit = code == 422
        && o["reason"] == "Invalid"
        && o["details"]["causes"].as_array().is_some_and(|causes| {
            causes.iter().any(|c| {
                c["field"] == field && c["message"].as_str().is_some_and(|m| m.contains(fragment))
            })
        });
    assert!(
        hit,
        "expected 422 with cause {field}: ...{fragment}..., got {code}: {o}"
    );
}

fn sorted_verbs(r: &Value) -> Vec<&str> {
    let mut verbs: Vec<&str> = r["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    verbs.sort_unstable();
    verbs
}

#[test]
fn discovery_lists_storageversionmigrations_and_status() {
    let a = api();
    let (c, o) = req(
        &a,
        Method::Get,
        "/apis/storagemigration.k8s.io",
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["preferredVersion"]["groupVersion"], "storagemigration.k8s.io/v1",
        "{o}"
    );
    let (c, o) = req(
        &a,
        Method::Get,
        "/apis/storagemigration.k8s.io/v1",
        Value::Null,
    );
    assert_eq!(c, 200, "{o}");
    let resources = o["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 2, "{o}");
    let find = |name: &str| {
        resources
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing from discovery: {o}"))
    };
    let main = find("storageversionmigrations");
    assert_eq!(main["kind"], "StorageVersionMigration");
    assert_eq!(main["namespaced"], false);
    assert_eq!(main["singularName"], "storageversionmigration");
    assert_eq!(
        sorted_verbs(main),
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
    let status = find("storageversionmigrations/status");
    assert_eq!(status["kind"], "StorageVersionMigration");
    assert_eq!(sorted_verbs(status), ["get", "patch", "update"]);

    // The aggregated `/apis` list carries the group too.
    let (c, o) = req(&a, Method::Get, "/apis", Value::Null);
    assert_eq!(c, 200, "{o}");
    assert!(
        o["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "storagemigration.k8s.io"),
        "{o}"
    );
}

#[test]
fn create_get_list_and_status_reset() {
    let a = api();
    let mut obj = svm("m");
    obj["status"] = json!({
        "resourceVersion": "42",
        "conditions": [condition("Succeeded", "True")]
    });
    let stored = create(&a, obj);
    assert_eq!(stored["spec"]["resource"]["resource"], "configmaps");
    assert!(
        stored["status"].get("resourceVersion").is_none(),
        "create must reset the status: {stored}"
    );
    assert!(stored["status"].get("conditions").is_none(), "{stored}");

    let (c, o) = req(&a, Method::Get, &format!("{SVMS}/m"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["name"], "m");
    assert_eq!(o["kind"], "StorageVersionMigration");

    create(&a, svm("n"));
    let (c, o) = req(&a, Method::Get, SVMS, Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["kind"], "StorageVersionMigrationList");
    assert_eq!(o["items"].as_array().map(Vec::len), Some(2), "{o}");

    // Cluster-scoped: no namespaced path.
    let (c, _) = req(
        &a,
        Method::Get,
        "/apis/storagemigration.k8s.io/v1/namespaces/default/storageversionmigrations",
        Value::Null,
    );
    assert_eq!(c, 404);
}

#[test]
fn create_validation() {
    let a = api();
    let mut obj = svm("m");
    obj["spec"]["resource"]["resource"] = json!("");
    let (c, o) = req(&a, Method::Post, SVMS, obj);
    assert_invalid(c, &o, "spec.resource.resource", "Required value");

    let (c, o) = req(&a, Method::Post, SVMS, svm("Not_A_Name"));
    assert_invalid(c, &o, "metadata.name", "Invalid value");
}

#[test]
fn update_requires_resource_version_and_keeps_spec_resource_and_status() {
    let a = api();
    let stored = create(&a, svm("m"));

    let mut unconditional = stored.clone();
    unconditional["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    unconditional["metadata"]["labels"] = json!({"a": "c"});
    let (c, o) = req(&a, Method::Put, &format!("{SVMS}/m"), unconditional);
    assert_eq!(c, 422, "an unconditional update must be rejected: {o}");

    let mut upd = stored.clone();
    upd["spec"]["resource"]["resource"] = json!("secrets");
    let (c, o) = req(&a, Method::Put, &format!("{SVMS}/m"), upd);
    assert_invalid(c, &o, "spec.resource.resource", "field is immutable");

    let mut upd = stored.clone();
    upd["spec"]["resource"]["group"] = json!("apps");
    let (c, o) = req(&a, Method::Put, &format!("{SVMS}/m"), upd);
    assert_invalid(c, &o, "spec.resource.group", "field is immutable");

    // A label change goes through; a status sent to the main resource is
    // dropped.
    let mut upd = stored.clone();
    upd["metadata"]["labels"] = json!({"a": "c"});
    upd["status"] = json!({"resourceVersion": "7"});
    let (c, o) = req(&a, Method::Put, &format!("{SVMS}/m"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["labels"]["a"], "c");
    assert!(o["status"].get("resourceVersion").is_none(), "{o}");

    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{SVMS}/m"),
        json!({"metadata": {"labels": {"x": "y"}}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["metadata"]["labels"]["x"], "y");
}

#[test]
fn status_subresource_writes_only_status() {
    let a = api();
    let stored = create(&a, svm("m"));
    let mut upd = stored.clone();
    upd["status"] = json!({
        "resourceVersion": "100",
        "conditions": [condition("Running", "True")]
    });
    upd["spec"]["resource"]["resource"] = json!("secrets");
    upd["metadata"]["labels"] = json!({"a": "changed"});
    let (c, o) = req(&a, Method::Put, &status_path("m"), upd);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["resourceVersion"], "100", "{o}");
    assert_eq!(o["status"]["conditions"][0]["type"], "Running");
    assert_eq!(o["spec"]["resource"]["resource"], "configmaps", "{o}");
    assert_eq!(o["metadata"]["labels"]["a"], "b", "{o}");

    let (c, o) = req(&a, Method::Get, &status_path("m"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["resourceVersion"], "100");

    // The migration finishes: Running=False, Succeeded=True.
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [
            condition("Running", "False"),
            condition("Succeeded", "True")
        ]}}),
    );
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["status"]["conditions"].as_array().map(Vec::len), Some(2));
    assert_eq!(o["status"]["resourceVersion"], "100");
}

#[test]
fn status_validation() {
    let a = api();
    create(&a, svm("m"));
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"resourceVersion": "5", "conditions": [condition("Running", "True")]}}),
    );
    assert_eq!(c, 200, "{o}");

    // `status.resourceVersion` never changes once set.
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"resourceVersion": "6"}}),
    );
    assert_invalid(c, &o, "status.resourceVersion", "field is immutable");

    // Succeeded and Failed are exclusive.
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [
            condition("Succeeded", "True"),
            condition("Failed", "True")
        ]}}),
    );
    assert_invalid(
        c,
        &o,
        "status.conditions",
        "Both success and failed conditions cannot be true at the same time",
    );

    // Running stays false once a terminal condition is true.
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [
            condition("Running", "True"),
            condition("Succeeded", "True")
        ]}}),
    );
    assert_invalid(
        c,
        &o,
        "status.conditions",
        "Running condition cannot be true when success or failed conditions are true",
    );

    // metav1 condition validation.
    let mut bad = condition("Running", "Maybe");
    bad["reason"] = json!("ok");
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [bad]}}),
    );
    assert_invalid(c, &o, "status.conditions[0].status", "Unsupported value");

    // A terminal condition is sticky.
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [
            condition("Running", "False"),
            condition("Succeeded", "True")
        ]}}),
    );
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(
        &a,
        Method::Patch,
        &status_path("m"),
        json!({"status": {"conditions": [condition("Succeeded", "False")]}}),
    );
    assert_invalid(
        c,
        &o,
        "status.conditions",
        "Success condition cannot be set to false once it is true",
    );
}

#[test]
fn watch_delete_and_deletecollection() {
    let a = api();
    create(&a, svm("m1"));
    let (c, o) = req(&a, Method::Get, SVMS, Value::Null);
    assert_eq!(c, 200, "{o}");
    let rv = o["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    create(&a, svm("m2"));
    create(&a, svm("m3"));
    let events = crate::common::drain(crate::common::call(
        &a,
        Method::Get,
        &format!("{SVMS}?watch=true&resourceVersion={rv}"),
        &Value::Null,
    ))
    .unwrap_or_else(|(c, o)| panic!("watch failed: {c} {o}"));
    let added: Vec<&str> = events
        .iter()
        .filter(|e| e.kind == "ADDED")
        .filter_map(|e| e.object["metadata"]["name"].as_str())
        .collect();
    assert_eq!(added, ["m2", "m3"], "{events:?}");

    let (c, o) = req(&a, Method::Delete, &format!("{SVMS}/m1"), Value::Null);
    assert_eq!(c, 200, "{o}");
    let (c, _) = req(&a, Method::Get, &format!("{SVMS}/m1"), Value::Null);
    assert_eq!(c, 404);
    let (c, o) = req(&a, Method::Delete, SVMS, Value::Null);
    assert_eq!(c, 200, "{o}");
    let (c, o) = req(&a, Method::Get, SVMS, Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["items"].as_array().map(Vec::len), Some(0), "{o}");
}

/// The storage version migrator's empty merge patch is a storage rewrite
/// that always commits (it re-encodes / re-encrypts the stored object),
/// while the same no-op patch by anyone else is elided (upstream etcd3
/// `GuaranteedUpdate`).
#[test]
fn migrator_rewrites_are_never_elided() {
    use rk_apiserver::STORAGE_VERSION_MIGRATOR_USER;
    use rk_client_api::Identity;

    let a = api();
    for (path, body) in [
        (
            "/api/v1/namespaces/dra/configmaps",
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                   "metadata": {"name": "target"}, "data": {"k": "v"}}),
        ),
        (
            "/api/v1/namespaces/dra/secrets",
            json!({"apiVersion": "v1", "kind": "Secret",
                   "metadata": {"name": "target"}, "data": {"k": "dg=="}}),
        ),
    ] {
        let (c, o) = req(&a, Method::Post, path, body);
        assert_eq!(c, 201, "{o}");
        let item = format!("{path}/target");
        let patch = |id: &Identity| {
            crate::common::json_of(crate::common::call_as(
                &a,
                id,
                Method::Patch,
                &item,
                b"{}",
                "application/merge-patch+json",
            ))
        };
        // A second identical patch is a byte-identical no-op for anyone
        // but the migrator (the first may still record managedFields).
        let admin = Identity::new("system:admin").with_group("system:masters");
        let (c, o) = patch(&admin);
        assert_eq!(c, 200, "{o}");
        let rv1 = o["metadata"]["resourceVersion"].clone();
        let (c, o) = patch(&admin);
        assert_eq!(c, 200, "{o}");
        assert_eq!(o["metadata"]["resourceVersion"], rv1, "elided no-op: {o}");

        assert_eq!(
            STORAGE_VERSION_MIGRATOR_USER,
            "system:serviceaccount:kube-system:storage-version-migrator-controller"
        );
        let migrator = Identity::new(STORAGE_VERSION_MIGRATOR_USER)
            .with_group("system:serviceaccounts")
            .with_group("system:serviceaccounts:kube-system")
            .with_group("system:authenticated");
        let mut last = rv1;
        for round in 0..2 {
            let (c, o) = patch(&migrator);
            assert_eq!(c, 200, "{o}");
            assert_ne!(
                o["metadata"]["resourceVersion"], last,
                "round {round}: migrator rewrite elided: {o}"
            );
            let want = if path.ends_with("secrets") {
                "dg=="
            } else {
                "v"
            };
            assert_eq!(o["data"]["k"], want, "{o}");
            last = o["metadata"]["resourceVersion"].clone();
        }
        let (_, stored) = req(&a, Method::Get, &item, Value::Null);
        assert_eq!(
            stored["metadata"]["resourceVersion"], last,
            "the rewrite was persisted: {stored}"
        );
    }
}
