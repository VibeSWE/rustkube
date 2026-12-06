//! `pods/{name}/ephemeralcontainers` (upstream
//! `podEphemeralContainersStrategy`, the subresource `kubectl debug
//! --target` patches): served in discovery with `get` / `patch` / `update`;
//! only `spec.ephemeralContainers` is writable (metadata, the rest of the
//! spec and status are kept from storage), entries are defaulted and
//! validated (`validateEphemeralContainers`), existing entries may be
//! neither changed nor removed, a strategic merge patch merges by `name`,
//! the main resource cannot add them, and `metadata.generation` is bumped.

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};

const PODS: &str = "/api/v1/namespaces/ns/pods";
const SMP: &str = "application/strategic-merge-patch+json";

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req(a: &ApiPipeline<MvccCacher>, m: Method, target: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, target, body))
}

fn smp(a: &ApiPipeline<MvccCacher>, target: &str, body: &Value) -> (u16, Value) {
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_raw(
        a,
        Method::Patch,
        target,
        &raw,
        SMP,
        "application/json",
    ))
}

fn debugger(name: &str, target: &str) -> Value {
    json!({"name": name, "image": "busybox:1.36", "targetContainerName": target,
           "stdin": true, "tty": true})
}

fn names(pod: &Value) -> Vec<String> {
    pod["spec"]["ephemeralContainers"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| c["name"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn ephemeral_containers_subresource_strategy() {
    let a = api();
    let pod = json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "p", "labels": {"app": "x"}},
        "spec": {"containers": [{"name": "app", "image": "nginx:1.27"}]}});
    let (c, created) = req(&a, Method::Post, PODS, &pod);
    assert_eq!(c, 201, "{created}");
    let gen0 = created["metadata"]["generation"].as_i64().unwrap_or(0);
    let sub = format!("{PODS}/p/ephemeralcontainers");

    // GET returns the whole Pod.
    let (c, got) = req(&a, Method::Get, &sub, &Value::Null);
    assert_eq!((c, got["kind"].as_str()), (200, Some("Pod")), "{got}");

    // `kubectl debug --target=app`: strategic merge patch. Changes outside
    // `spec.ephemeralContainers` are dropped, not rejected.
    let patch = json!({
        "metadata": {"labels": {"injected": "1"}},
        "spec": {"containers": [{"name": "app", "image": "evil:1"}],
                 "ephemeralContainers": [debugger("debugger", "app")]},
    });
    let (c, out) = smp(&a, &sub, &patch);
    assert_eq!(c, 200, "{out}");
    let ec = &out["spec"]["ephemeralContainers"][0];
    assert_eq!(ec["name"], "debugger");
    assert_eq!(ec["targetContainerName"], "app");
    assert_eq!(ec["terminationMessagePolicy"], "File", "defaulted: {ec}");
    assert_eq!(ec["imagePullPolicy"], "IfNotPresent", "defaulted: {ec}");
    assert_eq!(out["spec"]["containers"][0]["image"], "nginx:1.27");
    assert!(out["metadata"]["labels"].get("injected").is_none(), "{out}");
    assert_eq!(out["metadata"]["generation"].as_i64(), Some(gen0 + 1));

    // Persisted, and visible through the main resource.
    let (_, stored) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    assert_eq!(names(&stored), ["debugger"]);

    // A second debugger merges by name (the first is kept). kubectl's
    // two-way patch carries `$setElementOrder`; without it upstream
    // `mergeSortedSlice` puts new patch items first.
    let (c, out) = smp(
        &a,
        &sub,
        &json!({"spec": {
            "$setElementOrder/ephemeralContainers": [{"name": "debugger"}, {"name": "debugger-2"}],
            "ephemeralContainers": [debugger("debugger-2", "")],
        }}),
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(names(&out), ["debugger", "debugger-2"]);

    // Existing ephemeral containers may not change.
    let mut changed = stored.clone();
    changed["spec"]["ephemeralContainers"] = json!([
        {"name": "debugger", "image": "busybox:9", "targetContainerName": "app",
         "stdin": true, "tty": true},
        debugger("debugger-2", ""),
    ]);
    changed["metadata"]["resourceVersion"] = out["metadata"]["resourceVersion"].clone();
    let (c, err) = req(&a, Method::Put, &sub, &changed);
    assert_eq!(c, 422, "{err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("may not be changed"),
        "{err}"
    );

    // ... nor be removed.
    let (c, err) = json_of(call_raw(
        &a,
        Method::Patch,
        &sub,
        br#"[{"op":"remove","path":"/spec/ephemeralContainers/0"}]"#,
        "application/json-patch+json",
        "application/json",
    ));
    assert_eq!(c, 422, "{err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("may not be removed"),
        "{err}"
    );

    // PUT adds a third one.
    let (_, latest) = req(&a, Method::Get, &sub, &Value::Null);
    let mut put = latest.clone();
    put["spec"]["ephemeralContainers"]
        .as_array_mut()
        .unwrap()
        .push(debugger("debugger-3", "app"));
    let (c, out) = req(&a, Method::Put, &sub, &put);
    assert_eq!(c, 200, "{out}");
    assert_eq!(names(&out), ["debugger", "debugger-2", "debugger-3"]);

    // Validation: unknown target, duplicate name, disallowed fields.
    for (bad, needle) in [
        (debugger("d4", "nope"), "targetContainerName"),
        (debugger("app", ""), "Duplicate value"),
        (
            json!({"name": "d5", "image": "busybox", "ports": [{"containerPort": 80}]}),
            "cannot be set for an Ephemeral Container",
        ),
    ] {
        let (c, err) = smp(&a, &sub, &json!({"spec": {"ephemeralContainers": [bad]}}));
        assert_eq!(c, 422, "{err}");
        assert!(
            err["message"].as_str().unwrap_or_default().contains(needle),
            "{needle}: {err}"
        );
    }

    // The main resource cannot add ephemeral containers.
    let (c, err) = smp(
        &a,
        &format!("{PODS}/p"),
        &json!({"spec": {"ephemeralContainers": [debugger("d6", "app")]}}),
    );
    assert_eq!(c, 422, "{err}");
    assert_eq!(names(&req(&a, Method::Get, &sub, &Value::Null).1).len(), 3);

    // Pods only; and no create verb.
    let (c, _) = req(&a, Method::Post, &sub, &pod);
    assert_eq!(c, 405);
    let (c, _) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/ns/configmaps/p/ephemeralcontainers",
        &Value::Null,
    );
    assert_eq!(c, 404);
}

/// Discovery lists `pods/ephemeralcontainers` (kind `Pod`, `get` / `patch`
/// / `update`), as upstream kube-apiserver does.
#[test]
fn ephemeral_containers_in_discovery() {
    let a = api();
    let (c, v1) = req(&a, Method::Get, "/api/v1", &Value::Null);
    assert_eq!(c, 200);
    let entry = v1["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "pods/ephemeralcontainers")
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(entry["kind"], "Pod", "{v1}");
    assert_eq!(entry["namespaced"], true);
    assert_eq!(entry["verbs"], json!(["get", "patch", "update"]));
}
