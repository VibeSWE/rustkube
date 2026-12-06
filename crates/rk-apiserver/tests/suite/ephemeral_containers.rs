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

fn create_pod(a: &ApiPipeline<MvccCacher>) -> Value {
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
        "spec": {"containers": [{"name": "app", "image": "nginx:1.27"}]}});
    let (c, created) = req(a, Method::Post, PODS, &pod);
    assert_eq!(c, 201, "{created}");
    created
}

/// Astra R1 P1-1: a debugger write carrying the UID of a deleted Pod must
/// not land on a replacement Pod of the same name. Upstream
/// `dropNonEphemeralContainerUpdates` keeps the request's `metadata.uid`
/// and `ValidateObjectMetaUpdate` rejects it as immutable (422).
#[test]
fn ephemeral_containers_reject_stale_pod_uid() {
    let a = api();
    let first = create_pod(&a);
    let stale_uid = first["metadata"]["uid"].as_str().unwrap().to_owned();
    let (c, out) = req(
        &a,
        Method::Delete,
        &format!("{PODS}/p?gracePeriodSeconds=0"),
        &Value::Null,
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(
        req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null).0,
        404
    );
    let second = create_pod(&a);
    let live_uid = second["metadata"]["uid"].as_str().unwrap().to_owned();
    assert_ne!(stale_uid, live_uid);
    let sub = format!("{PODS}/p/ephemeralcontainers");

    // PUT of the stale Pod (no resourceVersion: an unconditional update).
    let mut stale = first.clone();
    stale["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    stale["spec"]["ephemeralContainers"] = json!([debugger("debugger", "app")]);
    let (c, err) = req(&a, Method::Put, &sub, &stale);
    assert_eq!(c, 422, "{err}");
    let msg = err["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("metadata.uid") && msg.contains("field is immutable"),
        "{err}"
    );

    // A patch naming the stale UID is rejected the same way.
    let (c, err) = smp(
        &a,
        &sub,
        &json!({"metadata": {"uid": stale_uid},
                "spec": {"ephemeralContainers": [debugger("debugger", "app")]}}),
    );
    assert_eq!(c, 422, "{err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("metadata.uid"),
        "{err}"
    );

    // The replacement Pod is untouched.
    let (_, live) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    assert_eq!(live["metadata"]["uid"], live_uid.as_str());
    assert!(names(&live).is_empty(), "{live}");
    assert_eq!(
        live["metadata"]["resourceVersion"],
        second["metadata"]["resourceVersion"]
    );

    // The live UID (and an empty one) still work.
    let mut ok = live.clone();
    ok["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    ok["spec"]["ephemeralContainers"] = json!([debugger("debugger", "app")]);
    let (c, out) = req(&a, Method::Put, &sub, &ok);
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["metadata"]["uid"], live_uid.as_str());
    assert_eq!(names(&out), ["debugger"]);
}

fn apply(a: &ApiPipeline<MvccCacher>, target: &str, yaml: &str) -> (u16, Value) {
    json_of(call_raw(
        a,
        Method::Patch,
        target,
        yaml.as_bytes(),
        "application/apply-patch+yaml",
        "application/json",
    ))
}

/// The `fieldsV1` of `manager`'s managed-fields entry.
fn owned(pod: &Value, manager: &str) -> Value {
    pod["metadata"]["managedFields"]
        .as_array()
        .and_then(|m| m.iter().find(|e| e["manager"] == manager))
        .map_or(Value::Null, |e| {
            assert_eq!(e["subresource"], "ephemeralcontainers", "{e}");
            e["fieldsV1"].clone()
        })
}

const APP_IMAGE_PATH: &str = r#"k:{"name":"app"}"#;

/// Astra R1 P1-2: `pods/ephemeralcontainers` writes own only
/// `spec.ephemeralContainers` (upstream `podEphemeralContainersStrategy`
/// `GetResetFieldsFilter` = include `spec.ephemeralContainers`), for both
/// update tracking and server-side apply, so the main Pod manager keeps
/// `spec.containers[app].image` and can re-apply it without a conflict.
#[test]
fn ephemeral_containers_field_ownership_is_scoped() {
    let a = api();
    let pod_yaml = |image: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  labels:\n    app: x\n\
             spec:\n  containers:\n  - name: app\n    image: {image}\n"
        )
    };
    let (c, out) = apply(
        &a,
        &format!("{PODS}/p?fieldManager=main"),
        &pod_yaml("nginx:1.27"),
    );
    assert_eq!(c, 201, "{out}");
    let sub = format!("{PODS}/p/ephemeralcontainers");

    // Update tracking: a debugger patch that also names the regular
    // container image and a label.
    let (c, out) = smp(
        &a,
        &format!("{sub}?fieldManager=debugger"),
        &json!({
            "metadata": {"labels": {"app": "evil", "injected": "1"}},
            "spec": {"containers": [{"name": "app", "image": "evil:1"}],
                     "ephemeralContainers": [debugger("debugger", "app")]},
        }),
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["spec"]["containers"][0]["image"], "nginx:1.27");
    let dbg = owned(&out, "debugger");
    let top: Vec<&String> = dbg.as_object().unwrap().keys().collect();
    assert_eq!(top, ["f:spec"], "{dbg}");
    let spec: Vec<&String> = dbg["f:spec"].as_object().unwrap().keys().collect();
    assert_eq!(spec, ["f:ephemeralContainers"], "{dbg}");

    // Server-side apply on the subresource: same scope.
    let (c, out) = apply(
        &a,
        &format!("{sub}?fieldManager=debugger-apply"),
        concat!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  labels:\n    app: evil2\n",
            "spec:\n  containers:\n  - name: app\n    image: evil:2\n",
            "  ephemeralContainers:\n  - name: debugger-2\n    image: busybox:1.36\n",
        ),
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["spec"]["containers"][0]["image"], "nginx:1.27");
    assert_eq!(out["metadata"]["labels"]["app"], "x", "{out}");
    let dbg = owned(&out, "debugger-apply");
    let top: Vec<&String> = dbg.as_object().unwrap().keys().collect();
    assert_eq!(top, ["f:spec"], "{dbg}");
    let spec: Vec<&String> = dbg["f:spec"].as_object().unwrap().keys().collect();
    assert_eq!(spec, ["f:ephemeralContainers"], "{dbg}");
    assert_eq!(names(&out), ["debugger", "debugger-2"]);

    // The main manager still owns the image and the label ...
    let main = out["metadata"]["managedFields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["manager"] == "main")
        .cloned()
        .unwrap();
    let fields = &main["fieldsV1"];
    assert!(
        fields["f:spec"]["f:containers"][APP_IMAGE_PATH]
            .get("f:image")
            .is_some(),
        "{main}"
    );
    assert!(
        fields["f:metadata"]["f:labels"].get("f:app").is_some(),
        "{main}"
    );

    // ... and re-applies a new image without a conflict (no force).
    let (c, out) = apply(
        &a,
        &format!("{PODS}/p?fieldManager=main"),
        &pod_yaml("nginx:1.28"),
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["spec"]["containers"][0]["image"], "nginx:1.28");
    assert_eq!(names(&out), ["debugger", "debugger-2"]);
}
