//! `pods/resize`, `pods/ephemeralcontainers` and `hostUsers` over the REST
//! layer: what `kubectl patch --subresource resize` and `kubectl debug`
//! send, the upstream strategies (`dropNonResizeUpdates`,
//! `dropNonEphemeralContainerUpdates`), defaulting, and the 422 causes.

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

const PODS: &str = "/api/v1/namespaces/default/pods";

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req(a: &ApiPipeline<MvccCacher>, method: Method, target: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, method, target, body))
}

/// A burstable pod with one container `c`.
fn pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
           "spec": {"containers": [container("busybox:1", "200m", "100m")]}})
}

fn container(image: &str, cpu_limit: &str, cpu_request: &str) -> Value {
    json!({"name": "c", "image": image, "resources": {
        "limits": {"cpu": cpu_limit, "memory": "128Mi"},
        "requests": {"cpu": cpu_request, "memory": "64Mi"}}})
}

/// The 422 `details.causes[]` as `(reason, field)` pairs.
fn causes(status: &Value) -> Vec<(String, String)> {
    status["details"]["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let text = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
            (text("reason"), text("field"))
        })
        .collect()
}

fn has_cause(status: &Value, reason: &str, field: &str) -> bool {
    causes(status)
        .iter()
        .any(|(r, f)| r == reason && f == field)
}

#[test]
fn resize_subresource_changes_only_container_resources() {
    let a = api();
    let (c, created) = req(&a, Method::Post, PODS, &pod("p"));
    assert_eq!(c, 201, "{created}");
    let at = format!("{PODS}/p/resize");
    let (c, got) = req(&a, Method::Get, &at, &Value::Null);
    assert_eq!((c, &got["kind"]), (200, &json!("Pod")), "{got}");

    // What `kubectl patch --subresource resize` sends; the image and label
    // riding along are dropped, not applied and not rejected.
    let patch = json!({"metadata": {"labels": {"sneaky": "yes"}},
                       "spec": {"containers": [container("busybox:2", "300m", "150m")]}});
    let (c, resized) = req(&a, Method::Patch, &at, &patch);
    assert_eq!(c, 200, "{resized}");
    let ctr = &resized["spec"]["containers"][0];
    assert_eq!(ctr["resources"]["limits"]["cpu"], "300m", "{resized}");
    assert_eq!(ctr["resources"]["requests"]["cpu"], "150m", "{resized}");
    assert_eq!(ctr["image"], "busybox:1", "{resized}");
    assert!(
        resized["metadata"]["labels"]["sneaky"].is_null(),
        "{resized}"
    );
    assert_ne!(
        resized["metadata"]["resourceVersion"], created["metadata"]["resourceVersion"],
        "{resized}"
    );
    // The stored pod is what a plain GET returns.
    let (_, stored) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    assert_eq!(stored["spec"], resized["spec"]);

    // A full PUT of the subresource works the same way.
    let mut put = stored.clone();
    put["spec"]["containers"][0]["resources"]["limits"]["cpu"] = json!("400m");
    put["spec"]["containers"][0]["image"] = json!("busybox:3");
    let (c, o) = req(&a, Method::Put, &at, &put);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        "400m"
    );
    assert_eq!(o["spec"]["containers"][0]["image"], "busybox:1");

    // `ValidatePodResize`: the QoS class is fixed (limits == requests would
    // make the pod Guaranteed) ...
    let guaranteed = json!({"spec": {"containers": [{"name": "c", "image": "busybox:1",
        "resources": {"limits": {"cpu": "400m", "memory": "128Mi"},
                      "requests": {"cpu": "400m", "memory": "128Mi"}}}]}});
    let (c, o) = req(&a, Method::Patch, &at, &guaranteed);
    assert_eq!(c, 422, "{o}");
    assert!(has_cause(&o, "FieldValueInvalid", "spec"), "{o}");
    let message = o["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("Pod QOS Class may not change as a result of resizing"),
        "{o}"
    );
    // ... limits are never removed ...
    let removed = json!({"spec": {"containers": [{"name": "c", "image": "busybox:1",
        "resources": {"limits": {"cpu": "400m"},
                      "requests": {"cpu": "150m", "memory": "64Mi"}}}]}});
    let (c, o) = req(&a, Method::Patch, &at, &removed);
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(
            &o,
            "FieldValueForbidden",
            "spec.containers[0].resources.limits"
        ),
        "{o}"
    );
    // ... only cpu / memory are resizable ...
    let mut storage = container("busybox:1", "400m", "150m");
    storage["resources"]["limits"]["ephemeral-storage"] = json!("1Gi");
    let (c, o) = req(
        &a,
        Method::Patch,
        &at,
        &json!({"spec": {"containers": [storage]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(has_cause(&o, "FieldValueForbidden", "spec"), "{o}");
    // ... and containers are neither added nor renamed.
    let mut renamed = container("busybox:1", "400m", "150m");
    renamed["name"] = json!("other");
    let (c, o) = req(
        &a,
        Method::Patch,
        &at,
        &json!({"spec": {"containers": [renamed]}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueForbidden", "spec.containers[0].name"),
        "{o}"
    );

    // Resources stay immutable through the main resource.
    let (_, mut main) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    main["spec"]["containers"][0]["resources"]["limits"]["cpu"] = json!("500m");
    let (c, o) = req(&a, Method::Put, &format!("{PODS}/p"), &main);
    assert_eq!(c, 422, "{o}");
    // No create / delete on the subresource.
    let (c, o) = req(&a, Method::Post, &at, &pod("p"));
    assert_eq!(c, 405, "{o}");
    let (c, o) = req(
        &a,
        Method::Get,
        &format!("{PODS}/absent/resize"),
        &Value::Null,
    );
    assert_eq!(c, 404, "{o}");
}

#[test]
fn ephemeral_containers_subresource_is_append_only_and_defaulted() {
    let a = api();
    let (c, created) = req(&a, Method::Post, PODS, &pod("p"));
    assert_eq!(c, 201, "{created}");
    let at = format!("{PODS}/p/ephemeralcontainers");
    let (c, got) = req(&a, Method::Get, &at, &Value::Null);
    assert_eq!((c, &got["kind"]), (200, &json!("Pod")), "{got}");

    // What `kubectl debug --target c` sends; anything else in the request
    // is dropped.
    let debugger = json!({"name": "debugger", "image": "busybox:1",
                          "targetContainerName": "c", "stdin": true, "tty": true});
    let patch = json!({"metadata": {"labels": {"sneaky": "yes"}},
                       "spec": {"activeDeadlineSeconds": 5,
                                "ephemeralContainers": [debugger.clone()]}});
    let (c, o) = req(&a, Method::Patch, &at, &patch);
    assert_eq!(c, 200, "{o}");
    let ec = &o["spec"]["ephemeralContainers"][0];
    assert_eq!(ec["name"], "debugger", "{o}");
    assert_eq!(ec["targetContainerName"], "c", "{o}");
    // `SetDefaults_EphemeralContainer`.
    assert_eq!(ec["terminationMessagePolicy"], "File", "{o}");
    assert_eq!(ec["terminationMessagePath"], "/dev/termination-log", "{o}");
    assert_eq!(ec["imagePullPolicy"], "IfNotPresent", "{o}");
    assert!(o["metadata"]["labels"]["sneaky"].is_null(), "{o}");
    assert!(o["spec"]["activeDeadlineSeconds"].is_null(), "{o}");
    let stored = ec.clone();

    // Existing ephemeral containers are neither removed nor changed.
    let (c, o) = req(
        &a,
        Method::Patch,
        &at,
        &json!({"spec": {"ephemeralContainers": []}}),
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueForbidden", "spec.ephemeralContainers"),
        "{o}"
    );
    assert!(
        o["message"]
            .as_str()
            .unwrap_or_default()
            .contains("may not be removed"),
        "{o}"
    );
    let mut changed = stored.clone();
    changed["image"] = json!("busybox:2");
    let patch = json!({"spec": {"ephemeralContainers": [changed]}});
    let (c, o) = req(&a, Method::Patch, &at, &patch);
    assert_eq!(c, 422, "{o}");
    assert!(
        o["message"]
            .as_str()
            .unwrap_or_default()
            .contains("may not be changed"),
        "{o}"
    );

    // A second one is appended; its name is unique across container types,
    // its target exists and only allow-listed fields are set.
    let second = |f: &dyn Fn(&mut Value)| {
        let mut ec = json!({"name": "second", "image": "busybox:1"});
        f(&mut ec);
        let patch = json!({"spec": {"ephemeralContainers": [stored.clone(), ec]}});
        req(&a, Method::Patch, &at, &patch)
    };
    const E1: &str = "spec.ephemeralContainers[1]";
    let (c, o) = second(&|ec| ec["name"] = json!("c"));
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueDuplicate", &format!("{E1}.name")),
        "{o}"
    );
    let (c, o) = second(&|ec| ec["targetContainerName"] = json!("debugger"));
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(
            &o,
            "FieldValueNotFound",
            &format!("{E1}.targetContainerName")
        ),
        "{o}"
    );
    let (c, o) = second(&|ec| ec["resources"] = json!({"limits": {"cpu": "1"}}));
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueForbidden", &format!("{E1}.resources")),
        "{o}"
    );
    let (c, o) = second(&|ec| ec["ports"] = json!([{"containerPort": 80}]));
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueForbidden", &format!("{E1}.ports")),
        "{o}"
    );
    let (c, o) = second(&|_| {});
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        o["spec"]["ephemeralContainers"].as_array().map(Vec::len),
        Some(2),
        "{o}"
    );

    // Ephemeral containers are set through the subresource only.
    let (_, mut main) = req(&a, Method::Get, &format!("{PODS}/p"), &Value::Null);
    main["spec"]["ephemeralContainers"] = json!([]);
    let (c, o) = req(&a, Method::Put, &format!("{PODS}/p"), &main);
    assert_eq!(c, 422, "{o}");
    let mut fresh = pod("q");
    fresh["spec"]["ephemeralContainers"] = json!([debugger]);
    let (c, o) = req(&a, Method::Post, PODS, &fresh);
    assert_eq!(c, 422, "{o}");
    assert!(
        has_cause(&o, "FieldValueForbidden", "spec.ephemeralContainers"),
        "{o}"
    );
}

#[test]
fn host_users_false_is_validated_on_create() {
    let a = api();
    let with = |name: &str, extra: Value| {
        let mut p = pod(name);
        p["spec"]["hostUsers"] = json!(false);
        for (k, v) in extra.as_object().into_iter().flatten() {
            p["spec"][k] = v.clone();
        }
        req(&a, Method::Post, PODS, &p)
    };
    let (c, o) = with("userns", json!({}));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["hostUsers"], false, "{o}");
    for (name, field, path) in [
        ("net", "hostNetwork", "spec.hostNetwork"),
        ("pid", "hostPID", "spec.HostPID"),
        ("ipc", "hostIPC", "spec.HostIPC"),
    ] {
        let (c, o) = with(name, json!({field: true}));
        assert_eq!(c, 422, "{o}");
        assert!(has_cause(&o, "FieldValueForbidden", path), "{o}");
    }
}
