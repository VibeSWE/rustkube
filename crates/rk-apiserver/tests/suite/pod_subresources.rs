//! `pods/resize`, `pods/ephemeralcontainers` and `hostUsers` over the REST
//! layer: what `kubectl patch --subresource resize` and `kubectl debug`
//! send, the upstream strategies (`dropNonResizeUpdates`,
//! `dropNonEphemeralContainerUpdates`), defaulting, and the 422 causes.

use rk_admission::AdmissionChain;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};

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

/// Finding 27: `/resize` and `/ephemeralcontainers` must never claim or disturb
/// managedFields ownership outside their writable paths (in both update and SSA
/// apply tracking), and a later main-resource apply must see the original owner
/// and conflict behaviour.
#[test]
fn subresources_do_not_claim_managed_fields_outside_writable_paths() {
    let a = api();
    let apply_json = |target: &str, body: &Value| {
        let raw = serde_json::to_vec(body).unwrap();
        json_of(call_raw(
            &a,
            Method::Patch,
            target,
            &raw,
            "application/apply-patch+yaml",
            "application/json",
        ))
    };

    // Main manager creates the pod via SSA.
    let initial = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {
            "containers": [container("busybox:1", "200m", "100m")]
        }
    });
    let (c, _) = apply_json(&format!("{PODS}/mf-pod?fieldManager=main-mgr"), &initial);
    assert_eq!(c, 201);

    // 1. Update (merge-patch) on `/resize` carrying a prohibited `image` change
    //    alongside a valid resource change: the stored image stays `busybox:1`,
    //    and `resizer-upd` must NOT own `image` or strip it from `main-mgr`.
    let resize_upd = json!({
        "spec": {
            "containers": [container("evil:2", "300m", "150m")]
        }
    });
    let (c, out) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{PODS}/mf-pod/resize?fieldManager=resizer-upd"),
        &serde_json::to_vec(&resize_upd).unwrap(),
        "application/merge-patch+json",
        "application/json",
    ));
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["spec"]["containers"][0]["image"], "busybox:1", "{out}");

    // Inspect managedFields of `resizer-upd`: must contain resources, NEVER image.
    let mfs = out["metadata"]["managedFields"].as_array().unwrap();
    let resizer_entry = mfs
        .iter()
        .find(|e| e["manager"] == "resizer-upd" && e["subresource"] == "resize")
        .expect("resizer-upd entry");
    let resizer_fields = resizer_entry["fieldsV1"].to_string();
    assert!(
        !resizer_fields.contains("\"f:image\""),
        "resize update must not claim image ownership: {resizer_fields}"
    );
    assert!(
        resizer_fields.contains("\"f:resources\""),
        "resize update must own resources: {resizer_fields}"
    );

    // 2. SSA apply on `/resize` carrying a prohibited `image` change:
    //    must NOT conflict with `main-mgr` on `image` and must NOT claim `image`.
    let resize_apply = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {
            "containers": [container("evil:3", "400m", "150m")]
        }
    });
    let (c, out) = apply_json(
        &format!("{PODS}/mf-pod/resize?fieldManager=resizer-ssa&force=true"),
        &resize_apply,
    );
    assert_eq!(c, 200, "{out}");
    assert_eq!(out["spec"]["containers"][0]["image"], "busybox:1", "{out}");
    let mfs = out["metadata"]["managedFields"].as_array().unwrap();
    let ssa_entry = mfs
        .iter()
        .find(|e| e["manager"] == "resizer-ssa" && e["subresource"] == "resize")
        .expect("resizer-ssa entry");
    let ssa_fields = ssa_entry["fieldsV1"].to_string();
    assert!(
        !ssa_fields.contains("\"f:image\""),
        "resize apply must not claim image ownership: {ssa_fields}"
    );

    // 3. Patch on `/ephemeralcontainers` scoped to `spec.ephemeralContainers`:
    //    owns only `spec.ephemeralContainers` and leaves `main-mgr`'s ownership
    //    of `spec.containers` intact. (Live upstream v1.37.3
    //    `EphemeralContainersREST` implements no `ResetFieldsStrategy`, so
    //    field tracking uses `FieldScope::All`, verified below in 3b and in
    //    `semantics::pod_validation_r2::r4_p1_1_ephemeral_containers_ssa_managed_fields_matches_live_upstream`.)
    let eph_patch = json!({
        "spec": {
            "ephemeralContainers": [{"name": "dbg", "image": "busybox:1"}]
        }
    });
    let (c, out) = json_of(call_raw(
        &a,
        Method::Patch,
        &format!("{PODS}/mf-pod/ephemeralcontainers?fieldManager=dbg-mgr"),
        &serde_json::to_vec(&eph_patch).unwrap(),
        "application/merge-patch+json",
        "application/json",
    ));
    assert_eq!(c, 200, "{out}");
    let mfs = out["metadata"]["managedFields"].as_array().unwrap();
    let dbg_entry = mfs
        .iter()
        .find(|e| e["manager"] == "dbg-mgr" && e["subresource"] == "ephemeralcontainers")
        .expect("dbg-mgr entry");
    let dbg_fields = dbg_entry["fieldsV1"].to_string();
    assert!(
        !dbg_fields.contains("\"f:containers\""),
        "ephemeralcontainers must not claim spec.containers: {dbg_fields}"
    );
    assert!(
        dbg_fields.contains("\"f:ephemeralContainers\""),
        "ephemeralcontainers must own spec.ephemeralContainers: {dbg_fields}"
    );

    // 3b. SSA apply on `/ephemeralcontainers`: live upstream v1.37.3 applies no
    //     reset-fields filter on `EphemeralContainersREST` (`FieldScope::All`),
    //     so sending a conflicting `spec.containers[*].image` conflicts with
    //     `main-mgr` (409), while an apply scoping only `spec.ephemeralContainers`
    //     succeeds cleanly and owns only `spec.ephemeralContainers`.
    let eph_apply_conflict = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {
            "containers": [container("evil:5", "400m", "150m")],
            "ephemeralContainers": [{"name": "dbg-ssa", "image": "busybox:1"}]
        }
    });
    let (c, conflict) = apply_json(
        &format!("{PODS}/mf-pod/ephemeralcontainers?fieldManager=dbg-ssa"),
        &eph_apply_conflict,
    );
    assert_eq!(
        c, 409,
        "ephemeralcontainers SSA with conflicting image matches live v1.37.3 409: {conflict}"
    );
    let eph_apply = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {
            "ephemeralContainers": [{"name": "dbg-ssa", "image": "busybox:1"}]
        }
    });
    let (c, out) = apply_json(
        &format!("{PODS}/mf-pod/ephemeralcontainers?fieldManager=dbg-ssa"),
        &eph_apply,
    );
    assert_eq!(
        c, 200,
        "ephemeralcontainers SSA without conflicting containers must succeed: {out}"
    );
    let mfs = out["metadata"]["managedFields"].as_array().unwrap();
    let dbg_ssa_entry = mfs
        .iter()
        .find(|e| e["manager"] == "dbg-ssa" && e["subresource"] == "ephemeralcontainers")
        .expect("dbg-ssa entry");
    let dbg_ssa_fields = dbg_ssa_entry["fieldsV1"].to_string();
    assert!(
        !dbg_ssa_fields.contains("\"f:containers\""),
        "ephemeralcontainers SSA must not claim spec.containers: {dbg_ssa_fields}"
    );
    assert!(
        dbg_ssa_fields.contains("\"f:ephemeralContainers\""),
        "ephemeralcontainers SSA must own spec.ephemeralContainers: {dbg_ssa_fields}"
    );

    // 4. Subsequent main-resource SSA apply:
    //    - `main-mgr` updating `image` succeeds WITHOUT conflict (it still owns `image`!).
    let main_img = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {"containers": [{"name": "c", "image": "busybox:2"}]}
    });
    let (c, out) = apply_json(&format!("{PODS}/mf-pod?fieldManager=main-mgr"), &main_img);
    assert_eq!(c, 200, "main-mgr must still own image cleanly: {out}");

    //    - A third manager updating `image` without force conflicts with `main-mgr`
    //      (NOT with `resizer-upd`, `resizer-ssa`, or `dbg-mgr`).
    let other_img = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {"containers": [{"name": "c", "image": "busybox:3"}]}
    });
    let (c, conflict) = apply_json(&format!("{PODS}/mf-pod?fieldManager=other-mgr"), &other_img);
    assert_eq!(c, 409, "other-mgr must conflict on image: {conflict}");
    let msg = conflict["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("main-mgr"),
        "expected conflict with main-mgr: {msg}"
    );
    assert!(!msg.contains("resizer"), "must not blame resizer: {msg}");
    assert!(
        !msg.contains("dbg-"),
        "must not blame ephemeralcontainers manager: {msg}"
    );

    //    - `main-mgr` changing `resources.limits.cpu` without force conflicts with `resizer-ssa`.
    let main_res = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "mf-pod"},
        "spec": {"containers": [{"name": "c", "resources": {"limits": {"cpu": "500m"}}}]}
    });
    let (c, conflict) = apply_json(&format!("{PODS}/mf-pod?fieldManager=main-mgr"), &main_res);
    assert_eq!(
        c, 409,
        "main-mgr must conflict with resizer-ssa on cpu limit: {conflict}"
    );
    let msg = conflict["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("resizer-ssa"),
        "expected conflict with resizer-ssa: {msg}"
    );
}

/// Finding 28: `PodResizeValidator` admission rejects a bound-pod resize that
/// exceeds the bound node's total allocatable capacity (or targets a non-Linux
/// or missing node), while allowing resizes that fit the node's total capacity.
#[test]
fn bound_pod_resize_exceeding_node_allocatable_is_rejected_by_admission() {
    let a = ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    });
    // Bootstrap default namespace and serviceaccount for AdmissionChain.
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    );
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/serviceaccounts",
        &json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default"}}),
    );
    assert_eq!(c, 201, "{o}");

    // Create a Linux node with 2 CPU / 4 GiB allocatable.
    let node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "n1", "labels": {"kubernetes.io/os": "linux"}},
        "status": {
            "capacity": {"cpu": "2", "memory": "4Gi", "pods": "110"},
            "allocatable": {"cpu": "2", "memory": "4Gi", "pods": "110"}
        }
    });
    let (c, o) = req(&a, Method::Post, "/api/v1/nodes", &node);
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(&a, Method::Put, "/api/v1/nodes/n1/status", &node);
    assert_eq!(c, 200, "{o}");

    // Create a bound pod on n1.
    let mut p = pod("bound");
    p["spec"]["nodeName"] = json!("n1");
    let (c, o) = req(&a, Method::Post, PODS, &p);
    assert_eq!(c, 201, "{o}");

    // Request exceeding node's total allocatable CPU (3 > 2): 403 Forbidden (NodeCapacity).
    let too_big_cpu = json!({"spec": {"containers": [container("busybox:1", "4", "3")]}});
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{PODS}/bound/resize"),
        &too_big_cpu,
    );
    assert_eq!(
        c, 403,
        "expected 403 Forbidden for > node allocatable CPU: {o}"
    );
    assert!(
        o["message"]
            .as_str()
            .unwrap_or_default()
            .contains("node didn't have enough allocatable resources"),
        "{o}"
    );
    assert!(has_cause(&o, "NodeCapacity", ""), "{o}");

    // Request exceeding node's total allocatable memory (5Gi > 4Gi): 403 Forbidden (NodeCapacity).
    let too_big_mem = json!({"spec": {"containers": [{
        "name": "c",
        "image": "busybox:1",
        "resources": {
            "limits": {"cpu": "1", "memory": "6Gi"},
            "requests": {"cpu": "500m", "memory": "5Gi"}
        }
    }]}});
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{PODS}/bound/resize"),
        &too_big_mem,
    );
    assert_eq!(
        c, 403,
        "expected 403 Forbidden for > node allocatable memory: {o}"
    );
    assert!(has_cause(&o, "NodeCapacity", ""), "{o}");

    // Request fitting node's total allocatable (1500m <= 2, 1Gi <= 4Gi): accepted (kubelet may Defer).
    let fits = json!({"spec": {"containers": [{
        "name": "c",
        "image": "busybox:1",
        "resources": {
            "limits": {"cpu": "2", "memory": "2Gi"},
            "requests": {"cpu": "1500m", "memory": "1Gi"}
        }
    }]}});
    let (c, o) = req(&a, Method::Patch, &format!("{PODS}/bound/resize"), &fits);
    assert_eq!(
        c, 200,
        "resize within node allocatable must pass admission: {o}"
    );

    // Non-Linux node is rejected with UnsupportedPlatform.
    let win_node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "win1", "labels": {"kubernetes.io/os": "windows"}},
        "status": {
            "capacity": {"cpu": "4", "memory": "8Gi", "pods": "110"},
            "allocatable": {"cpu": "4", "memory": "8Gi", "pods": "110"}
        }
    });
    let (c, o) = req(&a, Method::Post, "/api/v1/nodes", &win_node);
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(&a, Method::Put, "/api/v1/nodes/win1/status", &win_node);
    assert_eq!(c, 200, "{o}");
    let mut wp = pod("win-bound");
    wp["spec"]["nodeName"] = json!("win1");
    let (c, o) = req(&a, Method::Post, PODS, &wp);
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(
        &a,
        Method::Patch,
        &format!("{PODS}/win-bound/resize"),
        &fits,
    );
    assert_eq!(c, 403, "expected 403 Forbidden on windows node: {o}");
    assert!(has_cause(&o, "UnsupportedPlatform", ""), "{o}");
}
