//! rk-scheduler-preemption-dra: `resource.k8s.io/v1` `DeviceTaintRules`
//! (KEP-5055) through the shipped `SingleNodeServer` entry point, over HTTPS
//! with the admin kubeconfig:
//!
//! * CRUD, list, validation and the `status` subresource of the
//!   cluster-scoped `devicetaintrules`;
//! * a `NoSchedule` rule keeps an untolerating claim's pod pending while a
//!   claim tolerating it is allocated; deleting the rule lets the pod bind;
//! * a `NoExecute` rule evicts the bound pods (`DisruptionTarget`,
//!   `DeletionByDeviceTaintManager`) through the in-process
//!   device-taint-eviction controller (default-on upstream in v1.37), which
//!   also maintains the rule's `EvictionInProgress` condition.

use super::*;

const NODE: &str = "dtr-node";
const RULES: &str = "/apis/resource.k8s.io/v1/devicetaintrules";

/// [`wait_until`] with a caller-chosen deadline (the rule status refresh is
/// rate limited to one write per 10 s upstream).
async fn wait_for<F, Fut>(what: &str, secs: u64, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn condition<'a>(obj: &'a serde_json::Value, ty: &str) -> Option<&'a serde_json::Value> {
    obj["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == ty)
}

fn rule_json(name: &str, effect: &str) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "resource.k8s.io/v1", "kind": "DeviceTaintRule",
        "metadata": {"name": name},
        "spec": {
            "deviceSelector": {"driver": "gpu.example.com", "pool": NODE},
            "taint": {"key": "example.com/unhealthy", "value": "true", "effect": effect}
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn device_taint_rules_crud_status_no_schedule_and_no_execute_eviction() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let ca = kc.ca_cert_pem.clone();
    let get = |path: String| {
        let ca = ca.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let send = |method: &'static str, path: String, body: serde_json::Value| {
        let ca = ca.clone();
        async move {
            let (code, text) = raw_https_method_body(
                addr,
                method,
                &path,
                &ca,
                creds,
                "application/json",
                &body.to_string(),
            )
            .await;
            let json = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &str, body: serde_json::Value| {
        let path = path.to_owned();
        let ca = ca.clone();
        async move {
            let (code, text) =
                raw_https_post_json(addr, &path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };
    let delete = |path: String| {
        let ca = ca.clone();
        async move {
            raw_https_request(addr, "DELETE", &path, &ca, creds, &[])
                .await
                .unwrap()
                .0
        }
    };
    let rule_path = |name: &str| format!("{RULES}/{name}");
    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");

    // --- create / get / list / validation --------------------------------
    let created = post(RULES, rule_json("dtr-noschedule", "NoSchedule")).await;
    assert_eq!(created["metadata"]["generation"], 1, "{created}");
    assert!(
        created["spec"]["taint"]["timeAdded"].is_string(),
        "timeAdded is defaulted: {created}"
    );
    assert!(
        created["metadata"]["namespace"].is_null(),
        "cluster-scoped: {created}"
    );
    let (code, list) = get(RULES.to_owned()).await;
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["kind"], "DeviceTaintRuleList");
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["metadata"]["name"] == "dtr-noschedule"),
        "{list}"
    );
    let (code, bad) = send(
        "POST",
        RULES.to_owned(),
        rule_json("dtr-bad-effect", "PreferNoSchedule"),
    )
    .await;
    assert_eq!(code, 422, "unsupported effect: {bad}");
    assert!(
        bad["details"]["causes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["field"] == "spec.taint.effect" && c["reason"] == "FieldValueNotSupported"),
        "{bad}"
    );

    // --- status subresource -----------------------------------------------
    // The in-process controller (its own RBAC identity) writes the
    // `EvictionInProgress` condition through `devicetaintrules/status`.
    wait_for("the controller's OtherEffect status", 15, || async {
        let (_, rule) = get(rule_path("dtr-noschedule")).await;
        condition(&rule, "EvictionInProgress").is_some_and(|c| {
            c["reason"] == "OtherEffect"
                && c["status"] == "False"
                && c["observedGeneration"] == 1
                && c["message"] == "Eviction only happens for the NoExecute effect."
        })
    })
    .await;
    // A status write keeps the spec; a main-resource write keeps the status.
    let mut written = None;
    for _ in 0..10 {
        let (_, mut rule) = get(rule_path("dtr-noschedule")).await;
        rule["spec"]["taint"]["value"] = "ignored-by-status".into();
        rule["status"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "Example", "status": "True", "reason": "Manual", "message": "",
                "lastTransitionTime": "2026-01-01T00:00:00Z"
            }));
        let (code, out) = send(
            "PUT",
            format!("{}/status", rule_path("dtr-noschedule")),
            rule,
        )
        .await;
        if code == 409 {
            continue;
        }
        assert_eq!(code, 200, "{out}");
        written = Some(out);
        break;
    }
    let written = written.expect("status PUT kept conflicting");
    assert_eq!(written["spec"]["taint"]["value"], "true", "{written}");
    assert!(condition(&written, "Example").is_some(), "{written}");
    assert_eq!(written["metadata"]["generation"], 1, "{written}");
    let mut spec_put = written.clone();
    spec_put["status"] = serde_json::json!({});
    spec_put["spec"]["taint"]["value"] = "still-broken".into();
    let (code, out) = send("PUT", rule_path("dtr-noschedule"), spec_put).await;
    assert_eq!(code, 200, "{out}");
    assert_eq!(out["metadata"]["generation"], 2, "spec change: {out}");
    assert!(
        condition(&out, "Example").is_some(),
        "main write keeps status: {out}"
    );

    // --- NoSchedule blocks untolerated allocation -------------------------
    wait_until("the node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;
    post(
        "/apis/resource.k8s.io/v1/deviceclasses",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "dtr-gpu"},
            "spec": {"selectors": [{"cel": {"expression": "device.driver == \"gpu.example.com\""}}]}
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/resourceslices",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "dtr-node-gpu"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                "nodeName": NODE,
                "devices": [{"name": "gpu-0"}, {"name": "gpu-1"}]
            }
        }),
    )
    .await;
    let claim = |name: &str, tolerations: serde_json::Value| {
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": name},
            "spec": {"devices": {"requests": [{"name": "gpu", "exactly": {
                "deviceClassName": "dtr-gpu", "tolerations": tolerations
            }}]}}
        })
    };
    let pod = |name: &str, claim: &str| {
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "resourceClaims": [{"name": "gpu", "resourceClaimName": claim}],
                "containers": [{"name": "app", "image": "busybox:1.36",
                                "resources": {"claims": [{"name": "gpu"}]}}]
            }
        })
    };
    const CLAIMS: &str = "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims";
    const PODS: &str = "/api/v1/namespaces/default/pods";
    post(CLAIMS, claim("dtr-plain", serde_json::json!([]))).await;
    post(
        CLAIMS,
        claim(
            "dtr-tolerant",
            serde_json::json!([{"key": "example.com/unhealthy", "operator": "Exists",
                                "effect": "NoSchedule"}]),
        ),
    )
    .await;
    let plain_pod = post(PODS, pod("dtr-plain", "dtr-plain")).await;
    post(PODS, pod("dtr-tolerant", "dtr-tolerant")).await;
    wait_until("the tolerating pod to be bound", || async {
        get(pod_path("dtr-tolerant")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (_, tolerant_claim) = get(format!("{CLAIMS}/dtr-tolerant")).await;
    assert_eq!(
        tolerant_claim["status"]["allocation"]["devices"]["results"][0]["pool"], NODE,
        "{tolerant_claim}"
    );
    // The untolerating pod stays pending: every device is tainted.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, pending) = get(pod_path("dtr-plain")).await;
    assert!(
        pending["spec"]["nodeName"].is_null(),
        "untolerated NoSchedule taint ignored: {pending}"
    );
    let (_, plain_claim) = get(format!("{CLAIMS}/dtr-plain")).await;
    assert!(
        plain_claim["status"]["allocation"].is_null(),
        "{plain_claim}"
    );
    // Removing the rule removes the taint.
    assert_eq!(delete(rule_path("dtr-noschedule")).await, 200);
    wait_until("the rule to be gone", || async {
        get(rule_path("dtr-noschedule")).await.0 == 404
    })
    .await;
    wait_for("the untolerating pod to be bound", 30, || async {
        get(pod_path("dtr-plain")).await.1["spec"]["nodeName"] == NODE
    })
    .await;

    // --- NoExecute evicts --------------------------------------------------
    // Neither claim tolerates `NoExecute` (a `NoSchedule` toleration does
    // not count for eviction): both pods are evicted.
    post(RULES, rule_json("dtr-noexecute", "NoExecute")).await;
    for name in ["dtr-plain", "dtr-tolerant"] {
        wait_for("the pod to be evicted", 30, || async {
            let (code, pod) = get(pod_path(name)).await;
            if code == 404 {
                return true;
            }
            if pod["metadata"]["deletionTimestamp"].is_null() {
                return false;
            }
            let c = condition(&pod, "DisruptionTarget")
                .unwrap_or_else(|| panic!("evicted without DisruptionTarget: {pod}"));
            assert_eq!(c["status"], "True", "{pod}");
            assert_eq!(c["reason"], "DeletionByDeviceTaintManager", "{pod}");
            assert_eq!(
                c["message"], "Device Taint manager: deleting due to NoExecute taint",
                "{pod}"
            );
            true
        })
        .await;
    }
    let (code, gone) = get(pod_path("dtr-plain")).await;
    assert!(
        code == 404 || gone["metadata"]["uid"] == plain_pod["metadata"]["uid"],
        "{gone}"
    );
    wait_for("the NoExecute rule's Completed status", 45, || async {
        let (_, rule) = get(rule_path("dtr-noexecute")).await;
        condition(&rule, "EvictionInProgress").is_some_and(|c| {
            c["reason"] == "Completed"
                && c["status"] == "False"
                && c["message"] == "2 pods evicted since starting the controller."
        })
    })
    .await;

    // --- deletecollection ---------------------------------------------------
    post(RULES, rule_json("dtr-none", "None")).await;
    assert_eq!(delete(RULES.to_owned()).await, 200);
    wait_until("every rule to be gone", || async {
        get(RULES.to_owned()).await.1["items"]
            .as_array()
            .is_some_and(Vec::is_empty)
    })
    .await;

    handle.shutdown().await.unwrap();
}

fn dra_delete_return_cases() -> [(&'static str, &'static str, &'static str, serde_json::Value); 3] {
    [
        (
            "/apis/resource.k8s.io/v1/deviceclasses",
            "dc-del",
            "DeviceClass",
            serde_json::json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "DeviceClass",
                "metadata": {"name": "dc-del"},
                "spec": {}
            }),
        ),
        (
            "/apis/resource.k8s.io/v1/namespaces/default/resourceclaimtemplates",
            "rct-del",
            "ResourceClaimTemplate",
            serde_json::json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaimTemplate",
                "metadata": {"name": "rct-del"},
                "spec": {"spec": {}}
            }),
        ),
        (
            "/apis/resource.k8s.io/v1/resourceslices",
            "rs-del",
            "ResourceSlice",
            serde_json::json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceSlice",
                "metadata": {"name": "rs-del"},
                "spec": {
                    "driver": "gpu.example.com",
                    "pool": {"name": "pool-a", "generation": 1, "resourceSliceCount": 1},
                    "allNodes": true
                }
            }),
        ),
    ]
}

/// S-1: upstream `pkg/registry/resource/{deviceclass,resourceclaim,
/// resourceclaimtemplate,resourceslice}/storage/storage.go` set
/// `ReturnDeletedObject: true`, so `DELETE` over HTTPS through the shipped
/// `SingleNodeServer` returns the deleted object itself; `devicetaintrules`
/// (`NewRESTv1`, `devicetaintrule/storage/storage.go:43`) keeps
/// `ReturnDeletedObject: false` and returns a `Status`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dra_delete_returns_deleted_object_except_devicetaintrules() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let ca = kc.ca_cert_pem.clone();
    let post = |path: &str, body: serde_json::Value| {
        let path = path.to_owned();
        let ca = ca.clone();
        async move {
            let (code, text) =
                raw_https_post_json(addr, &path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };
    let delete_json = |path: String| {
        let ca = ca.clone();
        async move {
            let (code, text) = raw_https_request(addr, "DELETE", &path, &ca, creds, &[])
                .await
                .unwrap();
            let json = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
            (code, json)
        }
    };

    // Immediate delete of ResourceClaim returns the final ResourceClaim object.
    let claim_url = "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims";
    let created = post(
        claim_url,
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "rc-del"},
            "spec": {}
        }),
    )
    .await;
    let uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    let (c, deleted) = delete_json(format!("{claim_url}/rc-del")).await;
    assert_eq!(c, 200, "{deleted}");
    assert_eq!(deleted["kind"], "ResourceClaim", "{deleted}");
    assert_eq!(deleted["apiVersion"], "resource.k8s.io/v1", "{deleted}");
    assert_eq!(deleted["metadata"]["name"], "rc-del", "{deleted}");
    assert_eq!(deleted["metadata"]["uid"], uid, "{deleted}");

    // Finalized ResourceClaim DELETE returns the ResourceClaim with deletionTimestamp.
    post(
        claim_url,
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "rc-fin", "finalizers": ["example.com/hold"]},
            "spec": {}
        }),
    )
    .await;
    let (c, deleted) = delete_json(format!("{claim_url}/rc-fin")).await;
    assert_eq!(c, 200, "{deleted}");
    assert_eq!(deleted["kind"], "ResourceClaim", "{deleted}");
    assert!(
        deleted["metadata"]["deletionTimestamp"].is_string(),
        "expected deletionTimestamp on finalized ResourceClaim: {deleted}"
    );

    // DeviceClass, ResourceClaimTemplate and ResourceSlice also return the deleted object.
    for (base, name, kind, body) in dra_delete_return_cases() {
        post(base, body).await;
        let (c, deleted) = delete_json(format!("{base}/{name}")).await;
        assert_eq!(c, 200, "{kind}: {deleted}");
        assert_eq!(deleted["kind"], kind, "{kind}: {deleted}");
        assert_eq!(deleted["metadata"]["name"], name, "{kind}: {deleted}");
    }

    // DeviceTaintRule stays `ReturnDeletedObject: false` in v1 (`NewRESTv1`) and returns Status.
    post(RULES, rule_json("dtr-del", "NoSchedule")).await;
    let (c, deleted) = delete_json(format!("{RULES}/dtr-del")).await;
    assert_eq!(c, 200, "{deleted}");
    assert_eq!(deleted["kind"], "Status", "{deleted}");

    handle.shutdown().await.unwrap();
}

fn configmap_pb_with_unknown_tag99(name: &str, rv: &str, data: &[(&str, &str)]) -> bytes::Bytes {
    let mut cm = rk_api_core::ConfigMap {
        type_meta: rk_api_core::ConfigMap::type_meta(),
        metadata: rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            resource_version: rv.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        ..rk_api_core::ConfigMap::default()
    };
    if !data.is_empty() {
        cm.data = Some(
            data.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
    }
    let mut pb = Vec::new();
    rk_wire::encode_protobuf(&cm, &mut pb).unwrap();
    let u = rk_wire::parse_unknown(&pb).unwrap();
    // Append unknown varint field 99 = 1: key = (99 << 3) | 0 = 792 = [0x98, 0x06], val = 0x01.
    let mut body = u.raw.to_vec();
    body.extend_from_slice(&[0x98, 0x06, 0x01]);
    let mut env = b"k8s\0".to_vec();
    let mut tm = Vec::new();
    tm.extend_from_slice(&[0x0a, 0x02, b'v', b'1', 0x12, 0x09]);
    tm.extend_from_slice(b"ConfigMap");
    env.push(0x0a);
    env.push(u8::try_from(tm.len()).unwrap());
    env.extend_from_slice(&tm);
    assert!(body.len() < 128);
    env.push(0x12);
    env.push(u8::try_from(body.len()).unwrap());
    env.extend_from_slice(&body);
    bytes::Bytes::from(env)
}

/// Astra R3 blocker 5: served HTTP protobuf decode MUST ignore unknown protobuf
/// tags even under `?fieldValidation=Strict` (matching upstream Kubernetes).
/// Strict unknown-tag rejection is scoped exclusively to snapshot migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_protobuf_strict_post_and_put_skip_unknown_field_tag() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let ca = kc.ca_cert_pem.clone();
    let headers = [
        ("content-type", "application/vnd.kubernetes.protobuf"),
        ("accept", "application/json"),
    ];

    let create_body = configmap_pb_with_unknown_tag99("strict-pb", "", &[("k", "v1")]);
    let (code, text) = raw_https_request_body(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps?fieldValidation=Strict",
        &ca,
        creds,
        &headers,
        create_body,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 201,
        "POST with unknown protobuf tag 99 under Strict must return 201: {text}"
    );
    let created: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(created["metadata"]["name"], "strict-pb");
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();

    let update_body = configmap_pb_with_unknown_tag99("strict-pb", &rv, &[("k", "v2")]);
    let (code, text) = raw_https_request_body(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/strict-pb?fieldValidation=Strict",
        &ca,
        creds,
        &headers,
        update_body,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "PUT with unknown protobuf tag 99 under Strict must return 200: {text}"
    );
    let updated: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(updated["data"]["k"], "v2");

    handle.shutdown().await.unwrap();
}
