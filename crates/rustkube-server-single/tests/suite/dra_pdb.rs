//! DRA and PDB in the shipped server: `resource.k8s.io/v1`, claim lifecycle,
//! disruption controller and preemption victim selection.

use super::*;

// ---------------------------------------------------------------------------
// rk-scheduler-preemption-dra R5-1: the shipped server serves
// `resource.k8s.io/v1` and runs the scheduler's DynamicResources and
// DefaultPreemption plugins.
// ---------------------------------------------------------------------------

/// [R5 P1-1] Through the real server entry point
/// ([`SingleNodeServer::start`], the embedded scheduler running as
/// `system:kube-scheduler` under the bootstrap RBAC):
///
/// * discovery lists `resource.k8s.io/v1` with its five resources and
///   the `resourceclaims/status` and `devicetaintrules/status` subresources;
/// * a pod using a standalone `ResourceClaim` is bound, and the claim's
///   allocation and reservation are persisted;
/// * a pod of a higher priority that does not fit preempts: the one victim
///   that makes room is deleted and the preemptor is bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_1_entry_point_serves_dra_and_runs_dra_and_preemption_plugins() {
    const NODE: &str = "r5-dra-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    // --- discovery -------------------------------------------------------
    let (code, groups) = get("/apis".to_owned()).await;
    assert_eq!(code, 200, "{groups}");
    let group = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "resource.k8s.io")
        .unwrap_or_else(|| panic!("resource.k8s.io is not a served group: {groups}"));
    assert_eq!(
        group["preferredVersion"]["groupVersion"],
        "resource.k8s.io/v1"
    );
    let (code, resources) = get("/apis/resource.k8s.io/v1".to_owned()).await;
    assert_eq!(code, 200, "{resources}");
    let mut names: Vec<(&str, bool)> = resources["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap(),
                r["namespaced"].as_bool().unwrap(),
            )
        })
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            ("deviceclasses", false),
            ("devicetaintrules", false),
            ("devicetaintrules/status", false),
            ("resourceclaims", true),
            ("resourceclaims/status", true),
            ("resourceclaimtemplates", true),
            ("resourceslices", false),
        ]
    );

    // --- a claim-backed bind ---------------------------------------------
    wait_until("the node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;
    post(
        "/apis/resource.k8s.io/v1/deviceclasses",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "r5-gpu"},
            "spec": {"selectors": [{"cel": {
                "expression": "device.driver == \"gpu.example.com\" && device.attributes[\"gpu.example.com\"].model == \"a100\""
            }}]}
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/resourceslices",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "r5-dra-node-gpu"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                "nodeName": NODE,
                "devices": [{"name": "gpu-0", "attributes": {"model": {"string": "a100"}}}]
            }
        }),
    )
    .await;
    let claim = post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r5-claim"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r5-gpu"}}
            ]}}
        }),
    )
    .await;
    // The v1 defaults are applied by the served API.
    assert_eq!(
        claim["spec"]["devices"]["requests"][0]["exactly"],
        serde_json::json!({"deviceClassName": "r5-gpu", "allocationMode": "ExactCount", "count": 1})
    );
    let pod = |name: &str, extra: serde_json::Value| {
        let mut spec = serde_json::json!({
            "terminationGracePeriodSeconds": 1,
            "containers": [{"name": "app", "image": "busybox:1.36"}]
        });
        for (k, v) in extra.as_object().unwrap() {
            if k == "resources" {
                spec["containers"][0]["resources"] = v.clone();
            } else {
                spec[k.as_str()] = v.clone();
            }
        }
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name},
            "spec": spec
        })
    };
    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let dra_pod = post(
        "/api/v1/namespaces/default/pods",
        pod(
            "r5-dra-pod",
            serde_json::json!({
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r5-claim"}],
                "resources": {"claims": [{"name": "gpu"}]}
            }),
        ),
    )
    .await;
    wait_until("the claim-backed pod to be bound", || async {
        get(pod_path("r5-dra-pod")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (code, claim) =
        get("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/r5-claim".to_owned()).await;
    assert_eq!(code, 200, "{claim}");
    assert_eq!(
        claim["status"]["allocation"]["devices"]["results"],
        serde_json::json!([{
            "request": "gpu", "driver": "gpu.example.com", "pool": NODE, "device": "gpu-0"
        }]),
        "{claim}"
    );
    assert_eq!(
        claim["status"]["allocation"]["nodeSelector"],
        serde_json::json!({"nodeSelectorTerms": [{"matchFields": [
            {"key": "metadata.name", "operator": "In", "values": [NODE]}
        ]}]}),
        "{claim}"
    );
    assert_eq!(
        claim["status"]["reservedFor"],
        serde_json::json!([{
            "resource": "pods", "name": "r5-dra-pod", "uid": dra_pod["metadata"]["uid"]
        }]),
        "{claim}"
    );

    // --- preemption ------------------------------------------------------
    let (_, node) = get(format!("/api/v1/nodes/{NODE}")).await;
    let cpu = node["status"]["allocatable"]["cpu"]
        .as_str()
        .unwrap_or_else(|| panic!("the node reports no allocatable cpu: {node}"))
        .to_owned();
    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r5-high"}, "value": 1000
        }),
    )
    .await;
    // The victim takes all of the node's cpu.
    let whole_node = serde_json::json!({"requests": {"cpu": cpu}});
    let victim = post(
        "/api/v1/namespaces/default/pods",
        pod("r5-victim", serde_json::json!({"resources": whole_node})),
    )
    .await;
    assert_eq!(victim["spec"]["priority"], 0, "{victim}");
    wait_until("the victim to be bound", || async {
        get(pod_path("r5-victim")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let preemptor = post(
        "/api/v1/namespaces/default/pods",
        pod(
            "r5-preemptor",
            serde_json::json!({"priorityClassName": "r5-high", "resources": whole_node}),
        ),
    )
    .await;
    assert_eq!(preemptor["spec"]["priority"], 1000, "{preemptor}");
    assert_eq!(
        preemptor["spec"]["preemptionPolicy"],
        "PreemptLowerPriority"
    );
    wait_until("the victim to be deleted by preemption", || async {
        let (code, victim) = get(pod_path("r5-victim")).await;
        code == 404 || victim["metadata"]["deletionTimestamp"].is_string()
    })
    .await;
    wait_until("the preemptor to be bound", || async {
        get(pod_path("r5-preemptor")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    // Only the pod whose removal makes room is a victim: the claim-backed
    // pod of the same (lower) priority requests no cpu and stays, with its
    // claim.
    let (code, survivor) = get(pod_path("r5-dra-pod")).await;
    assert_eq!(code, 200, "{survivor}");
    assert!(
        survivor["metadata"]["deletionTimestamp"].is_null(),
        "{survivor}"
    );
    assert_eq!(survivor["metadata"]["uid"], dra_pod["metadata"]["uid"]);
    let (_, claim) =
        get("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/r5-claim".to_owned()).await;
    assert_eq!(
        claim["status"]["reservedFor"][0]["name"], "r5-dra-pod",
        "{claim}"
    );

    handle.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// rk-scheduler-preemption-dra R6-6 & R6-7: ResourceClaim lifecycle controller
// and Disruption (PDB) controller wired in `SingleNodeServer`.
// ---------------------------------------------------------------------------

/// Parses a Kubernetes CPU quantity string (`"4"`, `"4000m"`, etc.) into millicores.
fn parse_cpu_millis(raw: &str) -> u64 {
    if let Some(m) = raw.strip_suffix('m') {
        m.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid milli-CPU quantity {raw:?}: {e}"))
    } else {
        raw.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid whole-CPU quantity {raw:?}: {e}"))
            * 1000
    }
}

/// [R6 P1-6] Through the shipped `SingleNodeServer` entry point:
/// (a) A template-backed Pod gets its generated `ResourceClaim` created with
///     Pod controller `ownerReference` and `resource.kubernetes.io/pod-claim-name`
///     annotation, `pod.status.resourceClaimStatuses` populated, allocated,
///     reserved, and bound; deleting it frees the device for a second template Pod.
/// (b) After deleting a direct-claim Pod, the `ResourceClaim` controller removes
///     the dead consumer from `status.reservedFor`, clears `status.allocation`,
///     and releases `resource.kubernetes.io/delete-protection`, allowing a second
///     Pod with a new claim to reuse the freed device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_6_entry_point_template_claim_lifecycle_and_device_reuse() {
    const NODE: &str = "r6-dra-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };
    let del = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_request(addr, "DELETE", &path, &ca, creds, &[])
                .await
                .unwrap();
            assert!(
                code == 200 || code == 202,
                "DELETE {path} failed ({code}): {text}"
            );
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;

    post(
        "/apis/resource.k8s.io/v1/deviceclasses",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "r6-gpu"},
            "spec": {"selectors": [{"cel": {
                "expression": "device.driver == \"gpu.example.com\" && device.attributes[\"gpu.example.com\"].model == \"h100\""
            }}]}
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/resourceslices",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "r6-dra-node-gpu"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                "nodeName": NODE,
                "devices": [{"name": "gpu-0", "attributes": {"model": {"string": "h100"}}}]
            }
        }),
    )
    .await;
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaimtemplates",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimTemplate",
            "metadata": {"name": "r6-gpu-tpl"},
            "spec": {
                "metadata": {"labels": {"from-template": "yes"}},
                "spec": {"devices": {"requests": [
                    {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
                ]}}
            }
        }),
    )
    .await;

    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let claim_path =
        |name: &str| format!("/apis/resource.k8s.io/v1/namespaces/default/resourceclaims/{name}");

    // --- (a) Template-backed Pod creation, status mapping, allocation, bind & reuse ---
    let tpl_pod_1 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-tpl-pod-1"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimTemplateName": "r6-gpu-tpl"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    let tpl_pod_1_uid = tpl_pod_1["metadata"]["uid"].as_str().unwrap().to_owned();

    wait_until("template-backed pod 1 to be bound", || async {
        let (_, p) = get(pod_path("r6-tpl-pod-1")).await;
        p["spec"]["nodeName"] == NODE
            && p["status"]["resourceClaimStatuses"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
    })
    .await;

    let (_, pod1_now) = get(pod_path("r6-tpl-pod-1")).await;
    let gen_claim_1 = pod1_now["status"]["resourceClaimStatuses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "gpu")
        .and_then(|s| s["resourceClaimName"].as_str())
        .expect("pod.status.resourceClaimStatuses must publish generated claim name")
        .to_owned();
    assert!(
        gen_claim_1.starts_with("r6-tpl-pod-1-gpu-"),
        "generated claim name should use <pod>-<claim>- prefix, got {gen_claim_1:?}"
    );
    let (code, c1) = get(claim_path(&gen_claim_1)).await;
    assert_eq!(code, 200, "{c1}");
    assert_eq!(
        c1["metadata"]["annotations"]["resource.kubernetes.io/pod-claim-name"], "gpu",
        "{c1}"
    );
    assert_eq!(c1["metadata"]["labels"]["from-template"], "yes", "{c1}");
    assert!(
        c1["metadata"]["ownerReferences"]
            .as_array()
            .is_some_and(|owners| owners.iter().any(|o| {
                o["apiVersion"] == "v1"
                    && o["kind"] == "Pod"
                    && o["name"] == "r6-tpl-pod-1"
                    && o["uid"] == tpl_pod_1_uid
                    && o["controller"] == true
            })),
        "generated claim must have controller ownerReference to pod: {c1}"
    );
    assert_eq!(
        c1["status"]["allocation"]["devices"]["results"][0]["device"], "gpu-0",
        "{c1}"
    );
    assert_eq!(c1["status"]["reservedFor"][0]["uid"], tpl_pod_1_uid, "{c1}");
    assert!(
        c1["metadata"]["finalizers"].as_array().is_some_and(|f| f
            .iter()
            .any(|x| x == "resource.kubernetes.io/delete-protection")),
        "allocated claim must carry delete-protection finalizer: {c1}"
    );

    // Delete template-backed pod 1 -> controller cleans reservation/allocation/finalizer -> pod 2 reuses gpu-0.
    del(format!("{}?gracePeriodSeconds=0", pod_path("r6-tpl-pod-1"))).await;
    wait_until("template-backed pod 1 to disappear", || async {
        get(pod_path("r6-tpl-pod-1")).await.0 == 404
    })
    .await;

    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-tpl-pod-2"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimTemplateName": "r6-gpu-tpl"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("template-backed pod 2 to reuse freed gpu-0", || async {
        get(pod_path("r6-tpl-pod-2")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    del(format!("{}?gracePeriodSeconds=0", pod_path("r6-tpl-pod-2"))).await;
    wait_until("template-backed pod 2 to disappear", || async {
        get(pod_path("r6-tpl-pod-2")).await.0 == 404
    })
    .await;

    // --- (b) Direct-claim pod deletion -> deallocation + finalizer release -> second pod reuses device ---
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r6-direct-claim-1"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
            ]}}
        }),
    )
    .await;
    let direct_pod_1 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-direct-pod-1"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r6-direct-claim-1"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("direct-claim pod 1 to be bound", || async {
        get(pod_path("r6-direct-pod-1")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (_, dc1) = get(claim_path("r6-direct-claim-1")).await;
    assert_eq!(
        dc1["status"]["reservedFor"][0]["uid"], direct_pod_1["metadata"]["uid"],
        "{dc1}"
    );
    assert!(dc1["status"]["allocation"].is_object(), "{dc1}");
    assert!(
        dc1["metadata"]["finalizers"].as_array().is_some_and(|f| f
            .iter()
            .any(|x| x == "resource.kubernetes.io/delete-protection")),
        "{dc1}"
    );

    del(format!(
        "{}?gracePeriodSeconds=0",
        pod_path("r6-direct-pod-1")
    ))
    .await;
    wait_until(
        "direct claim 1 to remove dead consumer, deallocate, and release delete-protection finalizer",
        || async {
            let (code, c) = get(claim_path("r6-direct-claim-1")).await;
            code == 200
                && c["status"]["reservedFor"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
                && c["status"]["allocation"].is_null()
                && !c["metadata"]["finalizers"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|x| x == "resource.kubernetes.io/delete-protection"))
        },
    )
    .await;

    // A second direct claim & pod must now allocate and reuse the freed gpu-0.
    post(
        "/apis/resource.k8s.io/v1/namespaces/default/resourceclaims",
        serde_json::json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": "r6-direct-claim-2"},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "r6-gpu"}}
            ]}}
        }),
    )
    .await;
    let direct_pod_2 = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-direct-pod-2"},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "resourceClaims": [{"name": "gpu", "resourceClaimName": "r6-direct-claim-2"}],
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"claims": [{"name": "gpu"}]}
                }]
            }
        }),
    )
    .await;
    wait_until("direct-claim pod 2 to reuse freed gpu-0", || async {
        get(pod_path("r6-direct-pod-2")).await.1["spec"]["nodeName"] == NODE
    })
    .await;
    let (_, dc2) = get(claim_path("r6-direct-claim-2")).await;
    assert_eq!(
        dc2["status"]["allocation"]["devices"]["results"][0]["device"], "gpu-0",
        "{dc2}"
    );
    assert_eq!(
        dc2["status"]["reservedFor"][0]["uid"], direct_pod_2["metadata"]["uid"],
        "{dc2}"
    );

    handle.shutdown().await.unwrap();
}

/// [R6 P1-7] Through the shipped `SingleNodeServer` entry point:
/// An API-created PDB with `minAvailable: 0` matching a healthy low-priority
/// Pod has its status reconciled by the embedded Disruption controller
/// (`disruptionsAllowed: 0 -> 1`, `currentHealthy == 1`), so DefaultPreemption
/// evicts that low-priority Pod instead of a higher-priority alternative.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_7_entry_point_pdb_disruptions_allowed_and_preemption_victim_selection() {
    const NODE: &str = "r6-pdb-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;
    let (_, node) = get(format!("/api/v1/nodes/{NODE}")).await;
    let total_cpu_millis = parse_cpu_millis(
        node["status"]["allocatable"]["cpu"]
            .as_str()
            .expect("node allocatable cpu"),
    );
    let half_cpu = format!("{}m", total_cpu_millis / 2);

    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r6-mid"}, "value": 100
        }),
    )
    .await;
    post(
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        serde_json::json!({
            "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
            "metadata": {"name": "r6-high"}, "value": 1000
        }),
    )
    .await;

    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let is_ready = |p: &serde_json::Value| {
        p["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        })
    };

    // Low-priority pod (priority 0) taking half the node's CPU, matched by PDB minAvailable=0.
    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-low-pod", "labels": {"app": "low-pdb"}},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;
    // Higher-priority pod (priority 100) taking the other half of the node's CPU, no PDB.
    let mid_pod = post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-mid-pod", "labels": {"app": "mid-nopdb"}},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "priorityClassName": "r6-mid",
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;

    wait_until(
        "both low and mid pods to be bound and Ready=True",
        || async {
            let (_, low) = get(pod_path("r6-low-pod")).await;
            let (_, mid) = get(pod_path("r6-mid-pod")).await;
            low["spec"]["nodeName"] == NODE
                && is_ready(&low)
                && mid["spec"]["nodeName"] == NODE
                && is_ready(&mid)
        },
    )
    .await;

    let pdb = post(
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
        serde_json::json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "r6-low-pdb"},
            "spec": {
                "minAvailable": 0,
                "selector": {"matchLabels": {"app": "low-pdb"}}
            }
        }),
    )
    .await;
    assert_eq!(
        pdb["status"]["disruptionsAllowed"].as_i64().unwrap_or(0),
        0,
        "newly created PDB starts with disruptionsAllowed == 0: {pdb}"
    );

    let pdb_path = "/apis/policy/v1/namespaces/default/poddisruptionbudgets/r6-low-pdb".to_owned();
    wait_until(
        "disruption controller to compute disruptionsAllowed == 1 and currentHealthy == 1",
        || async {
            let (code, p) = get(pdb_path.clone()).await;
            code == 200
                && p["status"]["disruptionsAllowed"] == 1
                && p["status"]["currentHealthy"] == 1
                && p["status"]["expectedPods"] == 1
        },
    )
    .await;

    // Preemptor (priority 1000) needs half the node's CPU: removing ONE pod suffices.
    // Because the PDB allows 1 disruption, DefaultPreemption must evict r6-low-pod
    // (priority 0) and spare r6-mid-pod (priority 100).
    post(
        "/api/v1/namespaces/default/pods",
        serde_json::json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "r6-high-pod"},
            "spec": {
                "terminationGracePeriodSeconds": 1,
                "priorityClassName": "r6-high",
                "containers": [{
                    "name": "app", "image": "busybox:1.36",
                    "resources": {"requests": {"cpu": half_cpu}}
                }]
            }
        }),
    )
    .await;

    wait_until(
        "r6-high-pod to be bound after preempting r6-low-pod",
        || async { get(pod_path("r6-high-pod")).await.1["spec"]["nodeName"] == NODE },
    )
    .await;

    let (low_code, low_after) = get(pod_path("r6-low-pod")).await;
    assert!(
        low_code == 404 || low_after["metadata"]["deletionTimestamp"].is_string(),
        "low-priority pod allowed by PDB must be evicted: code={low_code} {low_after}"
    );
    let (mid_code, mid_after) = get(pod_path("r6-mid-pod")).await;
    assert_eq!(
        mid_code, 200,
        "higher-priority pod must survive: {mid_after}"
    );
    assert!(
        mid_after["metadata"]["deletionTimestamp"].is_null(),
        "higher-priority pod must not be evicted: {mid_after}"
    );
    assert_eq!(mid_after["metadata"]["uid"], mid_pod["metadata"]["uid"]);

    handle.shutdown().await.unwrap();
}

/// [R6 P1-6 & P1-7] Upgrade & least-privilege RBAC for the DRA ResourceClaim
/// and Disruption controllers:
/// * Upgrading a pre-R6 `v2-complete` store (missing the two new controller
///   roles/bindings and without `KEY_DRA_PDB_RBAC_MIGRATED`) creates ONLY those
///   role/binding once without resurrecting admin-deleted RBAC.
/// * Deleting that role AFTER migration and restarting does NOT resurrect it.
/// * `system:controller:resource-claim-controller` cannot read `secrets` (`403`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_dra_pdb_controllers_upgrade_migration_and_least_privilege_rbac() {
    use rustkube_server_single::authz::{
        KEY_DRA_PDB_RBAC_MIGRATED, ROLE_RESOURCE_CLAIM_CONTROLLER,
        resourceclaim_controller_identity,
    };

    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    // Least-privilege check: ResourceClaim controller cannot read Secrets -> 403.
    let id = resourceclaim_controller_identity();
    let ctrl_ctx = RequestContext::new(id.clone());
    let err = handle1
        .loopback()
        .list_typed::<SecretObj>(
            &ctrl_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "{} must be denied listing Secrets: {err}",
        id.username
    );

    // Simulate a pre-R6 store: delete the migration marker, the R6
    // ResourceClaim controller role/binding, AND an admin-deleted binding
    // (`system:kube-controller-manager`).
    remote1
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_DRA_PDB_RBAC_MIGRATED, None))
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    // Restart #2: one-shot migration installs ONLY the R6 ResourceClaim
    // controller role/binding and NEVER resurrects `system:kube-controller-manager`.
    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("upgrade must install ClusterRole/{ROLE_RESOURCE_CLAIM_CONTROLLER}: {e}")
        });
    remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("upgrade must install ClusterRoleBinding/{ROLE_RESOURCE_CLAIM_CONTROLLER}: {e}")
        });
    let kcm_err = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        kcm_err.status_code(),
        Some(404),
        "upgrade migration must NEVER resurrect admin-deleted system:kube-controller-manager"
    );

    // Delete `ROLE_RESOURCE_CLAIM_CONTROLLER` AFTER migration and restart -> must NOT resurrect.
    remote2
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let handle3 = SingleNodeServer::start(durable_cfg(dir.path(), "r6-upgrade-node"))
        .await
        .unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(handle3.kubeconfig_path()).unwrap();
    let rc_err = remote3
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            ROLE_RESOURCE_CLAIM_CONTROLLER,
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rc_err.status_code(),
        Some(404),
        "post-migration admin deletion of ClusterRole/{ROLE_RESOURCE_CLAIM_CONTROLLER} must never be resurrected"
    );

    handle3.shutdown().await.unwrap();
}

/// [Astra R6 P1-12] Shipped `DisruptionController` dynamically discovers custom
/// `/scale` CRD owners so a percentage PDB (`minAvailable: 50%`) targeting Pods
/// owned by a scalable CR computes `expectedPods: 2, currentHealthy: 2,
/// desiredHealthy: 1, disruptionsAllowed: 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_12_disruption_controller_discovers_custom_scale_crd_owner() {
    const NODE: &str = "r7-crd-scale-node";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let get = |path: String| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |path: &'static str, body: serde_json::Value| {
        let ca = kc.ca_cert_pem.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, path, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {path} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };

    wait_until("node to register", || async {
        get(format!("/api/v1/nodes/{NODE}")).await.0 == 200
    })
    .await;

    // 1. Install a scalable CRD (`example.com/v1` `ScaleApp`) AFTER server start.
    post(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        serde_json::json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "scaleapps.example.com" },
            "spec": {
                "group": "example.com",
                "scope": "Namespaced",
                "names": {
                    "plural": "scaleapps",
                    "singular": "scaleapp",
                    "kind": "ScaleApp",
                    "listKind": "ScaleAppList"
                },
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "subresources": {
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
                                        "replicas": { "type": "integer" }
                                    }
                                },
                                "status": {
                                    "type": "object",
                                    "properties": {
                                        "replicas": { "type": "integer" }
                                    }
                                }
                            }
                        }
                    }
                }]
            }
        }),
    )
    .await;

    // 2. Create a `ScaleApp` CR instance with `spec.replicas = 2`.
    let cr = post(
        "/apis/example.com/v1/namespaces/default/scaleapps",
        serde_json::json!({
            "apiVersion": "example.com/v1",
            "kind": "ScaleApp",
            "metadata": { "name": "my-scaleapp" },
            "spec": { "replicas": 2 }
        }),
    )
    .await;
    let cr_uid = cr["metadata"]["uid"]
        .as_str()
        .expect("ScaleApp metadata.uid")
        .to_owned();

    // 3. Create 2 Pods owned by `ScaleApp/my-scaleapp` and wait until Ready=True.
    let pod_path = |name: &str| format!("/api/v1/namespaces/default/pods/{name}");
    let is_ready = |p: &serde_json::Value| {
        p["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        })
    };
    for name in ["r7-scaleapp-pod-0", "r7-scaleapp-pod-1"] {
        post(
            "/api/v1/namespaces/default/pods",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": name,
                    "labels": { "app": "r7-scaleapp" },
                    "ownerReferences": [{
                        "apiVersion": "example.com/v1",
                        "kind": "ScaleApp",
                        "name": "my-scaleapp",
                        "uid": cr_uid,
                        "controller": true
                    }]
                },
                "spec": {
                    "terminationGracePeriodSeconds": 1,
                    "containers": [{
                        "name": "app",
                        "image": "busybox:1.36"
                    }]
                }
            }),
        )
        .await;
    }

    wait_until("both ScaleApp-owned pods to be Ready=True", || async {
        let (_, p0) = get(pod_path("r7-scaleapp-pod-0")).await;
        let (_, p1) = get(pod_path("r7-scaleapp-pod-1")).await;
        p0["spec"]["nodeName"] == NODE
            && is_ready(&p0)
            && p1["spec"]["nodeName"] == NODE
            && is_ready(&p1)
    })
    .await;

    // 4. Create percentage PDB (`minAvailable: "50%"`) targeting the custom-owned Pods.
    post(
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
        serde_json::json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": { "name": "r7-scaleapp-pdb" },
            "spec": {
                "minAvailable": "50%",
                "selector": { "matchLabels": { "app": "r7-scaleapp" } }
            }
        }),
    )
    .await;

    let pdb_path =
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets/r7-scaleapp-pdb".to_owned();
    wait_until(
        "DisruptionController to resolve custom /scale owner and compute PDB status",
        || async {
            let (code, p) = get(pdb_path.clone()).await;
            code == 200
                && p["status"]["expectedPods"] == 2
                && p["status"]["currentHealthy"] == 2
                && p["status"]["desiredHealthy"] == 1
                && p["status"]["disruptionsAllowed"] == 1
        },
    )
    .await;

    let (_, final_pdb) = get(pdb_path).await;
    assert_eq!(final_pdb["status"]["expectedPods"], 2);
    assert_eq!(final_pdb["status"]["currentHealthy"], 2);
    assert_eq!(final_pdb["status"]["desiredHealthy"], 1);
    assert_eq!(final_pdb["status"]["disruptionsAllowed"], 1);
    assert!(
        final_pdb["status"]["conditions"]
            .as_array()
            .is_some_and(|cs| cs.iter().any(|c| {
                c["type"] == "DisruptionAllowed"
                    && c["status"] == "True"
                    && c["reason"] == "SufficientPods"
            })),
        "expected DisruptionAllowed=True (SufficientPods), got: {final_pdb}"
    );

    handle.shutdown().await.unwrap();
}

/// v1.38 feature venue: the DRA switch cannot affect stable APIs or expose
/// historical authentication versions selected by the upstream SSR table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feature_api_versions_over_https() {
    for beta in [false, true] {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        assert!(!cfg.resource_v1beta2);
        cfg.resource_v1beta2 = beta;
        let server = SingleNodeServer::start(cfg).await.unwrap();
        let addr = server.local_addr();
        let ca = server.pki().ca_cert_pem().to_owned();
        let kc = server.pki().admin_kubeconfig(server.server_url());
        let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        for (version, expected) in [
            ("v1", 200),
            ("v1beta2", if beta { 200 } else { 404 }),
            ("v1beta1", 404),
        ] {
            for resource in ["resourceclaims", "resourceclaimtemplates"] {
                let path = format!("/apis/resource.k8s.io/{version}/namespaces/default/{resource}");
                let (status, body) = raw_https_get(addr, &path, &ca, admin).await;
                assert_eq!(status, expected, "{path}: {body}");
            }
        }
        for version in ["v1", "v1beta1", "v1alpha1"] {
            let path = format!("/apis/authentication.k8s.io/{version}");
            let (status, body) = raw_https_get(addr, &path, &ca, admin).await;
            if version == "v1" {
                assert_eq!(status, 200, "{body}");
                let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert!(
                    doc["resources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["name"] == "selfsubjectreviews")
                );
            } else {
                assert_eq!(status, 404, "{path}: {body}");
            }
        }
        server.shutdown().await.unwrap();
    }
}
