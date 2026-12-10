//! Audit batch 3 and audit2: JSON-patch root/follow-ups, LimitRange defaults,
//! Deployment generation, field managers and default ServiceAccount parity.

use super::*;

async fn verify_p1_json_patch_root(addr: SocketAddr, ca_pem: &str, auth: Option<(&str, &str)>) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/configmaps",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"a":"1"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let orig_uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!orig_uid.is_empty(), "{body}");

    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"add","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"b":"9"}}}]"#,
    )
    .await;
    assert_eq!(status, 422, "P1 expected 422, got {status}: {body}");
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    // Root replace with invalid kind -> 422 Invalid; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"NoSuchKind","metadata":{"name":"jp-root"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 bad kind expected 422, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    // Root replace with JSON array `[]` -> 422 Invalid; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":[]}]"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 array replace expected 422, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "Invalid", "{body}");

    verify_p1_json_patch_followups(addr, ca_pem, auth, &orig_uid).await;
}

async fn verify_p1_json_patch_followups(
    addr: SocketAddr,
    ca_pem: &str,
    auth: Option<(&str, &str)>,
    orig_uid: &str,
) {
    // Root replace missing apiVersion -> 400 BadRequest; stored ConfigMap untouched.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"b":"9"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 400,
        "P1 missing apiVersion expected 400, got {status}: {body}"
    );
    let patch_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_err["reason"], "BadRequest", "{body}");

    // Strategic-merge decode error on metadata must not disclose unrelated stored data.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/strategic-merge-patch+json",
        r#"{"metadata":{"labels":123}}"#,
    )
    .await;
    assert_eq!(
        status, 422,
        "P1 SMP bad metadata expected 422, got {status}: {body}"
    );
    assert!(
        !body.contains(r#""a":"1""#) && !body.contains(r#"\"a\":\"1\""#),
        "P1 SMP decode error must not disclose stored data: {body}"
    );

    let (status, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let cm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cm["data"]["a"], "1", "P1 object must remain intact: {body}");
    assert!(cm["data"].get("b").is_none(), "{body}");

    // Strategic-merge with mismatched kind/apiVersion -> 200 OK returning canonical ConfigMap.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/strategic-merge-patch+json",
        r#"{"apiVersion":"apps/v1","kind":"Deployment","data":{"smp":"ok"}}"#,
    )
    .await;
    assert_eq!(
        status, 200,
        "P1 SMP mismatched TypeMeta expected 200, got {status}: {body}"
    );
    let smp_out: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(smp_out["apiVersion"], "v1", "{body}");
    assert_eq!(smp_out["kind"], "ConfigMap", "{body}");
    assert_eq!(smp_out["data"]["smp"], "ok", "{body}");

    // Valid root replace with matching GVK -> 200 OK retaining original metadata.uid.
    let (status, body) = raw_https_method_body(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/jp-root",
        ca_pem,
        auth,
        "application/json-patch+json",
        r#"[{"op":"replace","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp-root"},"data":{"k":"v2"}}}]"#,
    )
    .await;
    assert_eq!(
        status, 200,
        "P1 valid root replace expected 200, got {status}: {body}"
    );
    let replaced: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(replaced["data"]["k"], "v2", "{body}");
    assert!(replaced["data"].get("a").is_none(), "{body}");
    assert_eq!(replaced["metadata"]["uid"], orig_uid, "{body}");
}

async fn verify_a4_limitrange_defaults(addr: SocketAddr, ca_pem: &str, auth: Option<(&str, &str)>) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"audit-lr"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/serviceaccounts",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default"}}"#,
    )
    .await;
    assert!(
        status == 201 || status == 409,
        "expected 201 or 409 for default SA, got {status}: {body}"
    );
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/limitranges",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"lim"},"spec":{"limits":[{"type":"Container","max":{"cpu":"500m","memory":"256Mi"}}]}}"#,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let lr: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lr["spec"]["limits"][0]["default"]["cpu"], "500m", "{body}");
    assert_eq!(
        lr["spec"]["limits"][0]["default"]["memory"], "256Mi",
        "{body}"
    );
    assert_eq!(
        lr["spec"]["limits"][0]["defaultRequest"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        lr["spec"]["limits"][0]["defaultRequest"]["memory"], "256Mi",
        "{body}"
    );

    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/audit-lr/pods?dryRun=All",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"schedulerName":"no-such-scheduler","containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(status, 201, "A4 expected 201, got {status}: {body}");
    let pod: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["memory"], "256Mi",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["requests"]["cpu"], "500m",
        "{body}"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["requests"]["memory"], "256Mi",
        "{body}"
    );
    assert!(
        pod["metadata"]["annotations"]["kubernetes.io/limit-ranger"]
            .as_str()
            .is_some_and(|s| s.starts_with("LimitRanger plugin set:")),
        "{body}"
    );
}

async fn verify_w11_limitrange_validation(
    addr: SocketAddr,
    ca_pem: &str,
    auth: Option<(&str, &str)>,
) {
    let (status, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/limitranges",
        ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"badlr"},"spec":{"limits":[{"type":"Container","min":{"cpu":"1"},"max":{"cpu":"500m"}}]}}"#,
    )
    .await;
    assert_eq!(status, 422, "W11 expected 422, got {status}: {body}");
    let lr_err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lr_err["reason"], "Invalid", "{body}");
    assert!(
        lr_err["message"]
            .as_str()
            .is_some_and(|m| m.contains("min value 1 is greater than max value 500m")),
        "{body}"
    );

    let (status, body) = raw_https_method_body(
        addr,
        "PUT",
        "/api/v1/namespaces/audit-lr/limitranges/lim",
        ca_pem,
        auth,
        "application/json",
        r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"lim","namespace":"audit-lr"},"spec":{"limits":[{"type":"Container","min":{"cpu":"2"},"max":{"cpu":"500m"}}]}}"#,
    )
    .await;
    assert_eq!(status, 422, "W11 update expected 422, got {status}: {body}");
}

/// Upstream audit batch 3 (P1, A4, W11) through the real shipped HTTPS server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch3_json_patch_root_and_limitrange_defaults_validation() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let auth = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    Box::pin(verify_p1_json_patch_root(addr, &kc.ca_cert_pem, auth)).await;
    verify_a4_limitrange_defaults(addr, &kc.ca_cert_pem, auth).await;
    verify_w11_limitrange_validation(addr, &kc.ca_cert_pem, auth).await;

    handle.shutdown().await.unwrap();
}

async fn audit2_https_send(
    addr: SocketAddr,
    kc: &rk_authn::AdminKubeconfig,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    user_agent: Option<&str>,
    body: &str,
) -> (u16, serde_json::Value) {
    let ca_ders = rk_authn::decode_pem_all(&kc.ca_cert_pem, "CERTIFICATE").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header("accept", "application/json");
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    if let Some(ua) = user_agent {
        req = req.header("user-agent", ua);
    }
    let req = req
        .body(http_body_util::Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

fn audit2_managed_entries(obj: &serde_json::Value) -> Vec<(String, String, String, bool)> {
    obj["metadata"]["managedFields"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            (
                m["manager"].as_str().unwrap_or("").to_owned(),
                m["operation"].as_str().unwrap_or("").to_owned(),
                m["subresource"].as_str().unwrap_or("").to_owned(),
                m["time"].as_str().is_some_and(|t| !t.is_empty()),
            )
        })
        .collect()
}

/// Regression test for audit2 batch A2-B2 / X1 (PA-1, WV7, DL5, DL13, EK4, CD5)
/// through the shipped `SingleNodeServer` over real mTLS HTTPS:
/// * Discovery (`/apis/apps/v1`) advertises `deployments` and `deployments/status`.
/// * A fresh Deployment settles at `generation = 1`, `observedGeneration = 1`,
///   `revision = "1"`, with `kube-controller-manager` owning only `subresource: "status"`.
/// * A template update advances generation `1 -> 2` (not `2 -> 4`).
/// * All in-process controllers (Deployment, ReplicaSet, kubelet, bootstrap,
///   node) stamp upstream manager names (`kube-controller-manager`, `kubelet`,
///   `kube-apiserver`) and non-empty timestamps — never `""`.
/// * SSA conflicts name `"kube-controller-manager"` with subresource `"status"`.
/// * UA-less requests record manager `"unknown"` and SSA conflicts name `"unknown"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_x1_deployment_generation_and_controller_field_managers() {
    let https_send = audit2_https_send;
    let managed_entries = audit2_managed_entries;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let addr = h.local_addr();

    // 1. Discovery check through shipped HTTPS listener.
    let (code, disc) = https_send(
        addr,
        &kc,
        "GET",
        "/apis/apps/v1",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200, "{disc}");
    let resources = disc["resources"].as_array().unwrap();
    assert!(resources.iter().any(|r| r["name"] == "deployments"));
    assert!(resources.iter().any(|r| r["name"] == "deployments/status"));

    // 2. Bootstrap & Node/Lease managers match upstream (`kube-apiserver`, `kubelet`, `kube-controller-manager`).
    let (code, ns_default) = https_send(
        addr,
        &kc,
        "GET",
        "/api/v1/namespaces/default",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let ns_mf = managed_entries(&ns_default);
    assert!(
        ns_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-apiserver" && op == "Update" && *has_t),
        "default namespace must be managed by kube-apiserver with timestamp: {ns_mf:?}"
    );
    assert!(ns_mf.iter().all(|(m, ..)| !m.is_empty()), "{ns_mf:?}");

    let (code, svc_k8s) = https_send(
        addr,
        &kc,
        "GET",
        "/api/v1/namespaces/default/services/kubernetes",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let svc_mf = managed_entries(&svc_k8s);
    assert!(
        svc_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-apiserver" && op == "Update" && *has_t),
        "kubernetes service must be managed by kube-apiserver with timestamp: {svc_mf:?}"
    );

    let (code, node) = https_send(
        addr,
        &kc,
        "GET",
        &format!("/api/v1/nodes/{}", h.node_name()),
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let node_mf = managed_entries(&node);
    assert!(
        node_mf
            .iter()
            .any(|(m, _, _, has_t)| m == "kubelet" && *has_t),
        "node must be managed by kubelet with timestamp: {node_mf:?}"
    );
    assert!(node_mf.iter().all(|(m, ..)| !m.is_empty()), "{node_mf:?}");

    // 3. Create Deployment over HTTPS and wait for controller sync.
    let dep_body = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web", "namespace": "default" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "web" } },
            "template": {
                "metadata": { "labels": { "app": "web" } },
                "spec": { "containers": [{ "name": "c", "image": "busybox:v1" }] }
            }
        }
    })
    .to_string();
    let (code, created) = https_send(
        addr,
        &kc,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments?fieldManager=kubectl-create",
        Some("application/json"),
        Some("kubectl/v1.37.3"),
        &dep_body,
    )
    .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(created["metadata"]["generation"], 1);

    let deadline = Instant::now() + Duration::from_secs(10);
    let settled = loop {
        let (c, d) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200);
        if d["metadata"]["annotations"]["deployment.kubernetes.io/revision"] == "1"
            && d["status"]["observedGeneration"] == 1
        {
            break d;
        }
        assert!(Instant::now() < deadline, "deployment did not settle: {d}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(settled["metadata"]["generation"], 1);
    assert_eq!(settled["status"]["observedGeneration"], 1);
    let dep_mf = managed_entries(&settled);
    assert!(
        dep_mf
            .iter()
            .any(|(m, op, sub, has_t)| m == "kube-controller-manager"
                && op == "Update"
                && sub == "status"
                && *has_t),
        "deployment must have kube-controller-manager Update status with timestamp: {dep_mf:?}"
    );
    assert!(
        dep_mf
            .iter()
            .all(|(m, _, sub, _)| m != "kube-controller-manager" || sub == "status"),
        "deployment controller must not own main-resource fields: {dep_mf:?}"
    );
    assert!(dep_mf.iter().all(|(m, ..)| !m.is_empty()), "{dep_mf:?}");

    // ReplicaSet owned by kube-controller-manager with timestamp.
    let (code, rs_list) = https_send(
        addr,
        &kc,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets?labelSelector=app%3Dweb",
        None,
        Some("kubectl/v1.37.3"),
        "",
    )
    .await;
    assert_eq!(code, 200);
    let rss = rs_list["items"].as_array().unwrap();
    assert_eq!(rss.len(), 1, "{rs_list}");
    let rs_mf = managed_entries(&rss[0]);
    assert!(
        rs_mf
            .iter()
            .any(|(m, op, _, has_t)| m == "kube-controller-manager" && op == "Update" && *has_t),
        "replicaset must be managed by kube-controller-manager: {rs_mf:?}"
    );
    assert!(rs_mf.iter().all(|(m, ..)| !m.is_empty()), "{rs_mf:?}");

    // 4. SSA conflict against controller-owned revision annotation names the manager and subresource.
    let ssa_body = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default","annotations":{"deployment.kubernetes.io/revision":"7"}}}"#;
    let (code, ssa_resp) = https_send(
        addr,
        &kc,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/web?fieldManager=me",
        Some("application/apply-patch+yaml"),
        Some("kubectl/v1.37.3"),
        ssa_body,
    )
    .await;
    assert_eq!(code, 409, "{ssa_resp}");
    let msg = ssa_resp["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(
            r#"conflict with "kube-controller-manager" with subresource "status" using apps/v1: .metadata.annotations.deployment.kubernetes.io/revision"#
        ),
        "unexpected SSA conflict message: {msg}"
    );

    // 5. Template change bumps generation 1 -> 2 (not 4), observedGeneration -> 2.
    // Re-read and retry PUT on 409 Conflict because Pod readiness updates can
    // legitimately advance `resourceVersion` after `observedGeneration == 1`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let put_resp = loop {
        let (c, mut current) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200, "{current}");
        current["spec"]["template"]["spec"]["containers"][0]["image"] =
            serde_json::json!("busybox:v2");
        let (code, resp) = https_send(
            addr,
            &kc,
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/web?fieldManager=kubectl-edit",
            Some("application/json"),
            Some("kubectl/v1.37.3"),
            &current.to_string(),
        )
        .await;
        if code == 200 {
            break resp;
        }
        assert!(
            code == 409 && Instant::now() < deadline,
            "unexpected PUT response ({code}): {resp}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(put_resp["metadata"]["generation"], 2);

    let deadline = Instant::now() + Duration::from_secs(10);
    let settled2 = loop {
        let (c, d) = https_send(
            addr,
            &kc,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(c, 200);
        if d["metadata"]["annotations"]["deployment.kubernetes.io/revision"] == "2"
            && d["status"]["observedGeneration"] == 2
        {
            break d;
        }
        assert!(
            Instant::now() < deadline,
            "deployment v2 did not settle: {d}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(settled2["metadata"]["generation"], 2);
    assert_eq!(settled2["status"]["observedGeneration"], 2);

    // 6. UA-less ConfigMap POST -> manager `"unknown"`, SSA conflict names `"unknown"`.
    let cm_body =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"noua"},"data":{"a":"1"}}"#;
    let (code, cm_resp) = https_send(
        addr,
        &kc,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        cm_body,
    )
    .await;
    assert_eq!(code, 201, "{cm_resp}");
    let cm_mf = managed_entries(&cm_resp);
    assert_eq!(cm_mf.len(), 1, "{cm_mf:?}");
    assert_eq!(cm_mf[0].0, "unknown");
    assert_eq!(cm_mf[0].1, "Update");
    assert!(cm_mf[0].3, "timestamp must be populated: {cm_mf:?}");

    let cm_ssa =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"noua"},"data":{"a":"2"}}"#;
    let (code, cm_conflict) = https_send(
        addr,
        &kc,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/noua?fieldManager=other",
        Some("application/apply-patch+yaml"),
        Some("kubectl/v1.37.3"),
        cm_ssa,
    )
    .await;
    assert_eq!(code, 409, "{cm_conflict}");
    let cm_msg = cm_conflict["message"].as_str().unwrap_or("");
    assert!(
        cm_msg.contains(r#"conflict with "unknown" using v1: .data.a"#),
        "unexpected UA-less SSA conflict message: {cm_msg}"
    );

    h.shutdown().await.unwrap();
}

/// Regression test for audit2 X1 R2 P1: `default` ServiceAccounts match
/// upstream Kubernetes v1.37.3 (`pkg/controller/serviceaccount/serviceaccounts_controller.go:223`)
/// in both fields set and `managedFields`, on first boot AND after deletion and
/// controller recreation:
/// * Default policy (`automount_default_sa_token = true`): omits
///   `automountServiceAccountToken` and has no `managedFields` on first boot
///   and after recreation; dry-run SSA setting `automountServiceAccountToken: true`
///   returns `200 OK` (never `409 Conflict`).
/// * Explicit opt-out (`automount_default_sa_token = false`): sets
///   `automountServiceAccountToken: false` and attributes it to
///   `kube-controller-manager` (never `kube-apiserver`) on both first boot and
///   after recreation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit2_x1_default_serviceaccount_parity_first_boot_and_recreation() {
    fn normalize_sa(mut sa: serde_json::Value) -> serde_json::Value {
        if let Some(meta) = sa
            .get_mut("metadata")
            .and_then(serde_json::Value::as_object_mut)
        {
            meta.remove("uid");
            meta.remove("resourceVersion");
            meta.remove("creationTimestamp");
            if let Some(mfs) = meta
                .get_mut("managedFields")
                .and_then(serde_json::Value::as_array_mut)
            {
                for mf in mfs {
                    if let Some(obj) = mf.as_object_mut() {
                        assert!(
                            obj.get("time")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|t| !t.is_empty()),
                            "managedFields entry must carry a timestamp: {obj:?}"
                        );
                        obj.remove("time");
                    }
                }
            }
        }
        sa
    }

    async fn wait_recreated_sa(
        addr: SocketAddr,
        kc: &rk_authn::AdminKubeconfig,
        old_uid: &str,
    ) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (code, sa) = audit2_https_send(
                addr,
                kc,
                "GET",
                "/api/v1/namespaces/default/serviceaccounts/default",
                None,
                Some("kubectl/v1.37.3"),
                "",
            )
            .await;
            if code == 200
                && sa["metadata"]["uid"]
                    .as_str()
                    .is_some_and(|u| !u.is_empty() && u != old_uid)
            {
                return sa;
            }
            assert!(
                Instant::now() < deadline,
                "default/default ServiceAccount was not recreated (last status={code}, body={sa})"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let ssa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": { "name": "default", "namespace": "default" },
        "automountServiceAccountToken": true
    })
    .to_string();

    // --- Part A: default shipped policy (upstream parity) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.enable_controllers = true;
        assert!(cfg.automount_default_sa_token);
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(
            &std::fs::read_to_string(h.kubeconfig_path()).unwrap(),
        )
        .unwrap();
        let addr = h.local_addr();

        let (code, first_sa) = audit2_https_send(
            addr,
            &kc,
            "GET",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(code, 200, "{first_sa}");
        assert!(
            first_sa.get("automountServiceAccountToken").is_none(),
            "first-boot default SA must omit automountServiceAccountToken: {first_sa}"
        );
        assert!(
            audit2_managed_entries(&first_sa).is_empty(),
            "first-boot default SA must have no managedFields: {first_sa}"
        );

        let (ssa_code, ssa_resp) = audit2_https_send(
            addr,
            &kc,
            "PATCH",
            "/api/v1/namespaces/default/serviceaccounts/default?fieldManager=sa-ssa-check&dryRun=All",
            Some("application/apply-patch+yaml"),
            Some("kubectl/v1.37.3"),
            &ssa_body,
        )
        .await;
        assert_eq!(
            ssa_code, 200,
            "dry-run SSA setting automountServiceAccountToken=true on first boot must return 200: {ssa_resp}"
        );
        assert_eq!(ssa_resp["automountServiceAccountToken"], true);

        let first_uid = first_sa["metadata"]["uid"].as_str().unwrap().to_owned();
        let (del_code, del_resp) = audit2_https_send(
            addr,
            &kc,
            "DELETE",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(del_code, 200, "{del_resp}");

        let recreated_sa = wait_recreated_sa(addr, &kc, &first_uid).await;
        assert_eq!(
            normalize_sa(first_sa),
            normalize_sa(recreated_sa),
            "first-boot and controller-recreated default SA must be identical"
        );

        let (ssa_code2, ssa_resp2) = audit2_https_send(
            addr,
            &kc,
            "PATCH",
            "/api/v1/namespaces/default/serviceaccounts/default?fieldManager=sa-ssa-check&dryRun=All",
            Some("application/apply-patch+yaml"),
            Some("kubectl/v1.37.3"),
            &ssa_body,
        )
        .await;
        assert_eq!(
            ssa_code2, 200,
            "dry-run SSA setting automountServiceAccountToken=true after recreation must return 200: {ssa_resp2}"
        );

        h.shutdown().await.unwrap();
    }

    // --- Part B: explicit opt-out policy (`automount_default_sa_token = false`) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.enable_controllers = true;
        cfg.automount_default_sa_token = false;
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(
            &std::fs::read_to_string(h.kubeconfig_path()).unwrap(),
        )
        .unwrap();
        let addr = h.local_addr();

        let (code, first_sa) = audit2_https_send(
            addr,
            &kc,
            "GET",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(code, 200, "{first_sa}");
        assert_eq!(first_sa["automountServiceAccountToken"], false);
        let first_mf = audit2_managed_entries(&first_sa);
        assert_eq!(
            first_mf,
            vec![(
                "kube-controller-manager".to_owned(),
                "Update".to_owned(),
                String::new(),
                true
            )],
            "first-boot opt-out default SA must attribute automountServiceAccountToken to kube-controller-manager (not kube-apiserver): {first_sa}"
        );

        let first_uid = first_sa["metadata"]["uid"].as_str().unwrap().to_owned();
        let (del_code, del_resp) = audit2_https_send(
            addr,
            &kc,
            "DELETE",
            "/api/v1/namespaces/default/serviceaccounts/default",
            None,
            Some("kubectl/v1.37.3"),
            "",
        )
        .await;
        assert_eq!(del_code, 200, "{del_resp}");

        let recreated_sa = wait_recreated_sa(addr, &kc, &first_uid).await;
        assert_eq!(
            normalize_sa(first_sa),
            normalize_sa(recreated_sa),
            "opt-out first-boot and controller-recreated default SA must be identical"
        );

        h.shutdown().await.unwrap();
    }
}
