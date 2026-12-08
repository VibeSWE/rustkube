//! DELETE/PATCH verb safety and PUT-on-missing create semantics over HTTPS.

use super::*;

/// Audit batch A2-B1 (DL2, DL1, DL10, PA-5 = EK9) end-to-end over the shipped
/// `SingleNodeServer` HTTPS path: unselected `DELETE /api/v1/namespaces` must
/// return 405 and leave every namespace untouched, discovery must omit
/// `deletecollection` on namespaces, query preconditions must be enforced,
/// DELETE body must override query params, and collection PATCH must return 405.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_b1_delete_patch_verb_safety_over_https() {
    async fn https_send(
        addr: SocketAddr,
        method: &str,
        path: &str,
        ca_pem: &str,
        client_cert: (&str, &str),
        content_type: Option<&str>,
        body: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for der in ca_ders {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(client_cert.0, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let key = rk_authn::decode_pem_single_secret(client_cert.1, "PRIVATE KEY").unwrap();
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
        let server_name = ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        let mut req_b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("127.0.0.1:{}", addr.port()));
        if let Some(ct) = content_type {
            req_b = req_b.header("content-type", ct);
        }
        let req = req_b
            .body(http_body_util::Full::new(Bytes::from(
                body.unwrap_or("").as_bytes().to_vec(),
            )))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "non-JSON {status} for {method} {path}: {e}: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, val)
    }

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let cert = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // 1. Discovery omits deletecollection on namespaces (legacy + aggregated).
    let (st, disc) = https_send(addr, "GET", "/api/v1", &ca_pem, cert, None, None).await;
    assert_eq!(st, 200);
    let ns_verbs = disc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "namespaces")
        .unwrap()["verbs"]
        .as_array()
        .unwrap();
    assert!(!ns_verbs.iter().any(|v| v == "deletecollection"));

    let (st, agg_txt) = raw_https_request(
        addr,
        "GET",
        "/api",
        &ca_pem,
        Some(cert),
        &[(
            "accept",
            "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
        )],
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    let agg: serde_json::Value = serde_json::from_str(&agg_txt).unwrap();
    let agg_ns_verbs = agg["items"][0]["versions"][0]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "namespaces")
        .unwrap()["verbs"]
        .as_array()
        .unwrap();
    assert!(!agg_ns_verbs.iter().any(|v| v == "deletecollection"));

    // 2. DL2 data-loss case: unselected DELETE /api/v1/namespaces must return 405
    // and must NOT terminate aaa-dl2-victim or zzz-dl2-survivor.
    for name in ["aaa-dl2-victim", "zzz-dl2-survivor"] {
        let body =
            format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{name}"}}}}"#);
        let (st, o) = https_send(
            addr,
            "POST",
            "/api/v1/namespaces",
            &ca_pem,
            cert,
            Some("application/json"),
            Some(&body),
        )
        .await;
        assert_eq!(st, 201, "{name}: {o}");
    }
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");
    assert_eq!(
        o["message"],
        "the server does not allow this method on the requested resource"
    );
    assert_eq!(o["details"], serde_json::json!({}));
    for name in ["aaa-dl2-victim", "default", "zzz-dl2-survivor"] {
        let (st, ns) = https_send(
            addr,
            "GET",
            &format!("/api/v1/namespaces/{name}"),
            &ca_pem,
            cert,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "{name}: {ns}");
        assert_eq!(ns["status"]["phase"], "Active", "{name}: {ns}");
        assert!(
            ns["metadata"].get("deletionTimestamp").is_none(),
            "{name}: {ns}"
        );
    }

    // 3. DL1: query preconditions on single DELETE and deletecollection return 409.
    let cm_body =
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"q1","labels":{"dl1":"y"}}}"#;
    let (st, _) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(cm_body),
    )
    .await;
    assert_eq!(st, 201);
    for path in [
        "/api/v1/namespaces/default/configmaps/q1?resourceVersion=1",
        "/api/v1/namespaces/default/configmaps/q1?uid=00000000-0000-0000-0000-000000000000",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&resourceVersion=0",
    ] {
        let (st, o) = https_send(addr, "DELETE", path, &ca_pem, cert, None, None).await;
        assert_eq!(st, 409, "{path}: {o}");
        assert_eq!(o["reason"], "Conflict");
    }
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/q1",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 3b. P0-2 (DL9): DELETE with ?dryRun=All and wrong-kind body (Pod) must
    // fail 400 and leave q1 intact (both single and non-matching collection).
    for path in [
        "/api/v1/namespaces/default/configmaps/q1?dryRun=All",
        "/api/v1/namespaces/default/configmaps?labelSelector=match%3Dnone&dryRun=All",
    ] {
        let (st, o) = https_send(
            addr,
            "DELETE",
            path,
            &ca_pem,
            cert,
            Some("application/json"),
            Some(r#"{"apiVersion":"v1","kind":"Pod"}"#),
        )
        .await;
        assert_eq!(st, 400, "{path}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{path}: {o}");
        assert_eq!(
            o["message"],
            r#"no kind "Pod" is registered for version "v1" in scheme "pkg/apis/meta/internalversion/scheme/register.go:27""#,
            "{path}: {o}"
        );
    }

    // 3c. P0-3: ignoreStoreReadErrorWithClusterBreakingPotential on collection
    // DELETE must fail 422 on both body and query paths, leaving q1 intact.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"DeleteOptions","ignoreStoreReadErrorWithClusterBreakingPotential":true}"#),
    )
    .await;
    assert_eq!(st, 422, "body ignoreStoreReadError: {o}");
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "query ignoreStoreReadError: {o}");

    // 3d. P2(b): authorized DELETE /api/v1/namespaces?limit=bad returns 405 (not 400).
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces?limit=bad",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");
    assert_eq!(o["reason"], "MethodNotAllowed");

    // 3e. P2(e): dryRun collection DELETE with propagationPolicy=Orphan returns
    // original list snapshot (no deletionTimestamp, no simulated orphan finalizer).
    let (st, list) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?labelSelector=dl1%3Dy&dryRun=All&propagationPolicy=Orphan",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "{list}");
    assert!(
        list["items"][0]["metadata"]
            .get("deletionTimestamp")
            .is_none(),
        "{list}"
    );
    assert!(
        list["items"][0]["metadata"].get("finalizers").is_none(),
        "{list}"
    );

    // 4. DL10: DELETE body ignores ?dryRun=All -> object is really deleted.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/q1?dryRun=All",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"DeleteOptions"}"#),
    )
    .await;
    assert_eq!(st, 200, "{o}");
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/q1",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    // 5. PA-5 / EK9: PATCH on collection URL returns 405 MethodNotAllowed.
    for (ct, path, body) in [
        (
            "application/merge-patch+json",
            "/api/v1/namespaces/default/configmaps",
            r#"{"data":{"a":"1"}}"#,
        ),
        (
            "application/apply-patch+yaml",
            "/api/v1/namespaces/default/configmaps?fieldManager=m",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: z\n",
        ),
    ] {
        let (st, o) = https_send(addr, "PATCH", path, &ca_pem, cert, Some(ct), Some(body)).await;
        assert_eq!(st, 405, "{ct}: {o}");
        assert_eq!(o["reason"], "MethodNotAllowed");
        assert_eq!(
            o["message"],
            "the server does not allow this method on the requested resource"
        );
        assert_eq!(o["details"], serde_json::json!({}));
    }

    // 6. R4 P0/P2 delete safety over shipped HTTPS server:
    let (st, _) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"r4-cm"}}"#),
    )
    .await;
    assert_eq!(st, 201);

    // Healthy object + ignoreStoreReadErrorWithClusterBreakingPotential=true -> 409.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 409, "{o}");

    // Flag + gracePeriodSeconds -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"ignoreStoreReadErrorWithClusterBreakingPotential":true,"gracePeriodSeconds":0}"#),
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // Mixed-case wrong kind in DeleteOptions body -> 400.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","Kind":"Pod"}"#),
    )
    .await;
    assert_eq!(st, 400, "{o}");

    // deletecollection with sendInitialEvents=false -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps?sendInitialEvents=false&fieldSelector=metadata.name%3Dr4-cm",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // Explicit empty ?propagationPolicy= -> 422.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/r4-cm?propagationPolicy=",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 422, "{o}");

    // r4-cm survived every rejected request.
    let (st, _) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/r4-cm",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // P2b: DELETE .../pods/x/status?gracePeriodSeconds=bad -> 405.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/pods/x/status?gracePeriodSeconds=bad",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405, "{o}");

    // R5 P0-3: unsafe delete on Namespace and RBAC policybased kinds lacks
    // upstream's CorruptObjectDeleterProvider -> 500 InternalError before
    // storage read (`endpoints/handlers/delete.go:147`).
    let (st, o) = https_send(
        addr,
        "POST",
        "/api/v1/namespaces",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"r5-ns"}}"#),
    )
    .await;
    assert_eq!(st, 201, "{o}");
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/api/v1/namespaces/r5-ns?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 500, "{o}");
    assert_eq!(o["reason"], "InternalError", "{o}");
    assert_eq!(
        o["message"],
        "Internal error occurred: no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential",
        "{o}"
    );
    let (st, o) = https_send(
        addr,
        "GET",
        "/api/v1/namespaces/r5-ns",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "{o}");
    assert!(
        o["metadata"]["deletionTimestamp"].is_null(),
        "namespace must survive untouched: {o}"
    );

    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles/missing-role?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 500, "{o}");
    assert_eq!(o["reason"], "InternalError", "{o}");
    assert_eq!(
        o["message"],
        "Internal error occurred: no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential",
        "{o}"
    );

    // PR #7 (.with_crds()) landed: prove CR DELETE + unsafe-delete on shipped server.
    let crd_body = r#"{
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "names": {"kind": "Widget", "listKind": "WidgetList", "plural": "widgets", "singular": "widget"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {"spec": {"type": "object", "x-kubernetes-preserve-unknown-fields": true}}}}
            }]
        }
    }"#;
    let (st, o) = https_send(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(crd_body),
    )
    .await;
    assert_eq!(st, 201, "create CRD: {o}");

    // Wait for discovery to advertise example.com/v1 widgets.
    let mut discovered = false;
    for _ in 0..40 {
        let (st, disc) = https_send(
            addr,
            "GET",
            "/apis/example.com/v1",
            &ca_pem,
            cert,
            None,
            None,
        )
        .await;
        if st == 200
            && disc["resources"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(|r| r["name"] == "widgets"))
        {
            discovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        discovered,
        "example.com/v1 discovery did not publish widgets"
    );

    let (st, o) = https_send(
        addr,
        "POST",
        "/apis/example.com/v1/namespaces/default/widgets",
        &ca_pem,
        cert,
        Some("application/json"),
        Some(r#"{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"w-shipped"},"spec":{"size":1}}"#),
    )
    .await;
    assert_eq!(st, 201, "create CR: {o}");

    // Healthy CR unsafe-delete -> 409 Conflict (CRs provide CorruptObjectDeleterProvider).
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 409, "healthy CR unsafe-delete: {o}");

    // Normal CR DELETE -> 200 and removed.
    let (st, o) = https_send(
        addr,
        "DELETE",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "CR delete: {o}");
    let (st, _) = https_send(
        addr,
        "GET",
        "/apis/example.com/v1/namespaces/default/widgets/w-shipped",
        &ca_pem,
        cert,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404, "CR must be deleted");

    handle.shutdown().await.unwrap();
}

/// [Audit round 2 DL3] Through the shipped server's HTTPS listener, a `PUT`
/// on a missing object creates it (`201`) for every kind whose upstream
/// v1.37.3 strategy sets `AllowCreateOnUpdate` (Service, LimitRange, Role,
/// RoleBinding, ClusterRole, ClusterRoleBinding), with a ClusterIP allocated
/// for the Service; a caller holding `update` but not `create` is forbidden,
/// and an escalating Role is refused by the RBAC CREATE checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_dl3_put_on_missing_object_creates_over_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery exposes all core and RBAC resources tested below with `update`.
    let (code, core_disc) = raw_https_get(addr, "/api/v1", ca, admin).await;
    assert_eq!(code, 200, "{core_disc}");
    let core_disc: serde_json::Value = serde_json::from_str(&core_disc).unwrap();
    for res in ["services", "services/status", "limitranges", "endpoints"] {
        assert!(
            core_disc["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == res
                    && r["verbs"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|x| x == "update"))),
            "discovery /api/v1 missing {res} with update verb: {core_disc}"
        );
    }
    let rbac = "/apis/rbac.authorization.k8s.io/v1";
    let (code, rbac_disc) = raw_https_get(addr, rbac, ca, admin).await;
    assert_eq!(code, 200, "{rbac_disc}");
    let rbac_disc: serde_json::Value = serde_json::from_str(&rbac_disc).unwrap();
    for res in [
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
    ] {
        assert!(
            rbac_disc["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == res
                    && r["verbs"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|x| x == "update"))),
            "discovery {rbac} missing {res} with update verb: {rbac_disc}"
        );
    }
    let rule =
        r#"[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["get"]}]"#;
    let kinds: [(String, String); 6] = [
        (
            "/api/v1/namespaces/default/services/dl3-svc".to_owned(),
            r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"dl3-svc"},
               "spec":{"selector":{"app":"x"},"ports":[{"port":80}]}}"#
                .to_owned(),
        ),
        (
            "/api/v1/namespaces/default/limitranges/dl3-lr".to_owned(),
            r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"dl3-lr"},
               "spec":{"limits":[{"type":"Container","default":{"cpu":"100m"}}]}}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/namespaces/default/roles/dl3-role"),
            format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                    "metadata":{{"name":"dl3-role"}},"rules":{rule}}}"#
            ),
        ),
        (
            format!("{rbac}/namespaces/default/rolebindings/dl3-rb"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding",
               "metadata":{"name":"dl3-rb"},
               "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"dl3-role"},
               "subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"dl3-alice"}]}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/clusterroles/dl3-roles-writer"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole",
               "metadata":{"name":"dl3-roles-writer"},
               "rules":[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],
                         "verbs":["get","update"]}]}"#
                .to_owned(),
        ),
        (
            format!("{rbac}/clusterrolebindings/dl3-bob"),
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding",
               "metadata":{"name":"dl3-bob"},
               "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"dl3-roles-writer"},
               "subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"dl3-bob"}]}"#
                .to_owned(),
        ),
    ];
    for (path, body) in &kinds {
        let (code, out) =
            raw_https_http1_write(addr, "PUT", path, "application/json", ca, admin, body).await;
        assert_eq!(
            code, 201,
            "PUT {path} on a missing object must create it: {out}"
        );
        let o: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(
            o["metadata"]["uid"].as_str().is_some_and(|u| !u.is_empty()),
            "{out}"
        );
        assert!(o["metadata"]["creationTimestamp"].is_string(), "{out}");
        if path.contains("/services/") {
            assert!(
                o["spec"]["clusterIP"]
                    .as_str()
                    .is_some_and(|ip| !ip.is_empty() && ip != "None"),
                "Service create-via-PUT must allocate a ClusterIP: {out}"
            );
        }
        if path.contains("/limitranges/") {
            assert_eq!(
                o["spec"]["limits"][0]["defaultRequest"]["cpu"], "100m",
                "LimitRange create-via-PUT must apply Container defaults: {out}"
            );
        }
        let (code, got) = raw_https_get(addr, path, ca, admin).await;
        assert_eq!(code, 200, "{got}");
        // A second unconditional PUT is a plain update.
        let (code, out) =
            raw_https_http1_write(addr, "PUT", path, "application/json", ca, admin, body).await;
        assert_eq!(code, 200, "{out}");
    }
    // Kinds upstream never creates on update stay 404.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/dl3-cm",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"dl3-cm"}}"#,
    )
    .await;
    assert_eq!(code, 404, "{out}");

    // bob holds get/update (not create) on roles through the PUT-created
    // ClusterRole + ClusterRoleBinding above.
    let bob = handle
        .pki()
        .issue_client_cert("dl3-bob", vec!["system:authenticated".to_owned()])
        .unwrap();
    let bob_creds = Some((bob.cert_pem.as_str(), bob.key_pem.as_str()));
    let role_path = format!("{rbac}/namespaces/default/roles/dl3-role");
    wait_until("RBAC syncer publishes dl3-bob's grants", || async {
        raw_https_get(addr, &role_path, ca, bob_creds).await.0 == 200
    })
    .await;
    let bob_role = format!("{rbac}/namespaces/default/roles/dl3-bob-new");
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &bob_role,
        "application/json",
        ca,
        bob_creds,
        &format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                "metadata":{{"name":"dl3-bob-new"}},"rules":{rule}}}"#
        ),
    )
    .await;
    assert_eq!(code, 403, "{out}");
    assert!(
        out.contains("cannot create resource \\\"roles\\\""),
        "{out}"
    );
    assert_eq!(raw_https_get(addr, &bob_role, ca, admin).await.0, 404);

    // Once bob may also create, a Role within his authority is created, but
    // one granting Secrets he does not hold is refused by the escalation
    // check (CREATE semantics: nothing stored).
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &format!("{rbac}/clusterroles/dl3-roles-writer"),
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole",
           "metadata":{"name":"dl3-roles-writer"},
           "rules":[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],
                     "verbs":["get","update","create"]}]}"#,
    )
    .await;
    assert_eq!(code, 200, "{out}");
    let role_body = |name: &str, rules: &str| {
        format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
                "metadata":{{"name":"{name}"}},"rules":{rules}}}"#
        )
    };
    wait_until("dl3-bob creates a Role within his authority", || {
        let body = role_body("dl3-bob-new", rule);
        let bob_role = bob_role.clone();
        async move {
            raw_https_http1_write(
                addr,
                "PUT",
                &bob_role,
                "application/json",
                ca,
                bob_creds,
                &body,
            )
            .await
            .0 == 201
        }
    })
    .await;
    assert_eq!(raw_https_get(addr, &bob_role, ca, admin).await.0, 200);
    let esc = format!("{rbac}/namespaces/default/roles/dl3-bob-esc");
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        &esc,
        "application/json",
        ca,
        bob_creds,
        &role_body(
            "dl3-bob-esc",
            r#"[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]"#,
        ),
    )
    .await;
    assert_eq!(code, 403, "{out}");
    assert!(
        out.contains("attempting to grant RBAC permissions not currently held"),
        "{out}"
    );
    assert_eq!(raw_https_get(addr, &esc, ca, admin).await.0, 404);

    // R3 P0: PUT carrying a stale UID on a missing create-on-PUT object returns 409 Conflict
    // and creates nothing; mismatched UID on an existing ConfigMap also returns 409.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-uid-absent",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-uid-absent","uid":"11111111-1111-1111-1111-111111111111","resourceVersion":"12345"}}"#,
    )
    .await;
    assert_eq!(
        code, 409,
        "stale-UID PUT on absent Endpoints must 409: {out}"
    );
    assert!(
        out.contains("Precondition failed: UID in precondition: 11111111-1111-1111-1111-111111111111, UID in object meta: "),
        "{out}"
    );
    assert_eq!(
        raw_https_get(
            addr,
            "/api/v1/namespaces/default/endpoints/dl3-uid-absent",
            ca,
            admin
        )
        .await
        .0,
        404
    );

    // R3 P2-a: PUT services/<name>/status on a missing Service creates it (201) without
    // allocating a ClusterIP and clears submitted status; GET returns 200.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/services/dl3-svc-status/status",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"dl3-svc-status"},"spec":{"ports":[{"port":80}]},"status":{"loadBalancer":{"ingress":[{"ip":"1.2.3.4"}]}}}"#,
    )
    .await;
    assert_eq!(code, 201, "PUT missing services/x/status must 201: {out}");
    let st_svc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(
        st_svc["spec"]
            .get("clusterIP")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .is_empty(),
        "Service /status create must not allocate ClusterIP: {out}"
    );
    assert_eq!(
        raw_https_get(
            addr,
            "/api/v1/namespaces/default/services/dl3-svc-status",
            ca,
            admin
        )
        .await
        .0,
        200
    );

    // R3 P2-b: Malformed RV on missing Endpoints -> 500 empty reason; missing ConfigMap -> 404.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-badrv",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-badrv","resourceVersion":"bad"}}"#,
    )
    .await;
    assert_eq!(code, 500, "{out}");
    let badrv: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        badrv
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
        ""
    );

    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/dl3-missing-badrv",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"dl3-missing-badrv","resourceVersion":"bad"}}"#,
    )
    .await;
    assert_eq!(code, 404, "{out}");

    // R3 P2-c: Dry-run create-via-PUT echoes supplied numeric RV.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-dryrv?dryRun=All",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"dl3-dryrv","resourceVersion":"12345"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{out}");
    let dryrv: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dryrv["metadata"]["resourceVersion"], "12345", "{out}");

    // R3 P2-d: generateName-only body returns undeterminable name error.
    let (code, out) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/endpoints/dl3-gen",
        "application/json",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"generateName":"dl3-"}}"#,
    )
    .await;
    assert_eq!(code, 400, "{out}");
    assert!(
        out.contains("the name of the object (dl3-gen based on URL) was undeterminable: name must be provided"),
        "{out}"
    );
    handle.shutdown().await.unwrap();
}
