//! Anonymous auth (n1): RBAC probes, the shipped binary end to end, deferred
//! client-cert TLS, pre-body authz and malformed certificate handling.

use super::*;

#[cfg(feature = "console")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_console_is_opt_in_and_isolated_from_api_and_metrics() {
    for enabled in [false, true] {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.anonymous_auth = false;
        cfg.enable_console = enabled;
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let ca = handle.pki().ca_cert_pem();
        let api = handle.local_addr();
        let metrics = handle.metrics_addr().unwrap();
        let route = "/console/pods/default";
        let (status, html) = raw_https_get(api, route, ca, None).await;
        if enabled {
            assert_eq!(status, 200);
            assert_eq!(html, include_str!("../../../../console/dist/index.html"));
            assert!(!handle.audit().any(|event| event.path == route));
        } else {
            assert_eq!(status, 401);
        }
        for (addr, path) in [
            (metrics, "/console/"),
            (api, "/console-api"),
            (api, "/api/v1/pods"),
        ] {
            assert_eq!(raw_https_get(addr, path, ca, None).await.0, 401, "{path}");
            assert!(
                handle
                    .audit()
                    .any(|event| event.path == path && event.status_code == 401)
            );
        }
        handle.shutdown().await.unwrap();
    }
}

/// [N1] Upstream anonymous authentication parity:
/// - Default (`anonymous_auth: true`): credential-less `/healthz`, `/livez`,
///   `/readyz`, `/version`, `/version/` return `200`; RBAC-protected API paths
///   (`/api`, `/apis`, `/api/v1/secrets`, `/api/v1/nodes`), `/metrics`,
///   sub-probes (`/livez/ping`), and impersonation return `403 Forbidden` as
///   `system:anonymous`; presented invalid credentials (bad/malformed/duplicate
///   `Authorization` header) still fail closed with `401 Unauthorized`.
/// - Durable restart preserves admin deletion of
///   `ClusterRoleBinding/system:public-info-viewer` (a deliberate RustKube
///   persistence guarantee, unlike upstream `storage_rbac.go` which reconciles
///   missing bootstrap bindings on startup).
/// - `anonymous_auth: false` (`--anonymous-auth=false`) rejects all
///   credential-less requests with `401 Unauthorized`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_anonymous_auth_probes_rbac_and_flag() {
    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "n1-anon-node");
    assert!(cfg.anonymous_auth, "anonymous_auth must default to true");

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // 1. Unauthenticated probes and /version succeed via system:public-info-viewer.
    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(code, 200, "anonymous GET {ep} must return 200, body={body}");
        assert_eq!(body, "ok", "anonymous GET {ep} body");
    }
    for ep in ["/version", "/version/"] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(code, 200, "anonymous GET {ep} must return 200, body={body}");
        assert!(body.contains("\"gitVersion\""), "{ep}: {body}");
    }

    // 2. Unauthenticated RBAC-protected paths and sensitive resources return 403 Forbidden.
    for ep in [
        "/api",
        "/apis",
        "/api/v1/secrets",
        "/api/v1/nodes",
        "/api/v1/namespaces/default/pods",
        "/metrics",
        "/livez/ping",
        "/readyz/ping",
        "/healthz/ping",
    ] {
        let (code, body) = raw_https_get(handle.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(
            code, 403,
            "anonymous GET {ep} must be denied with 403 Forbidden, body={body}"
        );
        assert!(
            body.contains("system:anonymous"),
            "403 body for {ep} must attribute denial to system:anonymous: {body}"
        );
    }
    let (post_code, _) =
        raw_https_request(handle.local_addr(), "POST", "/version", &ca_pem, None, &[])
            .await
            .unwrap();
    assert_eq!(post_code, 403, "anonymous POST /version must be 403");

    let (imp_code, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/version",
        &ca_pem,
        None,
        &[("impersonate-user", "kubernetes-admin")],
    )
    .await
    .unwrap();
    assert_eq!(imp_code, 403, "anonymous impersonation must be 403");

    // 3. Invalid / malformed / duplicate bearer credentials MUST return 401 (never anonymous).
    for ep in ["/version", "/livez", "/api/v1/secrets"] {
        for (label, hdrs) in [
            (
                "bad bearer",
                &[("authorization", "Bearer invalid.token.here")][..],
            ),
            ("basic auth", &[("authorization", "Basic dXNlcjpwYXNz")][..]),
            ("empty bearer", &[("authorization", "Bearer ")][..]),
            (
                "duplicate authorization",
                &[
                    ("authorization", "Bearer first.bad.token"),
                    ("authorization", "Bearer second.bad.token"),
                ][..],
            ),
        ] {
            let (code, body) =
                raw_https_request(handle.local_addr(), "GET", ep, &ca_pem, None, hdrs)
                    .await
                    .unwrap();
            assert_eq!(
                code, 401,
                "{label} on {ep} must fail closed with 401 (never fall back to anonymous), body={body}"
            );
        }
    }

    // 4. Valid admin mTLS cert still authenticates normally (even with an extraneous bad header).
    let (admin_code, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/api/v1/secrets",
        &ca_pem,
        admin_creds,
        &[("authorization", "Bearer ignored.when.mtls.valid")],
    )
    .await
    .unwrap();
    assert_eq!(admin_code, 200);

    // 5. Deliberate RustKube persistence guarantee: admin deletion of
    // ClusterRoleBinding/system:public-info-viewer stays deleted across
    // restart (unlike upstream storage_rbac.go bootstrap reconciliation).
    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    lb.delete_typed::<CrbObj>(
        &admin_ctx,
        NamespaceScope::Cluster,
        "system:public-info-viewer",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    handle.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "n1-anon-node"))
        .await
        .unwrap();
    for ep in ["/version", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(handle2.local_addr(), ep, &ca_pem, None).await;
        assert_eq!(
            code, 403,
            "RustKube persistence guarantee: deleted system:public-info-viewer must stay deleted across restart ({ep}: {body})"
        );
    }
    handle2.shutdown().await.unwrap();

    // 6. `--anonymous-auth=false` rejects all credential-less requests with 401.
    let dir_off = TempDir::new().unwrap();
    let mut cfg_off = ServerConfig::for_tests(dir_off.path());
    cfg_off.storage = StorageMode::Ephemeral;
    cfg_off.anonymous_auth = false;
    let handle_off = SingleNodeServer::start(cfg_off).await.unwrap();
    let ca_off = handle_off.pki().ca_cert_pem().to_owned();
    let kc_off = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle_off.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let admin_off = Some((
        kc_off.client_cert_pem.as_str(),
        kc_off.client_key_pem.as_str(),
    ));
    for ep in [
        "/healthz",
        "/livez",
        "/readyz",
        "/version",
        "/api/v1/secrets",
    ] {
        let (code, body) = raw_https_get(handle_off.local_addr(), ep, &ca_off, None).await;
        assert_eq!(
            code, 401,
            "anonymous_auth=false must return 401 for {ep}, body={body}"
        );
    }
    let (admin_ok, _) =
        raw_https_get(handle_off.local_addr(), "/version", &ca_off, admin_off).await;
    assert_eq!(admin_ok, 200);
    handle_off.shutdown().await.unwrap();
}

/// [N1] Shipped-binary end-to-end proof against `rustkube-server-single`:
/// unauthenticated `/livez`, `/readyz`, `/healthz`, `/version` -> `200`,
/// unauthenticated `/api/v1/secrets` & `/api` -> `403`, and invalid bearer
/// token -> `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_shipped_binary_anonymous_auth_end_to_end() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--ephemeral",
            "--fake-runtime",
            "--no-metrics",
            "--no-controllers",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let guard = ChildGuard(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 {
                return None;
            }
            if line.contains("ready in") {
                return Some(line);
            }
        }
    })
    .await
    .unwrap()
    .expect("rustkube-server-single exited before printing ready line");

    let api_url = ready_line
        .split_whitespace()
        .find_map(|w| w.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or_else(|| panic!("unexpected api url {api_url:?}"))
        .parse()
        .unwrap();

    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    for ep in ["/healthz", "/livez", "/readyz"] {
        let (code, body) = raw_https_get(addr, ep, &kc.ca_cert_pem, None).await;
        assert_eq!(code, 200, "shipped binary anonymous {ep}: {body}");
        assert_eq!(body, "ok", "shipped binary anonymous {ep} body");
    }
    let (ver_code, ver_body) = raw_https_get(addr, "/version", &kc.ca_cert_pem, None).await;
    assert_eq!(
        ver_code, 200,
        "shipped binary anonymous /version: {ver_body}"
    );
    assert!(ver_body.contains("\"gitVersion\""), "{ver_body}");

    for ep in ["/api/v1/secrets", "/api"] {
        let (code, body) = raw_https_get(addr, ep, &kc.ca_cert_pem, None).await;
        assert_eq!(code, 403, "shipped binary anonymous {ep}: {body}");
        assert!(body.contains("system:anonymous"), "{ep}: {body}");
    }

    for ep in ["/version", "/api/v1/secrets"] {
        let (code, body) = raw_https_request(
            addr,
            "GET",
            ep,
            &kc.ca_cert_pem,
            None,
            &[("authorization", "Bearer invalid.token.here")],
        )
        .await
        .unwrap();
        assert_eq!(code, 401, "shipped binary invalid bearer {ep}: {body}");
    }

    let (admin_code, _) =
        raw_https_get(addr, "/api/v1/secrets", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(admin_code, 200, "shipped binary admin /api/v1/secrets");

    drop(guard);
}

/// [N1 R2 P1-1 / P1-2 / P2-1] Deferred TLS client-certificate trust & expiry
/// validation (matching Go `tls.RequestClientCert`), PKI helper fail-closed
/// default, and empty user/groups on 401 audit records:
/// - `ClusterPki::authenticator_chain()` defaults to fail-closed (`allow_anonymous == false`).
/// - Expired (cluster-CA signed) and untrusted (rogue-CA signed) client certs
///   complete TLS with CertificateVerify PoP and receive HTTP `401` (with empty
///   user/groups in audit) when no valid bearer token is presented.
/// - The same expired or untrusted client certs WITH a valid ServiceAccount
///   bearer token authenticate as the bearer user (`200`/`201`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r2_deferred_client_cert_tls_401_and_bearer_fallback() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Issue a real bound ServiceAccount token for default/default via TokenRequest.
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let tr_json: serde_json::Value = serde_json::from_str(&tr_body).unwrap();
    let sa_token = tr_json["status"]["token"]
        .as_str()
        .expect("TokenRequest status.token")
        .to_owned();
    let auth_header = format!("Bearer {sa_token}");

    // 1. Expired client cert (signed by cluster CA within its notBefore skew,
    // with notAfter already in the past).
    let cluster_ca = handle.pki().signing_ca().unwrap();
    let now_unix = rk_authn::Clock::now_unix_secs(&rk_authn::SystemClock);
    let past_clock = rk_authn::FixedClock::new(now_unix - 240);
    let expired_cert = cluster_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("expired-admin", vec!["system:masters".to_owned()])
                .with_validity_secs(60)
                .with_not_before_skew_secs(0),
            &past_clock,
        )
        .unwrap();
    let expired_creds = Some((
        expired_cert.cert_pem.as_str(),
        expired_cert.key_pem.as_str(),
    ));

    // 2. Untrusted client cert (signed by an unrelated rogue CA).
    let rogue_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let untrusted_cert = rogue_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("rogue-admin", vec!["system:masters".to_owned()]),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let untrusted_creds = Some((
        untrusted_cert.cert_pem.as_str(),
        untrusted_cert.key_pem.as_str(),
    ));

    for (label, creds, probe_path) in [
        ("expired client cert", expired_creds, "/api/v1/secrets"),
        ("untrusted client cert", untrusted_creds, "/api/v1/nodes"),
    ] {
        // (a) Without bearer token: TLS completes and HTTP returns 401 (not handshake abort!).
        let (code, body) =
            raw_https_request(handle.local_addr(), "GET", probe_path, &ca_pem, creds, &[])
                .await
                .unwrap_or_else(|e| {
                    panic!("{label} must complete TLS and return HTTP 401, got: {e}")
                });
        assert_eq!(code, 401, "{label} without bearer must return 401: {body}");

        // Also check /version (must NOT downgrade invalid client cert to anonymous!).
        let (ver_code, ver_body) =
            raw_https_request(handle.local_addr(), "GET", "/version", &ca_pem, creds, &[])
                .await
                .unwrap_or_else(|e| {
                    panic!("{label} on /version must complete TLS and return HTTP 401, got: {e}")
                });
        assert_eq!(
            ver_code, 401,
            "{label} on /version must fail closed with 401: {ver_body}"
        );

        // Audit record for failed client-cert authn has empty username & groups (P2-1).
        let records = handle.audit().snapshot();
        assert!(
            records.iter().any(|r| r.path == probe_path
                && r.status_code == 401
                && r.decision == AuditDecision::NotEvaluated
                && r.username.is_empty()
                && r.groups.is_empty()),
            "{label} 401 must be audited with empty username & groups"
        );

        // (b) With valid ServiceAccount bearer token on the SAME invalid-cert TLS connection:
        // authenticates cleanly as the bearer user (`system:serviceaccount:default:default`).
        let (api_code, api_body) = raw_https_request(
            handle.local_addr(),
            "GET",
            "/api",
            &ca_pem,
            creds,
            &[("authorization", auth_header.as_str())],
        )
        .await
        .unwrap_or_else(|e| {
            panic!("{label} with valid bearer must complete TLS and return 200, got: {e}")
        });
        assert_eq!(
            api_code, 200,
            "{label} with valid SA bearer must authenticate for /api: {api_body}"
        );

        // Verify exact authenticated identity via SelfSubjectReview (requires system:authenticated).
        let ssr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;
        let raw_ssr = format!(
            "POST /apis/authentication.k8s.io/v1/selfsubjectreviews HTTP/1.1\r\n\
             Host: localhost\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Authorization: {auth_header}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{ssr_body}",
            ssr_body.len()
        );
        let (ssr_code, ssr_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            creds,
            raw_ssr.as_bytes(),
            Duration::from_secs(5),
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} SelfSubjectReview failed: {e}"));
        assert_eq!(
            ssr_code, 201,
            "{label} with valid SA bearer SelfSubjectReview must return 201: {ssr_resp}"
        );
        assert!(
            ssr_resp.contains("system:serviceaccount:default:default"),
            "{label} must authenticate as the SA bearer user, got: {ssr_resp}"
        );
    }

    // P1-1 PoP security check: presenting the valid admin certificate paired
    // with a DIFFERENT private key MUST be rejected during TLS CertificateVerify
    // (never accepted as admin or allowed to reach HTTP).
    #[derive(Debug)]
    struct MismatchedKeyResolver(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for MismatchedKeyResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
        fn has_certs(&self) -> bool {
            true
        }
    }
    {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(&ca_pem, "CERTIFICATE").unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let admin_chain: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let wrong_key =
            rk_authn::decode_pem_single_secret(&untrusted_cert.key_pem, "PRIVATE KEY").unwrap();
        let wrong_signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                wrong_key.to_vec(),
            )))
            .unwrap();
        let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(admin_chain, wrong_signer));
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(MismatchedKeyResolver(forged_ck)));
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tcp = TcpStream::connect(handle.local_addr()).await.unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let handshake = connector.connect(server_name, tcp).await;
        // In TLS 1.3 the server rejects CertificateVerify immediately after the
        // client's Finished flight, so either connect() errors or the first HTTP
        // exchange fails with a TLS alert (never returns HTTP 200).
        if let Ok(tls) = handshake {
            let http_res: Result<u16, String> = async {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::spawn(async move {
                    let _ignored = conn.await;
                });
                let req = Request::builder()
                    .method("GET")
                    .uri("/api/v1/secrets")
                    .header("host", "localhost")
                    .body(Empty::<Bytes>::new())
                    .map_err(|e| e.to_string())?;
                let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
                Ok(resp.status().as_u16())
            }
            .await;
            assert!(
                http_res.is_err(),
                "forged CertificateVerify (admin cert + wrong key) must abort TLS, got HTTP {http_res:?}"
            );
        }
    }

    // P1-2: Public ClusterPki helper defaults to fail-closed (no anonymous fallback).
    assert!(
        !handle
            .pki()
            .authenticator_chain()
            .unwrap()
            .allows_anonymous(),
        "ClusterPki::authenticator_chain() must default to fail-closed (allow_anonymous=false)"
    );

    handle.shutdown().await.unwrap();
}

/// [N1 R2 P1-3 / P2-2] Pre-body authorization, body-skip on public probes,
/// and non-UTF-8 `Impersonate-*` header error ordering (never masks 401).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r2_pre_body_authz_probe_skip_and_malformed_impersonate() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // P1-3 (a): Unauthenticated POST with Content-Length (1 MiB < MAX_BODY_BYTES)
    // and NO body bytes sent must immediately return 403 Forbidden without waiting.
    let cl_req = b"POST /api/v1/namespaces/default/secrets HTTP/1.1\r\n\
                   Host: localhost\r\n\
                   Content-Type: application/json\r\n\
                   Content-Length: 1048576\r\n\r\n";
    let (cl_code, cl_resp) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        cl_req,
        Duration::from_secs(3),
        false,
    )
    .await
    .expect("unauthenticated POST with unsent Content-Length body must not hang");
    assert_eq!(
        cl_code, 403,
        "unauthenticated POST /api/v1/namespaces/default/secrets must return 403 before reading body: {cl_resp}"
    );

    // P1-3 (b): Unauthenticated POST with incomplete chunked body must return 403 immediately.
    let chunked_req = b"POST /api/v1/namespaces/default/secrets HTTP/1.1\r\n\
                        Host: localhost\r\n\
                        Content-Type: application/json\r\n\
                        Transfer-Encoding: chunked\r\n\r\n\
                        5\r\nhello\r\n";
    let (ch_code, ch_resp) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        chunked_req,
        Duration::from_secs(3),
        false,
    )
    .await
    .expect("unauthenticated POST with incomplete chunked body must not hang");
    assert_eq!(
        ch_code, 403,
        "unauthenticated chunked POST must return 403 before reading body: {ch_resp}"
    );

    // P1-3 (c) + R3 P1: Public probes (including percent-encoded paths) skip
    // body collection completely (even with unsent Content-Length).
    for ep in [
        "/healthz",
        "/livez",
        "/readyz",
        "/version",
        "/%68ealthz",
        "/%6civez",
        "/%72eadyz",
        "/%76ersion",
        "/%76ersion/",
    ] {
        let probe_req =
            format!("GET {ep} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n");
        let (code, resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            None,
            probe_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("public probe {ep} must skip body collection: {e}"));
        assert_eq!(
            code, 200,
            "public probe {ep} must return 200 immediately: {resp}"
        );
    }

    // R3 P2-1: Named watch with invalid watch options returns 400 BadRequest
    // BEFORE read_body() even for a caller with ONLY `get` permission (no `watch`)
    // and an unsent body, as well as for admin.
    let get_only_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": { "name": "cm-get-only", "namespace": "default" },
        "rules": [{ "apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"] }]
    }"#;
    let (r_code, r_body) = raw_https_post_json(
        handle.local_addr(),
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
        &ca_pem,
        admin_creds,
        get_only_role,
    )
    .await;
    assert_eq!(r_code, 201, "create cm-get-only Role: {r_body}");
    let get_only_rb = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": { "name": "cm-get-only-binding", "namespace": "default" },
        "subjects": [{ "kind": "ServiceAccount", "name": "default", "namespace": "default" }],
        "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cm-get-only" }
    }"#;
    let (rb_code, rb_body) = raw_https_post_json(
        handle.local_addr(),
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
        &ca_pem,
        admin_creds,
        get_only_rb,
    )
    .await;
    assert_eq!(rb_code, 201, "create cm-get-only RoleBinding: {rb_body}");
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let sa_token = serde_json::from_str::<serde_json::Value>(&tr_body).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    for watch_ep in [
        "/api/v1/watch/namespaces/default/configmaps/cm1?timeoutSeconds=notanumber",
        "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=notanumber",
        "/api/v1/namespaces/default/configmaps?%77atch=true&timeoutSeconds=bad",
    ] {
        // Test with get-only SA bearer token (no watch permission): pre-body
        // authorization rejects with 403 before reading body (upstream order).
        let sa_watch_req = format!(
            "GET {watch_ep} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {sa_token}\r\nContent-Length: 1048576\r\n\r\n"
        );
        let (sa_code, sa_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            None,
            sa_watch_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| {
            panic!("invalid watch {watch_ep} as get-only SA must not hang in read_body: {e}")
        });
        assert_eq!(
            sa_code, 403,
            "invalid watch {watch_ep} as get-only SA must return 403 before reading body: {sa_resp}"
        );

        // Test with admin mTLS credentials: authorized pre-body, then 400 on
        // invalid watch options (wait: GET never needs body to fail 400).
        let bad_watch_req =
            format!("GET {watch_ep} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let (w_code, w_resp) = raw_tls_exchange_bytes(
            handle.local_addr(),
            &ca_pem,
            admin_creds,
            bad_watch_req.as_bytes(),
            Duration::from_secs(3),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("invalid watch {watch_ep} must not hang: {e}"));
        assert_eq!(
            w_code, 400,
            "invalid watch {watch_ep} as admin must return 400: {w_resp}"
        );
    }

    // P2-2: Non-UTF-8 Impersonate-* header MUST NOT mask a 401 authentication failure,
    // and MUST still return 400 after authentication succeeds.
    let mut bad_imp_with_bad_bearer = b"GET /version HTTP/1.1\r\n\
        Host: localhost\r\n\
        Authorization: Bearer invalid.token.here\r\n\
        Impersonate-User: "
        .to_vec();
    bad_imp_with_bad_bearer.extend_from_slice(b"\xff\xfe\r\nConnection: close\r\n\r\n");
    let (code_401, resp_401) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        None,
        &bad_imp_with_bad_bearer,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_401, 401,
        "non-UTF-8 Impersonate-* must not mask invalid-bearer 401: {resp_401}"
    );

    let mut bad_imp_admin = b"GET /version HTTP/1.1\r\n\
        Host: localhost\r\n\
        Impersonate-User: "
        .to_vec();
    bad_imp_admin.extend_from_slice(b"\xff\xfe\r\nConnection: close\r\n\r\n");
    let (code_400, resp_400) = raw_tls_exchange_bytes(
        handle.local_addr(),
        &ca_pem,
        admin_creds,
        &bad_imp_admin,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_400, 400,
        "authenticated non-UTF-8 Impersonate-* must still return 400: {resp_400}"
    );

    handle.shutdown().await.unwrap();

    // P2-2 with anonymous_auth=false: uncredentialed + non-UTF-8 Impersonate-* -> 401.
    let dir_off = TempDir::new().unwrap();
    let mut cfg_off = ServerConfig::for_tests(dir_off.path());
    cfg_off.storage = StorageMode::Ephemeral;
    cfg_off.anonymous_auth = false;
    let handle_off = SingleNodeServer::start(cfg_off).await.unwrap();
    let ca_off = handle_off.pki().ca_cert_pem().to_owned();
    let (code_off, resp_off) = raw_tls_exchange_bytes(
        handle_off.local_addr(),
        &ca_off,
        None,
        &bad_imp_admin,
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        code_off, 401,
        "anonymous_auth=false + non-UTF-8 Impersonate-* must return 401, not 400: {resp_off}"
    );
    handle_off.shutdown().await.unwrap();
}

/// [N1 R3 P2-3] TLS client-certificate parsing edge cases end-to-end:
/// - Well-formed leaf certificate carrying an unknown critical extension
///   completes TLS with valid CertificateVerify PoP -> HTTP `401` without
///   bearer token, and HTTP `200` with a valid ServiceAccount bearer token.
/// - Valid leaf paired with a malformed intermediate DER is rejected during TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n1_r3_unknown_crit_ext_cert_and_malformed_intermediate() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Issue a real bound SA token for default/default.
    let (tr_code, tr_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(tr_code, 201, "TokenRequest failed: {tr_body}");
    let tr_json: serde_json::Value = serde_json::from_str(&tr_body).unwrap();
    let sa_token = tr_json["status"]["token"]
        .as_str()
        .expect("TokenRequest status.token")
        .to_owned();
    let auth_header = format!("Bearer {sa_token}");

    // P2-3 (a): Well-formed client leaf cert with an unknown critical extension
    // MUST complete TLS with valid PoP -> 401 without bearer, 200 with valid bearer.
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap());
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            out.push(0x82);
            let [hi, lo] = u16::try_from(body.len()).unwrap().to_be_bytes();
            out.push(hi);
            out.push(lo);
        }
        out.extend_from_slice(body);
        out
    }
    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    let (crit_cert_der, crit_key_pkcs8) = {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();

        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_seq(&[&der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        )]);
        let atv = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x04, 0x03]),
            &der_tlv(0x0C, b"crit-ext-client"),
        ]);
        let name = der_seq(&[&der_tlv(0x31, &atv)]);
        let validity = der_seq(&[
            &der_tlv(0x17, b"200101000000Z"),
            &der_tlv(0x17, b"400101000000Z"),
        ]);
        let spki_alg = der_seq(&[
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let mut pub_bits = vec![0x00_u8];
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let spki = der_seq(&[&spki_alg, &der_tlv(0x03, &pub_bits)]);

        let unknown_oid = der_tlv(
            0x06,
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01],
        );
        let crit_ext = der_seq(&[
            &unknown_oid,
            &der_tlv(0x01, &[0xFF]),
            &der_tlv(0x04, &[0x05, 0x00]),
        ]);
        let exts = der_tlv(0xA3, &der_seq(&[&crit_ext]));
        let tbs = der_seq(&[
            &version, &serial, &sig_alg, &name, &validity, &name, &spki, &exts,
        ]);
        let sig = kp.sign(&rng, &tbs).unwrap();
        let mut sig_bits = vec![0x00_u8];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_seq(&[&tbs, &sig_alg, &der_tlv(0x03, &sig_bits)]);

        (cert_der, pkcs8.as_ref().to_vec())
    };

    #[derive(Debug)]
    struct RawClientCertResolver(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for RawClientCertResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    async fn send_with_raw_client_chain(
        addr: SocketAddr,
        ca_pem: &str,
        chain: Vec<CertificateDer<'static>>,
        key_pkcs8: Vec<u8>,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, String), String> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())? {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| e.to_string())?;
        }
        let signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)))
            .map_err(|e| e.to_string())?;
        let ck = Arc::new(rustls::sign::CertifiedKey::new(chain, signer));
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(RawClientCertResolver(ck)));
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        let mut req_b = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", format!("127.0.0.1:{}", addr.port()));
        for (k, v) in extra_headers {
            req_b = req_b.header(*k, *v);
        }
        let req = req_b
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let code = resp.status().as_u16();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok((code, String::from_utf8_lossy(&body).into_owned()))
    }

    let (crit_401, crit_401_body) = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        vec![CertificateDer::from(crit_cert_der.clone())],
        crit_key_pkcs8.clone(),
        "/api",
        &[],
    )
    .await
    .unwrap_or_else(|e| {
        panic!("well-formed leaf with unknown critical ext must complete TLS -> 401: {e}")
    });
    assert_eq!(
        crit_401, 401,
        "unknown-critical-ext leaf without bearer must return 401: {crit_401_body}"
    );

    let (crit_200, crit_200_body) = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        vec![CertificateDer::from(crit_cert_der)],
        crit_key_pkcs8,
        "/api",
        &[("authorization", auth_header.as_str())],
    )
    .await
    .unwrap_or_else(|e| {
        panic!("unknown-critical-ext leaf with valid bearer must complete TLS -> 200: {e}")
    });
    assert_eq!(
        crit_200, 200,
        "unknown-critical-ext leaf with valid bearer fallback must return 200: {crit_200_body}"
    );

    // P2-3 (b): Valid leaf + malformed intermediate DER MUST be rejected during TLS.
    let mut bad_inter_chain: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(&kc.client_cert_pem, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    bad_inter_chain.push(CertificateDer::from(vec![0x30_u8, 0x00]));
    let admin_key_pkcs8 =
        rk_authn::decode_pem_single_secret(&kc.client_key_pem, "PRIVATE KEY").unwrap();
    let bad_inter_res = send_with_raw_client_chain(
        handle.local_addr(),
        &ca_pem,
        bad_inter_chain,
        admin_key_pkcs8.to_vec(),
        "/api",
        &[],
    )
    .await;
    assert!(
        bad_inter_res.is_err(),
        "malformed intermediate DER must be rejected at TLS, got: {bad_inter_res:?}"
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_auth_and_audit_flags_fail_closed_on_missing_or_conflicting_files() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist.yaml");

    for (label, configure) in [
        (
            "authentication_config",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.auth_audit_files.authentication_config = Some(p);
            }) as Box<dyn Fn(&mut ServerConfig, PathBuf)>,
        ),
        (
            "authentication_token_webhook_config_file",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.auth_audit_files.authentication_token_webhook_config_file = Some(p);
            }),
        ),
        (
            "audit_webhook_config_file",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.auth_audit_files.audit_webhook_config_file = Some(p);
            }),
        ),
        (
            "audit_policy_file",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.auth_audit_files.audit_policy_file = Some(p);
            }),
        ),
        (
            "authorization_config",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.auth_audit_files.authorization_config = Some(p);
            }),
        ),
        (
            "authorization_webhook_config_file",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.authorization_modes =
                    vec![rustkube_server_single::config::AuthorizationMode::Webhook];
                c.auth_audit_files.authorization_webhook_config_file = Some(p);
            }),
        ),
        (
            "token_auth_file",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.token_auth_file = Some(p);
            }),
        ),
        (
            "extra_client_ca_files",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.extra_client_ca_files = vec![p];
            }),
        ),
        (
            "admission_webhook_client_cert",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.admission_webhook_client_cert = Some(p);
            }),
        ),
        (
            "proxy_backend_ca",
            Box::new(|c: &mut ServerConfig, p: PathBuf| {
                c.proxy_backend_ca = Some(p);
            }),
        ),
    ] {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        configure(&mut cfg, missing.clone());
        assert!(
            SingleNodeServer::start(cfg).await.is_err(),
            "missing {label} must fail server startup closed instead of being ignored"
        );
    }

    // Upstream rejects combining explicit --anonymous-auth with `anonymous` in AuthenticationConfiguration.
    let auth_cfg_path = dir.path().join("auth.yaml");
    std::fs::write(
        &auth_cfg_path,
        "apiVersion: apiserver.config.k8s.io/v1\nkind: AuthenticationConfiguration\nanonymous:\n  enabled: false\n",
    )
    .unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.anonymous_auth = true;
    cfg.auth_audit_files.anonymous_auth_explicit = true;
    cfg.auth_audit_files.authentication_config = Some(auth_cfg_path);
    let err = SingleNodeServer::start(cfg).await.unwrap_err().to_string();
    assert!(
        err.contains("--anonymous-auth"),
        "expected conflict error, got: {err}"
    );

    // Invalid anonymous.conditions[].path (traversal / relative) must fail startup closed.
    for bad_path in ["relative", "/healthz/../api", "/healthz?v=1", "//healthz"] {
        let bad_cfg_path = dir.path().join("bad-anon-cond.yaml");
        std::fs::write(
            &bad_cfg_path,
            format!(
                "apiVersion: apiserver.config.k8s.io/v1\nkind: AuthenticationConfiguration\nanonymous:\n  enabled: true\n  conditions:\n  - path: {bad_path:?}\n"
            ),
        )
        .unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Ephemeral;
        cfg.auth_audit_files.authentication_config = Some(bad_cfg_path);
        assert!(
            SingleNodeServer::start(cfg).await.is_err(),
            "invalid anonymous condition path {bad_path:?} must be rejected at startup"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn token_webhook_audit_webhook_and_anonymous_conditions_work_end_to_end() {
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Bytes;
    use hyper::server::conn::http1 as srv_http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    // 1. Mock TokenReview webhook.
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_addr = token_listener.local_addr().unwrap();
    let token_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = token_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let tok = val["spec"]["token"].as_str().unwrap_or("");
                    let resp_json = if tok == "good-webhook-token" {
                        serde_json::json!({
                            "apiVersion": "authentication.k8s.io/v1",
                            "kind": "TokenReview",
                            "status": {
                                "authenticated": true,
                                "user": {
                                    "username": "alice-wh",
                                    "groups": ["system:masters"]
                                }
                            }
                        })
                    } else {
                        serde_json::json!({
                            "apiVersion": "authentication.k8s.io/v1",
                            "kind": "TokenReview",
                            "status": { "authenticated": false }
                        })
                    };
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp_json.to_string())))
                            .unwrap(),
                    )
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    // 2. Mock Audit webhook (returns 204 No Content).
    let audit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let audit_addr = audit_listener.local_addr().unwrap();
    let audit_events: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let audit_bg = Arc::clone(&audit_events);
    let audit_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = audit_listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&audit_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let rec = Arc::clone(&rec);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if let Some(items) = val["items"].as_array() {
                            rec.lock().unwrap().extend(items.iter().cloned());
                        }
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(204)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let token_kc = dir.path().join("token-webhook.kubeconfig");
    std::fs::write(
        &token_kc,
        format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: wh\n  cluster:\n    server: http://{token_addr}/review\n"
        ),
    )
    .unwrap();
    let audit_kc = dir.path().join("audit-webhook.kubeconfig");
    std::fs::write(
        &audit_kc,
        format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: wh\n  cluster:\n    server: http://{audit_addr}/audit\n"
        ),
    )
    .unwrap();
    let auth_cfg = dir.path().join("auth-config.yaml");
    std::fs::write(
        &auth_cfg,
        "apiVersion: apiserver.config.k8s.io/v1\nkind: AuthenticationConfiguration\nanonymous:\n  enabled: true\n  conditions:\n  - path: /healthz\n",
    )
    .unwrap();

    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.audit_ring = false;
    cfg.auth_audit_files.authentication_config = Some(auth_cfg);
    cfg.auth_audit_files
        .authentication_token_webhook_config_file = Some(token_kc);
    cfg.auth_audit_files.audit_webhook_config_file = Some(audit_kc);
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca = handle.pki().ca_cert_pem();
    let api = handle.local_addr();

    // Anonymous condition permits /healthz, denies /readyz and /api/v1/namespaces.
    assert_eq!(raw_https_get(api, "/healthz", ca, None).await.0, 200);
    assert_eq!(raw_https_get(api, "/readyz", ca, None).await.0, 401);
    assert_eq!(
        raw_https_get(api, "/api/v1/namespaces", ca, None).await.0,
        401
    );

    // Bearer token accepted via TokenReview webhook.
    let (status, _) = raw_https_request(
        api,
        "GET",
        "/api/v1/namespaces",
        ca,
        None,
        &[("Authorization", "Bearer good-webhook-token")],
    )
    .await
    .unwrap();
    assert_eq!(status, 200);

    // Unknown bearer token rejected via TokenReview webhook.
    let (status, _) = raw_https_request(
        api,
        "GET",
        "/api/v1/namespaces",
        ca,
        None,
        &[("Authorization", "Bearer bad-webhook-token")],
    )
    .await
    .unwrap();
    assert_eq!(status, 401);

    // TokenReview API delegates to the webhook too.
    let kc = handle
        .pki()
        .admin_kubeconfig(&format!("https://127.0.0.1:{}", api.port()));
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (status, body) = raw_https_post_json(
        api,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        ca,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"good-webhook-token"}}"#,
    )
    .await;
    assert_eq!(status, 201, "body={body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tr["status"]["authenticated"], true);
    assert_eq!(tr["status"]["user"]["username"], "alice-wh");

    let (status, body) = raw_https_post_json(
        api,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        ca,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"bad-webhook-token"}}"#,
    )
    .await;
    assert_eq!(status, 201, "body={body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    // Upstream `TokenReviewStatus.authenticated` uses `omitempty` (omitted when false).
    assert!(
        !tr["status"]["authenticated"].as_bool().unwrap_or(false),
        "expected unauthenticated TokenReview, got: {body}"
    );

    // Shut down to flush remaining audit webhook events.
    handle.shutdown().await.unwrap();
    token_srv.abort();
    audit_srv.abort();

    let events = audit_events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|ev| ev["kind"] == "Event" && ev["user"]["username"] == "alice-wh"),
        "expected audit webhook to receive Event for alice-wh, got {} events",
        events.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn oidc_jwt_end_to_end_with_single_node_server() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::server::conn::http1 as srv_http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use rk_authn::{CaBootstrapConfig, Clock as _, ClusterCa, LeafCertSpec, SystemClock};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    fn b64url(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut chunks = input.chunks_exact(3);
        for c in &mut chunks {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push(TABLE[(n & 63) as usize] as char);
        }
        let rem = chunks.remainder();
        if rem.len() == 1 {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        } else if rem.len() == 2 {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        out
    }

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let other_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let other_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, other_pkcs8.as_ref(), &rng)
            .unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let jwks_body = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": "oidc-k1",
            "x": b64url(&pub_bytes[1..33]),
            "y": b64url(&pub_bytes[33..65]),
        }]
    })
    .to_string();

    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let leaf = ca
        .sign_leaf(
            &LeafCertSpec::server(
                "localhost",
                vec!["localhost".into()],
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            &SystemClock,
        )
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("https://localhost:{}/idp", addr.port());
    let disc_body = serde_json::json!({
        "issuer": issuer,
        "jwks_uri": format!("https://localhost:{}/jwks", addr.port()),
    })
    .to_string();

    let oidc_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let disc = disc_body.clone();
            let jwks = jwks_body.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let disc = disc.clone();
                    let jwks = jwks.clone();
                    async move {
                        let body = if req.uri().path().ends_with("/openid-configuration") {
                            disc
                        } else {
                            jwks
                        };
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    srv_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await,
                );
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let auth_cfg = dir.path().join("oidc-auth.json");
    std::fs::write(
        &auth_cfg,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "anonymous": { "enabled": false },
            "jwt": [{
                "issuer": {
                    "url": issuer,
                    "certificateAuthority": ca.cert_pem(),
                    "audiences": ["k8s-test"],
                },
                "claimMappings": {
                    "username": { "claim": "email", "prefix": "oidc:" },
                    "groups": { "claim": "groups" },
                }
            }]
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.auth_audit_files.authentication_config = Some(auth_cfg);
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let srv_ca = handle.pki().ca_cert_pem();
    let api = handle.local_addr();

    let sign = |key: &EcdsaKeyPair, claims: serde_json::Value| -> String {
        let hdr = b64url(r#"{"alg":"ES256","typ":"JWT","kid":"oidc-k1"}"#.as_bytes());
        let pay = b64url(claims.to_string().as_bytes());
        let input = format!("{hdr}.{pay}");
        let sig = key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", b64url(sig.as_ref()))
    };

    let now = SystemClock.now_unix_secs();
    let good_jwt = sign(
        &kp,
        serde_json::json!({
            "iss": issuer,
            "sub": "u-42",
            "email": "bob@example.com",
            "groups": ["system:masters"],
            "aud": ["k8s-test"],
            "iat": now - 10,
            "exp": now + 300,
        }),
    );

    // Wait for the background JWKS refresher to load the key.
    let mut authed = false;
    for _ in 0..40 {
        let (status, _) = raw_https_request(
            api,
            "GET",
            "/api/v1/namespaces",
            srv_ca,
            None,
            &[("Authorization", &format!("Bearer {good_jwt}"))],
        )
        .await
        .unwrap();
        if status == 200 {
            authed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(authed, "OIDC JWT never authenticated after JWKS refresh");

    // Wrong audience, wrong signing key, and expired JWT must all fail closed with 401.
    let bad_jwts = [
        sign(
            &kp,
            serde_json::json!({
                "iss": issuer, "email": "bob@example.com", "groups": ["system:masters"],
                "aud": ["wrong-aud"], "iat": now - 10, "exp": now + 300,
            }),
        ),
        sign(
            &other_kp,
            serde_json::json!({
                "iss": issuer, "email": "bob@example.com", "groups": ["system:masters"],
                "aud": ["k8s-test"], "iat": now - 10, "exp": now + 300,
            }),
        ),
        sign(
            &kp,
            serde_json::json!({
                "iss": issuer, "email": "bob@example.com", "groups": ["system:masters"],
                "aud": ["k8s-test"], "iat": now - 600, "exp": now - 300,
            }),
        ),
    ];
    for (idx, bad) in bad_jwts.iter().enumerate() {
        let (status, _) = raw_https_request(
            api,
            "GET",
            "/api/v1/namespaces",
            srv_ca,
            None,
            &[("Authorization", &format!("Bearer {bad}"))],
        )
        .await
        .unwrap();
        assert_eq!(status, 401, "bad OIDC JWT #{idx} must return 401");
    }

    // TokenReview API verifies the OIDC JWT and returns the prefixed username.
    let kc = handle
        .pki()
        .admin_kubeconfig(&format!("https://127.0.0.1:{}", api.port()));
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (status, body) = raw_https_post_json(
        api,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        srv_ca,
        admin,
        &serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": good_jwt, "audiences": ["k8s-test"] }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 201, "body={body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tr["status"]["authenticated"], true);
    assert_eq!(tr["status"]["user"]["username"], "oidc:bob@example.com");

    handle.shutdown().await.unwrap();
    oidc_srv.abort();
}
