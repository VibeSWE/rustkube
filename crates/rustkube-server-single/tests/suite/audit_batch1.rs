//! Audit batch 1: spawned-binary smoke, upgrade reconciliation, endpoint
//! reachability and owned/foreign EndpointSlice handling.

use super::*;

/// Upstream correctness audit Batch 1 (A2, A7, K1, A6): exercises the real
/// compiled `rustkube-server-single` binary (`CARGO_BIN_EXE_rustkube-server-single`)
/// so that:
/// - **K1**: debug builds do not stack-overflow on the first scheduled pod
///   (kubelet status write over loopback) or on HTTP/1.1 workload writes
///   (`POST`/`PATCH` Deployment, `PUT` ConfigMap);
/// - **A2**: bootstrapped and controller-created `default` ServiceAccounts omit
///   `automountServiceAccountToken`, so default pods receive the projected SA
///   token volume and mount;
/// - **A7**: `default/kubernetes` `Endpoints` (`skip-mirror: "true"`) and
///   `EndpointSlice` (`kubernetes.io/service-name: kubernetes`, ready `true`)
///   are both present with the apiserver port and non-loopback IP;
/// - **A6**: `scheduling.k8s.io/v1` discovery lists `priorityclasses` and both
///   built-in `system-cluster-critical` (`2000000000`) and `system-node-critical`
///   (`2000001000`, `PreemptLowerPriority`) exist and reject deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a2_a7_k1_a6_spawned_binary_and_http1_smoke() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Mutex;

    const MAX_CAPTURE_BYTES: usize = 64 * 1024;
    fn append_capped(buf: &Mutex<String>, line: &str) {
        let mut s = buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.len() < MAX_CAPTURE_BYTES {
            let rem = MAX_CAPTURE_BYTES - s.len();
            if line.len() <= rem {
                s.push_str(line);
            } else {
                let mut end = rem;
                while end > 0 && !line.is_char_boundary(end) {
                    end -= 1;
                }
                s.push_str(&line[..end]);
            }
        }
    }

    struct ChildGuard {
        child: Child,
        reaped: bool,
    }
    impl ChildGuard {
        fn new(child: Child) -> Self {
            Self {
                child,
                reaped: false,
            }
        }
        fn terminate_and_wait(&mut self) -> Option<ExitStatus> {
            if self.reaped {
                return None;
            }
            let _ignored = self.child.kill();
            let status = self.child.wait().ok();
            self.reaped = true;
            status
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.terminate_and_wait();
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
            "--bind-addr=127.0.0.1:0",
            "--advertise-host=127.0.0.1",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustkube-server-single binary");
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut guard = ChildGuard::new(child);

    let stdout_buf = Arc::new(Mutex::new(String::new()));
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<String>();

    let out_cap = Arc::clone(&stdout_buf);
    let stdout_drain = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut ready_tx = Some(ready_tx);
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    append_capped(&out_cap, &line);
                    if line.contains("ready in") {
                        if let Some(tx) = ready_tx.take() {
                            let _ignored = tx.send(line.clone());
                        }
                    }
                }
            }
        }
    });
    let err_cap = Arc::clone(&stderr_buf);
    let stderr_drain = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => append_capped(&err_cap, &line),
            }
        }
    });

    let ready_line = match tokio::time::timeout(Duration::from_secs(30), ready_rx).await {
        Ok(Ok(line)) => line,
        Ok(Err(_)) => {
            let status = guard.terminate_and_wait();
            let _ignored = stdout_drain.join();
            let _ignored = stderr_drain.join();
            let out = stdout_buf.lock().unwrap().clone();
            let err = stderr_buf.lock().unwrap().clone();
            panic!(
                "rustkube-server-single exited before becoming ready (status={status:?})\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
            );
        }
        Err(_) => {
            let status = guard.terminate_and_wait();
            let _ignored = stdout_drain.join();
            let _ignored = stderr_drain.join();
            let out = stdout_buf.lock().unwrap().clone();
            let err = stderr_buf.lock().unwrap().clone();
            panic!(
                "timed out waiting 30s for rustkube-server-single readiness (status={status:?})\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
            );
        }
    };

    let api_url = ready_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in ready line: {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or(api_url)
        .parse()
        .unwrap_or_else(|e| panic!("parse api addr from {api_url:?}: {e}"));
    let port = i64::from(addr.port());

    let ca_pem = std::fs::read_to_string(data_dir.join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(data_dir.join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(data_dir.join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    // --- A6: discovery + built-in system PriorityClasses ---
    let (st, body) = raw_https_get(addr, "/apis/scheduling.k8s.io/v1", &ca_pem, auth).await;
    assert_eq!(st, 200, "scheduling discovery: {body}");
    let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        disc["resources"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["name"] == "priorityclasses")),
        "priorityclasses missing from discovery: {body}"
    );
    for (name, expected_value) in [
        ("system-cluster-critical", 2_000_000_000_i64),
        ("system-node-critical", 2_000_001_000_i64),
    ] {
        let (st, body) = raw_https_get(
            addr,
            &format!("/apis/scheduling.k8s.io/v1/priorityclasses/{name}"),
            &ca_pem,
            auth,
        )
        .await;
        assert_eq!(st, 200, "GET PriorityClass/{name}: {body}");
        let pc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pc["metadata"]["name"], name);
        assert_eq!(pc["value"], expected_value);
        assert_eq!(pc["preemptionPolicy"], "PreemptLowerPriority");
        assert!(
            pc.get("globalDefault").is_none() || pc["globalDefault"] == false,
            "system PriorityClass {name} must not be globalDefault: {body}"
        );
    }
    let (del_st, del_body) = raw_https_request(
        addr,
        "DELETE",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        del_st, 403,
        "system PriorityClass must be undeletable: {del_body}"
    );

    // --- A7: default/kubernetes Endpoints and EndpointSlice ---
    let (st, ep_body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET Endpoints/default/kubernetes: {ep_body}");
    let ep: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(
        ep["metadata"]["labels"]["endpointslice.kubernetes.io/skip-mirror"],
        "true"
    );

    let (st, es_body) = raw_https_get(
        addr,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dkubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "LIST EndpointSlice/default/kubernetes: {es_body}");
    let es_list: serde_json::Value = serde_json::from_str(&es_body).unwrap();
    let items = es_list["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "expected 1 kubernetes EndpointSlice: {es_body}"
    );
    assert_eq!(items[0]["metadata"]["name"], "kubernetes");
    assert_eq!(items[0]["addressType"], "IPv4");
    assert_eq!(items[0]["ports"][0]["name"], "https");
    assert_eq!(items[0]["ports"][0]["protocol"], "TCP");
    assert_eq!(items[0]["ports"][0]["port"], port);
    // Bound to 127.0.0.1:0 with --advertise-host=127.0.0.1: no reachable non-loopback IPv4
    // listener exists, so both Endpoints.subsets and EndpointSlice.endpoints stay empty.
    assert!(
        ep["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback-bound binary must keep Endpoints.subsets empty: {ep_body}"
    );
    assert!(
        items[0]["endpoints"].as_array().is_none_or(Vec::is_empty),
        "loopback-bound binary must keep EndpointSlice.endpoints empty: {es_body}"
    );

    // --- A2: default ServiceAccount omits automountServiceAccountToken -> pods mount token ---
    let (st, sa_body) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET default SA: {sa_body}");
    let sa_json: serde_json::Value = serde_json::from_str(&sa_body).unwrap();
    assert!(
        sa_json.get("automountServiceAccountToken").is_none(),
        "default SA must omit automountServiceAccountToken (upstream nil): {sa_body}"
    );

    let (st, body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"audit-a2"}}"#,
    )
    .await;
    assert_eq!(st, 201, "create audit-a2 ns: {body}");
    // Wait for default SA controller to create audit-a2/default.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, body) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/serviceaccounts/default",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            let sa_val: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(
                sa_val.get("automountServiceAccountToken").is_none(),
                "controller-created default SA must omit automountServiceAccountToken: {body}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "audit-a2/default SA never appeared"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // --- K1 (a): scheduled Pod + projected SA token + kubelet status write over loopback ---
    // Wait for RootCaPublisher to populate kube-root-ca.crt in audit-a2 so the fake kubelet
    // can materialize the projected volume and run the pod to Running.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, _) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/configmaps/kube-root-ca.crt",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "kube-root-ca.crt never published"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st, pod_body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces/audit-a2/pods",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"k1-a2-pod"},"spec":{"containers":[{"name":"c","image":"busybox:1.36"}]}}"#,
    )
    .await;
    assert_eq!(st, 201, "create scheduled pod over HTTP/1.1: {pod_body}");
    let pod_json: serde_json::Value = serde_json::from_str(&pod_body).unwrap();
    assert!(
        pod_json["spec"]["volumes"]
            .as_array()
            .is_some_and(|vs| vs.iter().any(|v| v["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("kube-api-access-")))),
        "default pod must have kube-api-access-* projected volume: {pod_body}"
    );
    assert!(
        pod_json["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .is_some_and(|ms| ms.iter().any(|m| {
                m["mountPath"] == "/var/run/secrets/kubernetes.io/serviceaccount"
                    && m["readOnly"] == true
            })),
        "default pod must mount projected SA token read-only: {pod_body}"
    );

    // Wait for scheduler binding + kubelet status write (would stack-overflow at 512 KiB in debug).
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            guard.child.try_wait().unwrap().is_none(),
            "rustkube-server-single aborted during pod scheduling / kubelet status write\n--- stderr ---\n{}",
            stderr_buf.lock().unwrap()
        );
        let (st, body) = raw_https_get(
            addr,
            "/api/v1/namespaces/audit-a2/pods/k1-a2-pod",
            &ca_pem,
            auth,
        )
        .await;
        if st == 200 {
            let cur: serde_json::Value = serde_json::from_str(&body).unwrap();
            if cur["status"]["phase"] == "Running" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "scheduled pod never reached Running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // --- K1 (b): HTTP/1.1 workload writes (Deployment POST + PATCH, ConfigMap POST + PUT) ---
    let (st, dep_body) = raw_https_http1_write(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"k1-dep"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"metadata":{"labels":{"a":"b"}},"spec":{"schedulerName":"no-such-scheduler","containers":[{"name":"c","image":"busybox"}]}}}}"#,
    )
    .await;
    assert_eq!(st, 201, "HTTP/1.1 Deployment POST: {dep_body}");

    let (st, patch_body) = raw_https_http1_write(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/k1-dep",
        "application/merge-patch+json",
        &ca_pem,
        auth,
        r#"{"metadata":{"labels":{"x":"y"}}}"#,
    )
    .await;
    assert_eq!(st, 200, "HTTP/1.1 Deployment PATCH: {patch_body}");

    let (st, cm_body) = raw_https_http1_write(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"k1-cm"},"data":{"a":"1"}}"#,
    )
    .await;
    assert_eq!(st, 201, "HTTP/1.1 ConfigMap POST: {cm_body}");

    let (st, put_body) = raw_https_http1_write(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/k1-cm",
        "application/json",
        &ca_pem,
        auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"k1-cm"},"data":{"a":"2"}}"#,
    )
    .await;
    assert_eq!(st, 200, "HTTP/1.1 ConfigMap PUT: {put_body}");

    // Server is still alive and ready after all debug workload writes.
    assert!(
        guard.child.try_wait().unwrap().is_none(),
        "rustkube-server-single exited unexpectedly after HTTP/1.1 workload writes\n--- stderr ---\n{}",
        stderr_buf.lock().unwrap()
    );
    let (st, ready_body) = raw_https_get(addr, "/readyz", &ca_pem, auth).await;
    assert_eq!(st, 200, "/readyz after K1 smoke: {ready_body}");
    let _ = guard.terminate_and_wait();
    let _ignored = stdout_drain.join();
    let _ignored = stderr_drain.join();
}

/// Upgrade / idempotent restart safety for A2, A6, A7:
/// an existing durable store whose `default/default` ServiceAccount was
/// explicitly configured with `automountServiceAccountToken: false` retains
/// that value across restarts, while missing system PriorityClasses and
/// `default/kubernetes` Endpoints/EndpointSlice remain present.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_upgrade_preserves_existing_sa_and_reconciles_bootstrap_objects() {
    let dir = TempDir::new().unwrap();

    // First boot: opt-out default SA policy (simulates pre-A2 store or admin opt-out).
    let mut cfg1 = durable_cfg(dir.path(), "upgrade-node");
    cfg1.automount_default_sa_token = false;
    let h1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let sa1 = remote1
        .get_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(sa1.0.automount_service_account_token, Some(false));
    h1.shutdown().await.unwrap();

    // Second boot: default upstream automount policy (`true`); existing SA must not be clobbered,
    // and system PriorityClasses + default/kubernetes Endpoints/EndpointSlice are present.
    let cfg2 = durable_cfg(dir.path(), "upgrade-node");
    assert!(cfg2.automount_default_sa_token);
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(h2.kubeconfig_path()).unwrap();
    let sa2 = remote2
        .get_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        sa2.0.automount_service_account_token,
        Some(false),
        "idempotent restart must preserve existing ServiceAccount automount setting"
    );
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));
    for path in [
        "/api/v1/namespaces/default/endpoints/kubernetes",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-node-critical",
    ] {
        let (st, body) = raw_https_get(h2.local_addr(), path, &ca_pem, auth).await;
        assert_eq!(st, 200, "GET {path} after upgrade restart: {body}");
    }
    h2.shutdown().await.unwrap();
}

/// Helper: GET over HTTPS validating the server certificate against the target IP SAN directly.
async fn raw_https_get_to_ip(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> Result<(u16, String), String> {
    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| e.to_string())?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);
    let mut tls_cfg = match client_cert_pem {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> =
                rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
            let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY")
                .map_err(|e| e.to_string())?;
            builder
                .with_client_auth_cert(
                    certs,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .map_err(|e| e.to_string())?
        }
        None => builder.with_no_client_auth(),
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server_name = ServerName::IpAddress(addr.ip().into());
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
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", addr.to_string())
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// P1-1 (A7): Wildcard `0.0.0.0:0` bind publishes a reachable non-loopback IPv4
/// endpoint whose `https://<published-ip>:<published-port>/readyz` serves HTTP 200
/// with valid IP SAN TLS when the host has a non-loopback IPv4 interface (or stays
/// empty in a loopback-only network namespace); loopback `127.0.0.1:0` bind on the
/// very same host MUST NOT publish any unreachable host IPv4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a7_loopback_vs_wildcard_endpoint_reachability() {
    // 1. Wildcard 0.0.0.0:0 bind (default loopback node_ip, no advertise_host):
    //    discovers host non-loopback IPv4 when present and serves /readyz on it;
    //    in a loopback-only network namespace, both Endpoints and EndpointSlice stay empty.
    let dir_wc = TempDir::new().unwrap();
    let mut wc_cfg = ServerConfig::for_tests(dir_wc.path());
    wc_cfg.bind_addr = "0.0.0.0:0".parse().unwrap();
    wc_cfg.advertise_host = None;
    let expected_wc_ip = wc_cfg.kubernetes_endpoint_ip();
    let wc = SingleNodeServer::start(wc_cfg).await.unwrap();
    let wc_ca = std::fs::read_to_string(dir_wc.path().join("pki/ca.crt")).unwrap();
    let wc_cert = std::fs::read_to_string(dir_wc.path().join("pki/admin.crt")).unwrap();
    let wc_key = std::fs::read_to_string(dir_wc.path().join("pki/admin.key")).unwrap();
    let wc_auth = Some((wc_cert.as_str(), wc_key.as_str()));
    let wc_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        wc.local_addr().port(),
    );

    let (st, ep_body) = raw_https_get(
        wc_local,
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &wc_ca,
        wc_auth,
    )
    .await;
    assert_eq!(st, 200, "wildcard Endpoints: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();

    let (st, es_body) = raw_https_get(
        wc_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &wc_ca,
        wc_auth,
    )
    .await;
    assert_eq!(st, 200, "wildcard EndpointSlice: {es_body}");
    let es_json: serde_json::Value = serde_json::from_str(&es_body).unwrap();

    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        let published_ip_str = ep_json["subsets"][0]["addresses"][0]["ip"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "wildcard 0.0.0.0 bind on host with non-loopback NIC ({expected_ip}) must publish IP: {ep_body}"
                )
            });
        assert_eq!(published_ip_str, expected_ip_str);
        let published_port =
            u16::try_from(ep_json["subsets"][0]["ports"][0]["port"].as_u64().unwrap()).unwrap();
        assert_eq!(published_port, wc.local_addr().port());
        assert_eq!(
            es_json["endpoints"][0]["addresses"][0].as_str(),
            Some(published_ip_str)
        );
        assert_eq!(es_json["endpoints"][0]["conditions"]["ready"], true);
        assert_eq!(
            es_json["ports"][0]["port"].as_u64(),
            Some(u64::from(published_port))
        );

        // Actually connect to https://<published-ip>:<published-port>/readyz with IP SAN validation.
        let published_addr = SocketAddr::new(std::net::IpAddr::V4(expected_ip), published_port);
        let (ready_st, ready_body) = raw_https_get_to_ip(
            published_addr,
            "/readyz",
            &wc_ca,
            wc_auth,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "failed to reach published wildcard endpoint https://{published_addr}/readyz: {e}"
            )
        });
        assert_eq!(
            ready_st, 200,
            "published wildcard endpoint /readyz failed: {ready_body}"
        );
    } else {
        assert!(
            ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
            "wildcard 0.0.0.0 bind in loopback-only netns must keep Endpoints empty: {ep_body}"
        );
        assert!(
            es_json["endpoints"].as_array().is_none_or(Vec::is_empty),
            "wildcard 0.0.0.0 bind in loopback-only netns must keep EndpointSlice empty: {es_body}"
        );
    }
    wc.shutdown().await.unwrap();

    // 2. Loopback 127.0.0.1:0 bind on the SAME host:
    //    MUST NOT publish any unreachable host IPv4; subsets and endpoints stay empty.
    let dir_lo = TempDir::new().unwrap();
    let mut lo_cfg = ServerConfig::for_tests(dir_lo.path());
    lo_cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
    lo_cfg.advertise_host = None;
    let lo = SingleNodeServer::start(lo_cfg).await.unwrap();
    let lo_ca = std::fs::read_to_string(dir_lo.path().join("pki/ca.crt")).unwrap();
    let lo_cert = std::fs::read_to_string(dir_lo.path().join("pki/admin.crt")).unwrap();
    let lo_key = std::fs::read_to_string(dir_lo.path().join("pki/admin.key")).unwrap();
    let lo_auth = Some((lo_cert.as_str(), lo_key.as_str()));

    let (st, ep_body) = raw_https_get(
        lo.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &lo_ca,
        lo_auth,
    )
    .await;
    assert_eq!(st, 200, "loopback Endpoints: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert!(
        ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback 127.0.0.1 bind must NOT publish unreachable host IP in Endpoints: {ep_body}"
    );
    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        assert!(
            !ep_body.contains(&expected_ip_str),
            "unreachable host IP {expected_ip_str} leaked into Endpoints: {ep_body}"
        );
    }

    let (st, es_body) = raw_https_get(
        lo.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &lo_ca,
        lo_auth,
    )
    .await;
    assert_eq!(st, 200, "loopback EndpointSlice: {es_body}");
    let es_json: serde_json::Value = serde_json::from_str(&es_body).unwrap();
    assert!(
        es_json["endpoints"].as_array().is_none_or(Vec::is_empty),
        "loopback 127.0.0.1 bind must NOT publish unreachable host IP in EndpointSlice: {es_body}"
    );
    if let Some(expected_ip) = expected_wc_ip {
        let expected_ip_str = expected_ip.to_string();
        assert!(
            !es_body.contains(&expected_ip_str),
            "unreachable host IP {expected_ip_str} leaked into EndpointSlice: {es_body}"
        );
    }
    lo.shutdown().await.unwrap();
}

/// P1-2 (A7/A6): After startup, `system:rk-bootstrap` (both direct client-cert and
/// HTTPS impersonation) is DENIED (`403`) on creating/updating unrelated `Endpoints`
/// (`default/other`, `kube-public/kubernetes`) and creating/getting `PriorityClass`
/// objects, because those grants live ONLY in the startup-only `BootstrapPhaseAuthorizer`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_bootstrap_identity_denied_endpoints_and_priorityclasses_after_startup() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();

    // Seed an existing `default/other` Endpoints as admin so PUT tests update authz cleanly.
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let (st, seed_body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/endpoints",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other Endpoints: {seed_body}");

    // Grant `mallory` permission to impersonate `system:rk-bootstrap`.
    remote
        .create_typed(
            &admin,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "p1-2-impersonate-bootstrap".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![
                    rule(&["impersonate"], "", &["users"], &["system:rk-bootstrap"]),
                    rule(&["impersonate"], "", &["groups"], &["system:authenticated"]),
                ]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &admin,
            &user_binding(
                "p1-2-impersonate-bootstrap",
                "mallory-p1-2",
                "p1-2-impersonate-bootstrap",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mallory_cert = handle
        .pki()
        .issue_client_cert("mallory-p1-2", vec!["system:authenticated".to_owned()])
        .unwrap();
    let mallory = remote_for_cert(&handle, &mallory_cert);
    let as_bootstrap =
        RequestContext::new(Identity::default()).with_impersonate(bootstrap_identity());
    wait_until("mallory impersonate rk-bootstrap active", || async {
        mallory
            .get_typed::<NsObj>(
                &as_bootstrap,
                NamespaceScope::Cluster,
                "default",
                &GetOptions::default(),
            )
            .await
            .is_ok()
    })
    .await;

    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let boot_auth = Some((
        bootstrap_cert.cert_pem.as_str(),
        bootstrap_cert.key_pem.as_str(),
    ));

    // Direct `system:rk-bootstrap` client-cert checks over HTTPS:
    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/default/endpoints",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"unauthorized-ep","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create default/unauthorized-ep must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "PUT",
        "/api/v1/namespaces/default/endpoints/other",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "update default/other Endpoints must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/kube-public/endpoints",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"kubernetes","namespace":"kube-public"}}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create kube-public/kubernetes Endpoints must be 403: {body}"
    );

    let (st, body) = raw_https_http1_write(
        handle.local_addr(),
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        "application/json",
        &ca_pem,
        boot_auth,
        r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"unauthorized-pc"},"value":100}"#,
    )
    .await;
    assert_eq!(
        st, 403,
        "create unrelated PriorityClass must be 403: {body}"
    );

    let (st, body) = raw_https_get(
        handle.local_addr(),
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
        &ca_pem,
        boot_auth,
    )
    .await;
    assert_eq!(
        st, 403,
        "get system-cluster-critical PriorityClass via persisted bootstrap role must be 403: {body}"
    );

    // Impersonated HTTPS caller (`mallory` impersonating `system:rk-bootstrap`) is also denied:
    let mallory_auth = Some((
        mallory_cert.cert_pem.as_str(),
        mallory_cert.key_pem.as_str(),
    ));
    let imp_headers = [
        ("Impersonate-User", "system:rk-bootstrap"),
        ("Impersonate-Group", "system:authenticated"),
    ];
    for path in [
        "/api/v1/namespaces/default/endpoints/other",
        "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
    ] {
        let (st, body) = raw_https_request(
            handle.local_addr(),
            "GET",
            path,
            &ca_pem,
            mallory_auth,
            &imp_headers,
        )
        .await
        .unwrap();
        assert_eq!(
            st, 403,
            "impersonated system:rk-bootstrap GET {path} must be 403: {body}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// P1-3 (A7): On restart/upgrade, bootstrap:
/// 1. Preserves a foreign/administrator-managed `default/kubernetes` EndpointSlice
///    (including an `IPv6` slice!) without overwriting its endpoints or ownership label;
/// 2. Replaces a RustKube-owned `default/kubernetes` EndpointSlice whose `addressType`
///    differs (`IPv6` -> `IPv4`) by deleting it with UID + resourceVersion preconditions
///    and recreating it cleanly instead of failing with immutable-field `422`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_a7_preserves_foreign_endpointslice_and_replaces_owned_ipv6_slice() {
    let dir = TempDir::new().unwrap();

    // Boot 1: initialize durable store, then replace default/kubernetes EndpointSlice
    // with a foreign/admin-managed IPv6 slice.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "es-upgrade-node"))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    let (st, body) = raw_https_request(
        h1.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete initial slice: {body}");

    let foreign_payload = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "admin-controller",
                "custom": "keep"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::1"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 8443}]
    }"#;
    let (st, created_foreign) = raw_https_post_json(
        h1.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        foreign_payload,
    )
    .await;
    assert_eq!(st, 201, "create foreign IPv6 slice: {created_foreign}");
    let foreign_uid =
        serde_json::from_str::<serde_json::Value>(&created_foreign).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h1.shutdown().await.unwrap();

    // Boot 2 (loopback restart): foreign IPv6 slice must NOT block startup and must remain untouched.
    let h2 = SingleNodeServer::start(durable_cfg(dir.path(), "es-upgrade-node"))
        .await
        .expect("restart with foreign IPv6 EndpointSlice must succeed");
    let (st, after_foreign) = raw_https_get(
        h2.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET foreign slice after restart: {after_foreign}");
    let fj: serde_json::Value = serde_json::from_str(&after_foreign).unwrap();
    assert_eq!(fj["metadata"]["uid"], foreign_uid);
    assert_eq!(fj["addressType"], "IPv6");
    assert_eq!(
        fj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "admin-controller"
    );
    assert_eq!(fj["metadata"]["labels"]["custom"], "keep");
    assert_eq!(fj["endpoints"][0]["addresses"][0], "2001:db8::1");
    assert_eq!(fj["ports"][0]["port"], 8443);

    // Now replace with a RustKube-owned IPv6 slice to test owned IPv6 -> IPv4 upgrade.
    let (st, body) = raw_https_request(
        h2.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete foreign slice: {body}");

    let owned_v6_payload = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "rustkube-apiserver"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::2"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }"#;
    let (st, created_owned_v6) = raw_https_post_json(
        h2.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        owned_v6_payload,
    )
    .await;
    assert_eq!(st, 201, "create owned IPv6 slice: {created_owned_v6}");
    let owned_v6_uid =
        serde_json::from_str::<serde_json::Value>(&created_owned_v6).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h2.shutdown().await.unwrap();

    // Boot 3 (wildcard with node_ip 192.0.2.10): owned IPv6 slice is deleted with
    // UID + RV preconditions and recreated as IPv4 with 192.0.2.10.
    let mut cfg3 = durable_cfg(dir.path(), "es-upgrade-node");
    cfg3.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg3.node_ip = "192.0.2.10".parse().unwrap();
    let h3 = SingleNodeServer::start(cfg3)
        .await
        .expect("restart replacing owned IPv6 EndpointSlice with IPv4 must succeed");
    let h3_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h3.local_addr().port(),
    );
    let (st, after_owned) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET recreated IPv4 slice: {after_owned}");
    let oj: serde_json::Value = serde_json::from_str(&after_owned).unwrap();
    assert_ne!(
        oj["metadata"]["uid"].as_str(),
        Some(owned_v6_uid.as_str()),
        "owned IPv6 -> IPv4 upgrade must delete and recreate the slice (new UID)"
    );
    assert_eq!(oj["addressType"], "IPv4");
    assert_eq!(
        oj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "rustkube-apiserver"
    );
    assert_eq!(oj["endpoints"][0]["addresses"][0], "192.0.2.10");
    assert_eq!(oj["ports"][0]["port"], i64::from(h3.local_addr().port()));
    h3.shutdown().await.unwrap();
}

/// R2 P1-1: Durable upgrade from an R1 (`711527bc`) store whose `v3-complete`
/// marker is already set strips ONLY the R1-era `endpoints` resource and
/// `scheduling.k8s.io/priorityclasses` rule from `ClusterRole/system:rk-bootstrap`
/// while preserving any unrelated administrator-added custom rules (and never
/// recreating the role if an administrator deletes it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_r2_p1_1_durable_upgrade_strips_r1_bootstrap_grants_and_preserves_custom_rules()
 {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW, ROLE_BOOTSTRAP,
    };

    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());

    // Boot 1: initialize durable store (`v3-complete`), then rewind
    // `ClusterRole/system:rk-bootstrap` to simulate an R1 (`711527bc`) store
    // that ALSO has an unrelated administrator-added custom rule (`get configmaps`),
    // and clear any one-shot bootstrap-RBAC upgrade marker.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    assert_eq!(
        stored_value(h1.store(), KEY_BOOTSTRAP_MARKER).await,
        Some(MARKER_V3_COMPLETE.to_vec())
    );
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let admin_auth = Some((admin_cert.as_str(), admin_key.as_str()));

    // Seed an Endpoints object, a Service, and a ConfigMap so HTTPS authz checks exercise real objects.
    let (st, ep_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/endpoints",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other Endpoints: {ep_seed}");
    let (st, svc_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/services",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"other-svc","namespace":"default"},"spec":{"ports":[{"port":80,"targetPort":80}]}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/other-svc Service: {svc_seed}");
    let (st, cm_seed) = raw_https_post_json(
        h1.local_addr(),
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        admin_auth,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"admin-custom-cm","namespace":"default"},"data":{"k":"v"}}"#,
    )
    .await;
    assert_eq!(st, 201, "seed default/admin-custom-cm ConfigMap: {cm_seed}");

    let mut cr = remote1
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let custom_cm_rule = PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec![String::new()],
        resources: vec!["configmaps".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    cr.0.rules = Some(vec![
        PolicyRule {
            verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["namespaces".to_owned(), "serviceaccounts".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
                "list".to_owned(),
            ]),
            api_groups: vec![String::new()],
            resources: vec!["endpoints".to_owned(), "services".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
            ]),
            api_groups: vec!["discovery.k8s.io".to_owned()],
            resources: vec!["endpointslices".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        PolicyRule {
            verbs: Some(vec![
                "create".to_owned(),
                "get".to_owned(),
                "update".to_owned(),
                "list".to_owned(),
            ]),
            api_groups: vec!["scheduling.k8s.io".to_owned()],
            resources: vec!["priorityclasses".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        },
        custom_cm_rule.clone(),
    ]);
    remote1
        .update_typed(&admin, &cr, &UpdateOptions::default())
        .await
        .unwrap();
    h1.store()
        .txn(TxnRequest::delete(
            KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h1.shutdown().await.unwrap();

    // Boot 2 (durable upgrade restart with `v3-complete` already set):
    // (a) `system:rk-bootstrap` must get 403 over HTTPS for `endpoints` and `priorityclasses`;
    // (b) unrelated admin-added `configmaps` custom rule must be preserved intact.
    for restart in 1..=2 {
        let h = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
            .await
            .unwrap();
        let boot_cert = h
            .pki()
            .issue_client_cert(
                "system:rk-bootstrap",
                vec!["system:authenticated".to_owned()],
            )
            .unwrap();
        let boot_auth = Some((boot_cert.cert_pem.as_str(), boot_cert.key_pem.as_str()));

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/endpoints/other",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap GET endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "POST",
            "/api/v1/namespaces/default/endpoints",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"unauth-ep","namespace":"default"}}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap POST endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/api/v1/namespaces/default/endpoints/other",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"other","namespace":"default"}}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap PUT endpoints must be 403: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/endpoints",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: admin-added LIST endpoints verb must stay 200: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap GET priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"unauth-pc"},"value":100}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap POST priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/apis/scheduling.k8s.io/v1/priorityclasses/system-cluster-critical",
            "application/json",
            &ca_pem,
            boot_auth,
            r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"system-cluster-critical"},"value":2000000000}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "restart {restart}: system:rk-bootstrap PUT priorityclasses must be 403: {body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: admin-added LIST priorityclasses verb must stay 200: {body}"
        );

        let (st, svc_body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/services/other-svc",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: system:rk-bootstrap GET services must stay 200: {svc_body}"
        );
        let (st, svc_put_body) = raw_https_http1_write(
            h.local_addr(),
            "PUT",
            "/api/v1/namespaces/default/services/other-svc",
            "application/json",
            &ca_pem,
            boot_auth,
            &svc_body,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: system:rk-bootstrap PUT services must stay 200: {svc_put_body}"
        );

        let (st, body) = raw_https_get(
            h.local_addr(),
            "/api/v1/namespaces/default/configmaps/admin-custom-cm",
            &ca_pem,
            boot_auth,
        )
        .await;
        assert_eq!(
            st, 200,
            "restart {restart}: unrelated admin custom configmaps rule must stay 200: {body}"
        );

        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let persisted = remote
            .get_typed::<CrObj>(
                &admin,
                NamespaceScope::Cluster,
                ROLE_BOOTSTRAP,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let rules = persisted.0.rules.as_deref().unwrap_or(&[]);
        assert!(
            rules.contains(&custom_cm_rule),
            "restart {restart}: admin custom rule missing from ClusterRole/system:rk-bootstrap: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| {
                r.resources
                    .iter()
                    .any(|res| res == "endpoints" || res == "priorityclasses")
                    && r.verbs
                        .iter()
                        .flatten()
                        .any(|v| matches!(v.as_str(), "create" | "get" | "update"))
            }),
            "restart {restart}: R1 create/get/update on endpoints/priorityclasses still present: {rules:?}"
        );
        assert_eq!(
            stored_value(h.store(), KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER).await,
            Some(MIGRATION_V1_BOOTSTRAP_ROLE_NARROW.to_vec()),
            "restart {restart}: one-shot bootstrap RBAC migration marker must be persisted"
        );

        h.shutdown().await.unwrap();
    }

    // Boot 4: verify admin deletion of `ClusterRole/system:rk-bootstrap` is respected
    // even if the one-shot migration has never run (e.g. deleted before upgrade).
    let h_del = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    let remote_del = RemoteClient::from_kubeconfig_file(h_del.kubeconfig_path()).unwrap();
    remote_del
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h_del
        .store()
        .txn(TxnRequest::delete(
            KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            None,
        ))
        .await
        .unwrap();
    h_del.shutdown().await.unwrap();

    let h_after_del = SingleNodeServer::start(durable_cfg(dir.path(), "r1-boot-upgrade"))
        .await
        .unwrap();
    let remote_after = RemoteClient::from_kubeconfig_file(h_after_del.kubeconfig_path()).unwrap();
    let get_res = remote_after
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            ROLE_BOOTSTRAP,
            &GetOptions::default(),
        )
        .await;
    assert!(
        get_res.as_ref().is_err_and(ClientError::is_not_found),
        "admin-deleted ClusterRole/system:rk-bootstrap must stay absent on upgrade: {get_res:?}"
    );
    h_after_del.shutdown().await.unwrap();
}

/// R2 P1-2: A custom finalizer on an owned `IPv6` `default/kubernetes` EndpointSlice
/// MUST NOT prevent API server startup (which would deadlock any controller trying to
/// remove the finalizer over HTTPS). Instead, startup proceeds normally while deletion
/// is pending (`deletionTimestamp` set), cancels cleanly if shut down while pending,
/// and automatically recreates the owned `IPv4` `default/kubernetes` EndpointSlice as
/// soon as the finalizer is removed over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_batch1_r2_p1_2_finalizer_on_owned_ipv6_endpointslice_does_not_block_startup() {
    let dir = TempDir::new().unwrap();

    // Boot 1: initialize durable store, then seed a RustKube-owned IPv6
    // `default/kubernetes` EndpointSlice guarded by a custom finalizer.
    let h1 = SingleNodeServer::start(durable_cfg(dir.path(), "es-finalizer-node"))
        .await
        .unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let auth = Some((admin_cert.as_str(), admin_key.as_str()));

    let (st, body) = raw_https_request(
        h1.local_addr(),
        "DELETE",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "delete initial slice: {body}");

    let owned_v6_with_finalizer = r#"{
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "finalizers": ["example.com/hold-ipv6-slice"],
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "rustkube-apiserver"
            }
        },
        "addressType": "IPv6",
        "endpoints": [{"addresses": ["2001:db8::9"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }"#;
    let (st, created_body) = raw_https_post_json(
        h1.local_addr(),
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        &ca_pem,
        auth,
        owned_v6_with_finalizer,
    )
    .await;
    assert_eq!(
        st, 201,
        "create owned IPv6 slice with finalizer: {created_body}"
    );
    let owned_v6_uid =
        serde_json::from_str::<serde_json::Value>(&created_body).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
    h1.shutdown().await.unwrap();

    // Boot 2: startup MUST succeed even though DELETE leaves the slice terminating.
    let mut cfg2 = durable_cfg(dir.path(), "es-finalizer-node");
    cfg2.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg2.node_ip = "192.0.2.10".parse().unwrap();
    let h2 = SingleNodeServer::start(cfg2)
        .await
        .expect("startup with finalizer on owned IPv6 EndpointSlice must not fail");
    let h2_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h2.local_addr().port(),
    );
    let (st, ready_body) = raw_https_get(h2_local, "/readyz", &ca_pem, auth).await;
    assert_eq!(
        st, 200,
        "HTTPS /readyz while finalizer pending: {ready_body}"
    );

    let (st, pending_body) = raw_https_get(
        h2_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET terminating owned IPv6 slice: {pending_body}");
    let pj: serde_json::Value = serde_json::from_str(&pending_body).unwrap();
    assert_eq!(pj["metadata"]["uid"], owned_v6_uid);
    assert_eq!(pj["addressType"], "IPv6");
    assert!(
        pj["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|ts| !ts.is_empty()),
        "bootstrap must have initiated deletion (deletionTimestamp set): {pending_body}"
    );
    // Shut down while still terminating to confirm the background reconciler cancels cleanly.
    h2.shutdown().await.unwrap();

    // Boot 3: restart with the slice ALREADY terminating (`deletionTimestamp` already set),
    // verify HTTPS still starts cleanly, then remove the finalizer over HTTPS and confirm
    // the owned IPv4 `default/kubernetes` EndpointSlice is automatically recreated.
    let mut cfg3 = durable_cfg(dir.path(), "es-finalizer-node");
    cfg3.bind_addr = "0.0.0.0:0".parse().unwrap();
    cfg3.node_ip = "192.0.2.10".parse().unwrap();
    let h3 = SingleNodeServer::start(cfg3)
        .await
        .expect("restart with already-terminating owned IPv6 EndpointSlice must succeed");
    let h3_local = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        h3.local_addr().port(),
    );
    let (st, mut_body) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 200,
        "GET already-terminating slice on boot 3: {mut_body}"
    );
    let mut obj: serde_json::Value = serde_json::from_str(&mut_body).unwrap();
    assert_eq!(obj["metadata"]["uid"], owned_v6_uid);
    assert!(
        obj["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|ts| !ts.is_empty()),
        "slice must still be terminating before finalizer removal: {mut_body}"
    );

    // Delete both `ClusterRole/system:rk-bootstrap` and its binding BEFORE finalizer
    // removal to confirm the internal reconciler does not depend on persisted RBAC
    // (and never recreates the deleted role or binding).
    let (st, del_cr_body) = raw_https_request(
        h3_local,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:rk-bootstrap",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        st, 200,
        "delete ClusterRole/system:rk-bootstrap: {del_cr_body}"
    );
    let (st, del_crb_body) = raw_https_request(
        h3_local,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-bootstrap",
        &ca_pem,
        auth,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        st, 200,
        "delete ClusterRoleBinding/system:rk-bootstrap: {del_crb_body}"
    );
    let boot_cert = h3
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let boot_auth = Some((boot_cert.cert_pem.as_str(), boot_cert.key_pem.as_str()));
    wait_until(
        "external RBAC snapshot revokes system:rk-bootstrap EndpointSlice access",
        || async {
            let (st, _) = raw_https_get(
                h3_local,
                "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
                &ca_pem,
                boot_auth,
            )
            .await;
            st == 403
        },
    )
    .await;

    // Clear the finalizer over HTTPS via PUT.
    obj["metadata"]["finalizers"] = serde_json::json!([]);
    let put_payload = serde_json::to_string(&obj).unwrap();
    let (st, put_body) = raw_https_http1_write(
        h3_local,
        "PUT",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        "application/json",
        &ca_pem,
        auth,
        &put_payload,
    )
    .await;
    assert_eq!(st, 200, "remove finalizer via PUT: {put_body}");

    // Background reconciler must watch the deletion complete and recreate the IPv4 slice.
    let expected_port = i64::from(h3.local_addr().port());
    wait_until(
        "owned IPv4 kubernetes EndpointSlice recreated after finalizer removal",
        || async {
            let (st, body) = raw_https_get(
                h3_local,
                "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
                &ca_pem,
                auth,
            )
            .await;
            if st != 200 {
                return false;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
                return false;
            };
            v["addressType"] == "IPv4"
                && v["metadata"]["uid"].as_str() != Some(owned_v6_uid.as_str())
        },
    )
    .await;

    let (st, recreated_body) = raw_https_get(
        h3_local,
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(st, 200, "GET recreated IPv4 slice: {recreated_body}");
    let oj: serde_json::Value = serde_json::from_str(&recreated_body).unwrap();
    assert_ne!(oj["metadata"]["uid"].as_str(), Some(owned_v6_uid.as_str()));
    assert_eq!(oj["addressType"], "IPv4");
    assert!(
        oj["metadata"]["deletionTimestamp"].is_null(),
        "recreated IPv4 slice must not be terminating: {oj}"
    );
    assert_eq!(
        oj["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "rustkube-apiserver"
    );
    assert_eq!(oj["endpoints"][0]["addresses"][0], "192.0.2.10");
    assert_eq!(oj["ports"][0]["port"], expected_port);

    // Deleted ClusterRole/ClusterRoleBinding for `system:rk-bootstrap` must remain absent (404).
    let (st, cr_body) = raw_https_get(
        h3_local,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:rk-bootstrap",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 404,
        "deleted ClusterRole/system:rk-bootstrap must stay 404: {cr_body}"
    );
    let (st, crb_body) = raw_https_get(
        h3_local,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:rk-bootstrap",
        &ca_pem,
        auth,
    )
    .await;
    assert_eq!(
        st, 404,
        "deleted ClusterRoleBinding/system:rk-bootstrap must stay 404: {crb_body}"
    );
    h3.shutdown().await.unwrap();
}
