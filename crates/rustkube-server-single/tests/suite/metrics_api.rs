//! Built-in `metrics.k8s.io/v1beta1` and aggregated APIServices over HTTPS:
//! takeover/restore, WebSocket upgrade splicing and sidecar pod metrics.

use super::*;

/// A TLS connection (ALPN `http/1.1`) to the server at `addr`, verified
/// against `ca_pem` as `localhost`, optionally with a client certificate.
async fn tls_connect_h1(
    addr: SocketAddr,
    ca_pem: &str,
    client_cert_pem: Option<(&str, &str)>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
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
    let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Built-in metrics.k8s.io/v1beta1 (`node_metrics`, build-graph `rk-metrics-api`)
// ---------------------------------------------------------------------------

/// The shipped server serves `metrics.k8s.io/v1beta1` end to end over HTTPS:
/// discovery, live `NodeMetrics` of the local node (host cgroup v2 root),
/// exact `--fake-runtime` `PodMetrics` (requests as usage), RBAC `403` for a
/// user without metrics access, and `--no-metrics-api` removes the group.
/// The built-in group is on by default (`--enable-metrics-api` is a no-op).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_api_serves_node_and_pod_metrics_over_https() {
    const GV: &str = "/apis/metrics.k8s.io/v1beta1";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "metrics-node".to_owned();
    cfg.enable_metrics_api = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin = (admin.cert_pem.clone(), admin.key_pem.to_string());
    let admin = Some((admin.0.as_str(), admin.1.as_str()));
    let get_json = |path: String| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };

    let (code, apis) = get_json("/apis".to_owned()).await;
    assert_eq!(code, 200);
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "metrics.k8s.io"
                && g["preferredVersion"]["version"] == "v1beta1"),
        "metrics.k8s.io missing from /apis: {apis}"
    );
    let (code, rl) = get_json(GV.to_owned()).await;
    assert_eq!(code, 200, "{rl}");
    let names: Vec<_> = rl["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["nodes", "pods"]);

    // A pod with requests: the fake runtime reports them as its usage.
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let mut pod = sample_pod("default", "metered");
    let mut requests = BTreeMap::new();
    requests.insert("cpu".to_owned(), Quantity::parse("300m").unwrap());
    requests.insert("memory".to_owned(), Quantity::parse("48Mi").unwrap());
    if let Some(c) = pod.0.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.resources.requests = Some(requests);
    }
    remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, "default", "metered", Duration::from_secs(20)).await;

    let deadline = Instant::now() + Duration::from_secs(30);
    let pm = loop {
        let (code, pm) = get_json(format!("{GV}/namespaces/default/pods/metered")).await;
        if code == 200 {
            break pm;
        }
        assert!(Instant::now() < deadline, "no PodMetrics: {code} {pm}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert_eq!(pm["kind"], "PodMetrics");
    let usage = &pm["containers"][0]["usage"];
    assert_eq!(pm["containers"][0]["name"], "app");
    let q = |v: &serde_json::Value| Quantity::parse(v.as_str().unwrap()).unwrap();
    assert_eq!(q(&usage["cpu"]).as_milli_i64(), Some(300), "{pm}");
    assert_eq!(q(&usage["memory"]).as_bytes_i64(), Some(48 << 20), "{pm}");

    let (code, nm) = get_json(format!("{GV}/nodes/metrics-node")).await;
    assert_eq!(code, 200, "{nm}");
    assert_eq!(nm["kind"], "NodeMetrics");
    assert!(
        q(&nm["usage"]["memory"]).as_bytes_i64().unwrap() > 0,
        "{nm}"
    );
    let (code, list) = get_json(format!("{GV}/pods?labelSelector=absent%3Dx")).await;
    assert_eq!(
        (code, list["items"].as_array().map(Vec::len)),
        (200, Some(0))
    );

    // No metrics RBAC: 403 Forbidden.
    let bob = handle
        .pki()
        .issue_client_cert("metrics-bob", vec!["system:authenticated".to_owned()])
        .unwrap();
    let bob_key = bob.key_pem.to_string();
    for path in [
        format!("{GV}/nodes"),
        format!("{GV}/namespaces/default/pods"),
    ] {
        let (code, body) =
            raw_https_get(addr, &path, &ca_pem, Some((&bob.cert_pem, &bob_key))).await;
        assert_eq!(code, 403, "{path}: {body}");
        assert!(body.contains("metrics.k8s.io"), "{body}");
    }
    handle.shutdown().await.unwrap();

    // `--no-metrics-api`: the group is not served.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_metrics_api = false;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let (code, body) = raw_https_get(
        h2.local_addr(),
        "/apis",
        &ca2,
        Some((&a2.cert_pem, &a2_key)),
    )
    .await;
    assert_eq!(code, 200);
    assert!(!body.contains("metrics.k8s.io"), "{body}");
    let (code, _) = raw_https_get(h2.local_addr(), GV, &ca2, Some((&a2.cert_pem, &a2_key))).await;
    assert_eq!(code, 404);
    h2.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// metrics.k8s.io R2 (Astra R1 P1 #1 / #3): yielding to a user APIService,
// native sidecars / init / ephemeral containers in PodMetrics
// ---------------------------------------------------------------------------

#[test]
fn base64_std_matches_rfc4648_vectors() {
    for (raw, enc) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64_std(raw.as_bytes()), enc);
    }
}

/// A metrics-server stand-in: HTTPS with a certificate for
/// `metrics-server.kube-system.svc` from its own CA, serving the
/// group-version document, a `NodeMetricsList` of `remote-node` and OpenAPI;
/// it records every proxied `X-Remote-User` with the path.
struct MockMetricsServer {
    addr: SocketAddr,
    ca_pem: String,
    seen: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

const MOCK_GV: &str = "/apis/metrics.k8s.io/v1beta1";

fn mock_metrics_reply(path: &str) -> (u16, serde_json::Value) {
    let res = |name: &str, kind: &str, namespaced: bool| {
        serde_json::json!({"name": name, "singularName": "", "namespaced": namespaced,
            "kind": kind, "verbs": ["get", "list"], "categories": ["remote"]})
    };
    match path {
        MOCK_GV => (
            200,
            serde_json::json!({"kind": "APIResourceList", "apiVersion": "v1",
                "groupVersion": "metrics.k8s.io/v1beta1",
                "resources": [res("nodes", "NodeMetrics", false), res("pods", "PodMetrics", true)]}),
        ),
        "/apis/metrics.k8s.io/v1beta1/nodes" => (
            200,
            serde_json::json!({"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {},
                "items": [{"metadata": {"name": "remote-node",
                                        "creationTimestamp": "2026-12-06T00:00:00Z"},
                           "timestamp": "2026-12-06T00:00:00Z", "window": "20s",
                           "usage": {"cpu": "7m", "memory": "7Mi"}}]}),
        ),
        "/openapi/v2" => (
            200,
            serde_json::json!({"swagger": "2.0",
                "info": {"title": "metrics-server", "version": "v0.7"},
                "paths": {}, "definitions": {}}),
        ),
        "/openapi/v3" => (200, serde_json::json!({"paths": {}})),
        _ => (
            404,
            serde_json::json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
                "reason": "NotFound", "code": 404}),
        ),
    }
}

/// The mock's `virtctl console`-like subresource: a `websocket` upgrade
/// is answered `101` and the upgraded stream greets the client, then
/// echoes every chunk back upper-cased (both directions observable).
const MOCK_CONSOLE: &str = "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods/vm/console";
const MOCK_CONSOLE_GREETING: &[u8] = b"console-ready\n";

fn mock_upgrade_echo(
    mut req: Request<hyper::body::Incoming>,
) -> Option<hyper::Response<http_body_util::Full<Bytes>>> {
    let websocket = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !websocket || req.uri().path() != MOCK_CONSOLE {
        return None;
    }
    let on = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let Ok(up) = on.await else {
            return;
        };
        let mut io = TokioIo::new(up);
        if io.write_all(MOCK_CONSOLE_GREETING).await.is_err() {
            return;
        }
        let mut buf = [0u8; 1024];
        loop {
            let n = match io.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let Some(chunk) = buf.get(..n) else {
                return;
            };
            if io.write_all(&chunk.to_ascii_uppercase()).await.is_err() {
                return;
            }
        }
    });
    Some(
        hyper::Response::builder()
            .status(101)
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap(),
    )
}

impl MockMetricsServer {
    async fn start() -> Self {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig {
                common_name: "mock-metrics-server-ca".to_owned(),
                organization: None,
                ..rk_authn::CaBootstrapConfig::default()
            },
            &rk_authn::SystemClock,
        )
        .unwrap();
        let leaf = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::server(
                    "metrics-server",
                    vec!["metrics-server.kube-system.svc".to_owned()],
                    Vec::new(),
                ),
                &rk_authn::SystemClock,
            )
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let log = Arc::clone(&log);
                            async move {
                                let user = req
                                    .headers()
                                    .get("x-remote-user")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                let path = req.uri().path().to_owned();
                                log.lock().unwrap().push((user, path.clone()));
                                if let Some(resp) = mock_upgrade_echo(req) {
                                    return Ok(resp);
                                }
                                let (code, body) = mock_metrics_reply(&path);
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(code)
                                        .header("content-type", "application/json")
                                        .body(http_body_util::Full::new(Bytes::from(
                                            body.to_string(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Self {
            addr,
            ca_pem: ca.cert_pem().to_owned(),
            seen,
            task,
        }
    }

    fn saw(&self, user: &str, path: &str) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|(u, p)| u == user && p == path)
    }
}

impl Drop for MockMetricsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The names of a `*List` document's items.
fn item_names(v: &serde_json::Value) -> Vec<String> {
    v["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i["metadata"]["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Astra R1 P1 #1: the SHIPPED server's aggregation layer lets a user
/// `v1beta1.metrics.k8s.io` APIService (metrics-server) take the built-in
/// metrics API over through the real HTTPS listener — requests proxied with
/// the caller's identity, discovery from the extension — and deleting the
/// APIService restores built-in serving. `--no-aggregation` removes
/// `apiregistration.k8s.io`. Both servers serve the built-in (the default;
/// set explicitly here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_apiservice_takes_over_and_restores_builtin_over_https() {
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "agg-node".to_owned();
    cfg.enable_metrics_api = true;
    // Upstream endpoint resolution never dials loopback; the mock listens
    // there, so the Service resolves statically (the Service must exist).
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));
    let get = |path: &'static str| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };
    let wait = |what: &'static str, path: &'static str, want: &'static str| {
        let get = &get;
        async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                let (code, v) = get(path).await;
                if code == 200 && item_names(&v) == [want] {
                    return v;
                }
                assert!(
                    Instant::now() < deadline,
                    "{what}: GET {path} never listed {want}: {code} {v}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };

    // The aggregation layer is served, and the built-in metrics API is its
    // local, automanaged `onstart` APIService.
    let (code, apis) = get("/apis").await;
    assert_eq!(code, 200);
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "apiregistration.k8s.io"),
        "{apis}"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let local = loop {
        let (code, a) = get(APISERVICE).await;
        let available = a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Local");
        if code == 200 && available {
            break a;
        }
        assert!(Instant::now() < deadline, "no local APIService: {code} {a}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(
        local["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"],
        "onstart"
    );
    assert!(
        local["spec"]
            .get("service")
            .is_none_or(serde_json::Value::is_null)
    );
    wait("built-in", NODES, "agg-node").await;

    // metrics-server's Service + APIService take the group-version over.
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let mut a = local.clone();
    a["metadata"]["labels"]["k8s-app"] = serde_json::json!("metrics-server");
    a["spec"]["service"] =
        serde_json::json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
    a["spec"]["caBundle"] = serde_json::json!(base64_std(ext.ca_pem.as_bytes()));
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        APISERVICE,
        "application/json",
        &ca_pem,
        admin,
        &a.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    wait("takeover", NODES, "remote-node").await;
    assert!(
        ext.saw("metrics-admin", NODES),
        "proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert_eq!(
        rl["resources"][0]["categories"],
        serde_json::json!(["remote"])
    );
    // The availability controller marks it `Passed` (asynchronously: the
    // route switches as soon as the spec names the Service).
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, a) = get(APISERVICE).await;
        let passed = a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Passed");
        if code == 200 && passed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "never Available/Passed: {code} {a}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Deleting the APIService hands the group-version back to the built-in.
    let (code, body) = raw_https_request(addr, "DELETE", APISERVICE, &ca_pem, admin, &[])
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    wait("restored", NODES, "agg-node").await;
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert!(
        rl["resources"].as_array().unwrap().iter().all(|r| r
            .get("categories")
            .is_none_or(|c| c != &serde_json::json!(["remote"]))),
        "{rl}"
    );
    handle.shutdown().await.unwrap();

    // `--no-aggregation`: no apiregistration.k8s.io, metrics still built in.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_aggregation = false;
    cfg2.enable_metrics_api = true;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let (code, body) = raw_https_get(
        h2.local_addr(),
        "/apis",
        &ca2,
        Some((&a2.cert_pem, &a2_key)),
    )
    .await;
    assert_eq!(code, 200);
    assert!(!body.contains("apiregistration.k8s.io"), "{body}");
    assert!(body.contains("metrics.k8s.io"), "{body}");
    h2.shutdown().await.unwrap();
}

/// Astra R2 P1 #3: an aggregated APIService answering `101 Switching
/// Protocols` (a `virtctl console`-like WebSocket subresource) gets a
/// working bidirectional stream through the SHIPPED HTTPS listener — Hyper
/// serves the client connection with upgrades, so the proxy can splice it
/// to the extension's upgraded connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregated_apiservice_websocket_upgrade_is_spliced_over_https() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "upgrade-node".to_owned();
    // Takes over the built-in's local `onstart` APIService (opt-in).
    cfg.enable_metrics_api = true;
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("console-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));

    // Hand `v1beta1.metrics.k8s.io` to the mock extension.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut local = loop {
        let (code, body) = raw_https_get(addr, APISERVICE, &ca_pem, admin).await;
        if code == 200 {
            break serde_json::from_str::<serde_json::Value>(&body).unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "no local APIService: {code} {body}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    local["spec"]["service"] =
        serde_json::json!({"namespace": "kube-system", "name": "metrics-server", "port": 443});
    local["spec"]["caBundle"] = serde_json::json!(base64_std(ext.ca_pem.as_bytes()));
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        APISERVICE,
        "application/json",
        &ca_pem,
        admin,
        &local.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let (code, body) = raw_https_get(addr, NODES, &ca_pem, admin).await;
        let v = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
        if code == 200 && item_names(&v) == ["remote-node"] {
            break;
        }
        assert!(Instant::now() < deadline, "never proxied: {code} {body}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // The WebSocket handshake through the shipped HTTPS listener.
    let tls = tls_connect_h1(addr, &ca_pem, admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.with_upgrades().await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(MOCK_CONSOLE)
        .header("host", format!("127.0.0.1:{}", addr.port()))
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req))
        .await
        .expect("101 in time")
        .unwrap();
    assert_eq!(resp.status().as_u16(), 101, "{:?}", resp.headers());
    assert_eq!(
        resp.headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok()),
        Some("websocket")
    );
    let upgraded = tokio::time::timeout(Duration::from_secs(15), hyper::upgrade::on(resp))
        .await
        .expect("upgrade in time")
        .expect("client connection upgraded");
    let mut io = TokioIo::new(upgraded);
    let io_deadline = Duration::from_secs(15);

    // Backend → client first (unprompted), then client → backend → client,
    // twice: the splice carries both directions for the stream's lifetime.
    let mut greeting = vec![0u8; MOCK_CONSOLE_GREETING.len()];
    tokio::time::timeout(io_deadline, io.read_exact(&mut greeting))
        .await
        .expect("greeting in time")
        .unwrap();
    assert_eq!(greeting, MOCK_CONSOLE_GREETING);
    for msg in [&b"ping-1"[..], &b"console input 2"[..]] {
        io.write_all(msg).await.unwrap();
        io.flush().await.unwrap();
        let mut echo = vec![0u8; msg.len()];
        tokio::time::timeout(io_deadline, io.read_exact(&mut echo))
            .await
            .expect("echo in time")
            .unwrap();
        assert_eq!(echo, msg.to_ascii_uppercase());
    }
    assert!(
        ext.saw("console-admin", MOCK_CONSOLE),
        "upgrade proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    drop(io);
    handle.shutdown().await.unwrap();
}

/// Default-on regression (supersedes B1's default-off): the default
/// `ServerConfig` serves the built-in `metrics.k8s.io/v1beta1` — the
/// `kubectl top`-shaped `NodeMetrics` / `PodMetrics` lists, discovery,
/// OpenAPI v2 / v3 and the local automanaged `onstart`
/// `v1beta1.metrics.k8s.io` (`Available=True/Local`). A stock
/// metrics-server `APIService` CREATE (Helm / `kubectl create`; no
/// `409 AlreadyExists` collision) takes the group over through the
/// aggregation layer — proxied, `Available=True/Passed`, never
/// `MissingEndpoints`, the controller never takes it back — and deleting it
/// brings the built-in (and its local `APIService`) back. `--no-metrics-api`
/// (`enable_metrics_api = false`) keeps the group out of `/apis`, OpenAPI
/// and the APIService list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_api_is_on_by_default_and_yields_to_an_external_apiservice() {
    const APISERVICES: &str = "/apis/apiregistration.k8s.io/v1/apiservices";
    const APISERVICE: &str = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    const NODES: &str = "/apis/metrics.k8s.io/v1beta1/nodes";
    const PODS: &str = "/apis/metrics.k8s.io/v1beta1/pods";
    let has_metrics_group = |apis: &serde_json::Value| {
        apis["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|g| g["name"] == "metrics.k8s.io")
    };
    let has_condition = |a: &serde_json::Value, reason: &str| {
        a["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Available" && c["status"] == "True" && c["reason"] == reason)
    };
    let ext = MockMetricsServer::start().await;
    let dir = TempDir::new().unwrap();
    assert!(ServerConfig::new(dir.path()).enable_metrics_api);
    let mut cfg = ServerConfig::for_tests(dir.path());
    assert!(
        cfg.enable_metrics_api,
        "built-in metrics.k8s.io is on by default"
    );
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "default-node".to_owned();
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext.addr.port(),
        },
    )));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));
    let get = |path: &'static str| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };
    // The local built-in `APIService`: automanaged `onstart`, no Service,
    // `Available=True/Local` (waits for the aggregation pass).
    let local_api_service = |what: &'static str| {
        let get = &get;
        async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                let (code, a) = get(APISERVICE).await;
                let local = a["metadata"]["labels"]["kube-aggregator.kubernetes.io/automanaged"]
                    == "onstart"
                    && a["spec"]
                        .get("service")
                        .is_none_or(serde_json::Value::is_null);
                if code == 200 && local && has_condition(&a, "Local") {
                    return a;
                }
                assert!(
                    Instant::now() < deadline,
                    "{what}: no local APIService: {code} {a}"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };
    let wait_nodes = |what: &'static str, want: &'static str| {
        let get = &get;
        async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                let (code, v) = get(NODES).await;
                if code == 200 && item_names(&v) == [want] {
                    return v;
                }
                assert!(
                    Instant::now() < deadline,
                    "{what}: never listed {want}: {code} {v}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };

    // Default on: discovery, OpenAPI, the local APIService and the
    // `kubectl top node` / `top pod -A` lists.
    let local = local_api_service("default").await;
    let (code, list) = get(APISERVICES).await;
    assert_eq!(code, 200, "{list}");
    assert!(
        item_names(&list)
            .iter()
            .any(|n| n == "v1beta1.metrics.k8s.io"),
        "{list}"
    );
    let (code, apis) = get("/apis").await;
    assert_eq!(code, 200);
    assert!(has_metrics_group(&apis), "{apis}");
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    let names: Vec<_> = rl["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert_eq!(names, ["nodes", "pods"]);
    let (code, v2) = get("/openapi/v2").await;
    assert_eq!(code, 200);
    assert!(
        v2["paths"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.starts_with("/apis/metrics.k8s.io/v1beta1/")),
        "metrics.k8s.io missing from /openapi/v2"
    );
    let (code, v3) = get("/openapi/v3").await;
    assert_eq!(code, 200);
    assert!(
        v3["paths"].get("apis/metrics.k8s.io/v1beta1").is_some(),
        "{v3}"
    );
    let nm = wait_nodes("built-in", "default-node").await;
    assert_eq!(nm["kind"], "NodeMetricsList", "{nm}");
    let usage = &nm["items"][0]["usage"];
    assert!(
        usage["cpu"].is_string() && usage["memory"].is_string(),
        "{nm}"
    );
    let (code, pm) = get(PODS).await;
    assert_eq!(code, 200, "{pm}");
    assert_eq!(pm["kind"], "PodMetricsList", "{pm}");

    // metrics-server's Service + APIService CREATE (as Helm / `kubectl
    // create` send it): replaces the local one, no collision.
    let svc = serde_json::json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "metrics-server", "namespace": "kube-system"},
        "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 4443}]}});
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/kube-system/services",
        &ca_pem,
        admin,
        &svc.to_string(),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let apiservice = serde_json::json!({"apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {"name": "v1beta1.metrics.k8s.io", "labels": {"k8s-app": "metrics-server"}},
        "spec": {"group": "metrics.k8s.io", "version": "v1beta1",
            "groupPriorityMinimum": 100, "versionPriority": 100,
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443},
            "caBundle": base64_std(ext.ca_pem.as_bytes())}});
    let (code, body) =
        raw_https_post_json(addr, APISERVICES, &ca_pem, admin, &apiservice.to_string()).await;
    assert_eq!(code, 201, "{body}");
    wait_nodes("takeover", "remote-node").await;
    assert!(
        ext.saw("metrics-admin", NODES),
        "proxied as the caller: {:?}",
        ext.seen.lock().unwrap()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let a = loop {
        let (code, a) = get(APISERVICE).await;
        if code == 200 && has_condition(&a, "Passed") {
            break a;
        }
        assert!(
            Instant::now() < deadline,
            "never Available/Passed: {code} {a}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(!a.to_string().contains("MissingEndpoints"), "{a}");
    assert_ne!(a["metadata"]["uid"], local["metadata"]["uid"], "{a}");
    assert!(
        a["metadata"]["labels"]
            .get("kube-aggregator.kubernetes.io/automanaged")
            .is_none(),
        "{a}"
    );
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert_eq!(
        rl["resources"][0]["categories"],
        serde_json::json!(["remote"])
    );
    // Aggregation passes (10s resync) never take it back.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let (code, still) = get(APISERVICE).await;
    assert_eq!(code, 200);
    assert_eq!(still["metadata"]["uid"], a["metadata"]["uid"], "{still}");
    assert_eq!(item_names(&get(NODES).await.1), ["remote-node"]);
    // A second create is the usual `409 AlreadyExists`.
    let (code, body) =
        raw_https_post_json(addr, APISERVICES, &ca_pem, admin, &apiservice.to_string()).await;
    assert_eq!(code, 409, "{body}");

    // Deleting it brings the built-in back: local APIService and serving.
    let (code, body) = raw_https_request(addr, "DELETE", APISERVICE, &ca_pem, admin, &[])
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    let back = local_api_service("restored").await;
    assert_ne!(back["metadata"]["uid"], a["metadata"]["uid"], "{back}");
    wait_nodes("restored", "default-node").await;
    let (code, rl) = get(MOCK_GV).await;
    assert_eq!(code, 200, "{rl}");
    assert!(
        rl["resources"].as_array().unwrap().iter().all(|r| r
            .get("categories")
            .is_none_or(|c| c != &serde_json::json!(["remote"]))),
        "{rl}"
    );
    handle.shutdown().await.unwrap();

    // `--no-metrics-api`: absent from discovery, OpenAPI and APIServices.
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.storage = StorageMode::Ephemeral;
    cfg2.enable_metrics_api = false;
    let h2 = SingleNodeServer::start(cfg2).await.unwrap();
    let addr2 = h2.local_addr();
    let ca2 = h2.pki().ca_cert_pem().to_owned();
    let a2 = h2
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let a2_key = a2.key_pem.to_string();
    let a2 = Some((a2.cert_pem.as_str(), a2_key.as_str()));
    let get2 = |path: &'static str| {
        let ca2 = ca2.clone();
        async move {
            let (code, body) = raw_https_get(addr2, path, &ca2, a2).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };
    // Autoregistration has run (`v1.apps` is local), yet there is no local
    // `v1beta1.metrics.k8s.io` and the group is in no discovery document.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, _) = get2("/apis/apiregistration.k8s.io/v1/apiservices/v1.apps").await;
        if code == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "no local v1.apps: {code}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (code, a) = get2(APISERVICE).await;
    assert_eq!(code, 404, "{a}");
    let (code, apis) = get2("/apis").await;
    assert_eq!(code, 200);
    assert!(!has_metrics_group(&apis), "{apis}");
    let (code, rl) = get2(MOCK_GV).await;
    assert_eq!(code, 404, "{rl}");
    let (code, _) = get2(NODES).await;
    assert_eq!(code, 404);
    let (code, v2) = get2("/openapi/v2").await;
    assert_eq!(code, 200);
    assert!(
        !v2["paths"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.starts_with("/apis/metrics.k8s.io/")),
        "metrics.k8s.io in /openapi/v2"
    );
    let (code, v3) = get2("/openapi/v3").await;
    assert_eq!(code, 200);
    assert!(
        v3["paths"].get("apis/metrics.k8s.io/v1beta1").is_none(),
        "{v3}"
    );
    h2.shutdown().await.unwrap();
}

/// Astra R1 P1 #3: `PodMetrics` (through the local node source and the
/// metrics engine) list native sidecars, a pod running only its init
/// container and ephemeral containers, and the pod totals include them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_metrics_include_native_sidecars_and_running_init_containers() {
    use rk_api_core::{ContainerState, ContainerStateRunning, ContainerStatus};
    use rustkube_server_single::node_metrics::{LocalNodeSource, PodLister, UsageMode};

    fn ctr(name: &str, cpu: &str, mem: &str, sidecar: bool) -> Container {
        let mut req = BTreeMap::new();
        req.insert("cpu".to_owned(), Quantity::parse(cpu).unwrap());
        req.insert("memory".to_owned(), Quantity::parse(mem).unwrap());
        let mut c = Container {
            name: name.to_owned(),
            ..Container::default()
        };
        c.resources.requests = Some(req);
        if sidecar {
            c.restart_policy = Some("Always".to_owned());
        }
        c
    }
    fn running(name: &str, id: &str) -> ContainerStatus {
        ContainerStatus {
            name: name.to_owned(),
            container_id: format!("rustkube://{id}"),
            state: ContainerState {
                running: Some(Box::new(ContainerStateRunning {
                    started_at: rk_api_meta::Time::from_unix_seconds(1_000),
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }
    }
    let mut web = Pod::default();
    web.metadata.namespace = "ns".to_owned();
    web.metadata.name = "web".to_owned();
    web.metadata.uid = "uid-web".to_owned();
    web.spec.node_name = "n1".to_owned();
    web.status.phase = "Running".to_owned();
    web.spec.containers = Some(vec![ctr("app", "200m", "64Mi", false)]);
    web.spec.init_containers = vec![ctr("log-shipper", "30m", "16Mi", true)];
    web.status.container_statuses = vec![running("app", "k1-0")];
    web.status.init_container_statuses = vec![running("log-shipper", "k2-0")];
    web.status.ephemeral_container_statuses = vec![running("debugger", "k3-0")];
    let mut seed = Pod::default();
    seed.metadata.namespace = "ns".to_owned();
    seed.metadata.name = "seed".to_owned();
    seed.metadata.uid = "uid-seed".to_owned();
    seed.spec.node_name = "n1".to_owned();
    seed.status.phase = "Pending".to_owned();
    seed.spec.containers = Some(vec![ctr("app", "500m", "256Mi", false)]);
    seed.spec.init_containers = vec![ctr("wait", "40m", "8Mi", false)];
    seed.status.init_container_statuses = vec![running("wait", "k4-0")];
    let pods = vec![web, seed];
    let lister: PodLister = Arc::new(
        move || -> rk_metrics_api::BoxFuture<'static, Option<Vec<Pod>>> {
            let pods = pods.clone();
            Box::pin(async move { Some(pods) })
        },
    );
    // A cgroup v2 root fixture for the node series.
    let root = TempDir::new().unwrap();
    std::fs::write(root.path().join("cpu.stat"), "usage_usec 1000000\n").unwrap();
    std::fs::write(root.path().join("memory.current"), "1073741824\n").unwrap();
    std::fs::write(
        root.path().join("memory.stat"),
        "anon 1\nfile 0\ninactive_file 0\n",
    )
    .unwrap();
    let source = LocalNodeSource::new("n1", root.path().to_path_buf(), UsageMode::Fake, lister);
    let api = rk_metrics_api::MetricsApi::new(rk_metrics_api::MetricsConfig::default())
        .with_source(Arc::new(source));
    api.scrape_now().await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    api.scrape_now().await;

    let web = api.pod("ns", "web").expect("web has PodMetrics");
    let names: Vec<_> = web.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["app", "debugger", "log-shipper"]);
    let mem = |p: &rk_metrics_api::PodUsage, n: &str| {
        p.containers
            .iter()
            .find(|c| c.name == n)
            .map(|c| c.usage.memory_bytes)
    };
    assert_eq!(mem(&web, "log-shipper"), Some(16 << 20));
    // Ephemeral containers have no requests: the fake runtime's default.
    assert_eq!(
        mem(&web, "debugger"),
        Some(rustkube_server_single::node_metrics::FAKE_DEFAULT_MEMORY_BYTES)
    );
    let (cpu, total_mem) = web.totals();
    assert_eq!(
        total_mem,
        (64 << 20) + (16 << 20) + rustkube_server_single::node_metrics::FAKE_DEFAULT_MEMORY_BYTES
    );
    let want_m = 200 + 30 + rustkube_server_single::node_metrics::FAKE_DEFAULT_CPU_MILLI;
    assert!(
        cpu.abs_diff(want_m * 1_000_000) <= 1_000_000,
        "pod CPU {cpu}n vs {want_m}m"
    );

    let seed = api
        .pod("ns", "seed")
        .expect("an init-only pod has PodMetrics");
    let names: Vec<_> = seed.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["wait"]);
    assert_eq!(seed.totals().1, 8 << 20);
}
