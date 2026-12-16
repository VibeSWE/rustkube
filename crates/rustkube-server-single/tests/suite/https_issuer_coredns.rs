//! Shipped HTTPS surface: first-pod h2/HEAD/304 forwarding, runtime anchor exit,
//! review endpoints, service-account issuer discovery and CoreDNS RBAC.

use super::*;

// ---------------------------------------------------------------------------
// first-pod-single-node: the HTTPS layer forwards the pipeline's response
// headers (`Content-Encoding`, `ETag`, ...) with rk-apiserver's 304 / HEAD
// semantics, so real `kubectl` can download and decode gzip-coded OpenAPI
// documents (`kubectl apply` client-side validation).
// ---------------------------------------------------------------------------

/// HTTP/2 over mTLS with ALPN `h2`: `HEAD` returns the response head and
/// whether the stream ended with the HEADERS frame (zero DATA frames).
async fn h2_head_exchange(
    addr: SocketAddr,
    path: &str,
    ca_pem: &str,
    client_cert_pem: (&str, &str),
) -> (u16, hyper::HeaderMap, bool, Bytes) {
    use http_body::Body as _;
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rk_authn::decode_pem_all(client_cert_pem.0, "CERTIFICATE")
            .unwrap()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = rk_authn::decode_pem_single_secret(client_cert_pem.1, "PRIVATE KEY").unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = Box::pin(hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tls),
    ))
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let req = Request::builder()
        .method("HEAD")
        .uri(format!("https://localhost:{}{path}", addr.port()))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .expect("HEAD response head")
        .unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let ended_with_headers = resp.body().is_end_stream();
    let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await
        .expect("HEAD body must end immediately, never stream")
        .unwrap()
        .to_bytes();
    (status, headers, ended_with_headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_pod_https_h2_head_watch_sends_headers_only_and_never_streams() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "head-watch-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let addr = handle.local_addr();

    for _ in 0..3 {
        let (code, headers, ended_with_headers, body) = Box::pin(h2_head_exchange(
            addr,
            "/api/v1/namespaces/default/configmaps?watch=true",
            &kc.ca_cert_pem,
            creds,
        ))
        .await;
        assert_eq!(code, 200, "{headers:?}");
        let ct = headers
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        assert!(ct.starts_with("application/json"), "content-type {ct:?}");
        assert_eq!(
            headers.get("cache-control").map(|v| v.to_str().unwrap()),
            Some("no-cache, private")
        );
        assert!(
            ended_with_headers,
            "HEAD watch must END_STREAM on HEADERS (zero DATA frames): {headers:?}"
        );
        assert!(body.is_empty());
        assert!(headers.get("content-length").is_none(), "{headers:?}");
    }
    // A real GET watch over the same server still streams.
    let (code, _) = raw_https_get(
        addr,
        "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=1",
        &kc.ca_cert_pem,
        Some(creds),
    )
    .await;
    assert_eq!(code, 200);

    handle.shutdown().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_pod_https_forwards_content_encoding_etag_304_and_head() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "openapi-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let proto = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";

    let (code, headers, gz) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto), ("accept-encoding", "gzip")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert_eq!(
        headers.get("content-encoding").map(|v| v.to_str().unwrap()),
        Some("gzip"),
        "gzip-coded body must carry Content-Encoding: gzip ({headers:?})"
    );
    assert_eq!(gz.get(..2), Some(&[0x1f_u8, 0x8b][..]), "body must be gzip");
    let etag_of = |h: &hyper::HeaderMap| {
        h.get("etag")
            .expect("OpenAPI document must carry an ETag")
            .to_str()
            .unwrap()
            .to_owned()
    };
    let gzip_etag = etag_of(&headers);

    // Identity coding without Accept-Encoding: the raw protobuf document,
    // with its own strong ETag (RFC 9110 §8.8.3).
    let (code, headers, plain) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert!(headers.get("content-encoding").is_none());
    assert!(plain.len() > gz.len());
    let etag = etag_of(&headers);
    assert_ne!(etag, gzip_etag);

    // Conditional GET: 304, no body, no Content-Type.
    let (code, headers, body) = raw_https_exchange(
        addr,
        "GET",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto), ("if-none-match", etag.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(code, 304);
    assert!(body.is_empty());
    assert!(headers.get("content-type").is_none());

    // HEAD: GET's Content-Length, no body.
    let (code, headers, body) = raw_https_exchange(
        addr,
        "HEAD",
        "/openapi/v2",
        &kc.ca_cert_pem,
        creds,
        &[("accept", proto)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    assert!(body.is_empty());
    assert_eq!(
        headers
            .get("content-length")
            .map(|v| v.to_str().unwrap().parse::<usize>().unwrap()),
        Some(plain.len())
    );

    handle.shutdown().await.unwrap();
}

/// P1-5 (first-pod R1): `rustkube-server-single --spawn-runtime` supervises
/// its anchor continuously — killing the anchor after the runtime came up
/// makes the server shut down in order and exit NON-zero, with the owned
/// cgroup subtree reaped and no runtime process left behind.
#[test]
fn spawn_runtime_server_exits_nonzero_when_its_anchor_dies() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    let dir = TempDir::new().unwrap();
    let Some(bin) = fake_runtime_bin_dir(dir.path()) else {
        return;
    };
    let cg_parent = dir.path().join("cg");
    std::fs::create_dir_all(cg_parent.join("sibling")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--spawn-runtime",
            "--ephemeral",
            "--no-metrics",
            // Host checks are not what this test is about (non-root CI).
            "--no-preflight",
        ])
        .arg("--bind-addr=127.0.0.1:0")
        .arg(format!("--data-dir={}", dir.path().join("data").display()))
        .arg(format!(
            "--runtime-socket={}",
            dir.path().join("run/rt.sock").display()
        ))
        .arg(format!("--runtime-bin-dir={}", bin.display()))
        .arg(format!("--rt-cgroup-parent={}", cg_parent.display()))
        .arg(format!(
            "--cni-conf-dir={}",
            dir.path().join("cni").display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let ready = loop {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            child.kill().ok();
            panic!(
                "server exited before the runtime was ready: {:?}",
                child.wait_with_output()
            );
        }
        if line.contains("runtime ready") {
            break line.clone();
        }
    };
    let field = |k: &str| {
        ready
            .split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .unwrap_or_else(|| panic!("{k} missing in {ready:?}"))
            .to_owned()
    };
    let anchor: i32 = field("pid=").parse().unwrap();
    let rt_pid: i32 = ready
        .split("rustkube-rt pid=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let owned = PathBuf::from(field("cgroup="));
    assert_eq!(owned.parent(), Some(cg_parent.as_path()));
    assert!(owned.is_dir());

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(anchor).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "server did not shut down after its anchor died"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(
        !status.success(),
        "must exit non-zero: {status:?}\n{stderr}"
    );
    assert!(
        stderr.contains("rustkube-anchor") && stderr.contains("exited unexpectedly"),
        "{stderr}"
    );
    let rt_alive = std::fs::read_to_string(format!("/proc/{rt_pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    });
    assert!(!rt_alive, "rustkube-rt {rt_pid} outlived the server");
    assert!(!owned.exists(), "owned cgroup subtree reaped");
    assert!(
        cg_parent.join("sibling").is_dir(),
        "sibling under the shared parent untouched"
    );
}

/// [R3 P1-3] `SingleNodeServer` enables `authentication.k8s.io/v1` and
/// `authorization.k8s.io/v1` review APIs plus `serviceaccounts/token` so all 6
/// review routes return `201 Created` (never `404 Not Found`) over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_and_authz_review_endpoints_return_201_on_single_node_server() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "r3-auth-review-node"))
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    // 1. SelfSubjectReview (authentication.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authentication.k8s.io/v1/selfsubjectreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["userInfo"]["username"], "kubernetes-admin");

    // 2. SelfSubjectAccessReview (authorization.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"default","verb":"list","resource":"pods"}}}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectAccessReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], true);

    // 3. SelfSubjectRulesReview (authorization.k8s.io/v1) — P1-2 regression:
    //    `AuditingAuthorizer` forwards `rules_for` & `explain_authz`, so
    //    `SelfSubjectRulesReview` over HTTPS returns `incomplete == false` and
    //    non-empty `resourceRules` containing the admin wildcard grant.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"default"}}"#,
    )
    .await;
    assert_eq!(code, 201, "SelfSubjectRulesReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["kind"], "SelfSubjectRulesReview");
    assert!(
        !v["status"]["incomplete"].as_bool().unwrap_or(false),
        "SelfSubjectRulesReview must be complete (incomplete == false): {v}"
    );
    assert!(
        v["status"]["evaluationError"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "SelfSubjectRulesReview must have no evaluationError: {v}"
    );
    let rules = v["status"]["resourceRules"]
        .as_array()
        .expect("SelfSubjectRulesReview must include resourceRules");
    assert!(
        !rules.is_empty(),
        "SelfSubjectRulesReview resourceRules must be non-empty: {v}"
    );
    assert!(
        rules.iter().any(|r| {
            r["verbs"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "*"))
                && r["resources"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "*"))
                && r["apiGroups"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "*"))
        }),
        "expected admin wildcard grant in SelfSubjectRulesReview resourceRules: {v}"
    );

    // 4. SubjectAccessReview & LocalSubjectAccessReview (authorization.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"nobody","resourceAttributes":{"namespace":"default","verb":"delete","resource":"secrets"}}}"#,
    )
    .await;
    assert_eq!(code, 201, "SubjectAccessReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], false);

    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authorization.k8s.io/v1/namespaces/default/localsubjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview","metadata":{"namespace":"default"},"spec":{"user":"nobody","resourceAttributes":{"namespace":"default","verb":"delete","resource":"secrets"}}}"#,
    )
    .await;
    assert_eq!(
        code, 201,
        "LocalSubjectAccessReview must return 201: {body}"
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["allowed"], false);

    // 5. TokenRequest + TokenReview (authentication.k8s.io/v1)
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest must return 201: {body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = tr["status"]["token"].as_str().expect("issued SA JWT");

    let rev_req = serde_json::json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "spec": { "token": token }
    })
    .to_string();
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/authentication.k8s.io/v1/tokenreviews",
        &kc.ca_cert_pem,
        creds,
        &rev_req,
    )
    .await;
    assert_eq!(code, 201, "TokenReview must return 201: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"]["authenticated"], true, "{v}");
    assert_eq!(
        v["status"]["user"]["username"],
        "system:serviceaccount:default:default"
    );

    // P1-3 regression: verify no `ApiPipeline <-> ChainAuthenticator` Arc cycle
    // leaks the external pipeline on `SingleNodeServer` shutdown.
    let weak_pipeline = std::sync::Arc::downgrade(handle.pipeline());
    handle.shutdown().await.unwrap();
    assert!(
        weak_pipeline.upgrade().is_none(),
        "external ApiPipeline must be completely dropped after SingleNodeServer shutdown"
    );
}

/// Regression for upstream `test/cmd/authorization.sh` (`run_authorization_tests`):
/// `curl -H "Content-Type:" .../apis/authorization.k8s.io/v1/subjectaccessreviews`
/// checks `grep -q '"allowed": true'` on the HTTP response body. Over the real
/// `SingleNodeServer` HTTPS endpoint, `curl` / `Wget` / `Mozilla/5.0` user agents
/// receive pretty-printed JSON by default, `?pretty=false` overrides the UA
/// heuristic, and programmatic user agents (`kubectl/...`) receive compact JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sar_pretty_prints_for_curl_user_agent_on_single_node_server() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "sar-pretty-ua-node"))
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    // Admin group `system:masters` is always allowed, mirroring the `allowed: true`
    // outcome asserted by `run_authorization_tests`.
    let sar_body = Bytes::from_static(
        br#"{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "kubernetes-admin",
    "groups": ["system:masters"],
    "resourceAttributes": {
      "namespace": "ns",
      "verb": "create",
      "group": "autoscaling",
      "resource": "horizontalpodautoscalers"
    }
  }
}"#,
    );

    // 1. Exact `curl -H "Content-Type:"` request (no Content-Type header, Accept: */*).
    let (code, _headers, body) = raw_https_exchange_body(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        &[("accept", "*/*"), ("user-agent", "curl/8.5.0")],
        sar_body.clone(),
    )
    .await
    .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(code, 201, "{text}");
    assert!(
        text.contains("\"allowed\": true"),
        "curl UA must receive pretty-printed JSON matching `grep '\"allowed\": true'`, got:\n{text}"
    );

    // 2. Explicit `?pretty=false` overrides the `curl` User-Agent heuristic.
    let (code, _headers, body) = raw_https_exchange_body(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/subjectaccessreviews?pretty=false",
        &kc.ca_cert_pem,
        creds,
        &[("accept", "*/*"), ("user-agent", "curl/8.5.0")],
        sar_body.clone(),
    )
    .await
    .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(code, 201, "{text}");
    assert!(
        text.contains("\"allowed\":true") && !text.contains("\"allowed\": true"),
        "`?pretty=false` must override curl UA to compact JSON, got:\n{text}"
    );

    // 3. Non-human User-Agent (`kubectl`) gets compact JSON by default.
    let (code, _headers, body) = raw_https_exchange_body(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        &kc.ca_cert_pem,
        creds,
        &[
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("user-agent", "kubectl/v1.37.3 (linux/amd64)"),
        ],
        sar_body,
    )
    .await
    .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(code, 201, "{text}");
    assert!(
        text.contains("\"allowed\":true") && !text.contains("\"allowed\": true"),
        "kubectl UA must receive compact JSON by default, got:\n{text}"
    );

    handle.shutdown().await.unwrap();
}

/// Fetches an `https://<host>:<port><path>` URL directly by connecting to the
/// advertised `<host>:<port>` and verifying the server TLS certificate against
/// `<host>` (IP or DNS SAN) and `ca_pem`.
async fn raw_https_fetch_url(
    url: &str,
    ca_pem: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, hyper::HeaderMap, Bytes), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("expected https:// URL, got {url:?}"))?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |idx| rest.split_at(idx));
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unclosed IPv6 host in {url:?}"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("missing port in {url:?}"))?;
        (v6, port)
    } else {
        authority
            .rsplit_once(':')
            .ok_or_else(|| format!("missing port in {url:?}"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port in {url:?}: {e}"))?;
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|e| format!("expected IP host in {url:?}: {e}"))?;

    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").map_err(|e| e.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| e.to_string())?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(SocketAddr::new(ip, port))
        .await
        .map_err(|e| format!("connect {ip}:{port} for {url}: {e}"))?;
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| format!("server_name {host:?}: {e}"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake to {url}: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req_b = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", authority);
    for (k, v) in extra_headers {
        req_b = req_b.header(*k, *v);
    }
    let req = req_b
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, headers, body))
}

/// Audit round 2 DO1: the shipped server serves ServiceAccount issuer
/// discovery (upstream `pkg/routes/openidmetadata.go`) to a ServiceAccount
/// token holder over HTTPS, honours `--service-account-issuer` /
/// `--service-account-jwks-uri`, advertises a reachable TLS-verifiable
/// `jwks_uri` (P1-4), publishes the operations in `/openapi/v2` and
/// `/openapi/v3` (P1-5), verifies tokens minted with its SPKI-sha256 `kid`
/// (and second accepted issuer), and rejects tokens with an unknown legacy
/// RFC 7638 thumbprint `kid` with 401 (P0-1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do1_service_account_issuer_discovery_over_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "do1-oidc-node");
    cfg.service_account_issuers = vec![
        "https://kubernetes.default.svc".to_owned(),
        "https://old-issuer.example".to_owned(),
    ];
    let external_host = cfg.external_host();
    assert_eq!(
        external_host, "127.0.0.1",
        "loopback bind must advertise 127.0.0.1, never an unbound host IP"
    );
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "TokenRequest: {body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = tr["status"]["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token}");
    let auth = [("authorization", bearer.as_str())];

    // Discovery document, as the ServiceAccount.
    let (code, hdrs, body) = raw_https_exchange(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &auth,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(hdrs["content-type"], "application/json");
    assert_eq!(hdrs["cache-control"], "public, max-age=3600");
    let disc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let expected_jwks_uri = format!("https://{external_host}:{}/openid/v1/jwks", addr.port());
    assert_eq!(
        disc,
        serde_json::json!({
            "issuer": "https://kubernetes.default.svc",
            "jwks_uri": expected_jwks_uri,
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
        })
    );

    // P1-4: Fetch the advertised `jwks_uri` itself over TLS (validating host + IP SAN).
    let advertised_jwks_uri = disc["jwks_uri"].as_str().unwrap();
    let (code, hdrs, body) = raw_https_fetch_url(advertised_jwks_uri, &kc.ca_cert_pem, &auth)
        .await
        .unwrap_or_else(|e| panic!("fetching advertised jwks_uri {advertised_jwks_uri}: {e}"));
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(hdrs["content-type"], "application/jwk-set+json");
    assert_eq!(hdrs["cache-control"], "public, max-age=3600");
    let jwks = rk_authn::JwksDocument::from_json(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(jwks.keys.len(), 1);
    let sa_pem = std::fs::read_to_string(dir.path().join("pki").join("sa.key")).unwrap();
    let on_disk = rk_authn::SigningKey::from_pem(&sa_pem, None).unwrap();
    assert_eq!(jwks.keys[0].kid, on_disk.kid());
    let verifier = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://kubernetes.default.svc",
        Arc::new(rk_authn::SigningKeyRing::new(
            rk_authn::SigningKey::generate().unwrap(),
        )),
    )
    .unwrap();
    for k in jwks.to_verification_keys().unwrap() {
        verifier.key_ring().add_verification_key(k).unwrap();
    }
    let verified = verifier
        .verify_token(
            &token,
            &[],
            &rk_authn::AllowAllBoundObjects,
            &rk_authn::SystemClock,
        )
        .unwrap();
    // The minted token's `kid` is the published one.
    assert_eq!(verified.kid, jwks.keys[0].kid);
    assert_eq!(verified.claims.iss, "https://kubernetes.default.svc");

    // P1-5: OpenAPI v2 and v3 expose both OIDC operations on the shipped server.
    let (code, v2_body) = raw_https_get(addr, "/openapi/v2", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v2: serde_json::Value = serde_json::from_str(&v2_body).unwrap();
    assert_eq!(
        v2["paths"]["/.well-known/openid-configuration/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDConfiguration"
    );
    assert_eq!(
        v2["paths"]["/openid/v1/jwks/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDKeyset"
    );
    let (code, v3_body) = raw_https_get(addr, "/openapi/v3", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v3_idx: serde_json::Value = serde_json::from_str(&v3_body).unwrap();
    assert!(
        v3_idx["paths"]
            .get(".well-known/openid-configuration")
            .is_some()
    );
    assert!(v3_idx["paths"].get("openid/v1/jwks").is_some());
    let (code, v3_jwks_body) =
        raw_https_get(addr, "/openapi/v3/openid/v1/jwks", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200);
    let v3_jwks: serde_json::Value = serde_json::from_str(&v3_jwks_body).unwrap();
    assert_eq!(
        v3_jwks["paths"]["/openid/v1/jwks/"]["get"]["operationId"],
        "getServiceAccountIssuerOpenIDKeyset"
    );

    // Anonymous is not bound to system:service-account-issuer-discovery.
    let (code, _) = raw_https_get(addr, "/openid/v1/jwks", &kc.ca_cert_pem, None).await;
    assert_eq!(code, 403);

    // P0-1: A token carrying the old RFC 7638 thumbprint `kid` MUST be
    // rejected with 401 (upstream indexes only SPKI-sha256 key IDs).
    let sa_uid = verified.claims.kubernetes.serviceaccount.uid.as_str();
    let legacy_kid = on_disk.verification_key().jwk_thumbprint();
    let relabeled = rk_authn::SigningKey::from_pem(&sa_pem, Some(legacy_kid.clone())).unwrap();
    let legacy_issuer = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://old-issuer.example",
        Arc::new(rk_authn::SigningKeyRing::new(relabeled)),
    )
    .unwrap();
    let legacy = legacy_issuer
        .issue_token(
            &rk_authn::IssueTokenParams::new("default", "default", sa_uid),
            &rk_authn::SystemClock,
        )
        .unwrap();
    assert_eq!(legacy.kid, legacy_kid);
    let legacy_bearer = format!("Bearer {}", legacy.token);
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &[("authorization", legacy_bearer.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 401,
        "legacy RFC 7638 kid must be rejected with 401 like upstream: {body}"
    );

    // A token with the canonical SPKI-sha256 `kid` and the second accepted
    // issuer still authenticates cleanly (200).
    let alt_key = rk_authn::SigningKey::from_pem(&sa_pem, None).unwrap();
    let alt_issuer = rk_authn::ServiceAccountTokenAuthenticator::new(
        "https://old-issuer.example",
        Arc::new(rk_authn::SigningKeyRing::new(alt_key)),
    )
    .unwrap();
    let alt_tok = alt_issuer
        .issue_token(
            &rk_authn::IssueTokenParams::new("default", "default", sa_uid),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let alt_bearer = format!("Bearer {}", alt_tok.token);
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/.well-known/openid-configuration",
        &kc.ca_cert_pem,
        None,
        &[("authorization", alt_bearer.as_str())],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "second accepted issuer with canonical kid must succeed: {body}"
    );
    handle.shutdown().await.unwrap();
}

/// Audit round 2 DO1 review P1-1..P1-3: non-URL issuer starts and disables
/// OIDC discovery (404 + omitted from OpenAPI); `--advertise-host host:port`
/// preserves the port; explicit `--service-account-jwks-uri` with fragment
/// bypasses external-address validation; invalid derived external address
/// skips OIDC routes without aborting startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do1_review_p1_1_to_p1_3_issuer_and_external_address_over_https() {
    // 1. P1-1: Non-URL issuer (`legacy-cluster`) starts, mints & verifies tokens,
    //    returns 404 on OIDC endpoints, and omits them from OpenAPI.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-legacy-iss");
        cfg.service_account_issuers = vec!["legacy-cluster".to_owned()];
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();

        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/default/serviceaccounts/default/token",
            &kc.ca_cert_pem,
            creds,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
        )
        .await;
        assert_eq!(code, 201, "TokenRequest: {body}");
        let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = tr["status"]["token"].as_str().unwrap().to_owned();
        let bearer = format!("Bearer {token}");
        let auth = [("authorization", bearer.as_str())];

        // Token authenticates against the API server.
        let (code, _) = raw_https_request(addr, "GET", "/version", &kc.ca_cert_pem, None, &auth)
            .await
            .unwrap();
        assert_eq!(code, 200);
        // OIDC discovery endpoints are not installed (404).
        for p in ["/.well-known/openid-configuration", "/openid/v1/jwks"] {
            let (code, _) = raw_https_request(addr, "GET", p, &kc.ca_cert_pem, None, &auth)
                .await
                .unwrap();
            assert_eq!(code, 404, "{p} must be 404 for non-URL issuer");
        }
        let (code, v3_body) = raw_https_get(addr, "/openapi/v3", &kc.ca_cert_pem, creds).await;
        assert_eq!(code, 200);
        let v3: serde_json::Value = serde_json::from_str(&v3_body).unwrap();
        assert!(
            v3["paths"]
                .get(".well-known/openid-configuration")
                .is_none()
        );
        assert!(v3["paths"].get("openid/v1/jwks").is_none());
        handle.shutdown().await.unwrap();
    }

    // 2. P1-3: `--advertise-host api.example:9443` keeps `:9443` without appending listen port.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-adv-port");
        cfg.advertise_host = Some("api.example:9443".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, body) = raw_https_get(
            addr,
            "/.well-known/openid-configuration",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(disc["jwks_uri"], "https://api.example:9443/openid/v1/jwks");
        handle.shutdown().await.unwrap();
    }

    // 3. P1-2 & P1-3: valid explicit jwks_uri with fragment ignores bad derived address.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-explicit-jwks");
        cfg.advertise_host = Some("bad/host".to_owned());
        cfg.service_account_jwks_uri = Some("https://keys.example/keys#v1".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, body) = raw_https_get(
            addr,
            "/.well-known/openid-configuration",
            &kc.ca_cert_pem,
            creds,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let disc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(disc["jwks_uri"], "https://keys.example/keys#v1");
        handle.shutdown().await.unwrap();
    }

    // 4. P1-3: invalid derived external address without explicit jwks_uri skips
    //    OIDC routes (404) without aborting server startup.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = durable_cfg(dir.path(), "do1-bad-ext");
        cfg.advertise_host = Some("bad/host".to_owned());
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let addr = handle.local_addr();
        let (code, _) = raw_https_get(addr, "/version", &kc.ca_cert_pem, creds).await;
        assert_eq!(code, 200, "API server must still serve /version");
        for p in ["/.well-known/openid-configuration", "/openid/v1/jwks"] {
            let (code, _) = raw_https_get(addr, p, &kc.ca_cert_pem, creds).await;
            assert_eq!(
                code, 404,
                "{p} must be 404 when default jwks_uri cannot be built"
            );
        }
        handle.shutdown().await.unwrap();
    }
}

/// coredns-stock R1 P1-4: a cluster bootstrapped by an older server
/// (`v2-complete`, no `system:rk-controller-manager` RBAC, no migration
/// marker) receives the controller-manager ClusterRole + ClusterRoleBinding
/// exactly once on upgrade (`MigrateV3` plan, which also commits
/// `v3-complete`); an admin who later deletes them keeps that decision
/// across restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p1_4_v2_complete_store_gets_controller_manager_rbac_once() {
    Box::pin(controller_manager_rbac_is_granted_once_on_upgrade_from(
        MARKER_V2_COMPLETE,
    ))
    .await;
}

/// Same guarantee for a store bootstrapped by the agent-join release:
/// already `v3-complete` (`Steady` plan), but still without the
/// controller-manager RBAC and its migration marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_v3_complete_store_gets_controller_manager_rbac_once() {
    Box::pin(controller_manager_rbac_is_granted_once_on_upgrade_from(
        MARKER_V3_COMPLETE,
    ))
    .await;
}

/// Whether the controller-manager ClusterRole / ClusterRoleBinding exist.
async fn controller_manager_rbac_exists(remote: &RemoteClient) -> (bool, bool) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER;
    let ctx = RequestContext::new(Identity::apiserver());
    let cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    let crb = remote
        .get_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .is_ok();
    (cr, crb)
}

/// Deletes the controller-manager ClusterRoleBinding and ClusterRole.
async fn delete_controller_manager_rbac(remote: &RemoteClient) {
    use rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER;
    let ctx = RequestContext::new(Identity::apiserver());
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    remote
        .delete_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

/// Boots fresh, rewinds the store to a pre-upgrade one carrying
/// `pre_upgrade_marker` (no controller-manager RBAC, no migration marker),
/// then checks the grant happens exactly once across restarts.
async fn controller_manager_rbac_is_granted_once_on_upgrade_from(
    pre_upgrade_marker: &'static [u8],
) {
    use rustkube_server_single::authz::KEY_RBAC_MIGRATION_MARKER;
    use rustkube_server_single::rbac_migration::latest_marker;
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let upgraded = (
        Some(MARKER_V3_COMPLETE.to_vec()),
        Some(latest_marker().to_vec()),
    );

    // 1. Fresh boot: full bootstrap creates both, records the migration and
    //    commits the current bootstrap marker.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(controller_manager_rbac_exists(&remote).await, (true, true));
    assert_eq!(bootstrap_and_migration_markers(h.store()).await, upgraded);

    // 2. Turn it into a pre-upgrade store: no controller-manager RBAC, no
    //    migration marker, and the older release's bootstrap marker.
    delete_controller_manager_rbac(&remote).await;
    h.store()
        .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            pre_upgrade_marker.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 3. Upgrade boot (`MigrateV3` or `Steady` plan): granted once, both
    //    markers committed.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(
        controller_manager_rbac_exists(&remote).await,
        (true, true),
        "upgrade of an older store must grant the controller-manager RBAC"
    );
    assert_eq!(bootstrap_and_migration_markers(h.store()).await, upgraded);

    // 4. Admin revokes both; the next restarts never recreate them.
    delete_controller_manager_rbac(&remote).await;
    h.shutdown().await.unwrap();
    for _ in 0..2 {
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(
            controller_manager_rbac_exists(&remote).await,
            (false, false),
            "admin-revoked controller-manager RBAC must never be recreated"
        );
        h.shutdown().await.unwrap();
    }
}

/// coredns-stock R1 P1-6: with the in-process controller manager running,
/// exactly one controller (the server's own) creates `default`
/// ServiceAccounts, so every new namespace consistently gets the configured
/// `automountServiceAccountToken: false` opt-out — never a racing default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p1_6_single_default_sa_owner_applies_automount_policy() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.automount_default_sa_token = false;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let names: Vec<String> = (0..12).map(|i| format!("sa-owner-{i}")).collect();
    for n in &names {
        let ns = NsObj(Namespace {
            type_meta: Namespace::type_meta(),
            metadata: ObjectMeta {
                name: n.clone(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        });
        remote
            .create_typed(&ctx, &ns, &CreateOptions::default())
            .await
            .unwrap();
    }
    let mut uids = BTreeMap::new();
    for n in &names {
        let deadline = Instant::now() + Duration::from_secs(10);
        let sa = loop {
            if let Ok(sa) = remote
                .get_typed::<SaObj>(
                    &ctx,
                    NamespaceScope::Namespaced(n.clone()),
                    "default",
                    &GetOptions::default(),
                )
                .await
            {
                break sa;
            }
            assert!(Instant::now() < deadline, "{n}: default SA never created");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(
            sa.0.automount_service_account_token,
            Some(false),
            "{n}: default SA must carry the configured automount opt-out"
        );
        uids.insert(n.clone(), sa.0.metadata.uid.clone());
    }
    // No second creator: the objects stay exactly as created.
    tokio::time::sleep(Duration::from_millis(800)).await;
    for n in &names {
        let sa = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced(n.clone()),
                "default",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sa.0.automount_service_account_token, Some(false), "{n}");
        assert_eq!(uids.get(n), Some(&sa.0.metadata.uid), "{n}: recreated");
    }
    handle.shutdown().await.unwrap();
}

/// R1 P2 + A7: `Endpoints/default/kubernetes` and `EndpointSlice/default/kubernetes`
/// advertise `--node-ip` while the wildcard listener is reachable on it; on a
/// loopback-only restart the stale unreachable `--node-ip` is replaced (never kept),
/// while both `Endpoints` and `EndpointSlice` remain present (matching upstream
/// `ResolveBindAddress` / `EndpointsAdapter`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coredns_r1_p2_kubernetes_slice_tracks_listener_reachability() {
    use rk_proxy::EndpointSliceResource;
    let dir = TempDir::new().unwrap();
    let cfg = |wildcard: bool| {
        let mut c = durable_cfg(dir.path(), "slice-node");
        c.node_ip = "192.0.2.10".parse().unwrap();
        if wildcard {
            c.bind_addr = "0.0.0.0:0".parse().unwrap();
        }
        c
    };
    let ctx = RequestContext::new(Identity::apiserver());
    let get = |remote: RemoteClient| {
        let ctx = ctx.clone();
        async move {
            remote
                .get_typed::<EndpointSliceResource>(
                    &ctx,
                    NamespaceScope::Namespaced("default".to_owned()),
                    "kubernetes",
                    &GetOptions::default(),
                )
                .await
        }
    };

    // Wildcard listener: reachable on the node IP -> advertised in both Endpoints and EndpointSlice.
    let h = SingleNodeServer::start(cfg(true)).await.unwrap();
    let ca_pem = std::fs::read_to_string(dir.path().join("pki/ca.crt")).unwrap();
    let admin_cert = std::fs::read_to_string(dir.path().join("pki/admin.crt")).unwrap();
    let admin_key = std::fs::read_to_string(dir.path().join("pki/admin.key")).unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let slice = get(remote).await.expect("slice published").0;
    let addrs: Vec<String> = slice
        .endpoints
        .iter()
        .flatten()
        .flat_map(|e| e.addresses.clone().unwrap_or_default())
        .collect();
    assert_eq!(addrs, ["192.0.2.10"]);
    let (ep_status, ep_body) = raw_https_get(
        h.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
    )
    .await;
    assert_eq!(ep_status, 200, "Endpoints/default/kubernetes: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(
        ep_json["metadata"]["labels"]["endpointslice.kubernetes.io/skip-mirror"],
        "true"
    );
    assert_eq!(ep_json["subsets"][0]["addresses"][0]["ip"], "192.0.2.10");
    h.shutdown().await.unwrap();

    // Loopback-only restart: no reachable non-loopback IPv4 listener exists ->
    // stale `--node-ip` (192.0.2.10) is cleared and both Endpoints and EndpointSlice
    // stay present with empty backends (never publishing an unreachable host IP).
    let h = SingleNodeServer::start(cfg(false)).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let slice = get(remote).await.expect("slice still published").0;
    let addrs: Vec<String> = slice
        .endpoints
        .iter()
        .flatten()
        .flat_map(|e| e.addresses.clone().unwrap_or_default())
        .collect();
    assert!(
        addrs.is_empty(),
        "loopback-only restart must leave EndpointSlice/default/kubernetes empty: {addrs:?}"
    );
    let (ep_status, ep_body) = raw_https_get(
        h.local_addr(),
        "/api/v1/namespaces/default/endpoints/kubernetes",
        &ca_pem,
        Some((&admin_cert, &admin_key)),
    )
    .await;
    assert_eq!(ep_status, 200, "Endpoints/default/kubernetes: {ep_body}");
    let ep_json: serde_json::Value = serde_json::from_str(&ep_body).unwrap();
    assert!(
        ep_json["subsets"].as_array().is_none_or(Vec::is_empty),
        "loopback-only restart must leave Endpoints/default/kubernetes subsets empty: {ep_body}"
    );
    h.shutdown().await.unwrap();
}
