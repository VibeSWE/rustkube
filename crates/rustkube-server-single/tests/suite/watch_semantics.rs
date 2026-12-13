//! Watch and resourceVersion semantics over the shipped HTTPS listener,
//! including pre-deadline bookmarks and the watch-list budget.

use super::*;

/// Upstream Audit Batch 4 shipped-server binary proof for S2, S3, and W3:
/// spawns the actual `rustkube-server-single` binary and exercises over HTTPS:
/// - S2: `metadata.resourceVersion: "0"` create (201), PUT (200), PATCH (200),
///   while non-zero RV on create returns 500 and stale non-zero RV on PUT/PATCH returns 409.
/// - S3: `sendInitialEvents=true` without `allowWatchBookmarks=true` returns 200 + initial
///   `ADDED` events (and no `BOOKMARK`); with `allowWatchBookmarks=true` includes the
///   `k8s.io/initial-events-end` bookmark.
/// - W3: future-RV watch returns 200 (not 504), holds open until `timeoutSeconds` or until
///   writes advance the store past the requested RV.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_watch_and_rv_semantics_s2_s3_w3() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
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
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let _guard = KillOnDrop(child);

    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "rustkube-server-single exited before becoming ready");
            if line.contains("ready in") {
                return line;
            }
        }
    })
    .await
    .unwrap();

    let api_url = ready_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("api="))
        .unwrap_or_else(|| panic!("missing api= in ready line: {ready_line:?}"));
    let addr: SocketAddr = api_url
        .strip_prefix("https://")
        .unwrap_or(api_url)
        .parse()
        .unwrap_or_else(|e| panic!("bad api addr {api_url:?}: {e}"));

    let ca_pem = std::fs::read_to_string(data_dir.join("pki/ca.crt")).unwrap();
    let cert_pem = std::fs::read_to_string(data_dir.join("pki/admin.crt")).unwrap();
    let key_pem = std::fs::read_to_string(data_dir.join("pki/admin.key")).unwrap();
    let tls_connector = {
        let ca_ders = rk_authn::decode_pem_all(&ca_pem, "CERTIFICATE").unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for der in ca_ders {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs: Vec<CertificateDer<'static>> =
            rk_authn::decode_pem_all(&cert_pem, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let key = rk_authn::decode_pem_single_secret(&key_pem, "PRIVATE KEY").unwrap();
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
        tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
    };

    let send_req =
        |method: &'static str, path: String, content_type: Option<&'static str>, body: String| {
            let connector = tls_connector.clone();
            async move {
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
                    .uri(&path)
                    .header("host", format!("127.0.0.1:{}", addr.port()))
                    .header("accept", "application/json");
                if let Some(ct) = content_type {
                    req_b = req_b.header("content-type", ct);
                }
                let req = req_b
                    .body(http_body_util::Full::new(Bytes::from(body)))
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                let status = resp.status().as_u16();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };

    let cms = "/api/v1/namespaces/default/configmaps";

    // --- S2: resourceVersion: "0" ---
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": "0"},
            "data": {"k": "v1"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 201, "S2 create with RV=0 failed: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rv1 = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rv1, "0");

    // Non-zero RV on create still returns 500.
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm-bad", "resourceVersion": "99"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 500, "create with non-zero RV must fail 500: {body}");

    // PUT with resourceVersion: "0" succeeds (200).
    let (code, body) = send_req(
        "PUT",
        format!("{cms}/s2-cm"),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": "0"},
            "data": {"k": "v2"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 200, "S2 PUT with RV=0 failed: {body}");

    // PATCH with resourceVersion: "0" succeeds (200).
    let (code, body) = send_req(
        "PATCH",
        format!("{cms}/s2-cm"),
        Some("application/merge-patch+json"),
        serde_json::json!({
            "metadata": {"resourceVersion": "0"},
            "data": {"k": "v3"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 200, "S2 PATCH with RV=0 failed: {body}");
    let patched: serde_json::Value = serde_json::from_str(&body).unwrap();
    let cur_rv: u64 = patched["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // PUT with stale non-zero RV still returns 409.
    let (code, body) = send_req(
        "PUT",
        format!("{cms}/s2-cm"),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "s2-cm", "resourceVersion": rv1},
            "data": {"k": "stale"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 409, "stale non-zero RV PUT must fail 409: {body}");

    // --- S3: WatchList sendInitialEvents=true without allowWatchBookmarks=true ---
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion=0&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "S3 WatchList without bookmarks failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "ADDED" && e["object"]["metadata"]["name"] == "s2-cm"),
        "expected initial ADDED for s2-cm: {events:?}"
    );
    assert!(
        events.iter().all(|e| e["type"] != "BOOKMARK"),
        "must not emit BOOKMARK when allowWatchBookmarks=false: {events:?}"
    );

    // With allowWatchBookmarks=true, synthetic initial-events-end bookmark is emitted.
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=0&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "S3 WatchList with bookmarks failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events.iter().any(|e| {
            e["type"] == "BOOKMARK"
                && e["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"] == "true"
        }),
        "expected initial-events-end BOOKMARK: {events:?}"
    );

    // --- W3: Future-RV watch ---
    let started = Instant::now();
    let (code, body) = send_req(
        "GET",
        format!("{cms}?watch=true&resourceVersion=999999999999999999&timeoutSeconds=1"),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "W3 future-RV watch must return 200: {body}");
    assert!(body.trim().is_empty(), "expected empty body: {body:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "W3 watch returned too quickly ({:?})",
        started.elapsed()
    );

    // Near-future RV watch wakes and delivers once writes advance past target RV.
    let target = cur_rv + 2;
    let watch_fut = send_req(
        "GET",
        format!("{cms}?watch=true&resourceVersion={target}&timeoutSeconds=2"),
        None,
        String::new(),
    );
    let writer_fut = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        for name in ["w3-skip-1", "w3-skip-2", "w3-hit-3"] {
            let (c, b) = send_req(
                "POST",
                cms.to_owned(),
                Some("application/json"),
                serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": name}
                })
                .to_string(),
            )
            .await;
            assert_eq!(c, 201, "create {name} failed: {b}");
        }
    };
    let ((code, body), ()) = tokio::join!(watch_fut, writer_fut);
    assert_eq!(code, 200, "W3 near-future watch failed: {body}");
    let events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "ADDED" && e["object"]["metadata"]["name"] == "w3-hit-3"),
        "expected w3-hit-3 after store passed RV {target}: {events:?}"
    );

    // P1-7 (https.rs pump): WatchList with unreachable future RV and short
    // timeoutSeconds=1 must deliver its 504 ResourceVersionTooLarge ERROR frame
    // rather than closing empty at 1s.
    let wl_started = Instant::now();
    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds=1"
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(code, 200, "W3 WatchList future-RV must return 200: {body}");
    assert!(
        wl_started.elapsed() >= Duration::from_secs(2),
        "W3 WatchList closed before WaitFresh elapsed ({:?})",
        wl_started.elapsed()
    );
    let wl_events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        wl_events.len(),
        1,
        "expected 504 ERROR frame on short timeoutSeconds=1 WatchList, got {body:?}"
    );
    assert_eq!(wl_events[0]["type"], "ERROR", "{wl_events:?}");
    assert_eq!(wl_events[0]["object"]["code"], 504, "{wl_events:?}");
    assert_eq!(
        wl_events[0]["object"]["details"]["causes"][0]["reason"], "ResourceVersionTooLarge",
        "{wl_events:?}"
    );

    // R3 P1-1 (https.rs pump): future-RV WatchList with timeoutSeconds=i64::MAX
    // must never panic/abort when rearming after WaitFresh resolves (both on
    // reachable catch-up and unreachable 504).
    let (code, body) = send_req(
        "POST",
        cms.to_owned(),
        Some("application/json"),
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "w3-max-seed"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 201, "create w3-max-seed failed: {body}");
    let seed_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let max_target: u64 = seed_json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        + 1;
    let max_positive_secs: i64 = i64::MAX / 1_000_000_000;
    let reachable_watch = {
        let connector = tls_connector.clone();
        let uri = format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={max_target}&timeoutSeconds={max_positive_secs}"
        );
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let server_name = ServerName::try_from("localhost").unwrap();
            let tls = connector.connect(server_name, tcp).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ignored = conn.await;
            });
            let req = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", format!("127.0.0.1:{}", addr.port()))
                .header("accept", "application/json")
                .body(http_body_util::Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let mut body_stream = resp.into_body();
            let mut acc = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(frame))) = tokio::time::timeout(
                    Duration::from_secs(2),
                    http_body_util::BodyExt::frame(&mut body_stream),
                )
                .await
                {
                    if let Ok(data) = frame.into_data() {
                        acc.push_str(&String::from_utf8_lossy(&data));
                        if acc.contains("k8s.io/initial-events-end") {
                            return acc;
                        }
                    }
                }
            }
            acc
        }
    };
    let bump_writer = async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (c, b) = send_req(
            "POST",
            cms.to_owned(),
            Some("application/json"),
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "w3-max-bump"}
            })
            .to_string(),
        )
        .await;
        assert_eq!(c, 201, "create w3-max-bump failed: {b}");
    };
    let (reachable_body, ()) = tokio::join!(reachable_watch, bump_writer);
    assert!(
        reachable_body.contains("k8s.io/initial-events-end"),
        "expected initial-events-end bookmark on HTTPS timeoutSeconds=i64::MAX catch-up, got {reachable_body:?}"
    );

    let (code, body) = send_req(
        "GET",
        format!(
            "{cms}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion=999999999999999999&timeoutSeconds={}",
            i64::MAX
        ),
        None,
        String::new(),
    )
    .await;
    assert_eq!(
        code, 200,
        "W3 WatchList timeoutSeconds=i64::MAX must return 200: {body}"
    );
    let max_events: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        max_events.len(),
        1,
        "expected 504 ERROR frame on HTTPS timeoutSeconds=i64::MAX WatchList, got {body:?}"
    );
    assert_eq!(max_events[0]["type"], "ERROR", "{max_events:?}");
    assert_eq!(max_events[0]["object"]["code"], 504, "{max_events:?}");
    assert_eq!(
        max_events[0]["object"]["details"]["causes"][0]["reason"], "ResourceVersionTooLarge",
        "{max_events:?}"
    );
}

/// Audit2 Watch R2 P1-1 + P2-b on the shipped `rustkube-server-single` HTTPS
/// pump (`https.rs`):
/// 1. A watch with `timeoutSeconds=10` and churn in another namespace emits
///    a pre-deadline `BOOKMARK` (~2 s before deadline) carrying the head RV
///    (`cache_watcher.go:261`, `reflector.go:588,1058`).
/// 2. A future-RV WatchList keeps its original `timeoutSeconds` budget
///    instead of re-arming a full timeout after freshness resolves
///    (`get.go:281`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_r2_https_pre_deadline_bookmark_and_watchlist_budget() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "watch-r2-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let quiet_ns = "watch-r2-quiet";
    let busy_ns = "watch-r2-busy";
    for ns in [quiet_ns, busy_ns] {
        let mut n = Namespace::default();
        n.metadata.name = ns.to_owned();
        remote
            .create_typed(&ctx, &NsObj(n), &CreateOptions::default())
            .await
            .unwrap();
    }
    let mk_cm = |ns: &str, name: &str| {
        let mut c = ConfigMap::default();
        c.metadata.namespace = ns.to_owned();
        c.metadata.name = name.to_owned();
        CmObj(c)
    };
    let seed = remote
        .create_typed(&ctx, &mk_cm(quiet_ns, "seed"), &CreateOptions::default())
        .await
        .unwrap();
    let rv0 = seed.0.metadata.resource_version.clone();

    // Churn in busy_ns so the store head advances past rv0.
    let mut head = rv0.clone();
    for i in 0..5 {
        let created = remote
            .create_typed(
                &ctx,
                &mk_cm(busy_ns, &format!("b{i}")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        head = created.0.metadata.resource_version;
    }
    assert_ne!(head, rv0);

    // 1. P1-1: pre-deadline bookmark on timeoutSeconds=10 over real HTTPS.
    let started = Instant::now();
    let path = format!(
        "/api/v1/namespaces/{quiet_ns}/configmaps?watch=true&allowWatchBookmarks=true&resourceVersion={rv0}&timeoutSeconds=10"
    );
    let (code, body) = raw_https_get(
        addr,
        &path,
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(code, 200, "{body}");
    let evs: Vec<serde_json::Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let bm = evs
        .iter()
        .find(|e| e["type"] == "BOOKMARK")
        .unwrap_or_else(|| panic!("P1-1: expected pre-deadline BOOKMARK in {evs:?}"));
    let bm_rv: u64 = bm["object"]["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let head_u64: u64 = head.parse().unwrap();
    assert!(
        bm_rv >= head_u64,
        "pre-deadline bookmark RV {bm_rv} < head {head_u64}"
    );
    assert!(
        elapsed >= Duration::from_millis(9500) && elapsed < Duration::from_secs(14),
        "expected ~10s watch lifetime, got {elapsed:?}"
    );

    // 2. P2-b: future-RV WatchList keeps original 3s budget after 1.5s wait.
    let cur_cm = remote
        .create_typed(&ctx, &mk_cm(busy_ns, "wl-seed"), &CreateOptions::default())
        .await
        .unwrap();
    let cur_rv: u64 = cur_cm.0.metadata.resource_version.parse().unwrap();
    let target = cur_rv + 1;

    let remote_w = remote.clone();
    let ctx_w = ctx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ignored = remote_w
            .create_typed(
                &ctx_w,
                &mk_cm(busy_ns, "wl-bump"),
                &CreateOptions::default(),
            )
            .await;
    });

    let wl_started = Instant::now();
    let wl_path = format!(
        "/api/v1/namespaces/{busy_ns}/configmaps?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&resourceVersion={target}&timeoutSeconds=3"
    );
    let (wl_code, wl_body) = raw_https_get(
        addr,
        &wl_path,
        &ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
    )
    .await;
    let wl_elapsed = wl_started.elapsed();
    assert_eq!(wl_code, 200, "{wl_body}");
    assert!(
        wl_body.contains("k8s.io/initial-events-end"),
        "WatchList should emit initial-events-end: {wl_body}"
    );
    assert!(
        wl_elapsed >= Duration::from_millis(2700) && wl_elapsed < Duration::from_millis(3900),
        "P2-b: HTTPS WatchList re-armed timeout instead of keeping 3s budget ({wl_elapsed:?})"
    );

    handle.shutdown().await.unwrap();
}

/// Audit2 Watch R2 P1-2: an idle namespace-scoped `rk-informer` running over
/// the shipped `SingleNodeServer`'s in-process `Loopback` transport receives
/// progress bookmarks while other namespaces churn and reconnects cleanly
/// without relisting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_r2_loopback_informer_advances_rv_via_periodic_bookmarks() {
    use rk_informer::{InformerConfig, SharedIndexInformer, ShutdownController};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "watch-r2-lb-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let client = handle.loopback();
    let ctx = RequestContext::new(Identity::apiserver());

    for ns in ["lb-quiet", "lb-busy"] {
        let mut n = Namespace::default();
        n.metadata.name = ns.to_owned();
        client
            .create_typed(&ctx, &NsObj(n), &CreateOptions::default())
            .await
            .unwrap();
    }
    let mk_cm = |ns: &str, name: &str| {
        let mut c = ConfigMap::default();
        c.metadata.namespace = ns.to_owned();
        c.metadata.name = name.to_owned();
        CmObj(c)
    };
    client
        .create_typed(&ctx, &mk_cm("lb-quiet", "seed"), &CreateOptions::default())
        .await
        .unwrap();

    let inf_cfg = InformerConfig::new()
        .with_scope(NamespaceScope::Namespaced("lb-quiet".to_owned()))
        .with_watch_timeout_seconds(5)
        .with_request_context(ctx.clone());
    let informer = SharedIndexInformer::<CmObj>::new(inf_cfg).unwrap();
    let stop = ShutdownController::new();
    let inf_task = {
        let informer = informer.clone();
        let client = client.clone();
        let signal = stop.signal();
        tokio::spawn(async move { Box::pin(informer.run(&client, signal)).await })
    };

    let sync_deadline = Instant::now() + Duration::from_secs(5);
    while !informer.has_synced() && Instant::now() < sync_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(informer.has_synced(), "informer failed to sync");

    // Churn in lb-busy so the store head advances well past the informer's
    // initial list RV while lb-quiet stays completely idle.
    for i in 0..10 {
        client
            .create_typed(
                &ctx,
                &mk_cm("lb-busy", &format!("b{i}")),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }

    // Wait for the loopback watch bookmark (~3s pre-deadline on 5s timeout)
    // and clean watch reconnect (~5s) with zero relists.
    let bm_deadline = Instant::now() + Duration::from_secs(8);
    while informer.stats().bookmarks_received == 0 && Instant::now() < bm_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        informer.stats().bookmarks_received >= 1,
        "P1-2: idle loopback informer received no bookmarks: {:?}",
        informer.stats()
    );
    let reconn_deadline = Instant::now() + Duration::from_secs(6);
    while informer.stats().watches < 2 && Instant::now() < reconn_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = informer.stats();
    assert!(st.watches >= 2, "expected watch reconnect: {st:?}");
    assert_eq!(st.relists, 0, "expected zero relists: {st:?}");

    client
        .create_typed(&ctx, &mk_cm("lb-quiet", "after"), &CreateOptions::default())
        .await
        .unwrap();
    let lister = informer.lister();
    let live_deadline = Instant::now() + Duration::from_secs(5);
    while lister.get("lb-quiet", "after").is_none() && Instant::now() < live_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(lister.get("lb-quiet", "after").is_some());

    stop.shutdown();
    let _ignored = inf_task.await;
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregated_discovery_v2_etag_304_and_default_watchlist_against_apiserver() {
    use std::sync::Arc;

    use rk_client_api::{CollectionRef, CreateOptions, DeleteOptions, EncodedBody, ObjectRef};
    use rk_client_remote::{ConditionalResponse, RemoteClient};
    use rk_controller_manager::{CachedDiscoveryClient, ConditionalPayload, ResourceRegistry};
    use rk_informer::{InformerConfig, SharedIndexInformer, ShutdownController};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "agg-disc-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // 1. Default InformerConfig over RemoteClient uses KEP-3157 WatchList with zero List calls.
    let mut seed_cm = ConfigMap::default();
    seed_cm.metadata.namespace = "default".to_owned();
    seed_cm.metadata.name = "wl-e2e-seed".to_owned();
    remote
        .create_typed(&ctx, &CmObj(seed_cm), &CreateOptions::default())
        .await
        .unwrap();

    let inf = SharedIndexInformer::<CmObj>::new(
        InformerConfig::new()
            .with_scope(NamespaceScope::Namespaced("default".to_owned()))
            .with_request_context(ctx.clone()),
    )
    .unwrap();
    let stop = ShutdownController::new();
    let inf_task = {
        let inf = inf.clone();
        let client = remote.clone();
        let sig = stop.signal();
        tokio::spawn(async move { Box::pin(inf.run(&client, sig)).await })
    };
    tokio::time::timeout(Duration::from_secs(5), inf.wait_for_sync())
        .await
        .expect("remote WatchList sync timeout")
        .expect("remote WatchList sync ok");
    assert!(inf.lister().get("default", "wl-e2e-seed").is_some());
    let wl_stats = inf.stats();
    assert_eq!(wl_stats.lists, 0, "default informer should use WatchList");
    assert_eq!(wl_stats.watches, 1);
    assert_eq!(wl_stats.watch_list_fallbacks, 0);
    assert!(wl_stats.bookmarks_received >= 1);
    stop.shutdown();
    let _ignored = inf_task.await;

    // 2. Wire CachedDiscoveryClient to RemoteClient::get_path_conditional over live HTTPS.
    let fetcher = {
        let client = remote.clone();
        let ctx = ctx.clone();
        Arc::new(
            move |path: &str, accept: Option<&'static str>, inm: Option<&str>| {
                let client = client.clone();
                let ctx = ctx.clone();
                let path = path.to_owned();
                let inm = inm.map(str::to_owned);
                Box::pin(async move {
                    client
                        .get_path_conditional(&ctx, &path, accept, inm.as_deref())
                        .await
                        .map(|resp| match resp {
                            ConditionalResponse::NotModified { etag } => {
                                ConditionalPayload::NotModified { etag }
                            }
                            ConditionalResponse::Modified { format, body, etag } => {
                                ConditionalPayload::Modified {
                                    format,
                                    body: body.to_vec(),
                                    etag,
                                }
                            }
                        })
                        .map_err(|e| e.to_string())
                }) as rk_controller_manager::ConditionalFetchFuture
            },
        )
    };
    let cached = Arc::new(CachedDiscoveryClient::new(fetcher));
    let registry = ResourceRegistry::empty();
    registry.set_scale_lookup(cached.scale_lookup());
    registry.set_conditional_discovery_source(Arc::clone(&cached).into_discovery_source());

    // First refresh negotiates Aggregated Discovery v2 in 2 requests (/api + /apis).
    registry
        .refresh()
        .await
        .expect("initial aggregated refresh");
    assert!(registry.lookup_kind("v1", "Pod").is_some());
    assert!(registry.lookup_kind("apps/v1", "Deployment").is_some());
    assert_eq!(
        registry.implements_scale(&GroupVersionResource::new("apps", "v1", "deployments")),
        Some(true)
    );
    let st1 = cached.stats();
    assert_eq!(st1.requests, 2);
    assert_eq!(st1.aggregated_hits, 2);
    assert_eq!(st1.legacy_fallbacks, 0);
    assert_eq!(st1.not_modified_hits, 0);
    assert!(st1.body_bytes_received > 0);
    let gen1 = registry.generation();

    // Second refresh sends If-None-Match -> two 304 Not Modified responses, 0 body bytes!
    registry.refresh().await.expect("steady-state 304 refresh");
    let st2 = cached.stats();
    assert_eq!(st2.requests, 4);
    assert_eq!(st2.not_modified_hits, 2);
    assert_eq!(
        st2.body_bytes_received, st1.body_bytes_received,
        "steady-state 304 poll must receive 0 body bytes"
    );
    assert_eq!(registry.generation(), gen1);

    // 3. Create a CRD -> /apis ETag changes while /api stays 304 Not Modified!
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    let crd_json = br#"{
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com" },
        "spec": {
            "group": "example.com",
            "names": { "plural": "widgets", "singular": "widget", "kind": "Widget" },
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": { "openAPIV3Schema": { "type": "object" } }
            }]
        }
    }"#;
    remote
        .create(
            &ctx,
            &CollectionRef::cluster(crd_gvr.clone()),
            EncodedBody::new(ContentFormat::Json, crd_json.to_vec()),
            &CreateOptions::default(),
        )
        .await
        .expect("create CRD");

    // Wait briefly for CRD establishment in discovery, then refresh.
    let crd_deadline = Instant::now() + Duration::from_secs(5);
    while registry.lookup_kind("example.com/v1", "Widget").is_none()
        && Instant::now() < crd_deadline
    {
        registry.refresh().await.expect("refresh after CRD create");
        if registry.lookup_kind("example.com/v1", "Widget").is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    assert!(
        registry.lookup_kind("example.com/v1", "Widget").is_some(),
        "CRD must appear in registry after /apis ETag change"
    );
    let st3 = cached.stats();
    assert!(
        st3.not_modified_hits >= 3,
        "/api must keep hitting 304 even when /apis changes: {st3:?}"
    );

    // Steady-state poll after CRD establishment hits 304 on BOTH /api and /apis again.
    let bytes_before = st3.body_bytes_received;
    let hits_before = st3.not_modified_hits;
    registry.refresh().await.expect("304 after CRD established");
    let st4 = cached.stats();
    assert_eq!(st4.not_modified_hits, hits_before + 2);
    assert_eq!(st4.body_bytes_received, bytes_before);

    // 4. Delete the CRD -> /apis ETag changes and retires Widget from registry.
    remote
        .delete(
            &ctx,
            &ObjectRef::cluster(crd_gvr, "widgets.example.com"),
            &DeleteOptions::default(),
        )
        .await
        .expect("delete CRD");
    let del_deadline = Instant::now() + Duration::from_secs(5);
    while registry.lookup_kind("example.com/v1", "Widget").is_some()
        && Instant::now() < del_deadline
    {
        registry.refresh().await.expect("refresh after CRD delete");
        if registry.lookup_kind("example.com/v1", "Widget").is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    assert!(
        registry.lookup_kind("example.com/v1", "Widget").is_none(),
        "deleted CRD must be retired from registry"
    );

    handle.shutdown().await.unwrap();
}
