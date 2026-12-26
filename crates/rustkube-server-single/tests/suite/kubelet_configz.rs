//! The shipped server's kubelet endpoint serves `/configz`: upstream's
//! `component-base/configz` document `{"kubeletconfig": {…}}` that the node
//! e2e suite (`test/e2e_node`) reads through
//! `/api/v1/nodes/{name}/proxy/configz` before any spec runs, and decodes as
//! a `kubelet.config.k8s.io/v1beta1` `KubeletConfiguration`.
//!
//! * Through the API server the caller needs `nodes/proxy` there; the API
//!   server calls the kubelet as its kubelet client (`nodes/configz` through
//!   `system:kubelet-api-admin`).
//! * Directly on the kubelet the caller needs `get nodes/configz` (upstream
//!   `KubeletFineGrainedAuthz`) or the `get nodes/proxy` fallback.

use rk_api_meta::ObjectMeta;
use rk_api_rbac::ClusterRole;
use rk_client_api::{CreateOptions, Identity, RequestContext, RkClient as _};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer};
use serde_json::Value;
use tempfile::TempDir;

use super::node_proxy::host_ip;
use super::stats_summary::{NODE, kubelet_get};
use super::{CrObj, raw_https_get, raw_https_post_json, rule, user_binding, wait_until};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configz_served_through_the_node_proxy_and_authorized_as_nodes_configz() {
    let Some(node_ip) = host_ip() else {
        eprintln!("skip: no routable host address (nodes/proxy refuses loopback node IPs)");
        return;
    };
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.node_ip = node_ip;
    let cluster_domain = cfg.cluster_domain.clone();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");

    // 1. What upstream's `pollConfigz` does (non-standalone): GET through
    //    the API server, `Accept: application/json`, expect 200.
    let proxied = format!("/api/v1/nodes/{NODE}/proxy/configz");
    let (code, body) = raw_https_get(addr, &proxied, &ca, Some(admin)).await;
    assert_eq!(code, 200, "GET {proxied}: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let c = &v["kubeletconfig"];
    assert_eq!(c["kind"], "KubeletConfiguration", "{body}");
    assert_eq!(c["apiVersion"], "kubelet.config.k8s.io/v1beta1", "{body}");
    assert_eq!(c["address"], node_ip.to_string(), "{body}");
    assert_eq!(c["port"], kubelet_addr.port(), "{body}");
    assert_eq!(c["healthzPort"], 0, "{body}");
    assert!(handle.kubelet_healthz_addr().is_none());
    assert!(handle.kubelet_read_only_addr().is_none());
    assert!(c.get("readOnlyPort").is_none(), "{body}");
    assert_eq!(c["clusterDomain"], cluster_domain.as_str(), "{body}");
    assert_eq!(c["authentication"]["anonymous"]["enabled"], false, "{body}");
    assert_eq!(c["cgroupsPerQOS"], false, "{body}");
    assert!(c.get("staticPodPath").is_none(), "{body}");
    assert_eq!(
        c["volumePluginDir"],
        rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR,
        "{body}"
    );
    assert!(c["evictionHard"]["memory.available"].is_string(), "{body}");

    // 2. Directly on the kubelet with a ServiceAccount token.
    let tr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
    let (tr_code, tr_resp) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca,
        Some(admin),
        tr_body,
    )
    .await;
    assert_eq!(tr_code, 201, "mint default SA token: {tr_resp}");
    let sa_token = serde_json::from_str::<Value>(&tr_resp).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let sa_user = "system:serviceaccount:default:default";
    let (code, _) = kubelet_get(kubelet_addr, &ca, "/configz", None).await;
    assert_eq!(code, 401);
    let (code, body) = kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token)).await;
    assert_eq!(code, 403, "no nodes/configz grant yet: {body}");

    // `get nodes/healthz` does not grant `/configz`; `get nodes/configz` does.
    for (role, sub) in [
        ("rk-healthz-get", "nodes/healthz"),
        ("rk-configz-get", "nodes/configz"),
    ] {
        let cr = CrObj(ClusterRole {
            type_meta: ClusterRole::type_meta(),
            metadata: ObjectMeta {
                name: role.to_owned(),
                ..ObjectMeta::default()
            },
            rules: Some(vec![rule(&["get"], "", &[sub], &[])]),
            aggregation_rule: None,
        });
        remote
            .create_typed(&ctx, &cr, &CreateOptions::default())
            .await
            .unwrap();
        if sub == "nodes/healthz" {
            remote
                .create_typed(
                    &ctx,
                    &user_binding(&format!("{role}-sa"), sa_user, role),
                    &CreateOptions::default(),
                )
                .await
                .unwrap();
        }
    }
    wait_until("nodes/healthz grant reaches the kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/healthz", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    let (code, body) = kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token)).await;
    assert_eq!(code, 403, "nodes/healthz must not grant /configz: {body}");
    remote
        .create_typed(
            &ctx,
            &user_binding("rk-configz-get-sa", sa_user, "rk-configz-get"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("nodes/configz grant reaches the kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    let (code, direct) = kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token)).await;
    assert_eq!(code, 200);
    let direct: Value = serde_json::from_str(&direct).unwrap();
    assert_eq!(direct, v, "one document, whichever route");

    handle.shutdown().await.unwrap();
}

async fn loopback_http(
    addr: std::net::SocketAddr,
    method: http::Method,
    path: &str,
    auth: Option<&str>,
) -> (u16, String) {
    use http_body_util::BodyExt as _;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    let driver = tokio::spawn(async move {
        let _res = conn.await;
    });
    let mut req = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, addr.to_string());
    if let Some(a) = auth {
        req = req.header(http::header::AUTHORIZATION, a);
    }
    let resp = sender
        .send_request(
            req.body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    drop(sender);
    let _joined = driver.await;
    (status, body)
}

/// Negative security + end-to-end test for the loopback kubelet `/healthz`
/// listener (`--healthz-port`): publishes the bound port in `/configz`, answers
/// `HEAD`/`GET /healthz` with `200`, returns `404` on `/configz`, `/pods`,
/// `/metrics`, and `/exec`, and closes cleanly when the server shuts down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_healthz_listener_exposes_only_healthz_and_publishes_port_in_configz() {
    let free_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.healthz_port = free_port;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let healthz_addr = handle
        .kubelet_healthz_addr()
        .expect("loopback healthz listener");
    assert_eq!(
        healthz_addr,
        std::net::SocketAddr::from(([127, 0, 0, 1], free_port))
    );

    // 1. HEAD /healthz (with Authorization header, as upstream testdeviceplugin sends) -> 200.
    let (code, body) = loopback_http(
        healthz_addr,
        http::Method::HEAD,
        "/healthz",
        Some("Bearer test-device-plugin"),
    )
    .await;
    assert_eq!(code, 200, "HEAD /healthz: {body}");
    assert!(body.is_empty(), "HEAD /healthz body must be empty: {body}");

    // 2. GET /healthz -> 200 "ok".
    let (code, body) = loopback_http(healthz_addr, http::Method::GET, "/healthz", None).await;
    assert_eq!(code, 200, "GET /healthz: {body}");
    assert_eq!(body, "ok");

    // 3. Negative security boundary: authenticated kubelet routes MUST NOT be mounted here.
    for path in ["/configz", "/pods", "/metrics", "/exec"] {
        let (code, body) = loopback_http(healthz_addr, http::Method::GET, path, None).await;
        assert_eq!(code, 404, "GET {path} on loopback healthz: {body}");
        let (code, body) = loopback_http(healthz_addr, http::Method::HEAD, path, None).await;
        assert_eq!(code, 404, "HEAD {path} on loopback healthz: {body}");
    }

    // 4. `/configz` on the authenticated kubelet endpoint publishes the actual bound healthzPort.
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");

    let tr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
    let (tr_code, tr_resp) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        &ca,
        Some(admin),
        tr_body,
    )
    .await;
    assert_eq!(tr_code, 201, "mint default SA token: {tr_resp}");
    let sa_token = serde_json::from_str::<Value>(&tr_resp).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let sa_user = "system:serviceaccount:default:default";
    let cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "rk-configz-healthz-test".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["get"], "", &["nodes/configz"], &[])]),
        aggregation_rule: None,
    });
    remote
        .create_typed(&ctx, &cr, &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(
            &ctx,
            &user_binding(
                "rk-configz-healthz-test-sa",
                sa_user,
                "rk-configz-healthz-test",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("nodes/configz grant reaches the kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    let (code, raw) = kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token)).await;
    assert_eq!(code, 200);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc["kubeletconfig"]["healthzPort"], free_port, "{raw}");
    assert_eq!(
        doc["kubeletconfig"]["healthzBindAddress"], "127.0.0.1",
        "{raw}"
    );

    // 5. Clean shutdown closes the loopback healthz listener.
    handle.shutdown().await.unwrap();
    assert!(
        tokio::net::TcpStream::connect(healthz_addr).await.is_err(),
        "loopback healthz port must close on server shutdown"
    );
}

async fn mint_kubelet_reader_token(
    handle: &rustkube_server_single::ServerHandle,
    ca: &str,
    admin: (&str, &str),
    role_name: &str,
    subresources: &[&str],
) -> String {
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let tr_body = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
    let (tr_code, tr_resp) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/serviceaccounts/default/token",
        ca,
        Some(admin),
        tr_body,
    )
    .await;
    assert_eq!(tr_code, 201, "mint default SA token: {tr_resp}");
    let sa_token = serde_json::from_str::<Value>(&tr_resp).unwrap()["status"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: role_name.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["get"], "", subresources, &[])]),
        aggregation_rule: None,
    });
    remote
        .create_typed(&ctx, &cr, &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(
            &ctx,
            &user_binding(
                &format!("{role_name}-sa"),
                "system:serviceaccount:default:default",
                role_name,
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    sa_token
}

/// Negative security + end-to-end test for the restricted loopback read-only
/// listener (`--read-only-port`): serves `/metrics/cadvisor` (and authenticated
/// `:10250/metrics/cadvisor`) with full cAdvisor metrics, publishes `readOnlyPort`
/// in `/configz`, rejects sensitive kubelet routes with `404`, and closes cleanly
/// when the server shuts down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_readonly_listener_serves_cadvisor_rejects_sensitive_routes_and_publishes_configz()
{
    let free_port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.read_only_port = free_port;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ro_addr = handle
        .kubelet_read_only_addr()
        .expect("loopback read-only listener");
    assert_eq!(
        ro_addr,
        std::net::SocketAddr::from(([127, 0, 0, 1], free_port))
    );
    assert!(handle.kubelet_healthz_addr().is_none());

    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let pod_json = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "stats-busybox-0", "namespace": "default"},
        "spec": {
            "nodeName": NODE,
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "busybox-container",
                "image": "busybox:1.36",
                "resources": {"limits": {"memory": "80M"}}
            }]
        }
    })
    .to_string();
    let (pcode, presp) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/default/pods",
        &ca,
        Some(admin),
        &pod_json,
    )
    .await;
    assert_eq!(pcode, 201, "create metrics pod: {presp}");

    wait_until("running pod appears in /metrics/cadvisor", || async {
        let (code, body) =
            loopback_http(ro_addr, http::Method::GET, "/metrics/cadvisor", None).await;
        code == 200 && body.contains("pod=\"stats-busybox-0\"")
    })
    .await;

    let (code, body) = loopback_http(ro_addr, http::Method::GET, "/metrics/cadvisor", None).await;
    assert_eq!(code, 200, "GET /metrics/cadvisor: {body}");
    for expected in [
        "cadvisor_version_info",
        "container_spec_cpu_period{",
        "} 100000\n",
        "container_spec_cpu_shares{",
        "} 2\n",
        "container_spec_memory_limit_bytes{",
        "} 79998976\n",
        "container_file_descriptors{",
        "container_sockets{",
        "container_processes{",
        "container_threads{",
        "container_ulimits_soft{",
    ] {
        assert!(body.contains(expected), "missing {expected:?} in {body}");
    }

    let (code, metrics_body) = loopback_http(ro_addr, http::Method::GET, "/metrics", None).await;
    assert_eq!(code, 200, "GET /metrics on read-only port: {metrics_body}");
    assert!(
        metrics_body.contains("kubelet_running_pods"),
        "expected kubelet metrics on read-only /metrics: {metrics_body}"
    );
    let (code, _) = loopback_http(ro_addr, http::Method::HEAD, "/metrics", None).await;
    assert_eq!(code, 200, "HEAD /metrics on read-only port");

    for path in [
        "/configz",
        "/pods",
        "/runningpods",
        "/exec",
        "/exec/default/stats-busybox-0/busybox-container",
        "/attach",
        "/containerLogs",
        "/containerLogs/default/stats-busybox-0/busybox-container",
        "/portForward",
        "/metrics/probes",
    ] {
        let (code, body) = loopback_http(ro_addr, http::Method::GET, path, None).await;
        assert_eq!(code, 404, "GET {path} on read-only port: {body}");
        let (code, body) = loopback_http(ro_addr, http::Method::HEAD, path, None).await;
        assert_eq!(code, 404, "HEAD {path} on read-only port: {body}");
    }

    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let sa_token = mint_kubelet_reader_token(
        &handle,
        &ca,
        admin,
        "rk-readonly-cadvisor-test",
        &["nodes/configz", "nodes/metrics"],
    )
    .await;
    wait_until("nodes/configz grant reaches kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    let (code, raw) = kubelet_get(kubelet_addr, &ca, "/configz", Some(&sa_token)).await;
    assert_eq!(code, 200);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc["kubeletconfig"]["readOnlyPort"], free_port, "{raw}");
    assert_eq!(doc["kubeletconfig"]["address"], "0.0.0.0", "{raw}");

    // Upstream `e2e_node` `getNodeSummary` joins `kubeletconfig.address` with
    // `readOnlyPort` and GETs `/stats/summary`; verify `0.0.0.0:<readOnlyPort>`
    // reaches the loopback-only read-only listener on Linux.
    let unspec_ro = std::net::SocketAddr::from(([0, 0, 0, 0], free_port));
    let (code, summary_body) =
        loopback_http(unspec_ro, http::Method::GET, "/stats/summary", None).await;
    assert_eq!(
        code, 200,
        "GET http://0.0.0.0:{free_port}/stats/summary: {summary_body}"
    );
    assert!(
        summary_body.contains(&format!("\"nodeName\":\"{NODE}\"")),
        "missing nodeName in /stats/summary: {summary_body}"
    );

    let (code, auth_cadvisor) =
        kubelet_get(kubelet_addr, &ca, "/metrics/cadvisor", Some(&sa_token)).await;
    assert_eq!(
        code, 200,
        "authenticated /metrics/cadvisor: {auth_cadvisor}"
    );
    assert!(auth_cadvisor.contains("container_spec_cpu_period{"));
    assert!(auth_cadvisor.contains("pod=\"stats-busybox-0\""));

    handle.shutdown().await.unwrap();
    assert!(
        tokio::net::TcpStream::connect(ro_addr).await.is_err(),
        "loopback read-only port must close on server shutdown"
    );
}

/// When `--kubelet-port` is explicitly pinned (`!= 0`) on a non-loopback
/// `--node-ip`, the authenticated kubelet HTTPS endpoint listens on both
/// `--node-ip:<port>` and `127.0.0.1:<port>` (with the same TLS, authn, and
/// RBAC authz), matching upstream `e2e_node` `endpoints_test.go` which queries
/// `https://127.0.0.1:10250/configz`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_kubelet_port_serves_authenticated_configz_on_node_ip_and_loopback() {
    let Some(node_ip) = host_ip() else {
        eprintln!("skip: no routable host address");
        return;
    };
    let free_port = {
        let sock = std::net::TcpListener::bind((node_ip, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        // Ensure loopback is also free on the same port.
        let lb_ip = match node_ip {
            std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        };
        let _lb = std::net::TcpListener::bind((lb_ip, port)).unwrap();
        port
    };

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.node_ip = node_ip;
    cfg.kubelet_port = free_port;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let primary_addr = handle.kubelet_addr().expect("kubelet endpoint");
    assert_eq!(primary_addr, std::net::SocketAddr::new(node_ip, free_port));

    let lb_ip = match node_ip {
        std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
    };
    let loopback_addr = std::net::SocketAddr::new(lb_ip, free_port);

    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // Loopback listener enforces the exact same authentication boundary.
    let (unauth_code, _) = kubelet_get(loopback_addr, &ca, "/configz", None).await;
    assert_eq!(
        unauth_code, 401,
        "loopback /configz must reject unauthenticated"
    );

    let sa_token = mint_kubelet_reader_token(
        &handle,
        &ca,
        admin,
        "rk-configz-loopback-test",
        &["nodes/configz"],
    )
    .await;
    wait_until("nodes/configz grant reaches kubelet", || async {
        kubelet_get(loopback_addr, &ca, "/configz", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;

    for target in [primary_addr, loopback_addr] {
        let (code, body) = kubelet_get(target, &ca, "/configz", Some(&sa_token)).await;
        assert_eq!(code, 200, "GET https://{target}/configz: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let c = &v["kubeletconfig"];
        assert_eq!(c["apiVersion"], "kubelet.config.k8s.io/v1beta1", "{body}");
        assert_eq!(c["kind"], "KubeletConfiguration", "{body}");
        assert_eq!(c["port"], free_port, "{body}");
    }

    handle.shutdown().await.unwrap();
    assert!(
        tokio::net::TcpStream::connect(loopback_addr).await.is_err(),
        "loopback kubelet listener must close on shutdown"
    );
}

/// `--enable-system-log-query` reaches the kubelet endpoint, through the API server's node
/// proxy (query string included), and `/configz`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_log_queries_through_the_node_proxy_are_opt_in() {
    let Some(node_ip) = host_ip() else {
        eprintln!("skip: no routable host address (nodes/proxy refuses loopback node IPs)");
        return;
    };
    for on in [false, true] {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.node_name = NODE.to_owned();
        cfg.node_ip = node_ip;
        cfg.enable_system_log_query = on;
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let ca = handle.pki().ca_cert_pem().to_owned();
        let kc = handle.pki().admin_kubeconfig(handle.server_url());
        let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
        for (path, want) in [
            ("logs/?query", (400, "may not be empty")),
            ("logs/?query=rk-no-such-unit", (200, "log not found")),
            ("configz", (200, "\"enableSystemLogQuery\":true")),
        ] {
            let uri = format!("/api/v1/nodes/{NODE}/proxy/{path}");
            let (code, body) = raw_https_get(handle.local_addr(), &uri, &ca, Some(admin)).await;
            if on {
                assert_eq!(code, want.0, "{uri}: {body}");
            } else {
                assert_eq!(code, 200, "{uri}: {body}");
            }
            assert_eq!(body.contains(want.1), on, "{uri}: {body}");
        }
        handle.shutdown().await.unwrap();
    }
}
