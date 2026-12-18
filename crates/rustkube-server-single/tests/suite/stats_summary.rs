//! Build-graph node `rk-kubelet-stats-summary` on the shipped server: the
//! kubelet endpoint serves the upstream `stats/v1alpha1` `Summary` on
//! `/stats/summary`, under two distinct authorization contracts:
//!
//! * **Directly** on the kubelet (`https://<node-ip>:<port>/stats/summary`,
//!   what the OpenTelemetry `kubeletstats` receiver does): the caller needs
//!   upstream `nodes/stats` through live RBAC — `401` without valid
//!   credentials, `403` without `get nodes/stats` (`nodes/metrics` and
//!   `nodes/proxy` do not grant it), `200` once granted, cross-checked against
//!   a `SubjectAccessReview`.
//! * **Through the API server** (`/api/v1/nodes/{name}/proxy/stats/summary`):
//!   the caller needs `nodes/proxy` on the API server (a `nodes/proxy`-only
//!   caller reads it), and the API server calls the kubelet as its own
//!   kubelet client.
//!
//! The node runs on a routable host address: the node proxy refuses loopback
//! node addresses (upstream `IsProxyableIP`), exactly as in production.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use rk_api_meta::ObjectMeta;
use rk_api_rbac::ClusterRole;
use rk_client_api::{CreateOptions, Identity, RequestContext, RkClient as _};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer};
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpStream;

use super::node_proxy::host_ip;
use super::{
    CrObj, raw_https_get, raw_https_post_json, raw_https_request, rule, sample_pod, user_binding,
    wait_for_pod_running, wait_until,
};

pub(super) const NODE: &str = "stats-node";

/// One `GET` on the kubelet endpoint at `addr` (serving certificate verified
/// against the cluster CA for `NODE`) with an optional bearer token.
pub(super) async fn kubelet_get(
    addr: SocketAddr,
    ca_pem: &str,
    path: &str,
    token: Option<&str>,
) -> (u16, String) {
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from(NODE).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let mut req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", format!("{NODE}:{}", addr.port()));
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = sender
        .send_request(req.body(Empty::<Bytes>::new()).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// The `stats/v1alpha1` fields the OpenTelemetry `kubeletstats` receiver
/// reads, present with the upstream names and types.
fn assert_summary_shape(v: &Value, pod_uid: &str) {
    let node = &v["node"];
    assert_eq!(node["nodeName"], NODE, "{v}");
    assert!(node["startTime"].is_string(), "{v}");
    let cpu = &node["cpu"];
    assert!(
        cpu["time"].as_str().is_some_and(|t| t.ends_with('Z')),
        "{v}"
    );
    assert!(cpu["usageCoreNanoSeconds"].as_u64().is_some(), "{v}");
    let mem = &node["memory"];
    for k in ["usageBytes", "workingSetBytes", "rssBytes"] {
        assert!(mem[k].as_u64().is_some(), "node memory {k}: {v}");
    }
    assert!(node["fs"]["capacityBytes"].as_u64().is_some(), "{v}");
    assert!(node["fs"]["availableBytes"].as_u64().is_some(), "{v}");
    assert!(
        node["runtime"]["imageFs"]["capacityBytes"]
            .as_u64()
            .is_some(),
        "{v}"
    );
    assert!(node["rlimit"]["maxpid"].as_u64().is_some(), "{v}");
    if std::path::Path::new("/proc/pressure/cpu").is_file() {
        assert!(
            cpu["psi"]["some"]["total"].as_u64().is_some(),
            "node cpu psi: {v}"
        );
        assert!(
            mem["psi"]["full"]["total"].as_u64().is_some(),
            "node memory psi: {v}"
        );
        assert!(
            node["io"]["psi"]["some"]["total"].as_u64().is_some(),
            "node io psi: {v}"
        );
    }
    let pods = v["pods"].as_array().unwrap();
    let pod = pods
        .iter()
        .find(|p| p["podRef"]["uid"] == pod_uid)
        .unwrap_or_else(|| panic!("pod {pod_uid} missing: {v}"));
    assert_eq!(pod["podRef"]["name"], "statspod");
    assert_eq!(pod["podRef"]["namespace"], "default");
    assert!(pod["startTime"].is_string(), "{v}");
    assert!(pod["cpu"]["usageCoreNanoSeconds"].as_u64().is_some(), "{v}");
    assert!(pod["memory"]["workingSetBytes"].as_u64().is_some(), "{v}");
    assert!(
        pod["ephemeral-storage"]["capacityBytes"].as_u64().is_some(),
        "{v}"
    );
    let ctrs = pod["containers"].as_array().unwrap();
    let app = ctrs.iter().find(|c| c["name"] == "app").unwrap();
    assert!(app["startTime"].is_string(), "{v}");
    assert!(app["cpu"]["usageCoreNanoSeconds"].as_u64().is_some(), "{v}");
    assert!(app["memory"]["workingSetBytes"].as_u64().is_some(), "{v}");
    assert!(app["rootfs"]["capacityBytes"].as_u64().is_some(), "{v}");
}

fn sar_body(user: &str, groups: &[&str]) -> String {
    serde_json::json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": user,
            "groups": groups,
            "resourceAttributes": {
                "verb": "get", "resource": "nodes", "subresource": "stats", "name": NODE
            }
        }
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_summary_served_and_authorized_as_nodes_stats() {
    let Some(node_ip) = host_ip() else {
        eprintln!("skip: no routable host address (nodes/proxy refuses loopback node IPs)");
        return;
    };
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    cfg.node_ip = node_ip;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "statspod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &ctx,
        "default",
        "statspod",
        Duration::from_secs(10),
    )
    .await;
    let uid = pod.metadata.uid.clone();

    // 1. Through the API server's node proxy: the caller (admin here) needs
    //    `nodes/proxy` on the API server; the API server then authenticates to
    //    the kubelet with its own kubelet-client certificate.
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    assert_eq!(
        kubelet_addr.ip(),
        node_ip,
        "kubelet on the routable node IP"
    );
    let proxied = format!("/api/v1/nodes/{NODE}/proxy/stats/summary");
    let (code, body) = raw_https_get(addr, &proxied, &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_summary_shape(&v, &uid);
    // A second read has a CPU rate for the node (>= 1 s apart).
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let (code, body) = raw_https_get(addr, &proxied, &ca, Some(admin)).await;
    assert_eq!(code, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["node"]["cpu"]["usageNanoCores"].as_u64().is_some(),
        "{body}"
    );
    // `only_cpu_and_memory=true` (upstream `GetCPUAndMemoryStats`).
    let (code, body) = raw_https_get(
        addr,
        &format!("{proxied}?only_cpu_and_memory=true"),
        &ca,
        Some(admin),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["node"]["memory"]["workingSetBytes"].as_u64().is_some(),
        "{body}"
    );
    assert!(
        v["node"].get("fs").is_none()
            && v["node"].get("network").is_none()
            && v["node"].get("io").is_none(),
        "{body}"
    );

    // 2. Directly on the kubelet endpoint with a ServiceAccount token.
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
    let sa_groups = [
        "system:serviceaccounts",
        "system:serviceaccounts:default",
        "system:authenticated",
    ];
    let sar = |user: &str| {
        let body = sar_body(user, &sa_groups);
        let ca = ca.clone();
        async move {
            let (code, resp) = raw_https_post_json(
                addr,
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                &ca,
                Some(admin),
                &body,
            )
            .await;
            assert_eq!(code, 201, "SubjectAccessReview: {resp}");
            serde_json::from_str::<Value>(&resp).unwrap()["status"]["allowed"] == true
        }
    };

    // Unauthenticated: 401 (no credentials, bogus token).
    let (code, _) = kubelet_get(kubelet_addr, &ca, "/stats/summary", None).await;
    assert_eq!(code, 401);
    let (code, _) = kubelet_get(kubelet_addr, &ca, "/stats/summary", Some("not-a-jwt")).await;
    assert_eq!(code, 401);
    // Authenticated without `nodes/stats`: 403, and the SAR agrees.
    assert!(!sar(sa_user).await, "SAR must deny before the grant");
    let (code, body) = kubelet_get(kubelet_addr, &ca, "/stats/summary", Some(&sa_token)).await;
    assert_eq!(code, 403, "{body}");
    // ... and without `nodes/proxy` the API server route is 403 as well.
    let bearer = format!("Bearer {sa_token}");
    let via_apiserver = || {
        let (ca, proxied, bearer) = (ca.clone(), proxied.clone(), bearer.clone());
        async move {
            raw_https_request(
                addr,
                "GET",
                &proxied,
                &ca,
                None,
                &[("authorization", bearer.as_str())],
            )
            .await
            .unwrap()
        }
    };
    let (code, body) = via_apiserver().await;
    assert_eq!(code, 403, "no nodes/proxy on the API server: {body}");

    // `nodes/metrics` + `nodes/proxy` do not grant `/stats/summary`.
    let make_role = |name: &str, subresource: &str| {
        CrObj(ClusterRole {
            type_meta: ClusterRole::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            rules: Some(vec![rule(&["get"], "", &[subresource], &[])]),
            aggregation_rule: None,
        })
    };
    for (role, sub) in [
        ("rk-metrics-get", "nodes/metrics"),
        ("rk-proxy-get", "nodes/proxy"),
    ] {
        remote
            .create_typed(&ctx, &make_role(role, sub), &CreateOptions::default())
            .await
            .unwrap();
        remote
            .create_typed(
                &ctx,
                &user_binding(&format!("{role}-sa"), sa_user, role),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }
    wait_until("nodes/metrics grant reaches the kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/metrics/resource", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    let (code, body) = kubelet_get(kubelet_addr, &ca, "/stats/summary", Some(&sa_token)).await;
    assert_eq!(
        code, 403,
        "direct kubelet: nodes/metrics + nodes/proxy must not grant nodes/stats: {body}"
    );
    assert!(!sar(sa_user).await);
    // The API server route is a `nodes/proxy` contract: the same
    // `nodes/proxy`-only caller reads the summary there.
    wait_until("nodes/proxy grant reaches the API server", || async {
        via_apiserver().await.0 == 200
    })
    .await;
    let (code, body) = via_apiserver().await;
    assert_eq!(code, 200, "nodes/proxy via the API server: {body}");
    assert_summary_shape(&serde_json::from_str(&body).unwrap(), &uid);

    // `get nodes/stats` (what the OTel kubeletstats ClusterRole grants): 200.
    remote
        .create_typed(
            &ctx,
            &make_role("rk-stats-get", "nodes/stats"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &ctx,
            &user_binding("rk-stats-get-sa", sa_user, "rk-stats-get"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("nodes/stats grant reaches the kubelet", || async {
        kubelet_get(kubelet_addr, &ca, "/stats/summary", Some(&sa_token))
            .await
            .0
            == 200
    })
    .await;
    assert!(sar(sa_user).await, "SAR must allow after the grant");
    let (code, body) = kubelet_get(kubelet_addr, &ca, "/stats/summary", Some(&sa_token)).await;
    assert_eq!(code, 200, "{body}");
    assert_summary_shape(&serde_json::from_str(&body).unwrap(), &uid);

    handle.shutdown().await.unwrap();
}
