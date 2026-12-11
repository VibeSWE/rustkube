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
    assert_eq!(c["clusterDomain"], cluster_domain.as_str(), "{body}");
    assert_eq!(c["authentication"]["anonymous"]["enabled"], false, "{body}");
    assert_eq!(c["cgroupsPerQOS"], false, "{body}");
    assert!(c.get("staticPodPath").is_none(), "{body}");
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
