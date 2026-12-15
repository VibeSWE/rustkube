//! F-191: a NetworkPolicy sync the node cannot program (here transient
//! I/O errors the fake `nf_tables` backend injects; in production e.g. a
//! cutover over the netlink datagram limit) keeps the previous generation
//! enforcing and is retried. While it fails, the node reports
//! `NetworkPolicyDegraded=True` instead of only a metric; the condition is
//! removed once a retry succeeds.

use rk_kubelet::node::NETWORK_POLICY_DEGRADED;
use rk_proxy::NetworkPolicyResource;
use rk_proxy::rk_proxy_nft::{NftError, NftErrorKind};
use rustkube::agent::AgentNetpol;

use super::*;

async fn degraded(admin: &RemoteClient, node: &str) -> Option<bool> {
    let n: Kube<Node> = get(admin, None, node).await.ok()?;
    Some(
        n.0.status
            .conditions
            .iter()
            .any(|c| c.type_ == NETWORK_POLICY_DEGRADED && c.status == "True"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_netpol_sync_is_a_node_condition_until_a_retry_succeeds() {
    let dir = test_dir("netpol-degraded");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    // Grants the agent's NetworkPolicy informers (the fake runtime starts no
    // server-side enforcer).
    config.network_policy = rk_proxy::NetworkPolicyMode::Native;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let mut cfg = agent_config(
        server.server_url(),
        &ca,
        "node-nd",
        &dir,
        "10.244.11.0/24",
        0.7,
    );
    let nft = Arc::new(FakeNftBackend::new());
    cfg.network_policy = AgentNetpol::Fake(Arc::clone(&nft));
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    eventually("node-nd Ready", WAIT, || node_ready(&admin, "node-nd")).await;
    assert_eq!(degraded(&admin, "node-nd").await, Some(false), "healthy");

    // The next syncs fail (200 ms, 400 ms, ... backoff: seconds of failure).
    for _ in 0..6 {
        nft.inject_error(NftError::new(
            NftErrorKind::Io,
            "netpol cutover",
            "injected io",
        ));
    }
    let mut deny = NetworkPolicyResource::default();
    deny.0.metadata = meta("deny-all", NS);
    deny.0.spec.policy_types = vec!["Ingress".to_owned()];
    admin
        .create_typed(&ctx(), &deny, &CreateOptions::default())
        .await
        .unwrap();
    eventually("NetworkPolicyDegraded=True", WAIT, || async {
        degraded(&admin, "node-nd").await.filter(|d| *d)
    })
    .await;
    let n = node_ready(&admin, "node-nd").await;
    assert!(n.is_some(), "a degraded policy sync keeps the node Ready");
    eventually("NetworkPolicyDegraded cleared", WAIT, || async {
        degraded(&admin, "node-nd").await.filter(|d| !*d)
    })
    .await;
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
