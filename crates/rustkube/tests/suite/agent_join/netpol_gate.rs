//! F-207: native NetworkPolicy enforcement on a joined worker arms its
//! fail-closed gate (an unprogrammed pod address drops while a policy
//! exists) over the cluster pod pool the control plane publishes, not only
//! over an optional `--pod-cidr` override. Before the fix a default worker
//! (no override) programmed no gate range at all.

use rk_proxy::NetworkPolicyResource;
use rk_proxy::rk_netpol_nft::NETPOL_TABLE;
use rustkube::agent::AgentNetpol;

use super::*;

/// The gate rules of the agent's table: `(network address, prefix-masked
/// compare)` of every inverted known-set lookup rule.
fn gate_networks(st: &FakeNftState) -> Vec<Vec<u8>> {
    let Some(t) = st.tables.get(&(NFPROTO_INET, NETPOL_TABLE.to_owned())) else {
        return Vec::new();
    };
    t.chains
        .values()
        .flat_map(|c| c.rules.iter())
        .filter(|r| {
            r.iter().any(
                |e| matches!(e, NftExpr::Lookup { set, flags: Some(_), .. } if set == "known4"),
            )
        })
        .filter_map(|r| {
            r.iter().find_map(|e| match e {
                NftExpr::Cmp { data, .. } if data.len() == 4 => Some(data.clone()),
                _ => None,
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_worker_gates_the_published_cluster_pod_pool_at_first_sync() {
    let dir = test_dir("netpol-gate");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    // A non-default pool, so only the published object can supply it.
    config.pod_cidr = "10.77.0.0/16".parse().unwrap();
    config.network_policy = rk_proxy::NetworkPolicyMode::Native;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    // A policy exists before the worker joins: its first sync arms the gate.
    let mut deny = NetworkPolicyResource::default();
    deny.0.metadata = meta("deny-all", NS);
    deny.0.spec.policy_types = vec!["Ingress".to_owned()];
    admin
        .create_typed(&ctx(), &deny, &CreateOptions::default())
        .await
        .unwrap();

    // The production path: token enrollment, no --pod-cidr / --cluster-cidr.
    let mut cfg = agent_config(server.server_url(), &ca, "node-gate", &dir, "unused", 0.7);
    cfg.pod_cidr = None;
    assert!(cfg.pod_network.is_none(), "no explicit pool");
    let nft = Arc::new(FakeNftBackend::new());
    cfg.network_policy = AgentNetpol::Fake(Arc::clone(&nft));
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    // start_agent returns after the first successful sync.
    let gates = gate_networks(&nft.state_snapshot());
    assert!(
        gates.contains(&vec![10, 77, 0, 0]),
        "the first sync gates the published pool 10.77.0.0/16: {gates:?}"
    );
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
