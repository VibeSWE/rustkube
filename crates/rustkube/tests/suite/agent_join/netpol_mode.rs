//! F-189: a control plane started with `--network-policy=off` (an external
//! CNI enforces) removes the node-wide read grant native enforcement needs.
//! A worker joined with default flags must follow it and come up without
//! enforcing, instead of failing its first NetworkPolicy sync on a 403 and
//! exiting; an explicit `--network-policy=native` there is refused at once
//! with the fix.

use rk_proxy::rk_netpol_nft::NETPOL_TABLE;
use rustkube::agent::AgentNetpol;

use super::*;

/// A join-mode control plane with `--network-policy=off`.
async fn off_server(name: &str) -> (ServerHandle, PathBuf) {
    let dir = test_dir(name);
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.network_policy = rk_proxy::NetworkPolicyMode::Off;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    (server, dir)
}

/// The default worker (enforcing, no `--network-policy`; the fake nftables
/// backend stands in for the host) joins, turns Ready and leaves the data
/// plane untouched. Before F-189 `start_agent` failed after the 60 s first
/// sync timeout (informers forbidden).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_worker_follows_a_control_plane_with_network_policy_off() {
    let (server, dir) = Box::pin(off_server("netpol-off-default")).await;
    let ca = dir.join("ca.crt");
    let mut cfg = agent_config(
        server.server_url(),
        &ca,
        "node-np",
        &dir,
        "10.244.9.0/24",
        0.7,
    );
    let nft = Arc::new(FakeNftBackend::new());
    cfg.network_policy = AgentNetpol::Fake(Arc::clone(&nft));
    assert!(!cfg.network_policy_explicit, "the default, not a flag");

    let agent = tokio::time::timeout(WAIT, Box::pin(start_agent(cfg)))
        .await
        .expect("agent start within 30 s (no first-sync timeout)")
        .expect("agent starts under a --network-policy=off control plane");
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    eventually("node-np Ready", WAIT, || node_ready(&admin, "node-np")).await;
    assert!(
        !nft.state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, NETPOL_TABLE.to_owned())),
        "no NetworkPolicy table programmed"
    );
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// An explicit `--network-policy=native` against that control plane is
/// refused before enrollment finishes waiting on anything, naming the fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_native_worker_is_refused_by_a_network_policy_off_control_plane() {
    let (server, dir) = Box::pin(off_server("netpol-off-explicit")).await;
    let ca = dir.join("ca.crt");
    let mut cfg = agent_config(
        server.server_url(),
        &ca,
        "node-nx",
        &dir,
        "10.244.10.0/24",
        0.7,
    );
    cfg.network_policy = AgentNetpol::Fake(Arc::new(FakeNftBackend::new()));
    cfg.network_policy_explicit = true;

    let started = tokio::time::timeout(WAIT, Box::pin(start_agent(cfg)))
        .await
        .expect("refused within 30 s, not after the first-sync timeout");
    let Err(e) = started else {
        panic!("an explicit native worker must not start under --network-policy=off");
    };
    let e = e.to_string();
    assert!(e.contains("--network-policy=off"), "{e}");
    assert!(e.contains("drop the flag"), "{e}");
    server.shutdown().await.unwrap();
}
