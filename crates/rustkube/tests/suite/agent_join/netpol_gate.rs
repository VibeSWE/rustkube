//! F-207: native NetworkPolicy's fail-closed gate (an unprogrammed pod
//! address drops while a policy exists) needs this node's real pod range.
//! A worker without `--pod-cidr` / `--cluster-cidr` on a CNI the agent does
//! not manage must not take the control plane's published pool (an
//! external CNI may allocate elsewhere): it learns this Node's
//! `spec.podCIDRs`, holding new pod networks (`Ready=False` naming the
//! flags) until they are programmed. Before the fix a default worker
//! programmed no gate range at all (r1 then took the published pool).

use rk_kubelet::node::{NETPOL_GATE_HELD_MESSAGE, NETWORK_POLICY_DEGRADED};
use rk_proxy::NetworkPolicyResource;
use rk_proxy::rk_netpol_nft::NETPOL_TABLE;
use rustkube::agent::AgentNetpol;

use super::netpol_bridge::{pvc_free_pod, ready_message};
use super::*;

/// The IPv4 gate rules of the agent's table: `(network address, mask)` of
/// every inverted `known4` lookup rule.
fn gate_networks(st: &FakeNftState) -> Vec<(Vec<u8>, Vec<u8>)> {
    family_gate_networks(st, "known4", 4)
}

/// [`gate_networks`] of the family whose known set is `known` and whose
/// addresses are `len` bytes.
fn family_gate_networks(st: &FakeNftState, known: &str, len: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let Some(t) = st.tables.get(&(NFPROTO_INET, NETPOL_TABLE.to_owned())) else {
        return Vec::new();
    };
    t.chains
        .values()
        .flat_map(|c| c.rules.iter())
        .filter(|r| {
            r.iter()
                .any(|e| matches!(e, NftExpr::Lookup { set, flags: Some(_), .. } if set == known))
        })
        .filter_map(|r| {
            let mask = r.iter().find_map(|e| match e {
                NftExpr::BitwiseMaskXor { mask, .. } if mask.len() == len => Some(mask.clone()),
                _ => None,
            })?;
            let net = r.iter().find_map(|e| match e {
                NftExpr::Cmp { data, .. } if data.len() == len => Some(data.clone()),
                _ => None,
            })?;
            Some((net, mask))
        })
        .collect()
}

/// `(network address, mask)` of an IPv4 CIDR string.
fn net_mask(cidr: &str) -> (Vec<u8>, Vec<u8>) {
    let (ip, len) = cidr.split_once('/').expect("cidr");
    let ip: std::net::Ipv4Addr = ip.parse().expect("ip");
    let len: u32 = len.parse().expect("prefix");
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    (ip.octets().to_vec(), mask.to_be_bytes().to_vec())
}

/// A server in native mode with pool `pool` (node blocks of `mask` bits)
/// and a deny-all policy, and a default worker `node` (fake netpol
/// backend, no `--pod-cidr`, no `--cluster-cidr`).
async fn start_gate_case(
    dir: &Path,
    pool: &str,
    mask: Option<u8>,
    node: &str,
) -> (
    ServerHandle,
    RemoteClient,
    Arc<FakeNftBackend>,
    rustkube::agent::AgentHandle,
) {
    let mut config = join_config(dir, vec![TOKEN.to_owned()]);
    config.pod_cidr = pool.parse().unwrap();
    config.node_cidr_mask_size = mask;
    config.network_policy = rk_proxy::NetworkPolicyMode::Native;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    // A policy exists before the worker joins, so the gate is armed.
    let mut deny = NetworkPolicyResource::default();
    deny.0.metadata = meta("deny-all", NS);
    deny.0.spec.policy_types = vec!["Ingress".to_owned()];
    admin
        .create_typed(&ctx(), &deny, &CreateOptions::default())
        .await
        .unwrap();
    // The production path: token enrollment, no range flags.
    let mut cfg = agent_config(
        server.server_url(),
        &dir.join("ca.crt"),
        node,
        dir,
        "unused",
        0.7,
    );
    cfg.pod_cidr = None;
    assert!(cfg.pod_network.is_none(), "no explicit pool");
    let nft = Arc::new(FakeNftBackend::new());
    cfg.network_policy = AgentNetpol::Fake(Arc::clone(&nft));
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    (server, admin, nft, agent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_worker_gates_its_node_pod_cidr_not_the_published_pool() {
    let dir = test_dir("netpol-gate");
    let (server, admin, nft, agent) =
        Box::pin(start_gate_case(&dir, "10.77.0.0/16", None, "node-gate")).await;
    let pod_cidr = eventually("node-gate podCIDR assigned", WAIT, || async {
        let n: Kube<Node> = get(&admin, None, "node-gate").await.ok()?;
        Some(n.0.spec.pod_cidr).filter(|c| !c.is_empty())
    })
    .await;
    let want = net_mask(&pod_cidr);
    eventually("the gate covers this Node's podCIDR", WAIT, || {
        let hit = gate_networks(&nft.state_snapshot()).contains(&want);
        async move { hit.then_some(()) }
    })
    .await;
    let gates = gate_networks(&nft.state_snapshot());
    assert!(
        !gates.contains(&net_mask("10.77.0.0/16")),
        "the published pool is never the gate on an unmanaged CNI: {gates:?}"
    );
    eventually("node-gate Ready once armed", WAIT, || {
        node_ready(&admin, "node-gate")
    })
    .await;
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// Fail closed with the fix named: a worker whose Node never gets a podCIDR
/// (the pool's only block is the control plane's) stays `Ready=False` with
/// [`NETPOL_GATE_HELD_MESSAGE`] and runs no pod network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_worker_without_a_pod_range_holds_pods_naming_the_fix() {
    let dir = test_dir("netpol-gate-held");
    let (server, admin, nft, agent) = Box::pin(start_gate_case(
        &dir,
        "10.78.0.0/24",
        Some(24),
        "node-nogate",
    ))
    .await;
    for fix in ["--pod-cidr", "--cluster-cidr", "--network-policy=off"] {
        assert!(NETPOL_GATE_HELD_MESSAGE.contains(fix), "{fix}");
    }
    eventually("node-nogate NotReady naming the fix", WAIT, || async {
        ready_message(&admin, "node-nogate")
            .await
            .filter(|(s, m)| s == "False" && m == NETPOL_GATE_HELD_MESSAGE)
    })
    .await;
    admin
        .create_typed(
            &ctx(),
            &pvc_free_pod("gate-held", "node-nogate"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        running_on(&admin, "gate-held").await.is_none(),
        "no pod network while the gate has no range"
    );
    assert!(
        gate_networks(&nft.state_snapshot()).is_empty(),
        "nothing to gate yet, and no foreign range taken"
    );
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// F-219: an external CNI with its own IPAM allocates outside the Node's
/// podCIDR the gate learned (the fake network allocates `10.88.x` while the
/// Node gets a `10.77.x.0/24` block), so an unprogrammed pod there is not
/// gated. The node reports it as `NetworkPolicyDegraded=True`
/// (`PodAddressesOutsideGate`, naming the fix) instead of weakening or
/// silently keeping a gate that misses the CNI's pods.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pod_addresses_outside_the_gate_are_a_degraded_condition() {
    let dir = test_dir("netpol-gate-uncovered");
    let (server, admin, nft, agent) =
        Box::pin(start_gate_case(&dir, "10.77.0.0/16", None, "node-cov")).await;
    eventually("node-cov gate armed", WAIT, || {
        let armed = !gate_networks(&nft.state_snapshot()).is_empty();
        async move { armed.then_some(()) }
    })
    .await;
    admin
        .create_typed(
            &ctx(),
            &pvc_free_pod("cov", "node-cov"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = eventually("cov running", WAIT, || running_on(&admin, "cov")).await;
    assert!(
        pod.status.pod_ip.starts_with("10.88."),
        "the CNI allocates outside the pool: {}",
        pod.status.pod_ip
    );
    let message = eventually(
        "NetworkPolicyDegraded PodAddressesOutsideGate",
        WAIT,
        || async {
            let n: Kube<Node> = get(&admin, None, "node-cov").await.ok()?;
            n.0.status
                .conditions
                .into_iter()
                .find(|c| {
                    c.type_ == NETWORK_POLICY_DEGRADED
                        && c.status == "True"
                        && c.reason == "PodAddressesOutsideGate"
                })
                .map(|c| c.message)
        },
    )
    .await;
    assert!(message.contains("--pod-cidr"), "{message}");
    assert!(
        !gate_networks(&nft.state_snapshot()).is_empty(),
        "the gate is kept, never weakened"
    );
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// F-218: a worker whose gate is configured for IPv4 only (`--cluster-cidr`)
/// on a dual-stack Node (podCIDRs set by an external IPAM) also gates the
/// Node's IPv6 pod range, as it gates IPv4; the configured IPv4 range is
/// kept as given. Before the fix the Node was read only when no range was
/// configured, so unprogrammed IPv6 pod addresses were never dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_node_gates_its_ipv6_pod_range_next_to_the_configured_ipv4() {
    let dir = test_dir("netpol-gate-v6");
    // The pool's only block is the control plane's: the worker's podCIDRs
    // are left to the "external IPAM" (this test).
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.pod_cidr = "10.78.0.0/24".parse().unwrap();
    config.node_cidr_mask_size = Some(24);
    config.network_policy = rk_proxy::NetworkPolicyMode::Native;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    std::fs::write(dir.join("ca.crt"), server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let mut deny = NetworkPolicyResource::default();
    deny.0.metadata = meta("deny-all", NS);
    deny.0.spec.policy_types = vec!["Ingress".to_owned()];
    admin
        .create_typed(&ctx(), &deny, &CreateOptions::default())
        .await
        .unwrap();
    let mut cfg = agent_config(
        server.server_url(),
        &dir.join("ca.crt"),
        "node-v6",
        &dir,
        "unused",
        0.7,
    );
    cfg.pod_cidr = None;
    // `--cluster-cidr 10.77.0.0/16`: an IPv4-only configured gate.
    cfg.pod_network = Some(
        rustkube_server_single::node_ipam::NodeCidrPolicy::new("10.77.0.0/16".parse().unwrap(), 24)
            .unwrap(),
    );
    let nft = Arc::new(FakeNftBackend::new());
    cfg.network_policy = AgentNetpol::Fake(Arc::clone(&nft));
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    eventually("node-v6 gates its configured IPv4 pool", WAIT, || {
        let hit = gate_networks(&nft.state_snapshot()).contains(&net_mask("10.77.0.0/16"));
        async move { hit.then_some(()) }
    })
    .await;
    Box::pin(eventually(
        "the external IPAM sets dual-stack podCIDRs",
        WAIT,
        || async {
            let mut n: Kube<Node> = get(&admin, None, "node-v6").await.ok()?;
            n.0.spec.pod_cidr = "10.77.5.0/24".to_owned();
            n.0.spec.pod_cidrs = vec!["10.77.5.0/24".to_owned(), "fd00:77:5::/64".to_owned()];
            admin
                .update_typed(&ctx(), &n, &UpdateOptions::default())
                .await
                .ok()
        },
    ))
    .await;
    let mut v6_mask = vec![0xff_u8; 8];
    v6_mask.extend([0_u8; 8]);
    let mut v6_net = vec![0xfd_u8, 0x00, 0x00, 0x77, 0x00, 0x05];
    v6_net.resize(16, 0);
    eventually("the gate covers the Node's IPv6 pod range", WAIT, || {
        let hit = family_gate_networks(&nft.state_snapshot(), "known6", 16)
            .contains(&(v6_net.clone(), v6_mask.clone()));
        async move { hit.then_some(()) }
    })
    .await;
    let v4 = gate_networks(&nft.state_snapshot());
    assert!(
        !v4.is_empty() && v4.iter().all(|g| *g == net_mask("10.77.0.0/16")),
        "the configured IPv4 range is kept as given: {v4:?}"
    );
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
