//! F-326 D2 on the shipped HA binary: Nodes imported with `spec.podCIDRs`
//! alone (single and dual stack, an IPv6-first list), the K3s shape (both
//! fields set and agreeing) and one with disagreeing fields neither stop the
//! leader's node controller nor get rewritten, across a durable restart of
//! every voter and a leader change; new Nodes get only blocks no other Node
//! names, one each.

use super::*;

const TOKEN: &str = "abcdef.0123456789abcdef";
const NODES: &str = "/api/v1/nodes";
const CM_LEASE: &str =
    "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager";

/// `(name, spec.podCIDR, spec.podCIDRs)` of the imported Nodes.
const IMPORTED: [(&str, &str, &[&str]); 5] = [
    ("node-single", "", &["10.244.0.0/24"]),
    ("node-dual", "", &["10.244.1.0/24", "fd00:1::/64"]),
    (
        "node-k3s",
        "10.244.2.0/24",
        &["10.244.2.0/24", "fd00:2::/64"],
    ),
    ("node-v6first", "", &["fd00:3::/64", "10.244.3.0/24"]),
    ("node-bad", "10.244.4.0/24", &["10.244.5.0/24"]),
];

struct Api<'a> {
    kc: &'a AdminKubeconfig,
}

impl Api<'_> {
    async fn call(
        &self,
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Option<(u16, String)> {
        let creds = Some((
            self.kc.client_cert_pem.as_str(),
            self.kc.client_key_pem.as_str(),
        ));
        Box::pin(https_call(
            addr,
            method,
            path,
            &self.kc.ca_cert_pem,
            creds,
            None,
            body,
        ))
        .await
        .ok()
        .map(|(code, _, body)| (code, body))
    }

    /// The Node's `(spec.podCIDR, spec.podCIDRs)` as `addr` serves it.
    async fn cidrs(&self, addr: SocketAddr, name: &str) -> Option<(String, Vec<String>)> {
        let path = format!("{NODES}/{name}");
        let (code, body) = Box::pin(self.call(addr, "GET", &path, None)).await?;
        (code == 200).then_some(())?;
        let spec = serde_json::from_str::<Value>(&body).ok()?["spec"].clone();
        let list = spec["podCIDRs"]
            .as_array()
            .map(|l| {
                l.iter()
                    .filter_map(|c| c.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Some((spec["podCIDR"].as_str().unwrap_or("").to_owned(), list))
    }

    async fn create_node(&self, addr: SocketAddr, name: &str, scalar: &str, list: &[&str]) {
        let mut spec = json!({ "providerID": format!("k3s://{name}") });
        if !scalar.is_empty() {
            spec["podCIDR"] = json!(scalar);
        }
        if !list.is_empty() {
            spec["podCIDRs"] = json!(list);
        }
        let body = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name },
            "spec": spec,
        })
        .to_string();
        let res = Box::pin(self.call(addr, "POST", NODES, Some(body.as_bytes()))).await;
        assert!(matches!(res, Some((201, _))), "create {name}: {res:?}");
    }

    /// Creates a Node naming no range and waits for the block the leader's
    /// node controller assigns it.
    async fn assigned_block(&self, addr: SocketAddr, name: &str) -> String {
        Box::pin(self.create_node(addr, name, "", &[])).await;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let got = Box::pin(self.cidrs(addr, name)).await;
            if let Some((scalar, list)) = got.filter(|(s, _)| !s.is_empty()) {
                assert_eq!(list, vec![scalar.clone()], "{name}");
                return scalar;
            }
            assert!(
                Instant::now() < deadline,
                "{name}: no pod CIDR assigned (node controller stopped?)"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn assert_imported_untouched(&self, addr: SocketAddr) {
        for (name, scalar, list) in IMPORTED {
            let want = (
                scalar.to_owned(),
                list.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>(),
            );
            assert_eq!(Box::pin(self.cidrs(addr, name)).await, Some(want), "{name}");
        }
    }

    /// The voter id holding the `kube-controller-manager` Lease (whose term
    /// runs the node controller).
    async fn controller_holder(&self, addr: SocketAddr) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some((200, body)) = Box::pin(self.call(addr, "GET", CM_LEASE, None)).await {
                let lease = serde_json::from_str::<Value>(&body).unwrap_or_default();
                let holder = lease["spec"]["holderIdentity"].as_str().unwrap_or("");
                let id = holder
                    .strip_prefix("node-")
                    .and_then(|h| h.split('-').next())
                    .and_then(|id| id.parse::<u64>().ok());
                if let Some(id) = id {
                    return id;
                }
            }
            assert!(
                Instant::now() < deadline,
                "no controller-manager Lease holder"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Spawns every voter in agent-join mode (`--bootstrap-token`).
fn spawn_join_voters(cluster: &mut HaCluster, round: u32) {
    for id in [1u64, 2, 3] {
        let child = cluster.spawn_voter_logged(
            id,
            &cluster.kms_args,
            &["--bootstrap-token", TOKEN],
            &format!("d2-voter-{id}-{round}"),
        );
        cluster.procs.insert(id, child);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_node_controller_keeps_imported_pod_cidr_lists_across_restart_and_failover() {
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    spawn_join_voters(&mut cluster, 0);
    let kc_deadline = Instant::now() + Duration::from_secs(15);
    while !cluster.data_dirs[&1].join("admin.kubeconfig").exists() {
        assert!(Instant::now() < kc_deadline, "admin.kubeconfig not written");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kc = cluster.load_admin_kubeconfig(1);
    let api = Api { kc: &kc };
    let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
    let addr = cluster.api_addrs[&leader];
    for (name, scalar, list) in IMPORTED {
        Box::pin(api.create_node(addr, name, scalar, list)).await;
    }
    // Live: a new Node skips every block an imported Node names (a
    // list-only primary, a secondary IPv4 entry, both ranges of the
    // inconsistent one).
    assert_eq!(
        Box::pin(api.assigned_block(addr, "node-fresh-1")).await,
        "10.244.6.0/24"
    );
    Box::pin(api.assert_imported_untouched(addr)).await;

    // A durable restart of every voter: the new term's node controller
    // seeds from the stored Nodes before assigning anything.
    for id in [1u64, 2, 3] {
        cluster.kill_node(id);
    }
    spawn_join_voters(&mut cluster, 1);
    let leader = Box::pin(wait_ha_ready(&cluster, &kc, |_| async {})).await;
    let addr = cluster.api_addrs[&leader];
    assert_eq!(
        Box::pin(api.assigned_block(addr, "node-fresh-2")).await,
        "10.244.7.0/24"
    );
    Box::pin(api.assert_imported_untouched(addr)).await;

    // A leader change: the next term's node controller continues.
    let holder = Box::pin(api.controller_holder(addr)).await;
    cluster.kill_node(holder);
    let survivor = [1u64, 2, 3].into_iter().find(|id| *id != holder).unwrap();
    let addr = cluster.api_addrs[&survivor];
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = Box::pin(api.controller_holder(addr)).await;
        if now != holder {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "controller Lease never moved off {holder}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        Box::pin(api.assigned_block(addr, "node-fresh-3")).await,
        "10.244.8.0/24"
    );
    Box::pin(api.assert_imported_untouched(addr)).await;
    assert_eq!(
        Box::pin(api.cidrs(addr, "node-fresh-1")).await,
        Some(("10.244.6.0/24".to_owned(), vec!["10.244.6.0/24".to_owned()]))
    );
}
