//! F-326: re-joining a worker under an EXISTING `Node` (one kept by
//! `rustkube migrate import` from K3s) with a NODE-BOUND bootstrap token
//! (`<id>.<secret> node=<name>` in the server's token set), end to end
//! against a real control plane in agent-join mode: the bound token's CSR
//! for its own existing Node is approved (`AutoApprovedNodeBoundAdoption`,
//! `NodeIdentityAdopted` Event), an unbound token, a token bound to another
//! name and a CSR body forging the binding are denied, fresh names keep
//! working, and the agent's kubelet adopts the imported Node keeping its
//! `k3s://` providerID, labels, annotations, taints and podCIDR.
//!
//! F-326 D2: imported Nodes carrying `spec.podCIDRs` alone (single and
//! dual stack, an IPv6-first list, and one with disagreeing fields) survive
//! a durable control-plane restart untouched, new Nodes get only blocks no
//! imported Node names, and a worker adopts a list-only dual-stack Node.

use rk_api_core::{Event, Taint};
use rk_authn::EXTRA_BOOTSTRAP_NODE_NAME;
use rk_controller_manager::csr::{EVENT_REASON_NODE_ADOPTED, REASON_NODE_BOUND_ADOPTION};

use super::*;

/// Bound to `node-k` (the imported node).
const BOUND_TOKEN: &str = "ghijkl.0123456789abcdef";
/// Bound to `node-other`.
const OTHER_BOUND_TOKEN: &str = "mnopqr.0123456789abcdef";
/// Bound to `node-new` (no such Node yet).
const FRESH_BOUND_TOKEN: &str = "stuvwx.0123456789abcdef";
const IMPORTED: &str = "node-k";
const IMPORTED_CIDR: &str = "10.244.7.0/24";

fn imported_node() -> Kube<Node> {
    let mut n = Node::default();
    n.metadata.name = IMPORTED.to_owned();
    n.metadata.labels = Some(imported_labels());
    n.metadata.annotations = Some(BTreeMap::from([
        ("k3s.io/node-args".to_owned(), "[\"agent\"]".to_owned()),
        (
            "flannel.alpha.coreos.com/backend-type".to_owned(),
            "vxlan".to_owned(),
        ),
    ]));
    n.spec.provider_id = format!("k3s://{IMPORTED}");
    n.spec.pod_cidr = IMPORTED_CIDR.to_owned();
    n.spec.pod_cidrs = vec![IMPORTED_CIDR.to_owned()];
    n.spec.taints = vec![imported_taint()];
    Kube::new(n)
}

fn imported_labels() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("kubernetes.io/hostname".to_owned(), IMPORTED.to_owned()),
        ("kubernetes.io/os".to_owned(), "linux".to_owned()),
        (
            "node.kubernetes.io/instance-type".to_owned(),
            "k3s".to_owned(),
        ),
        ("disk".to_owned(), "ssd".to_owned()),
    ])
}

fn imported_taint() -> Taint {
    Taint {
        key: "dedicated".to_owned(),
        value: "storage".to_owned(),
        effect: "NoSchedule".to_owned(),
        time_added: None,
    }
}

/// A kubelet client CSR for `node` whose BODY claims the node binding in
/// `spec.extra` (the API server must overwrite it from authentication).
fn forged_binding_csr(name: &str, node: &str) -> Kube<CertificateSigningRequest> {
    let g = generate_node_client_csr(node).unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        extra: Some(BTreeMap::from([(
            EXTRA_BOOTSTRAP_NODE_NAME.to_owned(),
            Some(vec![node.to_owned()]),
        )])),
        ..CertificateSigningRequestSpec::default()
    };
    Kube::new(csr)
}

async fn denial(boot: &RemoteClient, node: &str) -> String {
    Box::pin(request_node_client_certificate(boot, node, None))
        .await
        .map(|_| ())
        .expect_err(node)
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_bound_token_adopts_an_imported_node_keeping_labels_taints_and_pod_cidr() {
    let dir = test_dir("adopt");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![
            TOKEN.to_owned(),
            format!("{BOUND_TOKEN} node={IMPORTED}"),
            format!("{OTHER_BOUND_TOKEN} node=node-other"),
            format!("{FRESH_BOUND_TOKEN} node=node-new"),
        ],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    admin
        .create_typed(&ctx(), &imported_node(), &CreateOptions::default())
        .await
        .unwrap();

    // (a) An unbound token is still refused the existing Node.
    let unbound = bootstrap_client(&url, &ca, TOKEN);
    let err = denial(&unbound, IMPORTED).await;
    assert!(
        err.contains("Denied")
            && err.contains(REASON_NODE_IDENTITY_CLAIMED)
            && err.contains("existing node"),
        "{err}"
    );
    // (b) A token bound to another name is refused this one (and a fresh
    //     name that is not its own).
    let other = bootstrap_client(&url, &ca, OTHER_BOUND_TOKEN);
    let err = denial(&other, IMPORTED).await;
    assert!(
        err.contains(REASON_NODE_IDENTITY_CLAIMED) && err.contains("bound to node"),
        "{err}"
    );
    let err = denial(&other, "node-unrelated").await;
    assert!(err.contains("bound to node"), "{err}");
    // (c) The binding cannot be forged in the CSR body: the API server
    //     stamps spec.extra from authentication (none for this token).
    unbound
        .create_typed(
            &ctx(),
            &forged_binding_csr("forged-binding", IMPORTED),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let forged: Kube<CertificateSigningRequest> =
        eventually("forged binding CSR denied", WAIT, || async {
            let c: Kube<CertificateSigningRequest> =
                get(&admin, None, "forged-binding").await.ok()?;
            c.0.status
                .conditions
                .iter()
                .any(|x| x.type_ == "Denied" && x.reason == REASON_NODE_IDENTITY_CLAIMED)
                .then_some(c)
        })
        .await;
    assert!(
        forged
            .0
            .spec
            .extra
            .as_ref()
            .is_none_or(|e| !e.contains_key(EXTRA_BOOTSTRAP_NODE_NAME)),
        "{:?}",
        forged.0.spec.extra
    );
    assert!(forged.0.status.certificate.is_none());
    // (d) Fresh names keep working: an unbound token for any free name, a
    //     bound one for its own (not yet existing) name.
    Box::pin(request_node_client_certificate(&unbound, "node-free", None))
        .await
        .unwrap();
    let fresh = bootstrap_client(&url, &ca, FRESH_BOUND_TOKEN);
    Box::pin(request_node_client_certificate(&fresh, "node-new", None))
        .await
        .unwrap();

    // (e) The agent joins under the imported name with ITS bound token and
    //     the kubelet adopts the Node.
    let mut cfg = agent_config(&url, &ca, IMPORTED, &dir, IMPORTED_CIDR, 0.7);
    cfg.bootstrap = BootstrapSource::Token {
        server: url.clone(),
        ca_cert: ca.clone(),
        token: Zeroizing::new(BOUND_TOKEN.to_owned()),
    };
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    let n = eventually("imported node Ready", WAIT, || node_ready(&admin, IMPORTED)).await;
    assert_eq!(n.spec.provider_id, format!("k3s://{IMPORTED}"));
    assert_eq!(n.spec.pod_cidr, IMPORTED_CIDR);
    assert_eq!(n.spec.pod_cidrs, vec![IMPORTED_CIDR.to_owned()]);
    assert!(
        n.spec.taints.contains(&imported_taint()),
        "{:?}",
        n.spec.taints
    );
    let labels = n.metadata.labels.clone().unwrap_or_default();
    for (k, v) in imported_labels() {
        assert_eq!(labels.get(&k), Some(&v), "label {k}");
    }
    assert!(
        n.metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key("k3s.io/node-args")),
        "{:?}",
        n.metadata.annotations
    );
    assert!(
        n.status
            .addresses
            .iter()
            .any(|a| a.type_ == "InternalIP" && a.address == "127.0.0.1"),
        "{:?}",
        n.status.addresses
    );
    assert!(!n.status.node_info.kubelet_version.is_empty());
    let installed = std::fs::read_to_string(agent.cert_path()).unwrap();
    inspect_client_cert(&installed, IMPORTED).expect("a system:node:node-k certificate");
    // The adoption is recorded on the approved CSR and as a Node Event.
    let csrs = admin
        .list_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        csrs.items.iter().any(|c| {
            c.0.spec.username == "system:bootstrap:ghijkl"
                && c.0
                    .status
                    .conditions
                    .iter()
                    .any(|x| x.type_ == "Approved" && x.reason == REASON_NODE_BOUND_ADOPTION)
        }),
        "no adoption-approved CSR"
    );
    eventually("NodeIdentityAdopted event", WAIT, || async {
        let evs = admin
            .list_typed::<Kube<Event>>(
                &ctx(),
                NamespaceScope::Namespaced(NS.to_owned()),
                &ListOptions::default(),
            )
            .await
            .ok()?;
        evs.items
            .iter()
            .any(|e| {
                e.0.reason == EVENT_REASON_NODE_ADOPTED
                    && e.0.involved_object.kind == "Node"
                    && e.0.involved_object.name == IMPORTED
                    && e.0.message.contains("system:bootstrap:ghijkl")
            })
            .then_some(())
    })
    .await;
    // (f) Once adopted, the identity is claimed: even the bound token can
    //     not mint a second credential for it with a new key.
    let bound = bootstrap_client(&url, &ca, BOUND_TOKEN);
    let err = denial(&bound, IMPORTED).await;
    assert!(err.contains(REASON_NODE_IDENTITY_CLAIMED), "{err}");

    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
}

/// An imported Node (kept by `migrate import`) with these pod CIDR fields.
fn list_node(name: &str, scalar: &str, list: &[&str]) -> Kube<Node> {
    let mut n = Node::default();
    n.metadata.name = name.to_owned();
    n.spec.provider_id = format!("k3s://{name}");
    n.spec.pod_cidr = scalar.to_owned();
    n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
    Kube::new(n)
}

async fn pod_cidrs(admin: &RemoteClient, name: &str) -> (String, Vec<String>) {
    let n: Kube<Node> = get(admin, None, name).await.unwrap();
    (n.0.spec.pod_cidr.clone(), n.0.spec.pod_cidrs.clone())
}

/// Creates a Node naming no range and waits for its assigned block.
async fn assigned_block(admin: &RemoteClient, name: &str) -> String {
    admin
        .create_typed(&ctx(), &list_node(name, "", &[]), &CreateOptions::default())
        .await
        .unwrap();
    eventually("pod CIDR assigned", WAIT, || async {
        let (scalar, list) = Box::pin(pod_cidrs(admin, name)).await;
        (!scalar.is_empty()).then(|| {
            assert_eq!(list, vec![scalar.clone()], "{name}");
            scalar
        })
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn list_only_imported_nodes_survive_a_restart_and_a_worker_adopts_one() {
    const DUAL: &str = "node-dual";
    let dir = test_dir("adopt-list-only");
    let mut config = join_config(
        &dir,
        vec![TOKEN.to_owned(), format!("{BOUND_TOKEN} node={DUAL}")],
    );
    config.storage = rustkube_server_single::StorageMode::Durable;
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    // The server's own Node holds the first block.
    let cp = eventually("cp pod CIDR", WAIT, || async {
        let c = Box::pin(pod_cidrs(&admin, "cp")).await;
        (!c.0.is_empty()).then_some(c)
    })
    .await;
    assert_eq!(cp.0, "10.244.0.0/24");
    let imported = [
        list_node("node-single", "", &["10.244.1.0/24"]),
        list_node(DUAL, "", &["10.244.2.0/24", "fd00:2::/64"]),
        // The K3s shape: both fields set and agreeing.
        list_node(
            "node-k3s",
            "10.244.3.0/24",
            &["10.244.3.0/24", "fd00:3::/64"],
        ),
        list_node("node-v6first", "", &["fd00:4::/64", "10.244.4.0/24"]),
        list_node("node-bad", "10.244.5.0/24", &["10.244.6.0/24"]),
    ];
    for n in &imported {
        admin
            .create_typed(&ctx(), n, &CreateOptions::default())
            .await
            .unwrap();
    }
    server.shutdown().await.unwrap();

    // A durable restart: the node controller's initial pass seeds from the
    // imported Nodes (it used to rewrite the lists and abort startup).
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    assert_eq!(Box::pin(pod_cidrs(&admin, "cp")).await, cp);
    // New Nodes skip every block an imported Node names (its primary, a
    // secondary IPv4 entry, both ranges of the inconsistent one), one each.
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-1")).await,
        "10.244.7.0/24"
    );
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-2")).await,
        "10.244.8.0/24"
    );
    for n in &imported {
        assert_eq!(
            Box::pin(pod_cidrs(&admin, &n.0.metadata.name)).await,
            (n.0.spec.pod_cidr.clone(), n.0.spec.pod_cidrs.clone()),
            "{}",
            n.0.metadata.name
        );
    }
    eventually("PodCIDRInconsistent event", WAIT, || async {
        let evs = admin
            .list_typed::<Kube<Event>>(
                &ctx(),
                NamespaceScope::Namespaced(NS.to_owned()),
                &ListOptions::default(),
            )
            .await
            .ok()?;
        evs.items
            .iter()
            .any(|e| {
                e.0.reason == "PodCIDRInconsistent"
                    && e.0.involved_object.name == "node-bad"
                    && e.0.message.contains("10.244.5.0/24")
                    && e.0.message.contains("10.244.6.0/24")
            })
            .then_some(())
    })
    .await;

    // A worker adopts the list-only dual-stack Node with its bound token
    // (its configured pod CIDR is the stored primary, podCIDRs[0]).
    let mut cfg = agent_config(&url, &ca, DUAL, &dir, "10.244.2.0/24", 0.7);
    cfg.bootstrap = BootstrapSource::Token {
        server: url.clone(),
        ca_cert: ca.clone(),
        token: Zeroizing::new(BOUND_TOKEN.to_owned()),
    };
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    let n = eventually("list-only node Ready", WAIT, || node_ready(&admin, DUAL)).await;
    assert_eq!(n.spec.provider_id, format!("k3s://{DUAL}"));
    assert_eq!(n.spec.pod_cidr, "");
    assert_eq!(
        n.spec.pod_cidrs,
        vec!["10.244.2.0/24".to_owned(), "fd00:2::/64".to_owned()]
    );
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-3")).await,
        "10.244.9.0/24"
    );

    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
}
