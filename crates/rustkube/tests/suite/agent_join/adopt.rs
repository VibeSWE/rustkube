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
//!
//! F-326 D7: so do ranges written with host bits (a primary, an IPv4
//! secondary behind an IPv6 primary, a disagreeing scalar): each occupies
//! its masked block and is stored exactly as written. F-326 D5: an
//! inconsistent LOCAL Node withholds only the local kubelet and pod network
//! across a durable restart. F-326 D10: while withheld, the local Node is
//! unschedulable as upstream leaves a non-reporting kubelet's Node, under
//! both health owners, and taint-based eviction of its Pods stays graceful.

use rk_api_core::{Event, Taint, Toleration};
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
        // D7: host bits set (never rewritten; each occupies its block).
        list_node("node-hostbits", "", &["10.244.7.9/24"]),
        list_node("node-v6-hostbits", "", &["fd00:5::/64", "10.244.8.1/24"]),
        list_node("node-bad-hostbits", "10.244.10.5/24", &["10.244.11.0/24"]),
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
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    assert_eq!(Box::pin(pod_cidrs(&admin, "cp")).await, cp);
    // New Nodes skip every block an imported Node names (its primary, a
    // secondary IPv4 entry, both ranges of an inconsistent one, each
    // masked), one each.
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-1")).await,
        "10.244.9.0/24"
    );
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-2")).await,
        "10.244.12.0/24"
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
        "10.244.13.0/24"
    );
    // A second durable restart keeps every list and the next block free.
    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    for n in imported.iter().filter(|n| n.0.metadata.name != DUAL) {
        assert_eq!(
            Box::pin(pod_cidrs(&admin, &n.0.metadata.name)).await,
            (n.0.spec.pod_cidr.clone(), n.0.spec.pod_cidrs.clone()),
            "{}",
            n.0.metadata.name
        );
    }
    assert_eq!(
        Box::pin(pod_cidrs(&admin, "node-fresh-1")).await,
        ("10.244.9.0/24".to_owned(), vec!["10.244.9.0/24".to_owned()])
    );
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-fresh-4")).await,
        "10.244.14.0/24"
    );
    server.shutdown().await.unwrap();
}

/// A Pod bound straight to `node` (no scheduler involved).
fn bound_pod(name: &str, node: &str) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            node_name: node.to_owned(),
            automount_service_account_token: Some(false),
            containers: Some(vec![Container {
                name: "c".to_owned(),
                image: "registry.k8s.io/pause:3.10".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// Sets the stored local Node's scalar `spec.podCIDR` (its list is set-once).
async fn set_scalar(admin: &RemoteClient, node: &str, scalar: &str) {
    let mut n: Kube<Node> = get(admin, None, node).await.unwrap();
    n.0.spec.pod_cidr = scalar.to_owned();
    admin
        .update_typed(&ctx(), &n, &UpdateOptions::default())
        .await
        .unwrap();
}

/// F-326 D5: a durable restart with the server's OWN Node inconsistent
/// (`spec.podCIDR` disagreeing with `spec.podCIDRs[0]`) starts the API,
/// store, add-ons and controllers but no local kubelet: the local Lease is
/// never renewed and a Pod bound to the server's Node is never attached,
/// while the Node carries a `PodCIDRInconsistent` Event. A worker joins and
/// gets Ready, and a later allocation still gets a block clear of BOTH of
/// the local Node's ranges. After the repair (the scalar set to the list's
/// first entry) and a restart, the local kubelet is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn an_inconsistent_local_node_withholds_only_the_local_kubelet() {
    let dir = test_dir("adopt-local-inconsistent");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.storage = rustkube_server_single::StorageMode::Durable;
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let cp = eventually("cp Ready", WAIT, || node_ready(&admin, "cp")).await;
    assert_eq!(cp.spec.pod_cidrs, vec!["10.244.0.0/24".to_owned()]);
    Box::pin(set_scalar(&admin, "cp", "10.244.1.0/24")).await;
    server.shutdown().await.unwrap();

    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .expect("an inconsistent local Node must not abort startup");
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    assert!(server.kubelet_addr().is_none(), "no local kubelet endpoint");
    let lease_before = Box::pin(lease_renew(&admin, "cp")).await;
    admin
        .create_typed(&ctx(), &bound_pod("on-cp", "cp"), &CreateOptions::default())
        .await
        .unwrap();
    eventually("PodCIDRInconsistent event on cp", WAIT, || async {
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
                    && e.0.involved_object.name == "cp"
                    && e.0.message.contains("10.244.0.0/24")
                    && e.0.message.contains("10.244.1.0/24")
            })
            .then_some(())
    })
    .await;

    // A healthy worker joins; it and a later Node get blocks clear of both
    // of the local Node's ranges.
    let agent = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "w1",
        &dir,
        "10.244.2.0/24",
        0.7,
    )))
    .await
    .unwrap();
    let w1 = eventually("w1 Ready", WAIT, || node_ready(&admin, "w1")).await;
    assert_eq!(w1.spec.pod_cidrs, vec!["10.244.2.0/24".to_owned()]);
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-later")).await,
        "10.244.3.0/24"
    );
    // Still no local Lease renewal and no attachment of the bound Pod.
    tokio::time::sleep(LEASE_GRACE).await;
    assert_eq!(Box::pin(lease_renew(&admin, "cp")).await, lease_before);
    let p: Kube<Pod> = get(&admin, Some(NS), "on-cp").await.unwrap();
    assert_eq!(p.0.status.pod_ip, "", "{:?}", p.0.status);
    assert_ne!(p.0.status.phase, "Running");
    // The stored local Node is untouched.
    assert_eq!(
        Box::pin(pod_cidrs(&admin, "cp")).await,
        ("10.244.1.0/24".to_owned(), vec!["10.244.0.0/24".to_owned()])
    );

    // The repair the log line names, then a restart: the kubelet is back.
    Box::pin(set_scalar(&admin, "cp", "10.244.0.0/24")).await;
    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    eventually("cp Ready after the repair", WAIT, || {
        node_ready(&admin, "cp")
    })
    .await;
    eventually("cp Lease renewed after the repair", WAIT, || async {
        let now = lease_renew(&admin, "cp").await;
        (now.is_some() && now != lease_before).then_some(())
    })
    .await;
    eventually("on-cp Running after the repair", WAIT, || {
        running_on(&admin, "on-cp")
    })
    .await;
    server.shutdown().await.unwrap();
}

/// An unbound Pod for the Node whose `kubernetes.io/hostname` is `node`.
fn pod_for(name: &str, node: &str) -> Kube<Pod> {
    let mut p = bound_pod(name, "");
    p.0.spec.node_selector = Some(BTreeMap::from([(
        "kubernetes.io/hostname".to_owned(),
        node.to_owned(),
    )]));
    p
}

async fn node_of(admin: &RemoteClient, pod: &str) -> String {
    let p: Kube<Pod> = get(admin, Some(NS), pod).await.unwrap();
    p.0.spec.node_name
}

/// The withheld local Node's state: `Ready` (status, reason), whether it
/// carries `unreachable:NoSchedule`, and `spec.unschedulable`.
async fn withheld_state(admin: &RemoteClient) -> Option<(String, String, bool, bool)> {
    let n: Kube<Node> = get(admin, None, "cp").await.ok()?;
    let ready = n.0.status.conditions.iter().find(|c| c.type_ == "Ready")?;
    let tainted =
        n.0.spec
            .taints
            .iter()
            .any(|t| t.key == TAINT_UNREACHABLE && t.effect == "NoSchedule");
    Some((
        ready.status.clone(),
        ready.reason.clone(),
        tainted,
        n.0.spec.unschedulable,
    ))
}

async fn expect_withheld(admin: &RemoteClient, phase: &str) {
    eventually(&format!("{phase}: cp marked withheld"), WAIT, || async {
        let s = withheld_state(admin).await?;
        (s.0 == "Unknown" && s.1 == "KubeletWithheld" && s.2).then_some(s)
    })
    .await;
    let s = withheld_state(admin).await.unwrap();
    assert!(!s.3, "{phase}: spec.unschedulable is never touched");
}

/// F-326 D10: while the local kubelet is withheld (an inconsistent local
/// Node) the local Node is unschedulable as upstream leaves a non-reporting
/// kubelet's Node: `Ready=Unknown` (`KubeletWithheld`) plus
/// `unreachable:NoSchedule`, decided before the scheduler starts and never
/// via `spec.unschedulable`. An unbound Pod only `cp` could run stays
/// Pending; one for a healthy worker binds there; under NodeLifecycle and
/// under `--no-controllers`, across restarts. NodeLifecycle's
/// `unreachable:NoExecute` eviction of a Pod bound to `cp` is a GRACEFUL
/// delete: it stays `Terminating` until a kubelet confirms it (after the
/// repair), so no replacement can run beside a container that may still be
/// running there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn a_withheld_local_kubelet_keeps_its_node_unschedulable_under_both_health_owners() {
    let dir = test_dir("adopt-local-withheld-unschedulable");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.storage = rustkube_server_single::StorageMode::Durable;
    config.enable_controllers = true;
    // NodeLifecycle's node-monitor-grace-period floor (config validation).
    if let Some(join) = config.agent_join.as_mut() {
        join.node_lease_grace = Duration::from_secs(20);
    }
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    eventually("cp Ready", WAIT, || node_ready(&admin, "cp")).await;
    Box::pin(set_scalar(&admin, "cp", "10.244.1.0/24")).await;
    server.shutdown().await.unwrap();

    // NodeLifecycle owns node health.
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    assert!(server.kubelet_addr().is_none(), "no local kubelet");
    expect_withheld(&admin, "NodeLifecycle").await;
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let agent = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "w1",
        &dir,
        "10.244.2.0/24",
        0.7,
    )))
    .await
    .unwrap();
    eventually("w1 Ready", WAIT, || node_ready(&admin, "w1")).await;
    for p in [pod_for("want-cp", "cp"), pod_for("want-w1", "w1")] {
        admin
            .create_typed(&ctx(), &p, &CreateOptions::default())
            .await
            .unwrap();
    }
    let mut evict = bound_pod("evict-me", "cp");
    evict.0.spec.tolerations = vec![Toleration {
        key: TAINT_UNREACHABLE.to_owned(),
        operator: "Exists".to_owned(),
        effect: "NoExecute".to_owned(),
        toleration_seconds: Some(1),
        ..Toleration::default()
    }];
    evict.0.spec.termination_grace_period_seconds = Some(30);
    admin
        .create_typed(&ctx(), &evict, &CreateOptions::default())
        .await
        .unwrap();
    eventually("want-w1 bound to w1", WAIT, || async {
        (node_of(&admin, "want-w1").await == "w1").then_some(())
    })
    .await;
    eventually("evict-me Terminating", WAIT, || async {
        let p: Kube<Pod> = get(&admin, Some(NS), "evict-me").await.ok()?;
        p.0.metadata.deletion_timestamp.map(|_| ())
    })
    .await;
    tokio::time::sleep(LEASE_GRACE * 2).await;
    assert_eq!(node_of(&admin, "want-cp").await, "", "nothing binds to cp");
    let p: Kube<Pod> = get(&admin, Some(NS), "evict-me")
        .await
        .expect("a graceful eviction keeps the Pod until a kubelet confirms");
    assert!(p.0.metadata.deletion_timestamp.is_some());
    expect_withheld(&admin, "NodeLifecycle, later").await;
    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();

    // The server's own node controller owns node health (--no-controllers).
    let mut no_controllers = config.clone();
    no_controllers.enable_controllers = false;
    let server = Box::pin(SingleNodeServer::start(no_controllers))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    assert!(server.kubelet_addr().is_none(), "still no local kubelet");
    expect_withheld(&admin, "--no-controllers").await;
    let url = server.server_url().to_owned();
    let agent = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "w1",
        &dir,
        "10.244.2.0/24",
        0.7,
    )))
    .await
    .unwrap();
    eventually("w1 Ready again", WAIT, || node_ready(&admin, "w1")).await;
    admin
        .create_typed(
            &ctx(),
            &pod_for("want-w1-b", "w1"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    eventually("want-w1-b bound to w1", WAIT, || async {
        (node_of(&admin, "want-w1-b").await == "w1").then_some(())
    })
    .await;
    tokio::time::sleep(LEASE_GRACE * 2).await;
    assert_eq!(node_of(&admin, "want-cp").await, "", "nothing binds to cp");
    let p: Kube<Pod> = get(&admin, Some(NS), "evict-me")
        .await
        .expect("still Terminating: no kubelet confirmed it");
    assert!(p.0.metadata.deletion_timestamp.is_some());
    expect_withheld(&admin, "--no-controllers, later").await;

    // The repair, then a restart: the kubelet runs, its Ready=True clears
    // the condition and the taints, the pending Pod binds to cp, and the
    // kubelet confirms the graceful eviction.
    Box::pin(set_scalar(&admin, "cp", "10.244.0.0/24")).await;
    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    eventually("cp Ready and untainted after the repair", WAIT, || async {
        let n = node_ready(&admin, "cp").await?;
        let unreachable = n.spec.taints.iter().any(|t| t.key == TAINT_UNREACHABLE);
        (!unreachable && !n.spec.unschedulable).then_some(())
    })
    .await;
    eventually("want-cp Running on cp", WAIT, || async {
        let p = running_on(&admin, "want-cp").await?;
        (p.spec.node_name == "cp").then_some(())
    })
    .await;
    eventually("evict-me confirmed by the kubelet", WAIT, || async {
        get::<Kube<Pod>>(&admin, Some(NS), "evict-me")
            .await
            .is_err()
            .then_some(())
    })
    .await;
    server.shutdown().await.unwrap();
}

/// Whether the embedded default network would serve `node`'s block (F-158
/// [`pinned_block_problem`] over every stored Node, as the watcher runs it).
///
/// [`pinned_block_problem`]: rustkube_server_single::node_network::pinned_block_problem
async fn pinned_problem(admin: &RemoteClient, node: &str, block: &str) -> Option<String> {
    use rustkube_server_single::node_ipam::{NodeCidrPolicy, parse_pod_cidr};
    use rustkube_server_single::node_network::{PeerNode, pinned_block_problem};
    let nodes = admin
        .list_typed::<Kube<Node>>(&ctx(), NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    let peers: Vec<PeerNode> = nodes
        .items
        .iter()
        .map(|n| PeerNode::from_node(&n.0))
        .collect();
    let policy = NodeCidrPolicy::new(parse_pod_cidr("10.244.0.0/16").unwrap(), 24).unwrap();
    pinned_block_problem(node, block, Some(block), Some(policy), &peers)
}

/// F-326 D4: occupancy counts EVERY persisted Node, member or not. A
/// server renamed (and a Node imported) while agent join is off, then
/// restarted with agent join on, gives its new local Node, a joining worker
/// and a later Node blocks disjoint from the old local Node's and the
/// imported one's, and the embedded default network would serve each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn a_rename_and_import_without_join_then_join_keep_blocks_disjoint() {
    let dir = test_dir("adopt-rename-then-join");
    let mut joined = join_config(&dir, vec![TOKEN.to_owned()]);
    joined.storage = rustkube_server_single::StorageMode::Durable;
    let mut plain = joined.clone();
    plain.agent_join = None;
    plain.node_name = "old-cp".to_owned();
    let server = Box::pin(SingleNodeServer::start(plain.clone()))
        .await
        .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let old = eventually("old-cp Ready", WAIT, || node_ready(&admin, "old-cp")).await;
    assert_eq!(old.spec.pod_cidrs, vec!["10.244.0.0/24".to_owned()]);
    admin
        .create_typed(
            &ctx(),
            &list_node("node-imported", "", &["10.244.1.0/24"]),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    server.shutdown().await.unwrap();

    // Renamed, still without agent join: neither old Node is a member, both
    // still occupy their blocks.
    plain.node_name = "cp".to_owned();
    let server = Box::pin(SingleNodeServer::start(plain)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let cp = eventually("cp Ready", WAIT, || node_ready(&admin, "cp")).await;
    assert_eq!(cp.spec.pod_cidrs, vec!["10.244.2.0/24".to_owned()]);
    assert_eq!(cp.spec.pod_cidr, "10.244.2.0/24");
    server.shutdown().await.unwrap();

    // Agent join on: a worker and a later Node get the next free blocks.
    let server = Box::pin(SingleNodeServer::start(joined)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    assert_eq!(
        Box::pin(pod_cidrs(&admin, "cp")).await,
        ("10.244.2.0/24".to_owned(), vec!["10.244.2.0/24".to_owned()])
    );
    let agent = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "w1",
        &dir,
        "10.244.3.0/24",
        0.7,
    )))
    .await
    .unwrap();
    let w1 = eventually("w1 Ready", WAIT, || node_ready(&admin, "w1")).await;
    assert_eq!(w1.spec.pod_cidrs, vec!["10.244.3.0/24".to_owned()]);
    assert_eq!(
        Box::pin(assigned_block(&admin, "node-later")).await,
        "10.244.4.0/24"
    );
    for (node, block) in [
        ("old-cp", "10.244.0.0/24"),
        ("node-imported", "10.244.1.0/24"),
        ("cp", "10.244.2.0/24"),
        ("w1", "10.244.3.0/24"),
        ("node-later", "10.244.4.0/24"),
    ] {
        assert_eq!(
            Box::pin(pinned_problem(&admin, node, block)).await,
            None,
            "{node} {block}"
        );
        assert_eq!(
            Box::pin(pod_cidrs(&admin, node)).await.1,
            vec![block.to_owned()]
        );
    }
    assert!(agent.shutdown().await.is_none(), "agent must exit cleanly");
    server.shutdown().await.unwrap();
}
