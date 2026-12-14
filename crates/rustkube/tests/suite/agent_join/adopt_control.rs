//! DO NOT LAND: F-326 negative control on the base. An agent joining
//! under an imported (pre-created, `k3s://` providerID) Node name must
//! become Ready keeping its podCIDR; on the base its bootstrap CSR is
//! denied (`NodeIdentityAlreadyClaimed`, "existing node").

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f326_control_agent_joins_an_imported_node() {
    let dir = test_dir("adopt-control");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let mut n = Node::default();
    n.metadata.name = "node-k".to_owned();
    n.spec.provider_id = "k3s://node-k".to_owned();
    n.spec.pod_cidr = "10.244.7.0/24".to_owned();
    n.spec.pod_cidrs = vec!["10.244.7.0/24".to_owned()];
    admin
        .create_typed(&ctx(), &Kube::new(n), &CreateOptions::default())
        .await
        .unwrap();
    let cfg = agent_config(&url, &ca, "node-k", &dir, "10.244.7.0/24", 0.7);
    let agent = match Box::pin(start_agent(cfg)).await {
        Ok(a) => a,
        Err(e) => panic!("F-326 CONTROL: agent could not join the imported node: {e}"),
    };
    let n = eventually("imported node Ready", WAIT, || node_ready(&admin, "node-k")).await;
    assert_eq!(n.spec.pod_cidr, "10.244.7.0/24");
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
