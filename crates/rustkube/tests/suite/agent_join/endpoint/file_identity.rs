//! The TLS files of `--kubelet-config`: which listener presents them, whom
//! each listener trusts, and what a bad or changed file does.

use super::*;

/// A CA of its own, with the kubelet files it signs.
struct FileCa(rk_authn::ClusterCa);

impl FileCa {
    fn new() -> Self {
        Self(
            rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
                .unwrap(),
        )
    }

    /// A serving pair for both loopback addresses of the tests.
    fn serving(&self) -> (String, String) {
        let ips = [IpAddr::from([127, 0, 0, 1]), NODE_IP.parse().unwrap()];
        let spec = LeafCertSpec::server("files", vec![NODE.to_owned()], ips.to_vec())
            .with_usages(rk_authn::LeafKeyUsage::ServerAuth);
        let leaf = self.0.sign_leaf(&spec, &SystemClock).unwrap();
        (leaf.cert_pem, leaf.key_pem.to_string())
    }

    /// The client side: verifies against this CA, as an admin it signed.
    fn client(&self) -> rustls::ClientConfig {
        let spec = LeafCertSpec::client("file-admin", vec!["system:masters".to_owned()]);
        let leaf = self.0.sign_leaf(&spec, &SystemClock).unwrap();
        tls_config(self.0.cert_pem(), Some((&leaf.cert_pem, &leaf.key_pem)))
    }

    /// Like [`Self::client`], with the client certificate of `cluster`.
    fn as_cluster_admin(&self, cluster: (&str, &str)) -> rustls::ClientConfig {
        tls_config(self.0.cert_pem(), Some(cluster))
    }
}

async fn healthz(addr: SocketAddr, cfg: rustls::ClientConfig) -> Result<u16, String> {
    let name = ServerName::IpAddress(addr.ip().into());
    request(addr, name, cfg, &get_head(addr, "/healthz"))
        .await
        .map(|(code, _)| code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_files_of_the_kubelet_config_serve_where_configured() {
    let dir = test_dir("kubelet-endpoint-files");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    std::fs::write(&ca, &ca_pem).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(server.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let cluster_creds = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let as_cluster_admin = || tls_config(&ca_pem, Some(cluster_creds));

    let (first, second) = (FileCa::new(), FileCa::new());
    let (cert_file, key_file, client_ca) = (
        dir.join("files.crt"),
        dir.join("files.key"),
        dir.join("clients.crt"),
    );
    let (cert, key) = first.serving();
    std::fs::write(&cert_file, &cert).unwrap();
    std::fs::write(&key_file, &key).unwrap();
    std::fs::write(&client_ca, first.0.cert_pem()).unwrap();
    let config = dir.join("kubelet-config");
    std::fs::write(
        &config,
        format!(
            "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n\
             tlsCertFile: {}\ntlsPrivateKeyFile: {}\n\
             authentication:\n  x509:\n    clientCAFile: {}\n",
            cert_file.display(),
            key_file.display(),
            client_ca.display()
        ),
    )
    .unwrap();
    let url = server.server_url().to_owned();
    let mut cfg = agent_config(&url, &ca, NODE, &dir, "10.244.7.0/24", 0.5);
    cfg.node_ip = NODE_IP.to_owned();
    cfg.kubelet_port = Some(0);
    cfg.kubelet_config = Some(config);

    // As upstream: the files serve on the node IP, and nothing else listens.
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let addr = serving(&agent).await;
    assert_eq!(addr.ip(), NODE_IP.parse::<IpAddr>().unwrap());
    assert_eq!(healthz(addr, first.client()).await, Ok(200));
    assert!(
        healthz(addr, first.as_cluster_admin(cluster_creds))
            .await
            .is_err(),
        "clientCAFile replaces the cluster's client CA"
    );
    let local = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    assert!(TcpStream::connect(local).await.is_err(), "no flag");
    assert!(serving_csrs_of(&admin, NODE).await.is_empty());
    assert!(agent.shutdown().await.is_none());

    // With --kubelet-local-endpoint the node IP keeps its cluster identity.
    cfg.kubelet_local_endpoint = true;
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    approve_pending_serving(&admin, NODE, NODE_IP.parse().unwrap()).await;
    let addr = serving(&agent).await;
    let local = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    assert_eq!(healthz(addr, as_cluster_admin()).await, Ok(200));
    assert!(healthz(addr, first.client()).await.is_err(), "cluster CA");
    eventually("the files serve locally", WAIT, || async {
        healthz(local, first.client()).await.ok()
    })
    .await;
    let foreign = healthz(local, first.as_cluster_admin(cluster_creds)).await;
    assert!(foreign.is_err(), "only the client CA of the files");

    // Half a change: reported, and the last good set serves on.
    let (cert, key) = second.serving();
    std::fs::write(&cert_file, &cert).unwrap();
    eventually("the mismatch is reported", WAIT, || async {
        match agent.kubelet_endpoint() {
            EndpointState::Failed(e) if e.contains("files.crt") => Some(()),
            _ => None,
        }
    })
    .await;
    assert_eq!(healthz(local, first.client()).await, Ok(200));
    assert_eq!(healthz(addr, as_cluster_admin()).await, Ok(200));

    // The rest of it: certificate and client CA change together.
    std::fs::write(&client_ca, second.0.cert_pem()).unwrap();
    std::fs::write(&key_file, &key).unwrap();
    eventually("the new files serve", WAIT, || async {
        healthz(local, second.client()).await.ok()
    })
    .await;
    assert!(healthz(local, first.client()).await.is_err());
    assert_eq!(serving(&agent).await, addr, "the error is cleared");
    assert!(agent.shutdown().await.is_none());

    // Unusable files fail the start, by name.
    std::fs::write(&key_file, first.serving().1).unwrap();
    let e = Box::pin(start_agent(cfg))
        .await
        .expect_err("another key")
        .to_string();
    assert!(
        e.contains("--kubelet-config") && e.contains("files.crt"),
        "{e}"
    );
    server.shutdown().await.unwrap();
}
