//! `rustkube agent --kubelet-port` end to end against the shipped control
//! plane: the node's own `kubelet-serving` CSR is auto-approved while one
//! naming another node's address (or another node) is not; the endpoint
//! presents the issued certificate on `<node-ip>:<bound port>` (the port the
//! Node publishes in `daemonEndpoints`), authenticates ONLY client
//! certificates of the cluster CA, authorizes every request through a
//! `SubjectAccessReview`, serves `pods/log` and `pods/exec` relayed by the
//! API server, persists its pair `0600` and reuses it on restart.

use std::net::IpAddr;

use rk_authn::{SIGNER_KUBELET_SERVING, generate_node_serving_csr};
use rk_controller_manager::csr::{
    REASON_NODE_SERVING_AUTO_APPROVED, REASON_NODE_SERVING_SAN_MISMATCH,
};
use rustkube::agent::kubelet_endpoint::{
    EndpointState, SERVING_CERT_FILE, request_serving_certificate,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

const NODE: &str = "node-s";
/// A loopback alias distinct from the control plane node's `127.0.0.1`: a
/// serving certificate is approved only for a node's OWN addresses.
const NODE_IP: &str = "127.0.0.2";
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

fn tls_config(ca_pem: &str, client: Option<(&str, &str)>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for der in rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap() {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client {
        Some((cert_pem, key_pem)) => {
            let certs = rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
                .unwrap()
                .into_iter()
                .map(CertificateDer::from)
                .collect();
            let key = rk_authn::decode_pem_single_secret(key_pem, "PRIVATE KEY").unwrap();
            builder
                .with_client_auth_cert(
                    certs,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

async fn tls_connect(
    addr: SocketAddr,
    name: ServerName<'static>,
    cfg: rustls::ClientConfig,
) -> Result<Tls, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("handshake with {addr}: {e}"))
}

/// One `Connection: close` request (`head`: request line + headers, no
/// blank line) over verified TLS; `(status, whole response)`. `Err` when the
/// handshake or the exchange fails before any response byte.
async fn request(
    addr: SocketAddr,
    name: ServerName<'static>,
    cfg: rustls::ClientConfig,
    head: &str,
) -> Result<(u16, String), String> {
    let mut s = tls_connect(addr, name, cfg).await?;
    s.write_all(format!("{head}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            // A peer closing without close_notify after the response.
            Err(_) if !buf.is_empty() => break,
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("no HTTP status in {text:?}"))?;
    Ok((code, text))
}

fn get_head(addr: SocketAddr, path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {addr}")
}

/// Waits until the agent's endpoint serves; its address.
async fn serving(agent: &AgentHandle) -> SocketAddr {
    let mut rx = agent.kubelet_endpoint_changes();
    tokio::time::timeout(WAIT, async move {
        loop {
            let state = rx.borrow_and_update().clone();
            match state {
                EndpointState::Serving(a) => return a,
                EndpointState::Disabled => panic!("no kubelet endpoint"),
                EndpointState::Pending | EndpointState::Failed(_) => {}
            }
            rx.changed().await.expect("kubelet endpoint task alive");
        }
    })
    .await
    .expect("kubelet endpoint serving")
}

/// Issued `kubelet-serving` CSRs requested by `system:node:<node>`.
async fn issued_serving_csrs(admin: &RemoteClient, node: &str) -> Vec<CertificateSigningRequest> {
    let user = format!("system:node:{node}");
    admin
        .list_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|c| c.0)
        .filter(|c| {
            c.spec.signer_name == SIGNER_KUBELET_SERVING
                && c.spec.username == user
                && c.status.certificate.as_ref().is_some_and(|b| !b.is_empty())
        })
        .collect()
}

fn endpoint_pod(name: &str) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            automount_service_account_token: Some(false),
            node_selector: Some(BTreeMap::from([(
                "kubernetes.io/hostname".to_owned(),
                NODE.to_owned(),
            )])),
            containers: Some(vec![Container {
                name: "web".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// Opens a `v5.channel.k8s.io` WebSocket to `path` on the API server.
async fn ws_open(
    api: SocketAddr,
    ca_pem: &str,
    creds: (&str, &str),
    path: &str,
) -> (u16, String, Tls) {
    let mut s = tls_connect(
        api,
        ServerName::try_from("localhost").unwrap(),
        tls_config(ca_pem, Some(creds)),
    )
    .await
    .unwrap();
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {api}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_KEY}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut b = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0, "closed in response head: {buf:?}");
        buf.push(b[0]);
    }
    let text = String::from_utf8(buf).unwrap();
    let code = text.split(' ').nth(1).unwrap().parse().unwrap();
    (code, text, s)
}

/// Reads server frames until Close / EOF; the data per channel.
async fn ws_collect(s: &mut Tls) -> [Vec<u8>; 5] {
    let mut out: [Vec<u8>; 5] = Default::default();
    let read = async {
        loop {
            let mut h = [0_u8; 2];
            if s.read_exact(&mut h).await.is_err() {
                return;
            }
            let op = h[0] & 0x0f;
            let mut len = u64::from(h[1] & 0x7f);
            if len == 126 {
                let mut e = [0_u8; 2];
                s.read_exact(&mut e).await.unwrap();
                len = u64::from(u16::from_be_bytes(e));
            } else if len == 127 {
                let mut e = [0_u8; 8];
                s.read_exact(&mut e).await.unwrap();
                len = u64::from_be_bytes(e);
            }
            let mut p = vec![0_u8; usize::try_from(len).unwrap()];
            s.read_exact(&mut p).await.unwrap();
            match op {
                8 => return,
                1 | 2 => {
                    if let Some((&ch, data)) = p.split_first() {
                        if let Some(slot) = out.get_mut(usize::from(ch)) {
                            slot.extend_from_slice(data);
                        }
                    }
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("websocket session did not end");
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_kubelet_endpoint_serves_logs_and_exec_with_its_own_serving_certificate() {
    let dir = test_dir("kubelet-endpoint");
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
    let admin_creds = (kc.client_cert_pem.clone(), kc.client_key_pem.to_string());
    let admin_creds = (admin_creds.0.as_str(), admin_creds.1.as_str());
    let url = server.server_url().to_owned();
    let api = server.local_addr();
    let node_ip: IpAddr = NODE_IP.parse().unwrap();

    let mut cfg = agent_config(&url, &ca, NODE, &dir, "10.244.7.0/24", 0.5);
    cfg.node_ip = NODE_IP.to_owned();
    cfg.kubelet_port = 0;
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let addr = serving(&agent).await;
    assert_eq!(addr.ip(), node_ip);
    assert_ne!(addr.port(), 0, "an ephemeral port was bound");

    // The Node publishes the port actually bound.
    let n = eventually("node-s Ready", WAIT, || node_ready(&admin, NODE)).await;
    assert_eq!(
        n.status.daemon_endpoints.kubelet_endpoint.port,
        i32::from(addr.port())
    );

    // Exactly one serving CSR, approved as the node's own request.
    let mine = issued_serving_csrs(&admin, NODE).await;
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(
        condition(&mine[0], "Approved"),
        Some(REASON_NODE_SERVING_AUTO_APPROVED)
    );

    // Persisted as ONE 0600 file.
    let pem_path = cfg.data_dir.join("pki").join(SERVING_CERT_FILE);
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(&pem_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode, 0o600);

    // The handshake verifies against the cluster CA AND the node IP; the
    // leaf names exactly this node.
    let name = ServerName::IpAddress(node_ip.into());
    let s = tls_connect(addr, name.clone(), tls_config(&ca_pem, None))
        .await
        .unwrap();
    let leaf = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    drop(s);
    let leaf = rk_authn::parse_certificate(&leaf).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("system:node:node-s"));
    assert_eq!(leaf.subject_orgs, vec!["system:nodes".to_owned()]);
    assert_eq!(leaf.dns_names, vec![NODE.to_owned()]);
    assert_eq!(leaf.ip_addresses, vec![node_ip]);
    assert!(leaf.has_server_auth_eku() && !leaf.is_ca());
    let wrong_ip = ServerName::IpAddress("127.0.0.9".parse::<IpAddr>().unwrap().into());
    assert!(
        tls_connect(addr, wrong_ip, tls_config(&ca_pem, None))
            .await
            .is_err(),
        "the serving certificate must not verify for another address"
    );

    // Never unauthenticated: no client certificate, a bearer token, or a
    // certificate of another CA (even claiming the API server's identity).
    let healthz = get_head(addr, "/healthz");
    let (code, body) = request(addr, name.clone(), tls_config(&ca_pem, None), &healthz)
        .await
        .unwrap();
    assert_eq!(code, 401, "anonymous: {body}");
    let bearer = format!("{healthz}\r\nAuthorization: Bearer {TOKEN}");
    let (code, body) = request(addr, name.clone(), tls_config(&ca_pem, None), &bearer)
        .await
        .unwrap();
    assert_eq!(code, 401, "bearer token: {body}");
    let other_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
            .unwrap();
    let rogue = other_ca
        .sign_leaf(
            &LeafCertSpec::client(
                "kube-apiserver-kubelet-client",
                vec!["system:masters".to_owned()],
            ),
            &SystemClock,
        )
        .unwrap();
    let logs_head = get_head(addr, "/containerLogs/default/ep/web");
    match request(
        addr,
        name.clone(),
        tls_config(&ca_pem, Some((&rogue.cert_pem, &rogue.key_pem))),
        &logs_head,
    )
    .await
    {
        Err(_) => {}
        Ok((code, body)) => assert_eq!(code, 401, "another CA's client certificate: {body}"),
    }

    // Authenticated but not authorized (SubjectAccessReview): 403 on every
    // route, before any upgrade.
    let nobody = server
        .pki()
        .issue_client_cert("ep-nobody", Vec::new())
        .unwrap();
    for head in [
        logs_head.clone(),
        format!("POST /exec/default/ep/web?command=true&output=1 HTTP/1.1\r\nHost: {addr}"),
        get_head(addr, "/stats/summary"),
        get_head(addr, "/metrics/resource"),
        healthz.clone(),
    ] {
        let (code, body) = request(
            addr,
            name.clone(),
            tls_config(&ca_pem, Some((&nobody.cert_pem, &nobody.key_pem))),
            &head,
        )
        .await
        .unwrap();
        assert_eq!(code, 403, "{head}: {body}");
    }

    // The API server's kubelet-client identity is authorized.
    let kubelet_client = server
        .pki()
        .issue_client_cert("kube-apiserver-kubelet-client", Vec::new())
        .unwrap();
    let as_api = || {
        tls_config(
            &ca_pem,
            Some((&kubelet_client.cert_pem, &kubelet_client.key_pem)),
        )
    };
    let (code, body) = request(addr, name.clone(), as_api(), &healthz)
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");

    // A Pod on the agent: logs directly and through the API server; exec
    // through the API server (WebSocket v5, relayed to this endpoint).
    admin
        .create_typed(&ctx(), &endpoint_pod("ep"), &CreateOptions::default())
        .await
        .unwrap();
    eventually("ep Running on node-s", WAIT, || running_on(&admin, "ep")).await;
    let started = "rustkube fake runtime: started container web";
    let (code, body) = request(addr, name.clone(), as_api(), &logs_head)
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(started), "{body}");
    let api_name = ServerName::try_from("localhost").unwrap();
    let (code, body) = request(
        api,
        api_name.clone(),
        tls_config(&ca_pem, Some(admin_creds)),
        &get_head(api, "/api/v1/namespaces/default/pods/ep/log"),
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(started), "{body}");
    let (code, head, mut s) = ws_open(
        api,
        &ca_pem,
        admin_creds,
        "/api/v1/namespaces/default/pods/ep/exec?command=sh&command=-c&command=echo%20out%3B%20echo%20err%20%3E%262%3B%20exit%203&stdout=true&stderr=true",
    )
    .await;
    assert_eq!(code, 101, "{head}");
    let ch = ws_collect(&mut s).await;
    assert_eq!(ch[1], b"out\n");
    assert_eq!(ch[2], b"err\n");
    let status = String::from_utf8_lossy(&ch[3]);
    assert!(
        status.contains("NonZeroExitCode") && status.contains("\"3\""),
        "{status}"
    );

    // A serving certificate for ANOTHER node's address (the control plane
    // node's InternalIP), requested as this node: denied.
    let cp: Kube<Node> = get(&admin, None, "cp").await.unwrap();
    let cp_ip: IpAddr =
        cp.0.status
            .addresses
            .iter()
            .find(|a| a.type_ == "InternalIP")
            .expect("cp InternalIP")
            .address
            .parse()
            .unwrap();
    let node_client = RemoteClient::from_config(
        RemoteClientConfig::new(url.clone())
            .unwrap()
            .with_ca_file(ca.clone())
            .with_private_client_cert_files(
                cfg.client_cert_path(),
                cfg.client_cert_path(),
                Duration::from_secs(3600),
            ),
    )
    .unwrap();
    let err = Box::pin(request_serving_certificate(&node_client, NODE, cp_ip, None))
        .await
        .err()
        .expect("a serving certificate for another node's address must be denied")
        .to_string();
    assert!(
        err.contains("Denied") && err.contains(REASON_NODE_SERVING_SAN_MISMATCH),
        "{err}"
    );
    // … and for another node's identity: rejected or never approved.
    let other = generate_node_serving_csr("cp", &["cp".to_owned()], &[cp_ip]).unwrap();
    let mut impersonate = CertificateSigningRequest::default();
    impersonate.metadata.name = "ep-impersonate".to_owned();
    impersonate.spec = CertificateSigningRequestSpec {
        request: Some(other.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBELET_SERVING.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::SERVER_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    if node_client
        .create_typed(&ctx(), &Kube::new(impersonate), &CreateOptions::default())
        .await
        .is_ok()
    {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let c = csr_named(&admin, "ep-impersonate").await;
        assert!(condition(&c, "Approved").is_none(), "{c:?}");
        assert!(
            c.status.certificate.as_ref().is_none_or(Vec::is_empty),
            "{c:?}"
        );
    }
    assert_eq!(issued_serving_csrs(&admin, NODE).await.len(), 1);

    // Clean shutdown closes the endpoint with the agent.
    assert!(agent.shutdown().await.is_none());
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "the endpoint must stop with the agent"
    );

    // Restart: the persisted pair is reused (no new CSR); the new port is
    // published.
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let addr2 = serving(&agent).await;
    let (code, body) = request(addr2, name.clone(), as_api(), &get_head(addr2, "/healthz"))
        .await
        .unwrap();
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        issued_serving_csrs(&admin, NODE).await.len(),
        1,
        "the persisted serving certificate must be reused"
    );
    let port2 = i32::from(addr2.port());
    eventually("restarted endpoint port published", WAIT, || async {
        let n: Kube<Node> = get(&admin, None, NODE).await.ok()?;
        (n.0.status.daemon_endpoints.kubelet_endpoint.port == port2).then_some(())
    })
    .await;
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
