//! `rustkube agent --kubelet-port` end to end against the shipped control
//! plane: the node's own `kubelet-serving` CSR is never auto-approved (as
//! upstream) — it stays pending until a cluster admin approves it
//! (`kubectl certificate approve`), then the control plane signs it, while
//! other serving requests (another node's address, a wildcard, another
//! node's identity) stay pending too; the endpoint presents the issued
//! certificate on `<node-ip>:<bound port>` (the port the Node publishes in
//! `daemonEndpoints`), authenticates client certificates of its client CA
//! (bearer tokens through a `TokenReview`: [`token_authn`]), authorizes
//! every request through a `SubjectAccessReview`, serves `pods/log` and `pods/exec` relayed by the
//! API server, persists its pair `0600`, reuses it on restart and replaces
//! a persisted pair of another CA or with a mismatched key. A
//! `--kubeconfig` agent trusts only `--client-ca-file` for clients.

use std::net::IpAddr;

use rk_authn::{SIGNER_KUBELET_SERVING, generate_node_serving_csr};
use rustkube::agent::kubelet_endpoint::{EndpointState, SERVING_CERT_FILE};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

mod file_identity;
mod token_authn;

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

const NODE: &str = "node-s";
/// A loopback alias distinct from the control plane node's `127.0.0.1`.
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
    let mut chunk = vec![0_u8; 4096];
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
                EndpointState::Disabled(why) => panic!("no kubelet endpoint: {why}"),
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

/// Every `kubelet-serving` CSR requested by `system:node:<node>`.
async fn serving_csrs_of(admin: &RemoteClient, node: &str) -> Vec<CertificateSigningRequest> {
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
        .filter(|c| c.spec.signer_name == SIGNER_KUBELET_SERVING && c.spec.username == user)
        .collect()
}

/// `true` when `c` is undecided: no condition, no certificate.
fn undecided(c: &CertificateSigningRequest) -> bool {
    c.status.conditions.is_empty() && c.status.certificate.as_ref().is_none_or(Vec::is_empty)
}

/// The operator approves `node`'s undecided serving request for exactly
/// `CN=system:node:<node>`, DNS `<node>` and IP `ip` (as an operator checks
/// before `kubectl certificate approve`) once it exists, returning its name.
async fn approve_pending_serving(admin: &RemoteClient, node: &str, ip: IpAddr) -> String {
    let cn = format!("system:node:{node}");
    let exact = |c: &CertificateSigningRequest| {
        c.spec
            .request
            .as_deref()
            .and_then(|r| rk_authn::parse_csr_pem(r).ok())
            .is_some_and(|p| {
                p.subject_cn.as_deref() == Some(cn.as_str())
                    && p.dns_names == [node]
                    && p.ip_addresses == [ip]
                    && !p.has_other_sans
            })
    };
    let name = eventually("pending serving CSR", WAIT, || async {
        serving_csrs_of(admin, node)
            .await
            .into_iter()
            .find(|c| undecided(c) && exact(c))
            .map(|c| c.metadata.name)
    })
    .await;
    approve(admin, &name).await;
    name
}

/// Submits `name`: a serving request of `node` for `dns` / `ips` (as
/// `client`, i.e. the node itself).
async fn submit_serving_csr(
    client: &RemoteClient,
    name: &str,
    node: &str,
    dns: &[&str],
    ips: &[IpAddr],
) {
    let dns: Vec<String> = dns.iter().map(|d| (*d).to_owned()).collect();
    let g = generate_node_serving_csr(node, &dns, ips).unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBELET_SERVING.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::SERVER_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    client
        .create_typed(&ctx(), &Kube::new(csr), &CreateOptions::default())
        .await
        .unwrap();
}

/// The node's own mTLS client (its enrolled client certificate).
fn node_client_of(url: &str, ca: &Path, cfg: &AgentConfig) -> RemoteClient {
    RemoteClient::from_config(
        RemoteClientConfig::new(url.to_owned())
            .unwrap()
            .with_ca_file(ca.to_path_buf())
            .with_private_client_cert_files(
                cfg.client_cert_path(),
                cfg.client_cert_path(),
                Duration::from_secs(3600),
            ),
    )
    .unwrap()
}

/// The leaf (DER) `addr` presents, verified against `ca_pem` for `name`.
async fn served_leaf(addr: SocketAddr, name: ServerName<'static>, ca_pem: &str) -> Vec<u8> {
    let s = tls_connect(addr, name, tls_config(ca_pem, None))
        .await
        .unwrap();
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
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
    cfg.kubelet_port = Some(0);
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let node_client = node_client_of(&url, &ca, &cfg);

    // Never auto-approved (upstream): the node's own serving request stays
    // PENDING (never denied) and the endpoint does not serve yet.
    eventually("node-s Ready", WAIT, || node_ready(&admin, NODE)).await;
    let first = eventually("node-s serving CSR", WAIT, || async {
        serving_csrs_of(&admin, NODE).await.into_iter().next()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let first = csr_named(&admin, &first.metadata.name).await;
    assert!(undecided(&first), "never auto-approved: {:?}", first.status);
    assert!(
        !matches!(agent.kubelet_endpoint(), EndpointState::Serving(_)),
        "no serving certificate before an operator approves it"
    );

    // The operator approves it: signed and served.
    assert_eq!(
        approve_pending_serving(&admin, NODE, node_ip).await,
        first.metadata.name
    );
    let addr = serving(&agent).await;
    assert_eq!(addr.ip(), node_ip);
    assert_ne!(addr.port(), 0, "an ephemeral port was bound");

    // The Node publishes the port actually bound.
    let port = i32::from(addr.port());
    eventually("endpoint port published", WAIT, || async {
        let n: Kube<Node> = get(&admin, None, NODE).await.ok()?;
        (n.0.status.daemon_endpoints.kubelet_endpoint.port == port).then_some(())
    })
    .await;

    // Exactly one serving CSR (the first one), approved by the operator.
    let mine = issued_serving_csrs(&admin, NODE).await;
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0].metadata.name, first.metadata.name);
    assert_eq!(condition(&mine[0], "Approved"), Some("OperatorApproved"));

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

    // Never unauthenticated: no client certificate, a bearer token the API
    // server does not authenticate (valid ones: [`token_authn`]), or a
    // certificate of another CA (even claiming the API server's identity).
    let healthz = get_head(addr, "/healthz");
    let (code, body) = request(addr, name.clone(), tls_config(&ca_pem, None), &healthz)
        .await
        .unwrap();
    assert_eq!(code, 401, "anonymous: {body}");
    let bearer = format!("{healthz}\r\nAuthorization: Bearer rk-not-a-token");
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

    // The default endpoint serves the placeholder, even for an empty query.
    let (code, body) = request(
        addr,
        name.clone(),
        as_api(),
        &get_head(addr, "/logs/?query"),
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains("may not be empty"), "{body}");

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

    // Requests as this node for ANOTHER node's address (the control plane
    // node's InternalIP, also in IPv4-mapped IPv6 form) or a wildcard name:
    // never approved, never denied — left pending for an operator.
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
    let mapped = match cp_ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        v6 @ IpAddr::V6(_) => v6,
    };
    let foreign: [(&str, &[&str], Vec<IpAddr>); 4] = [
        ("ep-cp-ip", &[NODE], vec![cp_ip]),
        ("ep-cp-mapped", &[NODE], vec![mapped]),
        ("ep-wildcard", &["*.node-s"], vec![node_ip]),
        ("ep-star", &["*"], vec![node_ip]),
    ];
    for (name, dns, ips) in &foreign {
        Box::pin(submit_serving_csr(&node_client, name, NODE, dns, ips)).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for (name, ..) in &foreign {
        let c = csr_named(&admin, name).await;
        assert!(undecided(&c), "{name}: {:?}", c.status);
    }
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
    // published. Opt into log queries on the restarted worker.
    cfg.enable_system_log_query = true;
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
    for uri in ["/logs/?query", "/logs/?query="] {
        let (code, body) = request(addr2, name.clone(), as_api(), &get_head(addr2, uri))
            .await
            .unwrap();
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("may not be empty"), "{body}");
    }
    let port2 = i32::from(addr2.port());
    eventually("restarted endpoint port published", WAIT, || async {
        let n: Kube<Node> = get(&admin, None, NODE).await.ok()?;
        (n.0.status.daemon_endpoints.kubelet_endpoint.port == port2).then_some(())
    })
    .await;
    assert!(agent.shutdown().await.is_none());

    // A persisted pair that does not chain to the cluster CA (a node-shaped
    // leaf of another CA), or whose key does not match its certificate, is
    // a cache miss: a fresh certificate is requested before serving.
    let genuine = std::fs::read_to_string(&pem_path).unwrap();
    let genuine_cert = rk_authn::decode_pem_all(&genuine, "CERTIFICATE").unwrap();
    let foreign_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
            .unwrap();
    let forged_key = generate_node_serving_csr(NODE, &[NODE.to_owned()], &[node_ip]).unwrap();
    let forged = {
        let parsed = rk_authn::parse_csr_pem(forged_key.csr_pem.as_bytes()).unwrap();
        let mut spec = LeafCertSpec::server(
            format!("system:node:{NODE}"),
            vec![NODE.to_owned()],
            vec![node_ip],
        )
        .with_usages(rk_authn::LeafKeyUsage::ServerAuth);
        spec.organizations = vec!["system:nodes".to_owned()];
        foreign_ca
            .sign_spki(&spec, &parsed.spki_der, &SystemClock)
            .unwrap()
            .cert_pem
    };
    let genuine_cert_pem = rk_authn::encode_pem("CERTIFICATE", &genuine_cert[0]);
    for (what, cert_pem, key_pem, issued) in [
        ("another CA", forged, forged_key.key_pem.to_string(), 2),
        (
            "a mismatched key",
            genuine_cert_pem,
            forged_key.key_pem.to_string(),
            3,
        ),
    ] {
        std::fs::write(&pem_path, format!("{cert_pem}{key_pem}")).unwrap();
        let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
        approve_pending_serving(&admin, NODE, node_ip).await;
        let addr = serving(&agent).await;
        assert_eq!(
            issued_serving_csrs(&admin, NODE).await.len(),
            issued,
            "{what}: a fresh serving certificate must be requested"
        );
        let leaf = served_leaf(addr, name.clone(), &ca_pem).await;
        assert!(
            !genuine_cert.contains(&leaf),
            "{what}: the served leaf is the fresh one"
        );
        let stored = std::fs::read_to_string(&pem_path).unwrap();
        assert!(!stored.contains(&cert_pem), "{what}: replaced on disk");
        assert!(agent.shutdown().await.is_none());
    }
    server.shutdown().await.unwrap();
}

/// `--auto-approve-serving-renewals` end to end: the admin approves the
/// agent's first serving request; when the agent needs a new certificate
/// for the same name and IP it is approved and served with no admin, while
/// the same node asking for another node's address still waits for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_serving_renewal_is_auto_approved_after_the_first_approval() {
    let dir = test_dir("kubelet-endpoint-renewal");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.agent_join.as_mut().unwrap().approve_serving_renewals = true;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let node_ip: IpAddr = NODE_IP.parse().unwrap();
    let mut cfg = agent_config(&url, &ca, NODE, &dir, "10.244.7.0/24", 0.5);
    cfg.node_ip = NODE_IP.to_owned();
    cfg.kubelet_port = Some(0);

    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let first = eventually("node-s serving CSR", WAIT, || async {
        serving_csrs_of(&admin, NODE).await.into_iter().next()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let first = csr_named(&admin, &first.metadata.name).await;
    assert!(undecided(&first), "the first one waits: {:?}", first.status);
    approve_pending_serving(&admin, NODE, node_ip).await;
    let _addr = serving(&agent).await;
    assert!(agent.shutdown().await.is_none());

    // The agent lost its certificate: a new request, nobody approves it.
    std::fs::remove_file(cfg.data_dir.join("pki").join(SERVING_CERT_FILE)).unwrap();
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let _addr = serving(&agent).await;
    let renewed: Vec<_> = issued_serving_csrs(&admin, NODE)
        .await
        .into_iter()
        .filter(|c| c.metadata.name != first.metadata.name)
        .collect();
    assert_eq!(renewed.len(), 1, "{renewed:?}");
    assert_eq!(
        condition(&renewed[0], "Approved"),
        Some(rk_controller_manager::csr::REASON_SERVING_RENEWAL)
    );

    let node_client = node_client_of(&url, &ca, &cfg);
    let foreign: IpAddr = "127.0.0.1".parse().unwrap();
    for (name, ips) in [
        ("renewal-foreign-ip", vec![foreign]),
        ("renewal-added-ip", vec![node_ip, foreign]),
    ] {
        Box::pin(submit_serving_csr(&node_client, name, NODE, &[NODE], &ips)).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for name in ["renewal-foreign-ip", "renewal-added-ip"] {
        let c = csr_named(&admin, name).await;
        assert!(undecided(&c), "{name}: {:?}", c.status);
    }
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// A `--kubeconfig` agent never trusts the API server's CA for inbound
/// clients: without `--client-ca-file` an explicit `--kubelet-port` is a
/// configuration error and no port means no endpoint (with
/// `--client-ca-file` too: only an explicit port serves); with both, ONLY
/// client certificates of that CA authenticate (the cluster CA's are
/// refused), while the serving certificate still chains to the cluster CA.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kubeconfig_agent_endpoint_trusts_only_its_client_ca_file() {
    const KNODE: &str = "node-k";
    const KNODE_IP: &str = "127.0.0.3";
    let dir = test_dir("kubelet-endpoint-client-ca");
    let server = Box::pin(SingleNodeServer::start(join_config(&dir, Vec::new())))
        .await
        .unwrap();
    let ca = dir.join("ca.crt");
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    std::fs::write(&ca, &ca_pem).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let (cert_pem, key_pem) = Box::pin(operator_issued(&admin, "op-node-k", KNODE)).await;
    let kubeconfig =
        write_node_kubeconfig(&dir, server.server_url(), &ca, KNODE, &cert_pem, &key_pem);
    let mut cfg = AgentConfig::new(BootstrapSource::NodeKubeconfig(kubeconfig), KNODE);
    cfg.data_dir = dir.join(KNODE);
    cfg.runtime = AgentRuntime::Fake;
    cfg.lease_renew_interval = Some(Duration::from_millis(300));
    cfg.node_ip = KNODE_IP.to_owned();
    let node_ip: IpAddr = KNODE_IP.parse().unwrap();

    // Without --client-ca-file: an explicit port is refused up front …
    let mut explicit = cfg.clone();
    explicit.kubelet_port = Some(0);
    let e = Box::pin(start_agent(explicit))
        .await
        .expect_err("--kubelet-port without --client-ca-file")
        .to_string();
    assert!(e.contains("--client-ca-file"), "{e}");
    // … and no port means a cleanly disabled endpoint (nothing reserved).
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    match agent.kubelet_endpoint() {
        EndpointState::Disabled(why) => assert!(why.contains("--client-ca-file"), "{why}"),
        other => panic!("expected a disabled endpoint, got {other:?}"),
    }
    assert!(agent.shutdown().await.is_none());

    // With --client-ca-file (a CA distinct from the cluster CA).
    let clients_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
            .unwrap();
    let clients_ca_file = dir.join("kubelet-clients-ca.crt");
    std::fs::write(&clients_ca_file, clients_ca.cert_pem()).unwrap();
    cfg.client_ca_file = Some(clients_ca_file);
    // … still without an explicit --kubelet-port: cleanly disabled.
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    match agent.kubelet_endpoint() {
        EndpointState::Disabled(why) => assert!(why.contains("--kubelet-port"), "{why}"),
        other => panic!("expected a disabled endpoint, got {other:?}"),
    }
    assert!(agent.shutdown().await.is_none());
    // Both: served once the operator approves the serving request.
    cfg.kubelet_port = Some(0);
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    eventually("node-k Ready", WAIT, || node_ready(&admin, KNODE)).await;
    approve_pending_serving(&admin, KNODE, node_ip).await;
    let addr = serving(&agent).await;
    let name = ServerName::IpAddress(node_ip.into());
    let leaf =
        rk_authn::parse_certificate(&served_leaf(addr, name.clone(), &ca_pem).await).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("system:node:node-k"));

    let healthz = get_head(addr, "/healthz");
    let accepted = clients_ca
        .sign_leaf(
            &LeafCertSpec::client("kube-apiserver-kubelet-client", Vec::new()),
            &SystemClock,
        )
        .unwrap();
    let (code, body) = request(
        addr,
        name.clone(),
        tls_config(&ca_pem, Some((&accepted.cert_pem, &accepted.key_pem))),
        &healthz,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "client CA file certificate: {body}");
    // Signed only by the outbound (cluster / API server) CA: refused.
    let outbound = server
        .pki()
        .issue_client_cert("kube-apiserver-kubelet-client", Vec::new())
        .unwrap();
    match request(
        addr,
        name.clone(),
        tls_config(&ca_pem, Some((&outbound.cert_pem, &outbound.key_pem))),
        &healthz,
    )
    .await
    {
        Err(_) => {}
        Ok((code, body)) => assert_eq!(code, 401, "outbound-CA client certificate: {body}"),
    }
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
