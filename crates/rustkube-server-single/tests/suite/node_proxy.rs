//! Build-graph node `rk-apiserver-node-proxy` through the shipped server:
//! `pods/{log,exec,attach,portforward,proxy}`, `services/proxy` and
//! `nodes/proxy` served by [`SingleNodeServer`] over its real HTTPS listener,
//! relayed to the embedded kubelet's HTTPS endpoint (`--fake-runtime`
//! simulation) — discovery, WebSocket v5 exec with exit codes and TTY resize,
//! logs, kubelet serving-certificate verification against rogue peers, and
//! RBAC on the exact subresource verb before any upgrade.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rk_api_core::{
    NodeAddress, NodeDaemonEndpoints, NodeSpec, NodeStatus, ServicePort, ServiceSpec,
};
use rk_api_meta::ObjectMeta;
use rk_api_rbac::ClusterRole;
use rk_client_api::{CreateOptions, Identity, NamespaceScope, RequestContext, RkClient as _};
use rk_client_remote::RemoteClient;
use rk_kubelet::api::{NodeObj, Typed};
use rustkube_server_single::{ServerConfig, ServerHandle, SingleNodeServer, StorageMode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::{
    CrObj, SvcObj, raw_https_request, rule, sample_pod, user_binding, wait_for_pod_running,
    wait_until,
};

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// This host's routable (non-loopback) address, if it has one. `nodes/proxy`
/// refuses loopback node addresses (upstream `IsProxyableIP`), so the tests
/// that proxy to the node itself run the node on this address.
pub(super) fn host_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((Ipv4Addr::new(10, 255, 255, 1), 9)).ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

struct Cluster {
    _dir: TempDir,
    node_ip: IpAddr,
    handle: ServerHandle,
    remote: RemoteClient,
    ca_pem: String,
    admin: (String, String),
}

impl Cluster {
    async fn start(node: &str, node_ip: Option<IpAddr>) -> Self {
        Self::start_with(node, node_ip, |_, _| {}).await
    }

    /// [`Self::start`], `tweak`ing the config (given the data dir) first.
    async fn start_with(
        node: &str,
        node_ip: Option<IpAddr>,
        tweak: impl FnOnce(&mut ServerConfig, &std::path::Path),
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.node_name = node.to_owned();
        if let Some(ip) = node_ip {
            cfg.node_ip = ip;
        }
        tweak(&mut cfg, dir.path());
        let node_ip = cfg.node_ip;
        let handle = Box::pin(SingleNodeServer::start(cfg)).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        Self {
            _dir: dir,
            node_ip,
            handle,
            remote,
            ca_pem: kc.ca_cert_pem.clone(),
            admin: (kc.client_cert_pem.clone(), kc.client_key_pem.to_string()),
        }
    }

    fn admin(&self) -> Option<(&str, &str)> {
        Some((self.admin.0.as_str(), self.admin.1.as_str()))
    }

    async fn get(&self, path: &str, creds: Option<(&str, &str)>) -> (u16, String) {
        raw_https_request(
            self.handle.local_addr(),
            "GET",
            path,
            &self.ca_pem,
            creds,
            &[],
        )
        .await
        .unwrap()
    }

    /// `nodes/<node>/proxy/healthz` of this cluster's own node: served when
    /// the node address is routable, refused for a loopback one.
    async fn assert_node_proxy_healthz(&self, node: &str, creds: Option<(&str, &str)>) {
        let (code, body) = self
            .get(&format!("/api/v1/nodes/{node}/proxy/healthz"), creds)
            .await;
        if self.node_ip.is_loopback() {
            assert_eq!(code, 400, "{body}");
            assert!(body.contains("address not allowed"), "{body}");
        } else {
            assert_eq!((code, body.as_str()), (200, "ok"));
        }
    }

    async fn running_pod(&self, name: &str) {
        let ctx = RequestContext::new(Identity::default());
        self.remote
            .create_typed(
                &ctx,
                &sample_pod("default", name),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        wait_for_pod_running(&self.remote, &ctx, "default", name, Duration::from_secs(10)).await;
    }
}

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
) -> Tls {
    let tcp = TcpStream::connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap()
}

/// Sends `head` (request line + headers, no blank line) and reads the
/// response head; returns `(status, head)`.
async fn send_head(s: &mut Tls, head: &str) -> (u16, String) {
    s.write_all(format!("{head}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut b = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut b).await.unwrap();
        assert!(
            n > 0,
            "connection closed in response head: {}",
            String::from_utf8_lossy(&buf)
        );
        buf.push(b[0]);
    }
    let text = String::from_utf8(buf).unwrap();
    let code = text.split(' ').nth(1).unwrap().parse().unwrap();
    (code, text)
}

/// Opens a `v5.channel.k8s.io` WebSocket to `path` through the API server.
async fn ws_open(c: &Cluster, path: &str, creds: Option<(&str, &str)>) -> (u16, String, Tls) {
    let addr = c.handle.local_addr();
    let mut s = tls_connect(
        addr,
        ServerName::try_from("localhost").unwrap(),
        tls_config(&c.ca_pem, creds),
    )
    .await;
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_KEY}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io",
        addr.port()
    );
    let (code, head) = send_head(&mut s, &head).await;
    (code, head, s)
}

/// A masked client frame (`opcode` 2 = binary).
async fn ws_send(s: &mut Tls, payload: &[u8]) {
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    let mut f = vec![0x82_u8];
    assert!(payload.len() < 126);
    f.push(0x80 | u8::try_from(payload.len()).unwrap());
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    s.write_all(&f).await.unwrap();
}

/// Reads server frames until Close / EOF; returns the data per channel.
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
                        assert_ne!(
                            ch, 255,
                            "server must not emit v5 CLOSE channel 255 on exec/attach: {p:?}"
                        );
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

/// Discovery lists every connect subresource; logs, WebSocket v5 exec (stdout,
/// stderr, exit codes, TTY resize), attach and `nodes/proxy` work through
/// the API server and the verified kubelet endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_proxy_subresources_served_end_to_end() {
    let c = Cluster::start("np-node", host_ip()).await;
    let kubelet = c.handle.kubelet_addr().expect("kubelet endpoint");
    assert_eq!(kubelet.ip(), c.node_ip);

    // Discovery (legacy v1 resource list).
    let (code, body) = c.get("/api/v1", c.admin()).await;
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = v["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    for sub in [
        "pods/log",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/proxy",
        "nodes/proxy",
        "services/proxy",
    ] {
        assert!(
            names.contains(&sub),
            "{sub} missing from /api/v1 discovery: {names:?}"
        );
    }

    // The Node publishes the endpoint's real port.
    let ctx = RequestContext::new(Identity::default());
    let node = c
        .remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "np-node",
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        node.0.status.daemon_endpoints.kubelet_endpoint.port,
        i32::from(kubelet.port())
    );

    Box::pin(c.running_pod("shell")).await;

    // pods/log.
    let (code, body) = c
        .get("/api/v1/namespaces/default/pods/shell/log", c.admin())
        .await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains("rustkube fake runtime: started container app"),
        "{body}"
    );
    let (code, body) = c
        .get(
            "/api/v1/namespaces/default/pods/shell/log?previous=true",
            c.admin(),
        )
        .await;
    assert_ne!(code, 200, "no previous attempt: {body}");
    assert!(body.contains("previous terminated container"), "{body}");

    // nodes/proxy → kubelet /healthz over verified mTLS.
    c.assert_node_proxy_healthz("np-node", c.admin()).await;

    // Exec over WebSocket v5: stdout, stderr and a non-zero exit code.
    let (code, head, mut s) = ws_open(
        &c,
        "/api/v1/namespaces/default/pods/shell/exec?command=sh&command=-c&command=echo%20out%3B%20echo%20err%20%3E%262%3B%20exit%203&stdout=true&stderr=true",
        c.admin(),
    )
    .await;
    assert_eq!(code, 101, "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("sec-websocket-protocol: v5.channel.k8s.io"),
        "{head}"
    );
    let ch = ws_collect(&mut s).await;
    assert_eq!(ch[1], b"out\n");
    assert_eq!(ch[2], b"err\n");
    let status = String::from_utf8_lossy(&ch[3]);
    assert!(
        status.contains("NonZeroExitCode") && status.contains("\"3\""),
        "{status}"
    );

    // Exec success + stdin round trip.
    let (code, _, mut s) = ws_open(
        &c,
        "/api/v1/namespaces/default/pods/shell/exec?command=cat&stdin=true&stdout=true",
        c.admin(),
    )
    .await;
    assert_eq!(code, 101);
    ws_send(&mut s, b"\x00ping\n").await;
    ws_send(&mut s, &[255, 0]).await; // v5: close stdin
    let ch = ws_collect(&mut s).await;
    assert_eq!(ch[1], b"ping\n");
    assert!(String::from_utf8_lossy(&ch[3]).contains("Success"));

    // TTY: the resize channel reaches the PTY.
    let (code, _, mut s) = ws_open(
        &c,
        "/api/v1/namespaces/default/pods/shell/exec?command=stty&command=size&stdin=true&stdout=true&tty=true",
        c.admin(),
    )
    .await;
    assert_eq!(code, 101);
    ws_send(&mut s, b"\x04{\"Width\":100,\"Height\":40}").await;
    let ch = ws_collect(&mut s).await;
    let out = String::from_utf8_lossy(&ch[1]);
    assert!(out.contains("40 100"), "{out:?}");

    // Attach (the simulated main process echoes stdin).
    let (code, _, mut s) = ws_open(
        &c,
        "/api/v1/namespaces/default/pods/shell/attach?stdin=true&stdout=true",
        c.admin(),
    )
    .await;
    assert_eq!(code, 101);
    ws_send(&mut s, b"\x00hello\n").await;
    ws_send(&mut s, &[255, 0]).await;
    let ch = ws_collect(&mut s).await;
    assert_eq!(ch[1], b"hello\n");

    // Unknown command: 127 on stderr, never a host process.
    let (code, _, mut s) = ws_open(
        &c,
        "/api/v1/namespaces/default/pods/shell/exec?command=id&stdout=true&stderr=true",
        c.admin(),
    )
    .await;
    assert_eq!(code, 101);
    let ch = ws_collect(&mut s).await;
    assert!(String::from_utf8_lossy(&ch[2]).contains("command not found"));
    assert!(String::from_utf8_lossy(&ch[3]).contains("\"127\""));

    // Routed even for a Pod with no node (audit K5 / DO2: upstream answers
    // 400 "does not have a host assigned", never 404).
    let ctx = RequestContext::new(Identity::default());
    let mut pending = sample_pod("default", "pending");
    pending.0.spec.node_selector = Some([("nowhere".to_owned(), "true".to_owned())].into());
    c.remote
        .create_typed(&ctx, &pending, &CreateOptions::default())
        .await
        .unwrap();
    for sub in [
        "exec?command=true&stdout=true",
        "attach?stdout=true",
        "portforward?ports=80",
    ] {
        let path = format!("/api/v1/namespaces/default/pods/pending/{sub}");
        let (code, body) = raw_https_request(
            c.handle.local_addr(),
            "POST",
            &path,
            &c.ca_pem,
            c.admin(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 400, "{sub}: {body}");
        assert!(
            body.contains("pod pending does not have a host assigned"),
            "{sub}: {body}"
        );
    }

    c.handle.shutdown().await.unwrap();
}

/// What a rogue kubelet saw.
#[derive(Default)]
struct RogueLog {
    handshakes_ok: AtomicUsize,
    handshakes_failed: AtomicUsize,
    requests: AtomicUsize,
}

/// A TLS "kubelet" presenting `cert` / `key`; answers `200 rogue` to any
/// request that gets through.
async fn rogue_kubelet(cert_der: Vec<u8>, key_der: Vec<u8>) -> (u16, Arc<RogueLog>) {
    tls_server(IpAddr::V4(Ipv4Addr::LOCALHOST), cert_der, key_der).await
}

/// A TLS server on `ip` presenting `cert` / `key`; answers `200 rogue` to any
/// request that gets through.
async fn tls_server(ip: IpAddr, cert_der: Vec<u8>, key_der: Vec<u8>) -> (u16, Arc<RogueLog>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(RogueLog::default());
    let l2 = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&l2));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    log.handshakes_failed.fetch_add(1, Ordering::SeqCst);
                    return;
                };
                log.handshakes_ok.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0_u8; 4096];
                if matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {
                    log.requests.fetch_add(1, Ordering::SeqCst);
                    let _w = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nrogue")
                        .await;
                    let _s = tls.shutdown().await;
                }
            });
        }
    });
    (port, log)
}

/// Registers Node `name` at `127.0.0.1:<port>` (as an admin would) and a
/// Pod bound to it.
async fn fake_node(c: &Cluster, name: &str, port: u16) {
    let ctx = RequestContext::new(Identity::default());
    let node = Typed(rk_api_core::Node {
        type_meta: rk_api_core::Node::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: NodeSpec::default(),
        ..rk_api_core::Node::default()
    });
    c.remote
        .create_typed(&ctx, &node, &CreateOptions::default())
        .await
        .unwrap();
    // The node lifecycle controller may touch the new Node: retry conflicts.
    let mut attempts = 0;
    loop {
        let mut node = c
            .remote
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                name,
                &rk_client_api::GetOptions::default(),
            )
            .await
            .unwrap();
        node.0.status = NodeStatus {
            addresses: vec![NodeAddress {
                type_: "InternalIP".to_owned(),
                address: "127.0.0.1".to_owned(),
            }],
            daemon_endpoints: NodeDaemonEndpoints {
                kubelet_endpoint: rk_api_core::DaemonEndpoint {
                    port: i32::from(port),
                },
            },
            ..NodeStatus::default()
        };
        match c
            .remote
            .update_status(&ctx, &node, &rk_client_api::UpdateOptions::default())
            .await
        {
            Ok(_) => break,
            Err(_) if attempts < 20 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("update Node {name} status: {e}"),
        }
    }
    let mut pod = sample_pod("default", &format!("on-{name}"));
    pod.0.spec.node_name = name.to_owned();
    c.remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
}

/// The API server verifies kubelet serving certificates against the cluster
/// CA and the node address: a self-signed certificate, one from another CA
/// and a cluster-CA certificate for another address are all refused (`502`,
/// no request byte sent), a cluster-CA certificate for the node's IP is
/// accepted. (Kubelet-bound `pods/log` of a Pod on each rogue Node: kubelet
/// dials, unlike `nodes/proxy`, may target a loopback node address.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kubelet_serving_certificate_is_verified_against_cluster_ca() {
    let c = Cluster::start("tls-node", None).await;
    let clock = rk_authn::SystemClock;

    // Self-signed (a CA certificate presenting itself).
    let selfsigned =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    // Leaf of another CA, with the right IP SAN.
    let other_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let other_leaf = other_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server("rogue", vec![], vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            &clock,
        )
        .unwrap();
    // Cluster-CA leaf for another address.
    let wrong_san = c
        .handle
        .pki()
        .issue_kubelet_serving_cert("elsewhere", IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)))
        .unwrap();
    // Cluster-CA leaf of the dialed node for 127.0.0.1: accepted. The same
    // genuine leaf published by ANOTHER node (`rogue-impostor`) is refused.
    let good = c
        .handle
        .pki()
        .issue_kubelet_serving_cert("rogue-good", IpAddr::V4(Ipv4Addr::LOCALHOST))
        .unwrap();

    let cases = [
        (
            "selfsigned",
            selfsigned.cert_der().to_vec(),
            selfsigned.key_pkcs8_der().to_vec(),
            false,
        ),
        (
            "otherca",
            other_leaf.cert_der.clone(),
            other_leaf.key_pkcs8_der.to_vec(),
            false,
        ),
        (
            "wrongsan",
            wrong_san.cert_der.clone(),
            wrong_san.key_pkcs8_der.to_vec(),
            false,
        ),
        (
            "good",
            good.cert_der.clone(),
            good.key_pkcs8_der.to_vec(),
            true,
        ),
        (
            "impostor",
            good.cert_der.clone(),
            good.key_pkcs8_der.to_vec(),
            false,
        ),
    ];
    for (name, cert, key, accepted) in cases {
        let (port, log) = rogue_kubelet(cert, key).await;
        let node = format!("rogue-{name}");
        Box::pin(fake_node(&c, &node, port)).await;
        let (code, body) = c
            .get(
                &format!("/api/v1/namespaces/default/pods/on-{node}/log"),
                c.admin(),
            )
            .await;
        if accepted {
            assert_eq!((code, body.as_str()), (200, "rogue"), "{name}");
            assert_eq!(log.requests.load(Ordering::SeqCst), 1, "{name}");
        } else {
            assert_eq!(code, 502, "{name}: {body}");
            assert_eq!(
                log.requests.load(Ordering::SeqCst),
                0,
                "{name}: no request byte may reach an unverified kubelet"
            );
            assert_eq!(log.handshakes_ok.load(Ordering::SeqCst), 0, "{name}");
        }
    }

    // The embedded kubelet itself: CA-signed, verified, served.
    Box::pin(c.running_pod("tls-pod")).await;
    let (code, body) = c
        .get("/api/v1/namespaces/default/pods/tls-pod/log", c.admin())
        .await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("rustkube fake runtime"), "{body}");

    // The kubelet endpoint authenticates (client certificates of the cluster
    // CA only) and authorizes `nodes/proxy` itself.
    let kaddr = c.handle.kubelet_addr().unwrap();
    let kname = ServerName::IpAddress(kaddr.ip().into());
    let mut s = tls_connect(kaddr, kname.clone(), tls_config(&c.ca_pem, None)).await;
    let (code, _) = send_head(
        &mut s,
        &format!(
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close",
            kaddr.port()
        ),
    )
    .await;
    assert_eq!(code, 401, "anonymous kubelet request");
    let nobody = c
        .handle
        .pki()
        .issue_client_cert("np-nobody", Vec::new())
        .unwrap();
    let mut s = tls_connect(
        kaddr,
        kname.clone(),
        tls_config(&c.ca_pem, Some((&nobody.cert_pem, &nobody.key_pem))),
    )
    .await;
    let (code, _) = send_head(
        &mut s,
        &format!(
            "GET /containerLogs/default/x/app HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close",
            kaddr.port()
        ),
    )
    .await;
    assert_eq!(code, 403, "kubelet must authorize nodes/proxy");

    c.handle.shutdown().await.unwrap();
}

/// R1 P1-7: the shipped server proxies `https:` backends (here a non-kubelet
/// port of its own node through `nodes/https:<node>:<port>/proxy/`) with
/// VERIFIED TLS: a backend certificate of the cluster CA for the dialed IP is
/// served; a self-signed one, another CA's and a cluster-CA one for another
/// address are refused (`502`, failed handshake, no request byte). A CA from
/// `--proxy-backend-ca` is trusted too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_proxy_backends_are_verified_never_skipped() {
    let Some(ip) = host_ip() else {
        eprintln!("skip: no routable host address (nodes/proxy refuses loopback)");
        return;
    };
    let clock = rk_authn::SystemClock;
    let extra_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let extra_pem = extra_ca.cert_pem().to_owned();
    let c = Cluster::start_with("https-node", Some(ip), |cfg, dir| {
        let path = dir.join("proxy-backend-ca.pem");
        std::fs::write(&path, &extra_pem).unwrap();
        cfg.proxy_backend_ca = Some(path);
    })
    .await;

    let selfsigned =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let other_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let other_leaf = other_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server("backend", vec![], vec![ip]),
            &clock,
        )
        .unwrap();
    let extra_leaf = extra_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server("backend", vec![], vec![ip]),
            &clock,
        )
        .unwrap();
    let pki = c.handle.pki();
    let wrong_san = pki
        .issue_kubelet_serving_cert("elsewhere", IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)))
        .unwrap();
    let good = pki.issue_kubelet_serving_cert("backend", ip).unwrap();
    let cases = [
        (
            "selfsigned",
            selfsigned.cert_der().to_vec(),
            selfsigned.key_pkcs8_der().to_vec(),
            false,
        ),
        (
            "otherca",
            other_leaf.cert_der.clone(),
            other_leaf.key_pkcs8_der.to_vec(),
            false,
        ),
        (
            "wrongsan",
            wrong_san.cert_der.clone(),
            wrong_san.key_pkcs8_der.to_vec(),
            false,
        ),
        (
            "clusterca",
            good.cert_der.clone(),
            good.key_pkcs8_der.to_vec(),
            true,
        ),
        (
            "proxy-backend-ca",
            extra_leaf.cert_der.clone(),
            extra_leaf.key_pkcs8_der.to_vec(),
            true,
        ),
    ];
    for (name, cert, key, accepted) in cases {
        let (port, log) = tls_server(ip, cert, key).await;
        let (code, body) = c
            .get(
                &format!("/api/v1/nodes/https:https-node:{port}/proxy/"),
                c.admin(),
            )
            .await;
        if accepted {
            assert_eq!((code, body.as_str()), (200, "rogue"), "{name}");
            assert_eq!(log.requests.load(Ordering::SeqCst), 1, "{name}");
        } else {
            assert_eq!(code, 502, "{name}: {body}");
            assert_eq!(log.requests.load(Ordering::SeqCst), 0, "{name}");
            assert_eq!(log.handshakes_ok.load(Ordering::SeqCst), 0, "{name}");
            wait_until(
                &format!("{name}: the backend saw a refused handshake"),
                || {
                    let failed = log.handshakes_failed.load(Ordering::SeqCst);
                    async move { failed >= 1 }
                },
            )
            .await;
        }
    }
    c.handle.shutdown().await.unwrap();
}

/// `(label, path, method, headers)` of one connect request.
type ConnectRequest = (
    &'static str,
    String,
    &'static str,
    Vec<(&'static str, &'static str)>,
);

/// One request per connect subresource, with the headers its client sends.
fn connect_requests(node: &str) -> Vec<ConnectRequest> {
    let ws = vec![
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", WS_KEY),
        ("sec-websocket-protocol", "v5.channel.k8s.io"),
    ];
    let spdy = vec![
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "v4.channel.k8s.io"),
    ];
    let pf_spdy = vec![
        ("connection", "Upgrade"),
        ("upgrade", "SPDY/3.1"),
        ("x-stream-protocol-version", "portforward.k8s.io"),
    ];
    let pf_ws = vec![
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", WS_KEY),
        ("sec-websocket-protocol", "v4.channel.k8s.io"),
    ];
    let p = "/api/v1/namespaces/default/pods/rbac-pod";
    vec![
        ("pods/log", format!("{p}/log"), "GET", vec![]),
        (
            "pods/exec ws",
            format!("{p}/exec?command=true&stdout=true"),
            "GET",
            ws.clone(),
        ),
        (
            "pods/exec spdy",
            format!("{p}/exec?command=true&stdout=true"),
            "POST",
            spdy.clone(),
        ),
        (
            "pods/attach ws",
            format!("{p}/attach?stdout=true"),
            "GET",
            ws,
        ),
        (
            "pods/attach spdy",
            format!("{p}/attach?stdout=true"),
            "POST",
            spdy,
        ),
        (
            "pods/portforward ws",
            format!("{p}/portforward?ports=80"),
            "GET",
            pf_ws,
        ),
        (
            "pods/portforward spdy",
            format!("{p}/portforward"),
            "POST",
            pf_spdy,
        ),
        ("pods/proxy", format!("{p}/proxy/"), "GET", vec![]),
        (
            "services/proxy",
            "/api/v1/namespaces/default/services/rbac-svc/proxy/".to_owned(),
            "GET",
            vec![],
        ),
        (
            "nodes/proxy",
            format!("/api/v1/nodes/{node}/proxy/healthz"),
            "GET",
            vec![],
        ),
    ]
}

/// RBAC on the exact subresource verb, before any upgrade, admission or dial:
/// a caller that may `get pods` is refused every connect subresource with
/// `403`; a WebSocket `GET` exec also needs `create pods/exec`; once granted,
/// every one of them is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_subresources_require_subresource_rbac_before_upgrade() {
    let c = Cluster::start("rbac-node", host_ip()).await;
    let ctx = RequestContext::new(Identity::default());
    Box::pin(c.running_pod("rbac-pod")).await;
    // A Service without endpoints: authorized `services/proxy` is a `503`.
    let svc = SvcObj(rk_api_core::Service {
        type_meta: rk_api_core::Service::type_meta(),
        metadata: ObjectMeta {
            name: "rbac-svc".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            ports: vec![ServicePort {
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..rk_api_core::Service::default()
    });
    c.remote
        .create_typed(&ctx, &svc, &CreateOptions::default())
        .await
        .unwrap();

    let user = c
        .handle
        .pki()
        .issue_client_cert("np-limited", Vec::new())
        .unwrap();
    let creds = Some((user.cert_pem.as_str(), user.key_pem.as_str()));
    Box::pin(grant(
        &c,
        "np-pods-reader",
        vec![rule(
            &["get", "list"],
            "",
            &["pods", "services", "nodes"],
            &[],
        )],
        "np-limited",
    ))
    .await;
    let addr = c.handle.local_addr();
    wait_until("np-limited can get pods", || async {
        raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/rbac-pod",
            &c.ca_pem,
            creds,
            &[],
        )
        .await
        .is_ok_and(|(code, _)| code == 200)
    })
    .await;

    let reqs = connect_requests("rbac-node");
    for (what, path, method, headers) in &reqs {
        let (code, body) = raw_https_request(addr, method, path, &c.ca_pem, creds, headers)
            .await
            .unwrap();
        assert_eq!(code, 403, "{what}: {body}");
        assert!(
            body.contains("Forbidden") || body.contains("forbidden"),
            "{what}: {body}"
        );
    }

    // `get` alone does not allow a WebSocket (GET) exec upgrade.
    Box::pin(grant(
        &c,
        "np-exec-get",
        vec![rule(&["get"], "", &["pods/exec"], &[])],
        "np-limited",
    ))
    .await;
    // Live once the denial names the second check (`create`), not `get`.
    let (what, path, method, headers) = &reqs[1];
    wait_until("exec get binding is live", || async {
        raw_https_request(addr, method, path, &c.ca_pem, creds, headers)
            .await
            .is_ok_and(|(code, body)| code == 403 && body.contains("create"))
    })
    .await;
    let (code, body) = raw_https_request(addr, method, path, &c.ca_pem, creds, headers)
        .await
        .unwrap();
    assert_eq!(code, 403, "{what}: {body}");

    // Grant every connect subresource verb: each is served.
    Box::pin(grant(
        &c,
        "np-connect",
        vec![
            rule(&["get"], "", &["pods/log"], &[]),
            rule(
                &["get", "create"],
                "",
                &["pods/exec", "pods/attach", "pods/portforward"],
                &[],
            ),
            rule(
                &["get", "create", "update", "patch", "delete"],
                "",
                &["pods/proxy", "services/proxy", "nodes/proxy"],
                &[],
            ),
        ],
        "np-limited",
    ))
    .await;
    wait_until("connect binding is live", || async {
        raw_https_request(addr, "GET", &reqs[0].1, &c.ca_pem, creds, &[])
            .await
            .is_ok_and(|(code, _)| code == 200)
    })
    .await;
    for (what, path, method, headers) in &reqs {
        let (code, body) = raw_https_request(addr, method, path, &c.ca_pem, creds, headers)
            .await
            .unwrap();
        let want: &[u16] = match *what {
            "nodes/proxy" if c.node_ip.is_loopback() => &[400],
            "pods/log" | "nodes/proxy" => &[200],
            // The pod's (fake) IP is not reachable from this host: the
            // proxy authorized, resolved and dialed it.
            "pods/proxy" => &[502, 503, 504],
            "services/proxy" => &[503],
            _ => &[101],
        };
        assert!(want.contains(&code), "{what}: {code} {body}");
    }

    c.handle.shutdown().await.unwrap();
}

/// `GET path` straight on the embedded kubelet endpoint (verified against
/// the cluster CA by IP SAN) as the cluster admin; returns `(status, body)`.
async fn kubelet_get(c: &Cluster, path: &str) -> (u16, String) {
    let kaddr = c.handle.kubelet_addr().expect("kubelet endpoint");
    let mut s = tls_connect(
        kaddr,
        ServerName::IpAddress(kaddr.ip().into()),
        tls_config(&c.ca_pem, c.admin()),
    )
    .await;
    let (code, _) = send_head(
        &mut s,
        &format!("GET {path} HTTP/1.1\r\nHost: {kaddr}\r\nConnection: close"),
    )
    .await;
    let mut body = Vec::new();
    // A `close_notify`-less EOF after the body is fine here.
    drop(s.read_to_end(&mut body).await);
    (code, String::from_utf8_lossy(&body).into_owned())
}

/// The sample value of the first exposition line starting with `prefix`.
fn series_value(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

/// Stock `metrics-server` scrapes the kubelet's `/metrics/resource`: the
/// embedded kubelet serves REAL node and container resource series there
/// (it used to serve an empty default stats source, so metrics-server stored
/// nothing and stayed unready with `no metrics to serve`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kubelet_metrics_resource_serves_node_and_container_usage() {
    let c = Cluster::start("ms-node", None).await;
    Box::pin(c.running_pod("metered")).await;

    let want_ctr = "container=\"app\",namespace=\"default\",pod=\"metered\"";
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let last = loop {
        let (code, body) = kubelet_get(&c, "/metrics/resource").await;
        assert_eq!(code, 200, "{body}");
        if body.contains(&format!("container_cpu_usage_seconds_total{{{want_ctr}}}")) {
            break body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no container series for default/metered: {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Node series: what metrics-server needs for NodeMetrics.
    let node_cpu = series_value(&last, "node_cpu_usage_seconds_total ");
    let node_mem = series_value(&last, "node_memory_working_set_bytes ");
    assert!(node_cpu.is_some_and(|v| v > 0.0), "{last}");
    assert!(node_mem.is_some_and(|v| v > 0.0), "{last}");
    // Container series: what metrics-server needs for PodMetrics (CPU is a
    // counter that may still read 0 right after start; memory and the start
    // time are positive).
    let ctr = |name: &str| series_value(&last, &format!("{name}{{{want_ctr}}} "));
    assert!(
        ctr("container_cpu_usage_seconds_total").is_some_and(|v| v >= 0.0),
        "{last}"
    );
    for name in [
        "container_memory_working_set_bytes",
        "container_start_time_seconds",
    ] {
        assert!(ctr(name).is_some_and(|v| v > 0.0), "{name}: {last}");
    }
    assert!(
        last.contains("pod_cpu_usage_seconds_total{namespace=\"default\",pod=\"metered\"}"),
        "{last}"
    );

    c.handle.shutdown().await.unwrap();
}

/// Creates `ClusterRole/<name>` with `rules`, bound to user `user`.
async fn grant(c: &Cluster, name: &str, rules: Vec<rk_api_rbac::PolicyRule>, user: &str) {
    let ctx = RequestContext::new(Identity::default());
    let role = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(rules),
        ..ClusterRole::default()
    });
    c.remote
        .create_typed(&ctx, &role, &CreateOptions::default())
        .await
        .unwrap();
    c.remote
        .create_typed(
            &ctx,
            &user_binding(name, user, name),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
}

/// A2-W2-5 R5 end-to-end regressions on the shipped `SingleNodeServer`:
/// * P0-1: `nodes/https:<node>:0<kport>/proxy/healthz` uses the ordinary proxy
///   transport (NO kubelet mTLS client cert) and is refused with `401`, while
///   canonical `nodes/https:<node>:<kport>/proxy/healthz` returns `200 ok`.
/// * P0-2: `X-Remote-Uid` (alongside `X-Remote-User`, `X-Remote-Group`,
///   `X-Remote-Extra-*`) is stripped before reaching a proxied backend, while
///   `X-Forwarded-Uri` is populated (P1-2).
/// * P1-9: `/metrics/resource` on the embedded kubelet endpoint is backed by
///   `LiveCgroupStatsSource` rather than static placeholder zeros.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_security_and_metrics_resource_regressions() {
    let c = Cluster::start("r5-node", host_ip()).await;
    let kaddr = c.handle.kubelet_addr().expect("kubelet endpoint");
    let kport = kaddr.port();

    // P1-9: /metrics/resource on embedded kubelet returns 200 with Prometheus metrics.
    let mut ks = tls_connect(
        kaddr,
        ServerName::IpAddress(kaddr.ip().into()),
        tls_config(&c.ca_pem, c.admin()),
    )
    .await;
    let (code, head) = send_head(
        &mut ks,
        &format!(
            "GET /metrics/resource HTTP/1.1\r\nHost: {}:{kport}\r\nConnection: close",
            kaddr.ip()
        ),
    )
    .await;
    let mut metrics_body = String::new();
    ks.read_to_string(&mut metrics_body).await.unwrap();
    assert_eq!(code, 200, "{head}\n{metrics_body}");
    assert!(
        metrics_body.contains("scrape_error 0"),
        "expected live cgroup v2 resource metrics, got:\n{metrics_body}"
    );
    if std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        assert!(
            metrics_body.contains("node_memory_working_set_bytes ")
                || metrics_body.contains("node_cpu_usage_seconds_total "),
            "expected live cgroup v2 node stats (not StaticStatsSource::default()), got:\n{metrics_body}"
        );
    }

    if !c.node_ip.is_loopback() {
        // P0-1: canonical port uses kubelet mTLS (200 ok); leading-zero port does NOT (401).
        let (code, body) = c
            .get(
                &format!("/api/v1/nodes/https:r5-node:{kport}/proxy/healthz"),
                c.admin(),
            )
            .await;
        assert_eq!((code, body.as_str()), (200, "ok"));

        let (code, body) = c
            .get(
                &format!("/api/v1/nodes/https:r5-node:0{kport}/proxy/healthz"),
                c.admin(),
            )
            .await;
        assert_eq!(
            code, 401,
            "leading-zero port must NOT send kubelet client cert: {body}"
        );

        // P0-2 + P1-2: X-Remote-Uid & front-proxy headers stripped; X-Forwarded-Uri set.
        let listener = TcpListener::bind((c.node_ip, 0)).await.unwrap();
        let bport = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                req_text.len(),
                req_text
            );
            let _w = sock.write_all(resp.as_bytes()).await;
        });
        let (code, body) = raw_https_request(
            c.handle.local_addr(),
            "GET",
            &format!("/api/v1/nodes/r5-node:{bport}/proxy/echo"),
            &c.ca_pem,
            c.admin(),
            &[
                ("X-Remote-User", "spoof-user"),
                ("X-Remote-Uid", "spoof-uid"),
                ("X-Remote-Group", "system:masters"),
                ("X-Remote-Extra-Role", "admin"),
            ],
        )
        .await
        .unwrap();
        srv.await.unwrap();
        assert_eq!(code, 200, "{body}");
        let lower = body.to_ascii_lowercase();
        for forbidden in [
            "x-remote-user",
            "x-remote-uid",
            "x-remote-group",
            "x-remote-extra",
            "spoof-uid",
        ] {
            assert!(
                !lower.contains(forbidden),
                "leaked {forbidden} to backend:\n{body}"
            );
        }
        assert!(
            lower.contains("x-forwarded-uri: /api/v1/nodes/r5-node:"),
            "missing X-Forwarded-Uri:\n{body}"
        );
    }

    c.handle.shutdown().await.unwrap();
}

/// `GET /healthz` on the kept-alive kubelet connection `s`: exactly one
/// response (headers + `Content-Length` body); its status.
async fn kept_alive_healthz(s: &mut Tls, host: SocketAddr) -> u16 {
    s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "kubelet closed the kept-alive connection: {buf:?}");
        buf.extend_from_slice(chunk.get(..n).unwrap());
        let text = String::from_utf8_lossy(&buf).into_owned();
        let Some(end) = text.find("\r\n\r\n") else {
            continue;
        };
        let len: usize = text
            .get(..end)
            .unwrap()
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        if buf.len() >= end + 4 + len {
            return text.split(' ').nth(1).unwrap().parse().unwrap();
        }
    }
}

/// F-244 (rc7 RC7-03), embedded node: the shipped kubelet endpoint hands
/// every request its TLS connection's X.509 memo and the cluster
/// authenticator serves repeated requests of one keep-alive connection from
/// it, as counted on the API server's `/metrics`
/// (`rustkube_x509_conn_cache_hits_total`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embedded_kubelet_endpoint_serves_a_kept_alive_connection_from_the_x509_memo() {
    const HITS: &str = "rustkube_x509_conn_cache_hits_total ";
    const N: u64 = 5;
    let c = Cluster::start("memo-node", host_ip()).await;
    let kaddr = c.handle.kubelet_addr().expect("kubelet endpoint");
    let hits = || async {
        let (code, body) = c.get("/metrics", c.admin()).await;
        assert_eq!(code, 200, "precondition: /metrics: {body}");
        body.lines()
            .find_map(|l| l.strip_prefix(HITS))
            .map_or(0, |v| v.trim().parse::<u64>().unwrap())
    };
    let before = hits().await;
    let mut s = tls_connect(
        kaddr,
        ServerName::IpAddress(kaddr.ip().into()),
        tls_config(&c.ca_pem, c.admin()),
    )
    .await;
    for i in 0..N {
        assert_eq!(
            kept_alive_healthz(&mut s, kaddr).await,
            200,
            "precondition: kubelet request {i}"
        );
    }
    let gained = hits().await - before;
    // Other in-process clients may only add hits, never remove them.
    assert!(
        gained >= N - 1,
        "kubelet requests on one connection served from the X.509 memo: {gained} hits, want >= {}",
        N - 1
    );
}
