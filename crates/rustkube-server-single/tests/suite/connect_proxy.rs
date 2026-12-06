//! Audit round 2 DO2 / DO3: `pods/portforward` and `pods|services|nodes/proxy`
//! are routed by the shipped server, listed in discovery with upstream's
//! verbs (`pkg/registry/core/rest/storage_core.go`), authorized as upstream
//! (`create pods/portforward`, plus `get` for a WebSocket upgrade) and relayed
//! to the node's kubelet endpoint, which dials inside the pod's sandbox.

use std::net::{IpAddr, Ipv4Addr};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// An mTLS client stream to `addr` presenting `cert` (or no certificate),
/// verifying the server against `ca_pem` under `server_name`.
async fn tls_connect(
    addr: SocketAddr,
    ca_pem: &str,
    cert: Option<(&str, &str)>,
    server_name: ServerName<'static>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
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
    let mut tls_cfg = match cert {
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
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    connector.connect(server_name, tcp).await.unwrap()
}

/// `GET path` on the kubelet endpoint (served for the node IP SAN).
async fn kubelet_get(
    addr: SocketAddr,
    ca_pem: &str,
    cert: Option<(&str, &str)>,
    path: &str,
) -> (u16, String) {
    let ip = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let tls = tls_connect(addr, ca_pem, cert, ip).await;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ignored = conn.await;
    });
    let req = Request::builder()
        .uri(path)
        .header("host", addr.to_string())
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// The `Status.message` of a JSON error body.
fn status_message(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    v["message"].as_str().unwrap_or_default().to_owned()
}

/// `(verbs, kind)` of `name` in an `APIResourceList` body (`None` if unlisted).
fn discovered(list: &serde_json::Value, name: &str) -> Option<(Vec<String>, String)> {
    list["resources"].as_array()?.iter().find_map(|r| {
        (r["name"] == name).then(|| {
            let verbs = r["verbs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            (verbs, r["kind"].as_str().unwrap_or_default().to_owned())
        })
    })
}

fn unscheduled_pod(name: &str) -> PodObj {
    let mut pod = sample_pod("default", name);
    pod.0.spec.scheduler_name = "no-such-scheduler".to_owned();
    pod
}

/// DO2 + DO3 at the API: discovery lists exactly the routed connect
/// subresources with upstream's verbs and kinds, and each route answers with
/// upstream's status for an unscheduled pod, an endpoint-less service, a
/// loopback node, and a caller missing `create pods/portforward`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do2_do3_connect_subresources_are_routed_and_discovered_as_upstream() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "cp-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // Discovery (`kubectl api-resources`, client-go `ServerResourcesForGroupVersion`).
    let (code, body) = raw_https_get(addr, "/api/v1", ca, admin).await;
    assert_eq!(code, 200, "{body}");
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    let proxy_verbs = ["create", "delete", "get", "patch", "update"].map(str::to_owned);
    assert_eq!(
        discovered(&list, "pods/portforward"),
        Some((
            vec!["create".to_owned(), "get".to_owned()],
            "PodPortForwardOptions".to_owned()
        ))
    );
    for (name, kind) in [
        ("pods/proxy", "PodProxyOptions"),
        ("services/proxy", "ServiceProxyOptions"),
        ("nodes/proxy", "NodeProxyOptions"),
    ] {
        assert_eq!(
            discovered(&list, name),
            Some((proxy_verbs.to_vec(), kind.to_owned())),
            "{name}"
        );
    }
    // `pods/log` (krew gate) stays listed; exec and attach are not routed by
    // this server, so not listed either.
    assert_eq!(
        discovered(&list, "pods/log"),
        Some((vec!["get".to_owned()], "Pod".to_owned()))
    );
    for name in ["pods/exec", "pods/attach"] {
        assert_eq!(discovered(&list, name), None, "{name}");
    }

    remote
        .create_typed(&ctx, &unscheduled_pod("p"), &CreateOptions::default())
        .await
        .unwrap();
    let svc = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "s".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_core::ServiceSpec {
            selector: Some(BTreeMap::from([("app".to_owned(), "none".to_owned())])),
            ports: vec![rk_api_core::ServicePort {
                port: 80,
                ..rk_api_core::ServicePort::default()
            }],
            ..rk_api_core::ServiceSpec::default()
        },
        ..Service::default()
    });
    remote
        .create_typed(&ctx, &svc, &CreateOptions::default())
        .await
        .unwrap();

    // Upstream v1.37.3 (`repro/subres_routes.sh`): the route exists and fails
    // on the target, never `404`.
    let pf = "/api/v1/namespaces/default/pods/p/portforward?ports=80";
    let cases = [
        ("POST", pf, 400, "pod p does not have a host assigned"),
        ("GET", pf, 400, "pod p does not have a host assigned"),
        (
            "GET",
            "/api/v1/namespaces/default/pods/p/proxy/",
            400,
            "address not allowed",
        ),
        (
            "GET",
            "/api/v1/namespaces/default/pods/p:80/proxy/healthz",
            400,
            "address not allowed",
        ),
        (
            "GET",
            "/api/v1/namespaces/default/services/s/proxy/",
            503,
            "no endpoints available for service \"s\"",
        ),
        (
            "GET",
            "/api/v1/namespaces/default/services/http:s:80/proxy/x",
            503,
            "no endpoints available for service \"s\"",
        ),
        // `--node-ip` defaults to 127.0.0.1: not proxyable (upstream
        // `proxyutil.IsProxyableIP`), exactly as upstream refuses it.
        (
            "GET",
            "/api/v1/nodes/cp-node/proxy/healthz",
            400,
            "address not allowed",
        ),
    ];
    for (method, path, want, msg) in cases {
        let (code, body) = raw_https_request(addr, method, path, ca, admin, &[])
            .await
            .unwrap();
        assert_eq!(code, want, "{method} {path}: {body}");
        assert_eq!(status_message(&body), msg, "{method} {path}");
    }

    // Authorization (upstream `requestinfo` verb + v1.35+
    // `AuthorizePodWebsocketUpgradeCreatePermission`): `create` is what a
    // `POST` needs; a WebSocket `GET` needs `get` **and** `create`.
    let bob = handle.pki().issue_client_cert("bob", Vec::new()).unwrap();
    let bob_creds = Some((bob.cert_pem.as_str(), bob.key_pem.as_str()));
    let (code, _) = raw_https_request(addr, "POST", pf, ca, bob_creds, &[])
        .await
        .unwrap();
    assert_eq!(code, 403, "no grant");
    let admin_ctx = RequestContext::new(Identity::default());
    let role = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "pf-create".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["create"], "", &["pods/portforward"], &[])]),
        aggregation_rule: None,
    });
    remote
        .create_typed(&admin_ctx, &role, &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(
            &admin_ctx,
            &user_binding("bob-pf-create", "bob", "pf-create"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("bob's create pods/portforward grant", || async {
        let (code, _) = raw_https_request(addr, "POST", pf, ca, bob_creds, &[])
            .await
            .unwrap();
        code == 400
    })
    .await;
    let (code, body) = raw_https_request(addr, "GET", pf, ca, bob_creds, &[])
        .await
        .unwrap();
    assert_eq!(code, 403, "a GET also needs `get pods/portforward`: {body}");

    handle.shutdown().await.unwrap();
}

/// DO2 through the shipped wiring: the Node publishes the kubelet endpoint's
/// port, the endpoint authenticates the API server's kubeadm-style
/// `kube-apiserver-kubelet-client` certificate (authorized through
/// `ClusterRoleBinding/kubeadm:apiserver-kubelet-client`) and refuses everyone
/// else, and a WebSocket port-forward of a running pod is upgraded, bridged
/// onto SPDY/3.1 to the kubelet and dialed inside that pod's sandbox network
/// namespace (absent for the fake runtime, which the error names).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do2_port_forward_reaches_the_kubelet_endpoint_and_the_pod_sandbox() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "pf-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(handle.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let kubelet = handle
        .kubelet_addr()
        .expect("kubelet endpoint on 127.0.0.1");
    let node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "pf-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        node.0.status.daemon_endpoints.kubelet_endpoint.port,
        i32::from(kubelet.port()),
        "the Node publishes where the kubelet endpoint really listens"
    );

    let apiserver = handle
        .pki()
        .issue_client_cert("kube-apiserver-kubelet-client", Vec::new())
        .unwrap();
    let nobody = handle
        .pki()
        .issue_client_cert("nobody", Vec::new())
        .unwrap();
    let (code, body) = kubelet_get(
        kubelet,
        ca,
        Some((apiserver.cert_pem.as_str(), apiserver.key_pem.as_str())),
        "/healthz",
    )
    .await;
    assert_eq!((code, body.as_str()), (200, "ok"));
    let (code, _) = kubelet_get(
        kubelet,
        ca,
        Some((nobody.cert_pem.as_str(), nobody.key_pem.as_str())),
        "/healthz",
    )
    .await;
    assert_eq!(code, 403, "authenticated but not authorized");
    let (code, _) = kubelet_get(kubelet, ca, None, "/healthz").await;
    assert_eq!(code, 401, "anonymous kubelet requests are refused");

    remote
        .create_typed(
            &ctx,
            &sample_pod("default", "pf"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(&remote, &ctx, "default", "pf", Duration::from_secs(5)).await;

    // `kubectl port-forward` (v4 channel framing, as client-go's WebSocket
    // port-forwarder negotiates it when the tunnel protocol is not offered).
    let mut tls = tls_connect(
        handle.local_addr(),
        ca,
        Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str())),
        ServerName::try_from("localhost").unwrap(),
    )
    .await;
    let req = "GET /api/v1/namespaces/default/pods/pf/portforward?ports=8080 HTTP/1.1\r\n\
         Host: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n";
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "EOF before the upgrade response");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("sec-websocket-protocol: v4.channel.k8s.io"),
        "{head}"
    );
    let mut rest = buf.split_off(head_end);

    // Server frames are unmasked: collect channel 1 (port 0's error stream)
    // past its 2-byte port prefix until the kubelet's dial error arrives.
    let mut error_text = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !error_text.contains(&pod.metadata.uid) {
        let frame = loop {
            if rest.len() >= 2 {
                let len7 = usize::from(rest[1] & 0x7f);
                let (len, hdr) = match len7 {
                    126 if rest.len() >= 4 => {
                        (usize::from(u16::from_be_bytes([rest[2], rest[3]])), 4)
                    }
                    126 => (usize::MAX, 0),
                    127 => panic!("unexpected 64-bit frame length"),
                    n => (n, 2),
                };
                if len != usize::MAX && rest.len() >= hdr + len {
                    let payload = rest[hdr..hdr + len].to_vec();
                    let opcode = rest[0] & 0x0f;
                    rest.drain(..hdr + len);
                    break (opcode, payload);
                }
            }
            assert!(
                Instant::now() < deadline,
                "no dial error; error stream so far: {error_text:?}"
            );
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(15), tls.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0, "EOF; error stream so far: {error_text:?}");
            rest.extend_from_slice(&chunk[..n]);
        };
        match frame {
            (0x2, payload) if payload.first() == Some(&1) => {
                error_text.push_str(&String::from_utf8_lossy(
                    payload.get(1..).unwrap_or_default(),
                ));
            }
            (0x8, payload) => panic!("closed ({payload:?}); error stream: {error_text:?}"),
            _ => {}
        }
    }
    // The kubelet resolved `default/pf` to its runtime sandbox and dialed
    // port 8080 inside that sandbox's pinned network namespace.
    assert!(
        error_text.contains("port 8080") && error_text.contains("/net"),
        "{error_text:?}"
    );

    drop(tls);
    handle.shutdown().await.unwrap();
}
