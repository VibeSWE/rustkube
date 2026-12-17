//! F-173: the built-in `metrics.k8s.io` reports every node's kubelet, not
//! only the server's own node.
//!
//! Two fake kubelets share the server's IP (a co-hosted pair: same
//! `InternalIP`, different `kubeletEndpoint` ports):
//! * `agent-a` serves `/metrics/resource` with a serving certificate from
//!   the cluster CA and REQUIRES a cluster-CA client certificate (mTLS), like
//!   the real kubelet endpoint;
//! * `agent-b` presents a certificate from a foreign CA — what an agent
//!   whose serving CSR is not approved yet looks like to the API server.

use super::*;

use rk_api_core::{DaemonEndpoint, NodeAddress, NodeDaemonEndpoints, NodeStatus};
use rk_kubelet::api::NodeObj;

const GV: &str = "/apis/metrics.k8s.io/v1beta1";
/// `agent-a`'s pod working set.
const POD_BYTES: i64 = 40 << 20;

/// The fake kubelet's exposition: counters grow at 250m (node) and 100m
/// (pod) from `start`.
fn exposition(start: Instant) -> String {
    let secs = |millicores: u128| {
        let ns = 10_000_000_000 + millicores * start.elapsed().as_nanos() / 1000;
        format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000)
    };
    let l = r#"container="app",namespace="default",pod="remote-pod""#;
    format!(
        "node_cpu_usage_seconds_total {}\nnode_memory_working_set_bytes {}\n\
         container_cpu_usage_seconds_total{{{l}}} {}\n\
         container_memory_working_set_bytes{{{l}}} {POD_BYTES}\n\
         container_start_time_seconds{{{l}}} 1796464000\nscrape_error 0\n",
        secs(250),
        512u64 << 20,
        secs(100),
    )
}

/// A fake kubelet on 127.0.0.1 serving `/metrics/resource` with `leaf`;
/// `client_ca` makes a client certificate mandatory. Counts the requests.
async fn fake_kubelet(
    leaf: &rk_authn::SignedCertificate,
    client_ca: Option<&[u8]>,
    hits: Arc<AtomicUsize>,
) -> (u16, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_ca {
        Some(der) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(der.to_vec())).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder
        .with_single_cert(
            vec![CertificateDer::from(leaf.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let start = Instant::now();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, hits) = (acceptor.clone(), Arc::clone(&hits));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ok = req.uri().path() == "/metrics/resource";
                    if ok {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    async move {
                        let (code, body) = if ok {
                            (200, exposition(start))
                        } else {
                            (404, String::new())
                        };
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(code)
                                .body(http_body_util::Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (port, task)
}

/// Registers Node `name` at 127.0.0.1:`port` (retrying status conflicts with
/// the node lifecycle controller).
async fn register_node(remote: &RemoteClient, ctx: &RequestContext, name: &str, port: u16) {
    let mut node = NodeObj::default();
    name.clone_into(&mut node.0.metadata.name);
    remote
        .create_typed(ctx, &node, &CreateOptions::default())
        .await
        .unwrap();
    for attempt in 0.. {
        let mut node = remote
            .get_typed::<NodeObj>(ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
            .unwrap();
        node.0.status = NodeStatus {
            addresses: vec![NodeAddress {
                type_: "InternalIP".to_owned(),
                address: "127.0.0.1".to_owned(),
            }],
            daemon_endpoints: NodeDaemonEndpoints {
                kubelet_endpoint: DaemonEndpoint {
                    port: i32::from(port),
                },
            },
            ..NodeStatus::default()
        };
        match remote
            .update_status(ctx, &node, &UpdateOptions::default())
            .await
        {
            Ok(_) => return,
            Err(_) if attempt < 20 => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(e) => panic!("update Node {name} status: {e}"),
        }
    }
}

fn names(list: &serde_json::Value) -> Vec<String> {
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["metadata"]["name"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_api_reports_every_nodes_kubelet_and_omits_unscrapable_ones() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.allow_loopback_kubelet_metrics = true;
    "server-node".clone_into(&mut cfg.node_name);
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let admin = handle
        .pki()
        .issue_client_cert("metrics-admin", vec!["system:masters".to_owned()])
        .unwrap();
    let admin_key = admin.key_pem.to_string();
    let admin = Some((admin.cert_pem.as_str(), admin_key.as_str()));
    let get = |path: String| {
        let ca_pem = ca_pem.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca_pem, admin).await;
            (
                code,
                serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default(),
            )
        }
    };

    // agent-a: cluster-CA serving cert for 127.0.0.1, mTLS required.
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let a_leaf = handle
        .pki()
        .issue_kubelet_serving_cert("agent-a", loopback)
        .unwrap();
    let a_hits = Arc::new(AtomicUsize::new(0));
    let (a_port, a_task) = fake_kubelet(
        &a_leaf,
        Some(handle.pki().ca_cert_der()),
        Arc::clone(&a_hits),
    )
    .await;
    // agent-b: same IP, its own port, a certificate the cluster CA never
    // signed (an unapproved serving CSR).
    let foreign = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "not-the-cluster-ca".to_owned(),
            organization: None,
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let b_leaf = foreign
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "system:node:agent-b",
                vec!["agent-b".to_owned()],
                vec![loopback],
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let b_hits = Arc::new(AtomicUsize::new(0));
    let (b_port, b_task) = fake_kubelet(&b_leaf, None, Arc::clone(&b_hits)).await;
    assert_ne!(a_port, b_port);

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    // Boxed: each registration future is ~6 KiB (clippy::large_futures).
    Box::pin(register_node(&remote, &ctx, "agent-a", a_port)).await;
    Box::pin(register_node(&remote, &ctx, "agent-b", b_port)).await;
    let mut pod = sample_pod("default", "remote-pod");
    "agent-a".clone_into(&mut pod.0.spec.node_name);
    remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();

    // agent-a shows up next to the server's own node (node resync 10 s +
    // the two-sample cold start); agent-b never does, and is no error.
    let deadline = Instant::now() + Duration::from_secs(60);
    let nodes = loop {
        let (code, list) = get(format!("{GV}/nodes")).await;
        assert_eq!(code, 200, "{list}");
        if names(&list).iter().any(|n| n == "agent-a") {
            break list;
        }
        assert!(Instant::now() < deadline, "agent-a never reported: {list}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let seen = names(&nodes);
    assert!(seen.iter().any(|n| n == "server-node"), "{nodes}");
    assert!(!seen.iter().any(|n| n == "agent-b"), "{nodes}");
    assert!(a_hits.load(Ordering::SeqCst) >= 2, "two samples for a rate");
    assert_eq!(
        b_hits.load(Ordering::SeqCst),
        0,
        "agent-b's handshake must fail"
    );
    let bytes = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|q| Quantity::parse(q).ok())?
            .as_bytes_i64()
    };
    let (code, nm) = get(format!("{GV}/nodes/agent-a")).await;
    assert_eq!(
        (code, bytes(&nm["usage"]["memory"])),
        (200, Some(512 << 20)),
        "{nm}"
    );
    let (code, body) = get(format!("{GV}/nodes/agent-b")).await;
    assert_eq!(code, 404, "{body}");

    // The pod on agent-a has PodMetrics from agent-a's kubelet.
    let deadline = Instant::now() + Duration::from_secs(30);
    let pm = loop {
        let (code, pm) = get(format!("{GV}/namespaces/default/pods/remote-pod")).await;
        if code == 200 {
            break pm;
        }
        assert!(
            Instant::now() < deadline,
            "no PodMetrics for remote-pod: {code} {pm}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert_eq!(pm["containers"][0]["name"], "app", "{pm}");
    assert_eq!(
        bytes(&pm["containers"][0]["usage"]["memory"]),
        Some(POD_BYTES),
        "{pm}"
    );

    // A deleted Node stops being scraped and leaves the list.
    remote
        .delete_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "agent-a",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let (code, list) = get(format!("{GV}/nodes")).await;
        if code == 200 && !names(&list).iter().any(|n| n == "agent-a") {
            break;
        }
        assert!(Instant::now() < deadline, "agent-a still listed: {list}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    a_task.abort();
    b_task.abort();
    handle.shutdown().await.unwrap();
}
