//! Two-node `rustkube agent` join over real mTLS against a real
//! `rustkube-server-single` in agent-join mode (`--bootstrap-token`):
//! CSR TLS bootstrap, the graph-backed Node authorizer (get-only, immediate
//! revocation, PVC<->PV reciprocity, node-side CSI secrets only, scoped
//! ServiceAccounts), `NodeRestriction`, live client-certificate rotation,
//! Lease-age readiness, Node / Pod / Service / EndpointSlice propagation,
//! and the `rk-proxy` Service dataplane of both workers driving a real
//! loopback TCP forwarder.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_api_coordination::Lease;
use rk_api_core::{
    CSIPersistentVolumeSource, ConfigMap, ConfigMapVolumeSource, Container, ContainerPort,
    LocalObjectReference, Node, ObjectReference, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource, PersistentVolumeSource,
    PersistentVolumeSpec, Pod, PodSpec, Secret, SecretReference, SecretVolumeSource, Service,
    ServiceAccount, ServicePort, ServiceSpec, Volume, VolumeResourceRequirements, VolumeSource,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_authn::csr::usages;
use rk_authn::{
    LeafCertSpec, SIGNER_KUBE_APISERVER_CLIENT_KUBELET, SystemClock, generate_node_client_csr,
};
use rk_client_api::ResourceObject as _;
use rk_client_api::{
    CollectionRef, CreateOptions, DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope,
    ObjectRef, RequestContext, RkClient, UpdateOptions, WatchOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_controller_manager::resource::Kube;
use rk_controller_manager::{ControllerManager, ControllerManagerConfig, ControllerName};
use rk_proxy::rk_proxy_model::Protocol;
use rk_proxy::rk_proxy_nft::{
    FakeNftBackend, FakeNftState, FakeTableState, NFPROTO_INET, NftExpr, RUSTKUBE_TABLE,
    SetElemData, encode_svc_key_v4,
};
use rustkube::agent::{
    AgentConfig, AgentHandle, AgentProxy, AgentRuntime, BootstrapSource,
    request_node_client_certificate, start_agent, write_client_cert,
};
use rustkube_server_single::{AgentJoin, ServerConfig, SingleNodeServer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

const TOKEN: &str = "abcdef.0123456789abcdef";
const NS: &str = "default";
const WAIT: Duration = Duration::from_secs(30);
/// Node Lease grace of the test control plane (agents renew every 300 ms).
const LEASE_GRACE: Duration = Duration::from_secs(3);
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";

fn ctx() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rustkube-agent-{name}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&d));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Polls `f` until it yields `Some`, failing after `timeout`.
async fn eventually<T, F, Fut>(what: &str, timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn meta(name: &str, ns: &str) -> ObjectMeta {
    ObjectMeta {
        name: name.to_owned(),
        namespace: ns.to_owned(),
        ..ObjectMeta::default()
    }
}

fn secret(name: &str) -> Kube<Secret> {
    Kube::new(Secret {
        metadata: meta(name, NS),
        string_data: Some(BTreeMap::from([("k".to_owned(), name.to_owned())])),
        ..Secret::default()
    })
}

fn configmap(name: &str) -> Kube<ConfigMap> {
    Kube::new(ConfigMap {
        metadata: meta(name, NS),
        data: Some(BTreeMap::from([("k".to_owned(), name.to_owned())])),
        ..ConfigMap::default()
    })
}

fn service_account(name: &str) -> Kube<ServiceAccount> {
    Kube::new(ServiceAccount {
        metadata: meta(name, NS),
        ..ServiceAccount::default()
    })
}

/// A web Pod pinned (via `nodeSelector`, so through the scheduler) to `node`
/// running as ServiceAccount `sa` and mounting Secret `secret` and
/// ConfigMap `cm`.
fn pod(name: &str, node: &str, sa: &str, secret: &str, cm: &str) -> Kube<Pod> {
    let mut m = meta(name, NS);
    m.labels = Some(BTreeMap::from([
        ("app".to_owned(), "web".to_owned()),
        ("pod".to_owned(), name.to_owned()),
    ]));
    Kube::new(Pod {
        metadata: m,
        spec: PodSpec {
            service_account_name: sa.to_owned(),
            automount_service_account_token: Some(false),
            node_selector: Some(BTreeMap::from([(
                "kubernetes.io/hostname".to_owned(),
                node.to_owned(),
            )])),
            containers: Some(vec![Container {
                name: "web".to_owned(),
                image: "busybox:1.36".to_owned(),
                ports: vec![ContainerPort {
                    name: "http".to_owned(),
                    container_port: 8080,
                    protocol: "TCP".to_owned(),
                    ..ContainerPort::default()
                }],
                ..Container::default()
            }]),
            volumes: vec![
                Volume {
                    name: "s".to_owned(),
                    volume_source: VolumeSource {
                        secret: Some(Box::new(SecretVolumeSource {
                            secret_name: secret.to_owned(),
                            ..SecretVolumeSource::default()
                        })),
                        ..VolumeSource::default()
                    },
                },
                Volume {
                    name: "c".to_owned(),
                    volume_source: VolumeSource {
                        config_map: Some(Box::new(ConfigMapVolumeSource {
                            local_object_reference: LocalObjectReference {
                                name: cm.to_owned(),
                            },
                            ..ConfigMapVolumeSource::default()
                        })),
                        ..VolumeSource::default()
                    },
                },
            ],
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// A Pod bound directly to `node` (no scheduling) mounting PVC `claim`.
fn pvc_pod(name: &str, node: &str, claim: &str) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            node_name: node.to_owned(),
            automount_service_account_token: Some(false),
            containers: Some(vec![Container {
                name: "c".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            volumes: vec![Volume {
                name: "data".to_owned(),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: claim.to_owned(),
                        ..PersistentVolumeClaimVolumeSource::default()
                    })),
                    ..VolumeSource::default()
                },
            }],
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

fn storage() -> BTreeMap<String, Quantity> {
    BTreeMap::from([(
        "storage".to_owned(),
        Quantity::new(1 << 30, Format::BinarySI),
    )])
}

/// A PVC naming `volume`; `Bound` is written through `/status` by the caller.
fn pvc(name: &str, volume: &str) -> Kube<PersistentVolumeClaim> {
    Kube::new(PersistentVolumeClaim {
        metadata: meta(name, NS),
        spec: PersistentVolumeClaimSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            resources: VolumeResourceRequirements {
                requests: Some(storage()),
                ..VolumeResourceRequirements::default()
            },
            volume_name: volume.to_owned(),
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    })
}

fn secret_ref(name: &str) -> Option<Box<SecretReference>> {
    Some(Box::new(SecretReference {
        name: name.to_owned(),
        namespace: NS.to_owned(),
    }))
}

/// A CSI PV claimed by `(NS, claim, claim_uid)` with a node-publish secret
/// `<name>-node` and a controller-publish secret `<name>-ctrl`.
fn csi_pv(name: &str, claim: &str, claim_uid: &str) -> Kube<PersistentVolume> {
    Kube::new(PersistentVolume {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            capacity: Some(storage()),
            access_modes: vec!["ReadWriteOnce".to_owned()],
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: "csi.example.com".to_owned(),
                    volume_handle: format!("h-{name}"),
                    node_publish_secret_ref: secret_ref(&format!("{name}-node")),
                    controller_publish_secret_ref: secret_ref(&format!("{name}-ctrl")),
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            claim_ref: Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: NS.to_owned(),
                name: claim.to_owned(),
                uid: claim_uid.to_owned(),
                ..ObjectReference::default()
            })),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    })
}

/// Creates PVC `name` -> `volume` and marks it `Bound`; returns its UID.
async fn bound_pvc(admin: &RemoteClient, name: &str, volume: &str) -> String {
    let mut c = admin
        .create_typed(&ctx(), &pvc(name, volume), &CreateOptions::default())
        .await
        .unwrap();
    c.0.status.phase = "Bound".to_owned();
    let c = admin
        .update_status(&ctx(), &c, &UpdateOptions::default())
        .await
        .unwrap();
    assert_eq!(c.0.status.phase, "Bound");
    c.0.metadata.uid
}

fn agent_config(
    server_url: &str,
    ca: &Path,
    node: &str,
    dir: &Path,
    cidr: &str,
    fraction: f64,
) -> AgentConfig {
    let mut cfg = AgentConfig::new(
        BootstrapSource::Token {
            server: server_url.to_owned(),
            ca_cert: ca.to_path_buf(),
            token: Zeroizing::new(TOKEN.to_owned()),
        },
        node,
    );
    cfg.data_dir = dir.join(node);
    cfg.pod_cidr = Some(cidr.to_owned());
    cfg.runtime = AgentRuntime::Fake;
    cfg.rotation_fraction = fraction;
    cfg.cert_expiration = Some(Duration::from_secs(600));
    cfg.lease_renew_interval = Some(Duration::from_millis(300));
    cfg
}

fn join_config(dir: &Path, tokens: Vec<String>) -> ServerConfig {
    let mut config = ServerConfig::for_tests(dir.join("server"));
    config.node_name = "cp".to_owned();
    config.agent_join = Some(AgentJoin {
        bootstrap_tokens: tokens,
        kubelet_cert_ttl: Duration::from_secs(3600),
        node_lease_grace: LEASE_GRACE,
    });
    config
}

fn bootstrap_client(url: &str, ca: &Path, token: &str) -> RemoteClient {
    RemoteClient::from_config(
        RemoteClientConfig::new(url.to_owned())
            .unwrap()
            .with_ca_file(ca.to_path_buf())
            .with_bearer_token(token),
    )
    .unwrap()
}

// --- Loopback Service dataplane ------------------------------------------

/// Decodes an `encode_endpoint_v4` value (`ip(4) . port(2) . pad(2)`).
fn decode_endpoint_v4(v: &[u8]) -> Option<SocketAddrV4> {
    let &[a, b, c, d, p0, p1, _, _] = v else {
        return None;
    };
    Some(SocketAddrV4::new(
        Ipv4Addr::new(a, b, c, d),
        u16::from_be_bytes([p0, p1]),
    ))
}

fn collect_chain(t: &FakeTableState, chain: &str, out: &mut BTreeSet<SocketAddrV4>, depth: u8) {
    let Some(c) = t.chains.get(chain).filter(|_| depth < 8) else {
        return;
    };
    for expr in c.rules.iter().flatten() {
        match expr {
            NftExpr::Lookup {
                set, dreg: Some(_), ..
            } => {
                for v in t.sets.get(set).iter().flat_map(|s| s.elements.values()) {
                    if let SetElemData::Value(v) = v {
                        out.extend(decode_endpoint_v4(v));
                    }
                }
            }
            NftExpr::ImmediateVerdict {
                chain: Some(next), ..
            } => collect_chain(t, next, out, depth + 1),
            _ => {}
        }
    }
}

/// Evaluates the `rk-proxy` `nf_tables` state for a TCP ClusterIP: the
/// single-backend DNAT map or the per-Service chain (via the VIP verdict
/// map) and its endpoint map(s). Returns the DNAT backends.
fn resolve_vip(state: &FakeNftState, vip: SocketAddrV4) -> BTreeSet<SocketAddrV4> {
    let mut out = BTreeSet::new();
    let Some(t) = state.tables.get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())) else {
        return out;
    };
    let key = encode_svc_key_v4(*vip.ip(), Protocol::Tcp, vip.port()).to_vec();
    for set in t.sets.values() {
        match set.elements.get(&key) {
            Some(SetElemData::Value(v)) => out.extend(decode_endpoint_v4(v)),
            Some(SetElemData::Verdict {
                chain: Some(chain), ..
            }) => collect_chain(t, chain, &mut out, 0),
            _ => {}
        }
    }
    out
}

/// A Pod's container: a real HTTP/1.1 server on a loopback port answering
/// `200 <pod>` to every request.
async fn pod_listener(pod: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pod}",
                    pod.len()
                );
                drop(s.write_all(resp.as_bytes()).await);
                drop(s.shutdown().await);
            });
        }
    });
    addr
}

/// The pod network: Pod IP:port -> the loopback listener standing in for
/// that Pod's container.
type PodNet = Arc<BTreeMap<SocketAddrV4, SocketAddr>>;

/// A ClusterIP forwarder for one node: every accepted connection is
/// DNAT-ed through that node's live `rk-proxy` `nf_tables` state (round
/// robin, like `numgen inc`) onto the pod network and spliced bytewise.
async fn vip_forwarder(nft: Arc<FakeNftBackend>, vip: SocketAddrV4, net: PodNet) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let next = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut client, _)) = l.accept().await {
            let backends: Vec<SocketAddrV4> = resolve_vip(&nft.state_snapshot(), vip)
                .into_iter()
                .collect();
            if backends.is_empty() {
                continue; // no backends: connection reset (REJECT)
            }
            let pick = backends[next.fetch_add(1, Ordering::Relaxed) % backends.len()];
            let Some(target) = net.get(&pick).copied() else {
                continue;
            };
            tokio::spawn(async move {
                if let Ok(mut upstream) = TcpStream::connect(target).await {
                    drop(tokio::io::copy_bidirectional(&mut client, &mut upstream).await);
                }
            });
        }
    });
    addr
}

/// `GET /` over a real TCP connection; returns `(status, body)`.
async fn http_get(addr: SocketAddr) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: svc\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    let status = resp
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn pod_ip(p: &Pod, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(p.status.pod_ip.parse().unwrap(), port)
}

async fn create_service(admin: &RemoteClient, name: &str, selector: (&str, &str)) -> SocketAddrV4 {
    let svc = admin
        .create_typed(
            &ctx(),
            &Kube::new(Service {
                metadata: meta(name, NS),
                spec: ServiceSpec {
                    selector: Some(BTreeMap::from([(
                        selector.0.to_owned(),
                        selector.1.to_owned(),
                    )])),
                    ports: vec![ServicePort {
                        name: "http".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 80,
                        target_port: IntOrString::from(8080),
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
                ..Service::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ip: Ipv4Addr = svc
        .0
        .spec
        .cluster_ip
        .parse()
        .unwrap_or_else(|e| panic!("Service {name} has no IPv4 ClusterIP: {e}"));
    SocketAddrV4::new(ip, 80)
}

async fn get<T: rk_client_api::ResourceObject>(
    c: &RemoteClient,
    ns: Option<&str>,
    name: &str,
) -> Result<T, rk_client_api::ClientError> {
    let scope = ns.map_or(NamespaceScope::Cluster, |n| {
        NamespaceScope::Namespaced(n.to_owned())
    });
    c.get_typed::<T>(&ctx(), scope, name, &GetOptions::default())
        .await
}

fn assert_forbidden<T: core::fmt::Debug>(what: &str, r: Result<T, rk_client_api::ClientError>) {
    match r {
        Err(e) => assert_eq!(e.status_code(), Some(403), "{what}: {e}"),
        Ok(v) => panic!("{what}: unexpectedly allowed: {v:?}"),
    }
}

async fn node_ready(admin: &RemoteClient, name: &str) -> Option<Node> {
    let n: Kube<Node> = get(admin, None, name).await.ok()?;
    let ready =
        n.0.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True");
    let untainted =
        !n.0.spec
            .taints
            .iter()
            .any(|t| t.key == "node.kubernetes.io/not-ready");
    (ready && untainted).then_some(n.0)
}

async fn running_on(admin: &RemoteClient, name: &str) -> Option<Pod> {
    let p: Kube<Pod> = get(admin, Some(NS), name).await.ok()?;
    (p.0.status.phase == "Running").then_some(p.0)
}

async fn lease_renew(admin: &RemoteClient, node: &str) -> Option<String> {
    let l: Kube<Lease> = get(admin, Some("kube-node-lease"), node).await.ok()?;
    l.0.spec.renew_time.as_ref().map(|t| format!("{t:?}"))
}

fn serial(agent: &AgentHandle) -> u128 {
    let info = agent.rotation().current().unwrap();
    u128::from_str_radix(&info.serial_hex, 16).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_agents_join_with_node_isolation_and_live_rotation() {
    let dir = test_dir("join");
    let config = join_config(&dir, vec![TOKEN.to_owned()]);
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();

    // 1. Both agents TLS-bootstrap via CSR and register over mTLS, each
    //    running rk-proxy (inspectable nf_tables backend) over its mTLS
    //    client. Node A rotates at 0.5 % of a 600 s certificate (~3 s).
    let (nft_a, nft_b) = (
        Arc::new(FakeNftBackend::new()),
        Arc::new(FakeNftBackend::new()),
    );
    let mut cfg_a = agent_config(&url, &ca, "node-a", &dir, "10.244.1.0/24", 0.005);
    cfg_a.proxy = AgentProxy::Fake(Arc::clone(&nft_a));
    let a = Box::pin(start_agent(cfg_a)).await.unwrap();
    let mut cfg_b = agent_config(&url, &ca, "node-b", &dir, "10.244.2.0/24", 0.7);
    cfg_b.proxy = AgentProxy::Fake(Arc::clone(&nft_b));
    let b = Box::pin(start_agent(cfg_b)).await.unwrap();
    let serial_a0 = serial(&a);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(a.cert_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "client cert+key must be 0600");
    }
    for (node, cidr) in [("node-a", "10.244.1.0/24"), ("node-b", "10.244.2.0/24")] {
        let n = eventually(&format!("{node} Ready"), WAIT, || node_ready(&admin, node)).await;
        assert_eq!(n.spec.pod_cidr, cidr);
        assert!(
            !n.spec.unschedulable,
            "{node} must not be cordoned as abandoned"
        );
    }
    // The bootstrap CSRs were approved for the bootstrapper, the rotation
    // CSRs for the node itself (selfnodeclient).
    let csrs = admin
        .list_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap();
    assert!(csrs.items.iter().any(
        |c| c.0.spec.groups.iter().any(|g| g == "system:bootstrappers")
            && c.0.status.certificate.is_some()
    ));

    // 2. Pods on both nodes (scheduled through rk-scheduler) running as
    //    node-private ServiceAccounts and mounting node-private Secrets /
    //    ConfigMaps.
    for sa in ["sa-a", "sa-b", "sa-unused"] {
        admin
            .create_typed(&ctx(), &service_account(sa), &CreateOptions::default())
            .await
            .unwrap();
    }
    for s in ["s1", "s2"] {
        admin
            .create_typed(&ctx(), &secret(s), &CreateOptions::default())
            .await
            .unwrap();
    }
    for c in ["c1", "c2"] {
        admin
            .create_typed(&ctx(), &configmap(c), &CreateOptions::default())
            .await
            .unwrap();
    }
    admin
        .create_typed(
            &ctx(),
            &pod("p1", "node-a", "sa-a", "s1", "c1"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    admin
        .create_typed(
            &ctx(),
            &pod("p2", "node-b", "sa-b", "s2", "c2"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let p1 = eventually("p1 Running", WAIT, || running_on(&admin, "p1")).await;
    let p2 = eventually("p2 Running", WAIT, || running_on(&admin, "p2")).await;
    assert_eq!(p1.spec.node_name, "node-a");
    assert_eq!(p2.spec.node_name, "node-b");

    // 3. Service -> EndpointSlice propagation across both nodes.
    let cm_cfg = ControllerManagerConfig {
        controllers: vec![ControllerName::EndpointSlice],
        workers: 1,
        ..ControllerManagerConfig::default()
    };
    let cm = ControllerManager::new(admin.clone(), cm_cfg)
        .start()
        .unwrap();
    cm.wait_for_cache_sync().await.unwrap();
    let web_vip = Box::pin(create_service(&admin, "web", ("app", "web"))).await;
    let web_b_vip = Box::pin(create_service(&admin, "web-b", ("pod", "p2"))).await;
    eventually(
        "EndpointSlice with endpoints on node-a and node-b",
        WAIT,
        || async {
            let slices = admin
                .list_typed::<Kube<EndpointSlice>>(
                    &ctx(),
                    NamespaceScope::Namespaced(NS.to_owned()),
                    &ListOptions::default(),
                )
                .await
                .ok()?;
            let nodes: Vec<String> = slices
                .items
                .iter()
                .filter(|s| {
                    s.0.metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get("kubernetes.io/service-name"))
                        .is_some_and(|n| n == "web")
                })
                .flat_map(|s| s.0.endpoints.iter().flatten())
                .filter_map(|e| e.node_name.clone())
                .collect();
            (nodes.iter().any(|n| n == "node-a") && nodes.iter().any(|n| n == "node-b"))
                .then_some(())
        },
    )
    .await;

    // 3b. rk-proxy on BOTH workers synced the ClusterIP endpoints of BOTH
    //     nodes into its nf_tables state; a real loopback dataplane then
    //     carries Pod A -> Pod B and Pod A -> ClusterIP -> Pod B traffic.
    let (ep1, ep2) = (pod_ip(&p1, 8080), pod_ip(&p2, 8080));
    assert_ne!(
        ep1.ip(),
        ep2.ip(),
        "workers must not hand out the same Pod IP"
    );
    for (node, agent, nft) in [("node-a", &a, &nft_a), ("node-b", &b, &nft_b)] {
        let proxy = agent.proxy().unwrap();
        assert!(
            tokio::time::timeout(WAIT, proxy.wait_synced())
                .await
                .unwrap(),
            "{node} proxy must sync"
        );
        eventually(
            &format!("{node} proxy programs web + web-b"),
            WAIT,
            || async {
                let st = nft.state_snapshot();
                (resolve_vip(&st, web_vip) == BTreeSet::from([ep1, ep2])
                    && resolve_vip(&st, web_b_vip) == BTreeSet::from([ep2]))
                .then_some(())
            },
        )
        .await;
    }
    let net: PodNet = Arc::new(BTreeMap::from([
        (ep1, pod_listener("p1").await),
        (ep2, pod_listener("p2").await),
    ]));
    // Pod A -> Pod B directly over the pod network.
    assert_eq!(http_get(net[&ep2]).await, (200, "p2".to_owned()));
    // Pod A -> web-b ClusterIP -> (node-a's rk-proxy DNAT) -> Pod B.
    let fwd_b = vip_forwarder(Arc::clone(&nft_a), web_b_vip, Arc::clone(&net)).await;
    for _ in 0..3 {
        assert_eq!(http_get(fwd_b).await, (200, "p2".to_owned()));
    }
    // Pod A -> web ClusterIP: node-a's proxy balances across both nodes.
    let fwd_web = vip_forwarder(Arc::clone(&nft_a), web_vip, Arc::clone(&net)).await;
    let mut seen = BTreeSet::new();
    for _ in 0..4 {
        let (status, body) = http_get(fwd_web).await;
        assert_eq!(status, 200);
        seen.insert(body);
    }
    assert_eq!(seen, BTreeSet::from(["p1".to_owned(), "p2".to_owned()]));
    let report = cm.shutdown().await;
    assert!(report.is_clean(), "{report:?}");

    // 4. Node authorizer: A reads only what its Pods reference.
    let ca_client = a.client();
    get::<Kube<Secret>>(ca_client, Some(NS), "s1")
        .await
        .unwrap();
    get::<Kube<ConfigMap>>(ca_client, Some(NS), "c1")
        .await
        .unwrap();
    assert_forbidden(
        "node-a reading s2 (only referenced from node-b)",
        get::<Kube<Secret>>(ca_client, Some(NS), "s2").await,
    );
    assert_forbidden(
        "node-a reading c2",
        get::<Kube<ConfigMap>>(ca_client, Some(NS), "c2").await,
    );
    get::<Kube<Secret>>(b.client(), Some(NS), "s2")
        .await
        .unwrap();
    assert_forbidden(
        "node-b reading s1",
        get::<Kube<Secret>>(b.client(), Some(NS), "s1").await,
    );
    assert_forbidden(
        "node-a listing secrets",
        ca_client
            .list_typed::<Kube<Secret>>(
                &ctx(),
                NamespaceScope::Namespaced(NS.to_owned()),
                &ListOptions::default(),
            )
            .await
            .map(|l| l.items.len()),
    );
    // Graph-scoped kinds are get-only: no named list/watch, even of an
    // object A's own Pod references.
    let by_name = |n: &str| ListOptions {
        field_selector: format!("metadata.name={n}"),
        ..ListOptions::default()
    };
    assert_forbidden(
        "node-a listing s1 by name",
        ca_client
            .list_typed::<Kube<Secret>>(
                &ctx(),
                NamespaceScope::Namespaced(NS.to_owned()),
                &by_name("s1"),
            )
            .await
            .map(|l| l.items.len()),
    );
    for (gvr, name) in [
        (Kube::<Secret>::gvr(), "s1"),
        (Kube::<ConfigMap>::gvr(), "c1"),
    ] {
        let opts = WatchOptions {
            field_selector: format!("metadata.name={name}"),
            ..WatchOptions::default()
        };
        assert_forbidden(
            &format!("node-a watching referenced {name}"),
            ca_client
                .watch(
                    &ctx(),
                    &CollectionRef::new(gvr, NamespaceScope::Namespaced(NS.to_owned())),
                    &opts,
                )
                .await
                .map(drop),
        );
    }
    // ServiceAccounts follow the Pod -> ServiceAccount edge.
    get::<Kube<ServiceAccount>>(ca_client, Some(NS), "sa-a")
        .await
        .unwrap();
    for sa in ["sa-b", "sa-unused"] {
        assert_forbidden(
            &format!("node-a reading ServiceAccount {sa}"),
            get::<Kube<ServiceAccount>>(ca_client, Some(NS), sa).await,
        );
    }
    get::<Kube<ServiceAccount>>(b.client(), Some(NS), "sa-b")
        .await
        .unwrap();

    // 4b. PVC -> PV needs a reciprocal Bound binding; only node-side CSI
    //     secrets are reachable.
    for s in ["pv-a-node", "pv-a-ctrl", "pv-b-node", "pv-b-ctrl"] {
        admin
            .create_typed(&ctx(), &secret(s), &CreateOptions::default())
            .await
            .unwrap();
    }
    let claim_a_uid = Box::pin(bound_pvc(&admin, "claim-a", "pv-a")).await;
    admin
        .create_typed(
            &ctx(),
            &csi_pv("pv-a", "claim-a", &claim_a_uid),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let claim_b_uid = Box::pin(bound_pvc(&admin, "claim-b", "pv-b")).await;
    admin
        .create_typed(
            &ctx(),
            &csi_pv("pv-b", "claim-b", &claim_b_uid),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    // A conflicting claim: Bound and naming pv-b, but pv-b is claimed by claim-b.
    Box::pin(bound_pvc(&admin, "claim-evil", "pv-b")).await;
    for (name, claim) in [("p3", "claim-a"), ("p4", "claim-evil")] {
        admin
            .create_typed(
                &ctx(),
                &pvc_pod(name, "node-a", claim),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }
    get::<Kube<PersistentVolumeClaim>>(ca_client, Some(NS), "claim-a")
        .await
        .unwrap();
    get::<Kube<PersistentVolumeClaim>>(ca_client, Some(NS), "claim-evil")
        .await
        .unwrap();
    get::<Kube<PersistentVolume>>(ca_client, None, "pv-a")
        .await
        .unwrap();
    get::<Kube<Secret>>(ca_client, Some(NS), "pv-a-node")
        .await
        .unwrap();
    assert_forbidden(
        "node-a reading a controller-side CSI secret",
        get::<Kube<Secret>>(ca_client, Some(NS), "pv-a-ctrl").await,
    );
    assert_forbidden(
        "node-a reading pv-b through a conflicting claim",
        get::<Kube<PersistentVolume>>(ca_client, None, "pv-b").await,
    );
    assert_forbidden(
        "node-a reading pv-b's node secret through a conflicting claim",
        get::<Kube<Secret>>(ca_client, Some(NS), "pv-b-node").await,
    );

    // 5. A cannot modify B's Node or Lease, nor self-apply restricted labels.
    let mut node_b: Kube<Node> = get(ca_client, None, "node-b").await.unwrap();
    node_b
        .0
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("hijacked".to_owned(), "true".to_owned());
    assert_forbidden(
        "node-a updating Node node-b",
        ca_client
            .update_typed(&ctx(), &node_b, &UpdateOptions::default())
            .await,
    );
    let lease_b: Kube<Lease> = get(&admin, Some("kube-node-lease"), "node-b")
        .await
        .unwrap();
    assert_forbidden(
        "node-a updating Lease node-b",
        ca_client
            .update_typed(&ctx(), &lease_b, &UpdateOptions::default())
            .await,
    );
    assert_forbidden(
        "node-a reading Lease node-b",
        get::<Kube<Lease>>(ca_client, Some("kube-node-lease"), "node-b").await,
    );
    let mut node_a: Kube<Node> = get(ca_client, None, "node-a").await.unwrap();
    node_a
        .0
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "node-restriction.kubernetes.io/escalate".to_owned(),
            "true".to_owned(),
        );
    assert_forbidden(
        "node-a self-labelling node-restriction.kubernetes.io/",
        ca_client
            .update_typed(&ctx(), &node_a, &UpdateOptions::default())
            .await,
    );
    let other_pod_ref = ObjectRef::new(
        Kube::<Pod>::gvr(),
        NamespaceScope::Namespaced(NS.to_owned()),
        "p2",
    );
    assert_forbidden(
        "node-a deleting node-b's Pod",
        ca_client
            .delete(&ctx(), &other_pod_ref, &DeleteOptions::default())
            .await
            .map(|_| ()),
    );

    // 6. Forged CSR for another node is refused by NodeRestriction.
    let forged = generate_node_client_csr("node-b").unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = "forged-node-b".to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(forged.csr_pem.into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    assert_forbidden(
        "node-a requesting a certificate for node-b",
        ca_client
            .create_typed(&ctx(), &Kube::new(csr), &CreateOptions::default())
            .await,
    );

    // 7. Live rotation: A's certificate is replaced (higher time-ordered
    //    serial) without restarting the kubelet, which keeps heartbeating
    //    and syncing through the new credentials.
    eventually("node-a certificate rotation", WAIT, || async {
        (a.rotation().rotations() >= 1 && serial(&a) > serial_a0).then_some(())
    })
    .await;
    let rotated_serial = serial(&a);
    let renew_after_rotation = lease_renew(&admin, "node-a").await;
    eventually("node-a Lease renewal after rotation", WAIT, || async {
        let now = lease_renew(&admin, "node-a").await;
        (now.is_some() && now != renew_after_rotation).then_some(())
    })
    .await;
    assert!(a.kubelet_ready());
    let on_disk = std::fs::read_to_string(a.cert_path()).unwrap();
    assert!(on_disk.contains("BEGIN CERTIFICATE") && on_disk.contains("PRIVATE KEY"));
    assert!(serial(&a) >= rotated_serial);
    get::<Kube<Node>>(ca_client, None, "node-a").await.unwrap();
    assert!(
        csrs_by(&admin, "system:node:node-a").await >= 1,
        "rotation CSRs must be requested by the node itself"
    );

    // 8. Deleting P1 revokes A's access to S1 / C1 / sa-a IMMEDIATELY: the
    //    very next request after the DELETE returns is refused (a lagging
    //    graph falls back to one authoritative snapshot), no polling.
    get::<Kube<Secret>>(ca_client, Some(NS), "s1")
        .await
        .unwrap();
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<Pod>::gvr(),
                NamespaceScope::Namespaced(NS.to_owned()),
                "p1",
            ),
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    assert_forbidden(
        "node-a reading s1 right after p1's deletion",
        get::<Kube<Secret>>(ca_client, Some(NS), "s1").await,
    );
    assert_forbidden(
        "node-a reading c1 right after p1's deletion",
        get::<Kube<ConfigMap>>(ca_client, Some(NS), "c1").await,
    );
    assert_forbidden(
        "node-a reading sa-a right after p1's deletion",
        get::<Kube<ServiceAccount>>(ca_client, Some(NS), "sa-a").await,
    );
    get::<Kube<Secret>>(b.client(), Some(NS), "s2")
        .await
        .unwrap();

    // 9. Lease-age readiness: once node-b stops heartbeating, its Lease
    //    expires and it is tainted unreachable:NoSchedule, so a new Pod
    //    pinned to it is not scheduled; node-a stays schedulable.
    assert!(
        b.shutdown().await.is_none(),
        "node-b proxy must exit cleanly"
    );
    eventually(
        "node-b tainted unreachable with Ready=Unknown",
        WAIT,
        || async {
            let n: Kube<Node> = get(&admin, None, "node-b").await.ok()?;
            let tainted =
                n.0.spec
                    .taints
                    .iter()
                    .any(|t| t.key == TAINT_UNREACHABLE && t.effect == "NoSchedule");
            let unknown = n.0.status.conditions.iter().any(|c| {
                c.type_ == "Ready" && c.status == "Unknown" && c.reason == "NodeStatusUnknown"
            });
            (tainted && unknown).then_some(())
        },
    )
    .await;
    let n_a: Kube<Node> = get(&admin, None, "node-a").await.unwrap();
    assert!(
        !n_a.0.spec.taints.iter().any(|t| t.key == TAINT_UNREACHABLE),
        "node-a keeps heartbeating"
    );
    admin
        .create_typed(
            &ctx(),
            &pod("p9", "node-b", "sa-b", "s2", "c2"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    eventually("p9 reported unschedulable", WAIT, || async {
        let p: Kube<Pod> = get(&admin, Some(NS), "p9").await.ok()?;
        assert!(p.0.spec.node_name.is_empty(), "p9 bound to an expired node");
        p.0.status
            .conditions
            .iter()
            .any(|c| c.type_ == "PodScheduled" && c.status == "False")
            .then_some(())
    })
    .await;

    assert!(
        a.shutdown().await.is_none(),
        "node-a proxy must exit cleanly"
    );
    server.shutdown().await.unwrap();
}

/// A bootstrap token can never mint a certificate for a Node that already
/// exists, and existing nodes keep renewing with ZERO bootstrap tokens
/// configured (`--enable-agent-join` alone).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_tokens_cannot_claim_existing_nodes_and_renewal_needs_no_tokens() {
    let dir = test_dir("claim");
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
    let a = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "node-a",
        &dir,
        "10.244.1.0/24",
        0.7,
    )))
    .await
    .unwrap();
    eventually("node-a Ready", WAIT, || node_ready(&admin, "node-a")).await;

    // (a) Hijack: the bootstrap token asks for system:node:node-a again.
    let boot = bootstrap_client(&url, &ca, TOKEN);
    let err = Box::pin(request_node_client_certificate(&boot, "node-a", None))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Denied") && err.contains("NodeIdentityAlreadyClaimed"),
        "{err}"
    );
    // A genuinely new name still bootstraps.
    Box::pin(request_node_client_certificate(&boot, "node-fresh", None))
        .await
        .unwrap();
    // The issued node-fresh CSR now claims that identity too.
    let err = Box::pin(request_node_client_certificate(&boot, "node-fresh", None))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("NodeIdentityAlreadyClaimed"), "{err}");
    // Bootstrappers cannot enumerate CSRs.
    assert_forbidden(
        "bootstrapper listing CSRs",
        boot.list_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .map(|l| l.items.len()),
    );
    assert!(a.shutdown().await.is_none());
    server.shutdown().await.unwrap();

    // (b) Zero bootstrap tokens: no new joins, but a node holding a valid
    //     certificate rotates it (selfnodeclient).
    let dir = test_dir("notokens");
    let server = Box::pin(SingleNodeServer::start(join_config(&dir, Vec::new())))
        .await
        .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let fresh = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "node-new",
        &dir,
        "10.244.3.0/24",
        0.7,
    )))
    .await;
    assert!(fresh.is_err(), "no bootstrap token may be accepted");
    let cfg = agent_config(&url, &ca, "node-z", &dir, "10.244.4.0/24", 0.005);
    let key = generate_node_client_csr("node-z").unwrap();
    let signer = server.pki().signing_ca().unwrap();
    let issued = signer
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-z", vec!["system:nodes".to_owned()])
                .with_validity_secs(600),
            &key.public_key,
            &SystemClock,
        )
        .unwrap();
    std::fs::create_dir_all(cfg.data_dir.join("pki")).unwrap();
    write_client_cert(&cfg.client_cert_path(), &issued.cert_pem, &key.key_pem).unwrap();
    let z = Box::pin(start_agent(cfg)).await.unwrap();
    let serial_z0 = serial(&z);
    eventually("node-z Ready", WAIT, || node_ready(&admin, "node-z")).await;
    eventually("node-z rotation without tokens", WAIT, || async {
        (z.rotation().rotations() >= 1 && serial(&z) > serial_z0).then_some(())
    })
    .await;
    assert_eq!(z.rotation().failures(), 0);
    assert!(csrs_by(&admin, "system:node:node-z").await >= 1);
    assert!(z.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

async fn csrs_by(admin: &RemoteClient, user: &str) -> usize {
    admin
        .list_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            &ListOptions::default(),
        )
        .await
        .unwrap()
        .items
        .iter()
        .filter(|c| c.0.spec.username == user && c.0.status.certificate.is_some())
        .count()
}
