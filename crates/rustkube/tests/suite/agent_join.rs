//! Two-node `rustkube agent` join over real mTLS against a real
//! `rustkube-server-single` in agent-join mode (`--bootstrap-token`):
//! CSR TLS bootstrap, the graph-backed Node authorizer (get-only, immediate
//! revocation, PVC<->PV reciprocity, node-side CSI secrets only, scoped
//! ServiceAccounts), `NodeRestriction`, live client-certificate rotation,
//! Lease-age readiness, Node / Pod / Service / EndpointSlice propagation
//! (by the server's production EndpointSlice controller), and the
//! `rk-proxy` Service dataplane of both workers driving a real loopback TCP
//! forwarder. With `RK_REQUIRE_NETNS=1` (run under `unshare -Urn`), a real
//! Linux dataplane test wires two Pod network namespaces over veth pairs
//! and sends HTTP Pod -> Pod IP and Pod -> ClusterIP through the kernel
//! `nf_tables` DNAT rules `rk-proxy` programs.

#![allow(clippy::print_stderr)] // netns test progress / skip diagnostics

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
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, Identity, ListOptions, NamespaceScope, ObjectRef, RequestContext,
    RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_controller_manager::csr::{
    CLAIM_NAMESPACE, ClaimOutcome, CsrControllerConfig, NodeClaim, REASON_NODE_IDENTITY_CLAIMED,
    acquire_claim, claim_name, gc_due, reconcile_csr_at,
};
use rk_controller_manager::resource::Kube;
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

    // 3. Service -> EndpointSlice propagation across both nodes, by the
    //    control plane's own (production) EndpointSlice controller.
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

// --- Durable node-identity claims (driven directly, no background controller)

const BOOTSTRAPPER: &str = "system:bootstrap:abcdef";

fn as_bootstrapper() -> RequestContext {
    let mut id = Identity::new(BOOTSTRAPPER);
    id.groups = vec![
        "system:bootstrappers".to_owned(),
        "system:authenticated".to_owned(),
    ];
    ctx().with_impersonate(id)
}

/// Creates a bootstrap-token (`system:bootstrappers`) CSR `name` for `node`.
async fn create_bootstrap_csr(
    admin: &RemoteClient,
    name: &str,
    node: &str,
) -> Kube<CertificateSigningRequest> {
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
        ..CertificateSigningRequestSpec::default()
    };
    let created = Box::pin(admin.create_typed(
        &as_bootstrapper(),
        &Kube::new(csr),
        &CreateOptions::default(),
    ))
    .await
    .unwrap();
    assert!(
        created
            .0
            .spec
            .groups
            .iter()
            .any(|g| g == "system:bootstrappers")
    );
    created
}

async fn csr_named(admin: &RemoteClient, name: &str) -> CertificateSigningRequest {
    get::<Kube<CertificateSigningRequest>>(admin, None, name)
        .await
        .unwrap()
        .0
}

fn condition<'c>(c: &'c CertificateSigningRequest, type_: &str) -> Option<&'c str> {
    c.status
        .conditions
        .iter()
        .find(|x| x.type_ == type_ && x.status == "True")
        .map(|x| x.reason.as_str())
}

async fn claim_of(admin: &RemoteClient, node: &str) -> Option<NodeClaim> {
    let cm = get::<Kube<ConfigMap>>(admin, Some(CLAIM_NAMESPACE), &claim_name(node)?)
        .await
        .ok()?;
    NodeClaim::from_config_map(&cm.0)
}

fn cert_not_after(c: &CertificateSigningRequest) -> i64 {
    let pem = String::from_utf8(c.status.certificate.clone().unwrap()).unwrap();
    let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    rk_authn::parse_certificate(&der).unwrap().not_after_unix
}

/// One boxed controller reconcile of CSR `name` at unix `now`.
async fn reconcile(
    admin: &RemoteClient,
    signer: &rk_authn::ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
) -> bool {
    Box::pin(reconcile_csr_at(admin, &ctx(), signer, cfg, name, now)).await
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// R2 P1-2 / P1-3: bootstrap node-identity claims are durable API objects
/// created BEFORE approval. A reserved control-plane name is refused with
/// no `Node` object; a request whose issuance was interrupted after
/// approval keeps its claim (a competing CSR for the same name is Denied,
/// its own retry issues idempotently); and the claim outlives the 1 h CSR
/// garbage collection for the full credential validity, then expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_identity_claims_are_durable_and_reserved_names_denied() {
    let dir = test_dir("claims-durable");
    // No `--enable-agent-join`: no background CSR controller races the
    // reconciles this test drives step by step.
    let mut config = ServerConfig::for_tests(dir.join("server"));
    config.node_name = "cp".to_owned();
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let signer = server.pki().signing_ca().unwrap();
    // Let bootstrappers create CSRs (upstream kubeadm's binding).
    let crb = br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding",
        "metadata":{"name":"test-node-bootstrapper"},
        "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:node-bootstrapper"},
        "subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:bootstrappers"}]}"#;
    admin
        .create(
            &ctx(),
            &CollectionRef::new(
                GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterrolebindings"),
                NamespaceScope::Cluster,
            ),
            EncodedBody::new(ContentFormat::Json, crb.to_vec()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    eventually("bootstrapper may create CSRs", WAIT, || async {
        let g = generate_node_client_csr("probe").ok()?;
        let mut csr = CertificateSigningRequest::default();
        csr.metadata.generate_name = "probe-".to_owned();
        csr.spec.request = Some(g.csr_pem.into_bytes());
        csr.spec.signer_name = SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned();
        csr.spec.usages = vec![usages::CLIENT_AUTH.to_owned()];
        Box::pin(admin.create_typed(
            &as_bootstrapper(),
            &Kube::new(csr),
            &CreateOptions::default(),
        ))
        .await
        .ok()
        .map(drop)
    })
    .await;
    let now = unix_now();

    // P1-3: the agent-join server's own node name is reserved from the
    // start, before (and without) any Node object of that name.
    let mut join = join_config(&dir, vec![TOKEN.to_owned()]);
    join.node_name = "cp-not-registered".to_owned();
    let reserved_cfg = join.csr_controller_config().unwrap();
    assert_eq!(
        reserved_cfg.reserved_node_names,
        vec!["cp-not-registered".to_owned()]
    );
    assert!(
        get::<Kube<Node>>(&admin, None, "cp-not-registered")
            .await
            .unwrap_err()
            .is_not_found()
    );
    Box::pin(create_bootstrap_csr(
        &admin,
        "steal-cp",
        "cp-not-registered",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &reserved_cfg, "steal-cp", now).await);
    let denied = csr_named(&admin, "steal-cp").await;
    assert_eq!(
        condition(&denied, "Denied"),
        Some(REASON_NODE_IDENTITY_CLAIMED)
    );
    assert!(denied.status.certificate.is_none());
    assert_eq!(claim_of(&admin, "cp-not-registered").await, None);

    // P1-2 (a): issuance interrupted right after approval. The claim was
    // created first (as the controller does), then the approval landed,
    // then the controller died before signing.
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(24 * 3600),
        ..CsrControllerConfig::default()
    };
    let first = Box::pin(create_bootstrap_csr(&admin, "first", "node-x")).await;
    let uid = first.0.metadata.uid.clone();
    assert_eq!(
        acquire_claim(&admin, &ctx(), "node-x", &uid, now + 600, now).await,
        Some(ClaimOutcome::Ours)
    );
    let mut approved = first.clone();
    approved
        .0
        .status
        .conditions
        .push(rk_api_certificates::CertificateSigningRequestCondition {
            type_: "Approved".to_owned(),
            status: "True".to_owned(),
            reason: "AutoApproved".to_owned(),
            message: "approved before an interrupted issuance".to_owned(),
            ..rk_api_certificates::CertificateSigningRequestCondition::default()
        });
    admin
        .update_subresource_typed(
            &ctx(),
            &ObjectRef::new(
                Kube::<CertificateSigningRequest>::gvr(),
                NamespaceScope::Cluster,
                "first",
            ),
            &Subresource::Custom("approval".to_owned()),
            &approved,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();
    // A competing CSR for the same node is Denied (no Node, no issued CSR:
    // only the durable claim holds the name).
    Box::pin(create_bootstrap_csr(&admin, "second", "node-x")).await;
    assert!(reconcile(&admin, &signer, &cfg, "second", now).await);
    let second = csr_named(&admin, "second").await;
    assert_eq!(
        condition(&second, "Denied"),
        Some(REASON_NODE_IDENTITY_CLAIMED)
    );
    assert!(second.status.certificate.is_none());
    // The original request's retry issues idempotently, and the claim now
    // covers the issued certificate's full validity.
    assert!(reconcile(&admin, &signer, &cfg, "first", now).await);
    assert!(reconcile(&admin, &signer, &cfg, "first", now).await);
    let first = csr_named(&admin, "first").await;
    assert!(condition(&first, "Failed").is_none());
    let not_after = cert_not_after(&first);
    assert!(not_after >= now + 23 * 3600, "24 h certificate");
    let claim = claim_of(&admin, "node-x").await.unwrap();
    assert_eq!(claim.csr_uid, uid);
    assert_eq!(claim.node, "node-x");
    assert!(claim.expires_at >= not_after);

    // P1-2 (b): the issued CSR is garbage-collected after 1 h; there is no
    // Node object. The claim still blocks every new bootstrap request for
    // the name until the credential expires.
    let gc_at = first.metadata.creation_timestamp.unix_seconds() + 3600;
    assert!(gc_due(&first, gc_at, &cfg));
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<CertificateSigningRequest>::gvr(),
                NamespaceScope::Cluster,
                "first",
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        get::<Kube<Node>>(&admin, None, "node-x")
            .await
            .unwrap_err()
            .is_not_found()
    );
    Box::pin(create_bootstrap_csr(&admin, "third", "node-x")).await;
    assert!(reconcile(&admin, &signer, &cfg, "third", gc_at + 1).await);
    let third = csr_named(&admin, "third").await;
    assert_eq!(
        condition(&third, "Denied"),
        Some(REASON_NODE_IDENTITY_CLAIMED)
    );
    // Still claimed one second before the credential expires.
    Box::pin(create_bootstrap_csr(&admin, "fourth", "node-x")).await;
    assert!(reconcile(&admin, &signer, &cfg, "fourth", not_after - 1).await);
    assert_eq!(
        condition(&csr_named(&admin, "fourth").await, "Denied"),
        Some(REASON_NODE_IDENTITY_CLAIMED)
    );
    // After the credential expired, a fresh bootstrap takes the claim over.
    let fifth = Box::pin(create_bootstrap_csr(&admin, "fifth", "node-x")).await;
    assert!(reconcile(&admin, &signer, &cfg, "fifth", claim.expires_at + 1).await);
    let fifth_now = csr_named(&admin, "fifth").await;
    assert!(condition(&fifth_now, "Approved").is_some());
    assert!(fifth_now.status.certificate.is_some());
    assert_eq!(
        claim_of(&admin, "node-x").await.unwrap().csr_uid,
        fifth.0.metadata.uid
    );
    server.shutdown().await.unwrap();
}

// --- Real Linux dataplane (network namespaces + kernel nf_tables) --------

fn env_truthy(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|v| !v.is_empty() && v != "0")
}

fn sh(args: &[&str]) -> Result<String, String> {
    let (prog, rest) = args.split_first().ok_or("empty command")?;
    let out = std::process::Command::new(prog)
        .args(rest)
        .output()
        .map_err(|e| format!("{args:?}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{args:?}: {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn must(args: &[&str]) -> String {
    sh(args).unwrap_or_else(|e| panic!("{e}"))
}

/// The test owns a PRIVATE network namespace in which it may create links
/// and nf_tables state (never the host's): only `lo` exists, a link can be
/// created, and child network namespaces can be unshared.
fn private_netns_ready() -> Result<(), String> {
    let links = sh(&["ip", "-o", "link", "show"])?;
    let names: Vec<&str> = links
        .lines()
        .filter_map(|l| l.split(':').nth(1).map(str::trim))
        .collect();
    if names != ["lo"] {
        return Err(format!(
            "not inside a private network namespace (links {names:?}); run under `unshare -Urn`"
        ));
    }
    sh(&["ip", "link", "add", "rkprobe0", "type", "dummy"])?;
    sh(&["ip", "link", "del", "rkprobe0"])?;
    sh(&["unshare", "-n", "true"])?;
    Ok(())
}

/// `true` to run; otherwise prints why it skips (and FAILS instead when
/// `RK_REQUIRE_NETNS=1`).
fn require_netns(test: &str) -> bool {
    match private_netns_ready() {
        Ok(()) => true,
        Err(why) => {
            assert!(
                !env_truthy("RK_REQUIRE_NETNS"),
                "{test}: RK_REQUIRE_NETNS=1 but no private netns: {why}"
            );
            eprintln!("SKIP {test}: {why} (set RK_REQUIRE_NETNS=1 under `unshare -Urn` to run)");
            false
        }
    }
}

/// A Pod network namespace held open by a `sleep` child, wired to the node
/// namespace over a veth pair (`<host_if>` <-> `eth0`).
struct PodNetns {
    holder: std::process::Child,
    pid: String,
}

impl PodNetns {
    fn new() -> Self {
        let holder = std::process::Command::new("unshare")
            .args(["-n", "sleep", "3600"])
            .spawn()
            .unwrap();
        let pid = holder.id().to_string();
        let own = std::fs::read_link("/proc/self/ns/net").unwrap();
        let path = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + WAIT;
        while std::fs::read_link(&path).ok().is_none_or(|p| p == own) {
            assert!(Instant::now() < deadline, "pod netns never appeared");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { holder, pid }
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/{}/ns/net", self.pid))
    }

    fn ip(&self, args: &[&str]) -> String {
        let mut cmd = vec!["nsenter", "-t", self.pid.as_str(), "-n", "ip"];
        cmd.extend_from_slice(args);
        must(&cmd)
    }

    /// `eth0` = `pod_ip/24` with the default route via `gw` (`host_if` in
    /// the node namespace).
    fn wire(&self, host_if: &str, pod_ip: Ipv4Addr, gw: Ipv4Addr) {
        must(&[
            "ip",
            "link",
            "add",
            host_if,
            "type",
            "veth",
            "peer",
            "name",
            "eth0",
            "netns",
            self.pid.as_str(),
        ]);
        must(&["ip", "addr", "add", &format!("{gw}/24"), "dev", host_if]);
        must(&["ip", "link", "set", host_if, "up"]);
        self.ip(&["link", "set", "lo", "up"]);
        self.ip(&["addr", "add", &format!("{pod_ip}/24"), "dev", "eth0"]);
        self.ip(&["link", "set", "eth0", "up"]);
        self.ip(&["route", "add", "default", "via", &gw.to_string()]);
    }
}

impl Drop for PodNetns {
    fn drop(&mut self) {
        drop(self.holder.kill());
        drop(self.holder.wait());
    }
}

/// A real HTTP/1.1 server bound to `addr` INSIDE the network namespace at
/// `netns` (answers `200 <body>`).
fn serve_in_netns(netns: &Path, addr: SocketAddrV4, body: &'static str) {
    let listener = rk_cni::run_in_netns(netns, move || {
        std::net::TcpListener::bind(addr)
            .map_err(|e| rk_cni::CniError::io(format!("bind {addr} in pod netns"), e))
    })
    .unwrap();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 1024];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            drop(s.write_all(resp.as_bytes()));
        }
    });
}

/// `GET /` FROM INSIDE the network namespace at `netns` to `to`; returns
/// `(status, body)` or the connect / IO error.
fn http_get_from_netns(netns: &Path, to: SocketAddrV4) -> Result<(u16, String), String> {
    rk_cni::run_in_netns(netns, move || {
        use std::io::{Read as _, Write as _};
        let io = |e: std::io::Error| rk_cni::CniError::io(format!("GET http://{to}/"), e);
        let mut s =
            std::net::TcpStream::connect_timeout(&to.into(), Duration::from_secs(2)).map_err(io)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(io)?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: svc\r\nConnection: close\r\n\r\n")
            .map_err(io)?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).map_err(io)?;
        let status = resp
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        Ok((status, body))
    })
    .map_err(|e| e.to_string())
}

/// R2 P1-6: two real Pod network namespaces (`pod-a` on node-a, `pod-b`
/// on node-b) routed through the node namespace over veth pairs, carrying
/// each Pod's ACTUAL Pod IP. `pod-a` reaches `pod-b` over HTTP (a) at its
/// Pod IP and (b) at the Service's ACTUAL ClusterIP, DNAT-ed by the kernel
/// `nf_tables` rules node-a's `rk-proxy` programmed (`AgentProxy::Nftables`)
/// from the EndpointSlices of the server's production controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_netns_pod_to_pod_ip_and_cluster_ip_via_kernel_nftables() {
    const TEST: &str = "real_netns_pod_to_pod_ip_and_cluster_ip_via_kernel_nftables";
    if !require_netns(TEST) {
        return;
    }
    must(&["ip", "link", "set", "lo", "up"]);
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

    let dir = test_dir("netns");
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
    // node-a programs the node namespace's kernel nf_tables; node-b (same
    // namespace in this test) keeps an in-memory backend.
    let mut cfg_a = agent_config(&url, &ca, "node-a", &dir, "10.244.1.0/24", 0.7);
    cfg_a.proxy = AgentProxy::Nftables;
    let a = Box::pin(start_agent(cfg_a)).await.unwrap();
    let mut cfg_b = agent_config(&url, &ca, "node-b", &dir, "10.244.2.0/24", 0.7);
    cfg_b.proxy = AgentProxy::Fake(Arc::new(FakeNftBackend::new()));
    let b = Box::pin(start_agent(cfg_b)).await.unwrap();
    for node in ["node-a", "node-b"] {
        eventually(&format!("{node} Ready"), WAIT, || node_ready(&admin, node)).await;
    }
    for sa in ["sa-a", "sa-b"] {
        admin
            .create_typed(&ctx(), &service_account(sa), &CreateOptions::default())
            .await
            .unwrap();
    }
    for (s, c) in [("s1", "c1"), ("s2", "c2")] {
        admin
            .create_typed(&ctx(), &secret(s), &CreateOptions::default())
            .await
            .unwrap();
        admin
            .create_typed(&ctx(), &configmap(c), &CreateOptions::default())
            .await
            .unwrap();
    }
    for p in [
        pod("pod-a", "node-a", "sa-a", "s1", "c1"),
        pod("pod-b", "node-b", "sa-b", "s2", "c2"),
    ] {
        admin
            .create_typed(&ctx(), &p, &CreateOptions::default())
            .await
            .unwrap();
    }
    let pa = eventually("pod-a Running", WAIT, || running_on(&admin, "pod-a")).await;
    let pb = eventually("pod-b Running", WAIT, || running_on(&admin, "pod-b")).await;
    let (ip_a, ip_b) = (*pod_ip(&pa, 8080).ip(), *pod_ip(&pb, 8080).ip());
    let vip = Box::pin(create_service(&admin, "web-b", ("pod", "pod-b"))).await;
    eprintln!("{TEST}: pod-a {ip_a}, pod-b {ip_b}, Service web-b ClusterIP {vip}");

    // The real network: node namespace <-> veth <-> Pod namespaces.
    let (ns_a, ns_b) = (PodNetns::new(), PodNetns::new());
    ns_a.wire("rkveth-a", ip_a, Ipv4Addr::new(10, 244, 1, 1));
    ns_b.wire("rkveth-b", ip_b, Ipv4Addr::new(10, 244, 2, 1));
    serve_in_netns(&ns_b.path(), SocketAddrV4::new(ip_b, 8080), "pod-b");

    // (a) Pod A -> Pod B at its actual Pod IP.
    let direct = SocketAddrV4::new(ip_b, 8080);
    assert_eq!(
        http_get_from_netns(&ns_a.path(), direct),
        Ok((200, "pod-b".to_owned())),
        "pod-a -> pod-b Pod IP"
    );

    // (b) Pod A -> ClusterIP -> kernel DNAT (node-a's rk-proxy) -> Pod B.
    let proxy = a.proxy().unwrap();
    assert!(
        tokio::time::timeout(WAIT, proxy.wait_synced())
            .await
            .unwrap(),
        "node-a proxy must sync"
    );
    let ns_a_path = ns_a.path();
    let mut last = Err(String::new());
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let p = ns_a_path.clone();
        last = tokio::task::spawn_blocking(move || http_get_from_netns(&p, vip))
            .await
            .unwrap();
        if last == Ok((200, "pod-b".to_owned())) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ruleset = must(&["nft", "list", "ruleset"]);
    assert_eq!(
        last,
        Ok((200, "pod-b".to_owned())),
        "pod-a -> ClusterIP {vip} -> pod-b; kernel ruleset:\n{ruleset}"
    );
    assert!(
        ruleset.contains(&format!("table inet {RUSTKUBE_TABLE}")),
        "rk-proxy must have programmed the KERNEL nf_tables table:\n{ruleset}"
    );
    eprintln!(
        "{TEST}: HTTP 200 from pod-b via Pod IP {direct} and via ClusterIP {vip} (kernel DNAT)"
    );

    drop((ns_a, ns_b));
    assert!(a.shutdown().await.is_none());
    assert!(b.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
