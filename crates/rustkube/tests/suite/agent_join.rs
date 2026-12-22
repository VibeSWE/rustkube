//! Two-node `rustkube agent` join over real mTLS against a real
//! `rustkube-server-single` in agent-join mode (`--bootstrap-token`):
//! CSR TLS bootstrap, the graph-backed Node authorizer (get-only, immediate
//! revocation, PVC<->PV reciprocity, node-side CSI secrets only, scoped
//! ServiceAccounts), `NodeRestriction`, live client-certificate rotation,
//! Lease-age readiness, Node / Pod / Service / EndpointSlice propagation
//! (by the server's production EndpointSlice controller), and the
//! `rk-proxy` Service dataplane of both workers driving a real loopback TCP
//! forwarder; crash-safe (resumable) enrollment and durable node-identity
//! claims (ownership epochs, claims for every issuance, backfill before GC).
//! With `RK_REQUIRE_NETNS=1` (run under `unshare -Urnm`), a real Linux
//! dataplane test builds two ROUTED worker network namespaces (each with
//! its own Pod netns behind a veth, joined by an inter-worker veth link
//! with static routes) and sends HTTP Pod -> Pod IP and Pod -> ClusterIP
//! across the workers through the kernel `nf_tables` DNAT rules each
//! worker's `rk-proxy` programs in its own netns. The agent's kubelet
//! endpoint (`--kubelet-port`): [`endpoint`]. The proxy's `inet` table
//! across clean stops, crashes and foreign tables: [`proxy_restart`].

#![allow(clippy::print_stderr)] // netns test progress / skip diagnostics

mod drain;
mod endpoint;
mod endpoint_x509_memo;
mod netpol_bridge;
mod netpol_degraded;
mod netpol_gate;
mod netpol_mode;
mod proxy_restart;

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
    LocalObjectReference, Node, NodeCondition, ObjectReference, PersistentVolume,
    PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource,
    PersistentVolumeSource, PersistentVolumeSpec, Pod, PodSpec, Secret, SecretReference,
    SecretVolumeSource, Service, ServiceAccount, ServicePort, ServiceSpec, Toleration, Volume,
    VolumeResourceRequirements, VolumeSource,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::wellknown::{Format, Quantity, Time};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_authn::csr::usages;
use rk_authn::{
    EXTRA_CLIENT_CERT_PUBKEY_SHA256, EXTRA_CLIENT_CERT_SHA256, FixedClock, LeafCertSpec,
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, SystemClock, generate_node_client_csr,
    public_key_sha256_hex, sha256_hex,
};
use rk_client_api::ResourceObject as _;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions,
    GroupVersionResource, Identity, ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody,
    PatchOptions, RawObject, RequestContext, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_controller_manager::csr::{
    CLAIM_KEY_CERT_FINGERPRINTS, CLAIM_KEY_CSR_UID, CLAIM_KEY_EXPIRES_AT,
    CLAIM_KEY_FINGERPRINTS_TRACKED, CLAIM_KEY_ISSUED_RECOVERIES,
    CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING, CLAIM_KEY_NODE, CLAIM_LABEL, CLAIM_NAMESPACE,
    CertFingerprint, ClaimOutcome, CsrControllerConfig, ExtendOutcome, MAX_CLAIM_FINGERPRINTS,
    NodeClaim, PinError, PinOutcome, PinRequest, REASON_NODE_IDENTITY_CLAIMED, REASON_RECOVERED,
    acquire_claim, backfill_issued_claim, claim_name, collect_csr_at, gc_due,
    pin_installed_certificate, reconcile_csr_at, request_sha256,
};
use rk_controller_manager::resource::Kube;
use rk_kubelet::config::{TaintSpec, default_kubelet_version, defaults::NODE_LEASE_NAMESPACE};
use rk_proxy::rk_proxy_model::Protocol;
use rk_proxy::rk_proxy_nft::{
    FakeNftBackend, FakeNftState, FakeTableState, NFPROTO_INET, NftExpr, RUSTKUBE_TABLE,
    SetElemData, encode_svc_key_v4,
};
use rustkube::agent::{
    AgentConfig, AgentHandle, AgentProxy, AgentRuntime, BootstrapSource, ENROLL_LOCK_FILE,
    EnrollLock, PENDING_ENROLLMENT_FILE, PendingEnrollment, bootstrap_client_certificate,
    inspect_client_cert, request_node_client_certificate, start_agent, submit_enrollment,
    write_client_cert,
};
use rustkube_server_single::{AgentJoin, ServerConfig, ServerHandle, SingleNodeServer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use crate::Gated;

const TOKEN: &str = "abcdef.0123456789abcdef";
const NS: &str = "default";
const WAIT: Duration = Duration::from_secs(30);
/// Node Lease grace of the test control plane (agents renew every 300 ms).
const LEASE_GRACE: Duration = Duration::from_secs(3);
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";

fn ctx() -> RequestContext {
    RequestContext::new(Identity::default())
}

/// A fresh per-test directory under `RK_TEST_TMPDIR` (when the test binary
/// runs away from its build tree, e.g. copied into a private user + network
/// namespace) or `CARGO_TARGET_TMPDIR`.
fn test_dir(name: &str) -> PathBuf {
    let base = std::env::var_os("RK_TEST_TMPDIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let d = base.join(format!("rustkube-agent-{name}-{}", std::process::id()));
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
    "Bound".clone_into(&mut c.0.status.phase);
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
    "cp".clone_into(&mut config.node_name);
    config.agent_join = Some(AgentJoin {
        bootstrap_tokens: tokens,
        kubelet_cert_ttl: Duration::from_secs(3600),
        node_lease_grace: LEASE_GRACE,
        ..AgentJoin::default()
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
    // node-z's first certificate is operator-approved (no bootstrap
    // token): its issuance records it in node-z's claim, so the node may
    // renew as itself.
    let cfg = agent_config(&url, &ca, "node-z", &dir, "10.244.4.0/24", 0.005);
    let (cert_pem, key_pem) = Box::pin(operator_issued(&admin, "op-node-z", "node-z")).await;
    std::fs::create_dir_all(cfg.data_dir.join("pki")).unwrap();
    write_client_cert(&cfg.client_cert_path(), &cert_pem, &key_pem).unwrap();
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

/// An operator (cluster-admin, no bootstrap token) requests a 600 s
/// kubelet client certificate for `node` as CSR `name` and approves it; the
/// background controller issues (and claims) it. Returns cert + key PEM.
/// F-124: an agent-join server publishes the worker cluster settings at
/// startup; a joined node may `get` exactly that object (nothing else in
/// `kube-system`, no `list`), a bootstrap token may not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_config_is_published_and_readable_only_by_nodes() {
    use rustkube::agent::cluster_settings;
    use rustkube_server_single::node_config::{NAME, NAMESPACE, NodeClusterConfig};

    let dir = test_dir("nodecfg");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.cluster_dns = Some("10.96.0.53".parse().unwrap());
    "rk.test".clone_into(&mut config.cluster_domain);
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let scope = || NamespaceScope::Namespaced(NAMESPACE.to_owned());
    let opts = GetOptions::default();

    let cm = admin
        .get_typed::<Kube<ConfigMap>>(&as_node("node-a"), scope(), NAME, &opts)
        .await
        .unwrap();
    let published = NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).unwrap();
    assert_eq!(published.cluster_dns.to_string(), "10.96.0.53");
    assert_eq!(published.cluster_domain, "rk.test");
    assert_eq!(published.cluster_cidr.to_string(), "10.244.0.0/16");

    assert_forbidden(
        "node reading another kube-system ConfigMap",
        admin
            .get_typed::<Kube<ConfigMap>>(&as_node("node-a"), scope(), "coredns", &opts)
            .await,
    );
    assert_forbidden(
        "node listing kube-system ConfigMaps",
        admin
            .list_typed::<Kube<ConfigMap>>(&as_node("node-a"), scope(), &ListOptions::default())
            .await,
    );
    let boot = bootstrap_client(server.server_url(), &ca, TOKEN);
    assert_forbidden(
        "bootstrap token reading the node config",
        boot.get_typed::<Kube<ConfigMap>>(&ctx(), scope(), NAME, &opts)
            .await,
    );
    // The agent's reader refuses a server that does not share the settings.
    let needs = cluster_settings::Needs {
        dns: true,
        pod_network: true,
    };
    let err = Box::pin(cluster_settings::fetch(
        &boot,
        Duration::from_secs(5),
        needs,
    ))
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("--cluster-dns"), "{err}");
    assert!(err.contains("--cluster-cidr"), "{err}");
    // F-207: an older control plane is named per the version-skew rule.
    assert!(err.contains("upgrade the control plane first"), "{err}");
    server.shutdown().await.unwrap();
}

/// F-156: a standalone restart rewrites a persisted legacy node config
/// (rc4 format: an un-normalized domain, no label) and republishes a changed
/// `--cluster-domain` through the PRODUCTION bootstrap authorizer. Before
/// the fix, startup failed with a 403 for `system:rk-bootstrap` updating the
/// object (exit 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_config_is_rewritten_on_restart_from_legacy_data_or_changed_flags() {
    use rustkube_server_single::node_config::{KEY_CLUSTER_DOMAIN, LABEL, NAME, NAMESPACE};

    let dir = test_dir("nodecfg-restart");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    "k8s.example".clone_into(&mut config.cluster_domain);
    let scope = || NamespaceScope::Namespaced(NAMESPACE.to_owned());
    let published = |server: &ServerHandle| {
        let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
        async move {
            admin
                .get_typed::<Kube<ConfigMap>>(&ctx(), scope(), NAME, &GetOptions::default())
                .await
                .unwrap()
        }
    };
    let domain = |cm: &Kube<ConfigMap>| {
        cm.0.data
            .as_ref()
            .and_then(|d| d.get(KEY_CLUSTER_DOMAIN))
            .cloned()
            .unwrap_or_default()
    };

    // 1. First start publishes; the object is then put back in rc4 format.
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .unwrap();
    let mut cm = published(&server).await;
    assert_eq!(domain(&cm), "k8s.example");
    cm.0.data
        .get_or_insert_with(BTreeMap::new)
        .insert(KEY_CLUSTER_DOMAIN.to_owned(), "K8s.Example.".to_owned());
    cm.0.metadata.labels = None;
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();
    server.shutdown().await.unwrap();

    // 2. Unchanged flags on the legacy object: normalized and relabelled.
    let server = Box::pin(SingleNodeServer::start(config.clone()))
        .await
        .expect("restart on a legacy node config");
    let cm = published(&server).await;
    assert_eq!(domain(&cm), "k8s.example");
    let label = cm.0.metadata.labels.as_ref().and_then(|l| l.get(LABEL.0));
    assert_eq!(label.map(String::as_str), Some(LABEL.1));
    server.shutdown().await.unwrap();

    // 3. A changed --cluster-domain is republished.
    "rk.test".clone_into(&mut config.cluster_domain);
    let server = Box::pin(SingleNodeServer::start(config))
        .await
        .expect("restart with a changed cluster domain");
    assert_eq!(domain(&published(&server).await), "rk.test");
    server.shutdown().await.unwrap();
}

/// F-157: a principal with ordinary RBAC write access to `kube-system`
/// ConfigMaps cannot change, delete or bulk-delete the worker settings the
/// control plane publishes; `system:masters` keeps break-glass access.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_config_writes_are_reserved_to_the_control_plane() {
    use rustkube_server_single::node_config::{KEY_CLUSTER_CIDR, NAME, NAMESPACE};

    let dir = test_dir("nodecfg-guard");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let rbac = |resource: &str, body: &[u8]| {
        let c = CollectionRef::new(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", resource),
            NamespaceScope::Namespaced(NAMESPACE.to_owned()),
        );
        (c, EncodedBody::new(ContentFormat::Json, body.to_vec()))
    };
    for (c, body) in [
        rbac(
            "roles",
            br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role",
            "metadata":{"name":"cm-writer","namespace":"kube-system"},
            "rules":[{"apiGroups":[""],"resources":["configmaps"],
            "verbs":["get","list","create","update","patch","delete","deletecollection"]}]}"#,
        ),
        rbac(
            "rolebindings",
            br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding",
            "metadata":{"name":"cm-writer","namespace":"kube-system"},
            "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cm-writer"},
            "subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"cm-writer"}]}"#,
        ),
    ] {
        admin
            .create(&ctx(), &c, body, &CreateOptions::default())
            .await
            .unwrap();
    }
    let writer = || {
        let mut id = Identity::new("cm-writer");
        id.groups = vec!["system:authenticated".to_owned()];
        ctx().with_impersonate(id)
    };
    let scope = || NamespaceScope::Namespaced(NAMESPACE.to_owned());
    let mut probe = ConfigMap::default();
    NAMESPACE.clone_into(&mut probe.metadata.namespace);
    "cm-writer-probe".clone_into(&mut probe.metadata.name);
    let probe = Kube::new(probe);
    eventually(
        "RBAC grants cm-writer kube-system ConfigMaps",
        WAIT,
        || async {
            admin
                .create_typed(&writer(), &probe, &CreateOptions::default())
                .await
                .ok()
                .map(drop)
        },
    )
    .await;

    let mut cm = admin
        .get_typed::<Kube<ConfigMap>>(&writer(), scope(), NAME, &GetOptions::default())
        .await
        .expect("the writer may read it");
    cm.0.data
        .get_or_insert_with(BTreeMap::new)
        .insert(KEY_CLUSTER_CIDR.to_owned(), "10.99.0.0/16".to_owned());
    let update = admin
        .update_typed(&writer(), &cm, &UpdateOptions::default())
        .await;
    assert!(
        update.as_ref().is_err_and(ClientError::is_forbidden),
        "update: {update:?}"
    );
    let delete = admin
        .delete_typed::<Kube<ConfigMap>>(&writer(), scope(), NAME, &DeleteOptions::default())
        .await;
    assert!(
        delete.as_ref().is_err_and(ClientError::is_forbidden),
        "delete: {delete:?}"
    );
    let all = admin
        .delete_collection(
            &writer(),
            &CollectionRef::new(GroupVersionResource::new("", "v1", "configmaps"), scope()),
            &DeleteCollectionOptions::default(),
        )
        .await;
    assert!(
        all.as_ref().is_err_and(ClientError::is_forbidden),
        "deletecollection: {all:?}"
    );
    admin
        .get_typed::<Kube<ConfigMap>>(&ctx(), scope(), NAME, &GetOptions::default())
        .await
        .expect("still published");
    // Break-glass: system:masters may still write it (the next start
    // rewrites it from the flags).
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .expect("system:masters update");
    server.shutdown().await.unwrap();
}

/// Kills the child process when dropped (a failed assertion included).
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// F-175 (F-148): the real `rustkube` binary runs `rustkube agent` inside
/// `rustkube::run` for its whole life while its tokio workers log to
/// stderr; a stdio lock held by `main` blocked every worker's first log
/// line forever and the Node never became Ready. Behaviour, not source: the
/// binary agent joins and its Node reaches Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_binary_reaches_ready_while_its_workers_log() {
    let dir = test_dir("bin-agent");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let stderr_path = dir.join("agent.stderr");
    let stdout = std::fs::File::create(dir.join("agent.stdout")).unwrap();
    let stderr = std::fs::File::create(&stderr_path).unwrap();
    let data = dir.join("bin-w1");
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args(["agent", "--server", server.server_url(), "--ca-cert"])
        .arg(&ca)
        .args([
            "--bootstrap-token",
            TOKEN,
            "--node-name",
            "bin-w1",
            "--pod-cidr",
            "10.244.7.0/24",
            "--fake-runtime",
            "--data-dir",
        ])
        .arg(&data)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .gated_spawn()
        .unwrap();
    let mut agent = KillOnDrop(child);
    let ready = tokio::time::timeout(WAIT * 3, async {
        loop {
            if node_ready(&admin, "bin-w1").await.is_some() {
                return;
            }
            if let Ok(Some(status)) = agent.0.try_wait() {
                panic!(
                    "the agent binary exited ({status}): {}",
                    std::fs::read_to_string(&stderr_path).unwrap_or_default()
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        ready.is_ok(),
        "the agent binary's Node never became Ready (a held stdio lock blocks its tokio \
         workers' logging); stderr:\n{log}"
    );
    assert!(
        agent.0.try_wait().unwrap().is_none(),
        "still running: {log}"
    );
    drop(agent);
    server.shutdown().await.unwrap();
}

async fn operator_issued(
    admin: &RemoteClient,
    name: &str,
    node: &str,
) -> (String, Zeroizing<String>) {
    let g = generate_node_client_csr(node).unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        expiration_seconds: Some(600),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    Box::pin(admin.create_typed(&ctx(), &Kube::new(csr), &CreateOptions::default()))
        .await
        .unwrap();
    approve(admin, name).await;
    let pem = eventually("operator CSR issued", WAIT, || issued_pem(admin, name)).await;
    (pem, g.key_pem)
}

/// The issued certificate PEM of CSR `name`, once issued.
async fn issued_pem(admin: &RemoteClient, name: &str) -> Option<String> {
    let c = get::<Kube<CertificateSigningRequest>>(admin, None, name)
        .await
        .ok()?;
    let pem = c.0.status.certificate.filter(|c| !c.is_empty())?;
    String::from_utf8(pem).ok()
}

/// The agent "crashed" after persisting + submitting its enrollment
/// ([`submit_enrollment`]) and before installing the issued certificate.
async fn crash_after_submit(boot: &RemoteClient, cfg: &AgentConfig) -> PendingEnrollment {
    let pending = Box::pin(submit_enrollment(
        boot,
        &cfg.data_dir,
        &cfg.node_name,
        cfg.cert_expiration,
    ))
    .await
    .unwrap();
    let pki = cfg.data_dir.join("pki");
    assert!(pki.join(PENDING_ENROLLMENT_FILE).exists());
    assert!(!cfg.client_cert_path().exists());
    pending
}

/// R3 P1-1: the pending enrollment (CSR name + request + key) is persisted
/// BEFORE submission. An agent that crashes after its CSR was accepted —
/// before it saved the issued certificate — resumes the EXACT pending CSR
/// on restart and installs its certificate (a new key would be refused by
/// the node-identity claim, i.e. locked out); the pending file is cleared
/// only after the install. A pending CSR that vanished meanwhile (CSR GC)
/// is re-submitted under the same name with the SAME key and gets back the
/// certificate already issued for that exact request (R4 P1-2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_enrollment_resumes_the_exact_pending_csr_after_restart() {
    let dir = test_dir("resume");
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
    let boot = bootstrap_client(&url, &ca, TOKEN);

    // (a) Issued while the agent was down.
    let cfg = agent_config(&url, &ca, "node-r", &dir, "10.244.5.0/24", 0.7);
    let pending = Box::pin(crash_after_submit(&boot, &cfg)).await;
    let pem = eventually("pending CSR issued", WAIT, || {
        issued_pem(&admin, &pending.csr_name)
    })
    .await;
    // Without the persisted key the node would be locked out: a NEW key
    // for node-r is refused by the claim the pending CSR holds.
    let err = Box::pin(request_node_client_certificate(&boot, "node-r", None))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("NodeIdentityAlreadyClaimed"), "{err}");
    // Restart: the agent resumes the pending CSR and installs ITS cert.
    let r = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let issued = inspect_client_cert(&pem, "node-r").unwrap();
    assert_eq!(
        r.rotation().current().unwrap().serial_hex,
        issued.serial_hex
    );
    let on_disk = std::fs::read_to_string(cfg.client_cert_path()).unwrap();
    assert!(on_disk.starts_with(pem.trim_end()) && on_disk.contains(pending.key_pem.trim()));
    assert!(
        !cfg.data_dir
            .join("pki")
            .join(PENDING_ENROLLMENT_FILE)
            .exists()
    );
    eventually("node-r Ready", WAIT, || node_ready(&admin, "node-r")).await;
    let claim = claim_of(&admin, "node-r").await.unwrap();
    assert_eq!(
        claim.csr_uid,
        csr_named(&admin, &pending.csr_name).await.metadata.uid
    );
    assert!(r.shutdown().await.is_none());

    // (b) The issued pending CSR was garbage-collected while the agent was
    //     down: it is re-created under the same name with the same key and
    //     the claim recognises the key's owner.
    let cfg = agent_config(&url, &ca, "node-g", &dir, "10.244.6.0/24", 0.7);
    let pending = Box::pin(crash_after_submit(&boot, &cfg)).await;
    let first_uid = eventually("pending CSR issued", WAIT, || async {
        issued_pem(&admin, &pending.csr_name).await?;
        Some(csr_named(&admin, &pending.csr_name).await.metadata.uid)
    })
    .await;
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<CertificateSigningRequest>::gvr(),
                NamespaceScope::Cluster,
                &pending.csr_name,
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let g = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let again = csr_named(&admin, &pending.csr_name).await;
    assert_ne!(again.metadata.uid, first_uid, "re-created");
    assert_eq!(
        again.spec.request.as_deref(),
        Some(pending.csr_pem.as_bytes())
    );
    let pem = String::from_utf8(again.status.certificate.clone().unwrap()).unwrap();
    assert_eq!(
        g.rotation().current().unwrap().serial_hex,
        inspect_client_cert(&pem, "node-g").unwrap().serial_hex
    );
    assert!(
        !cfg.data_dir
            .join("pki")
            .join(PENDING_ENROLLMENT_FILE)
            .exists()
    );
    // R4 P1-2: the re-created EXACT request gets back the certificate
    // already issued for it (recorded on the claim), so the claim's owner
    // and its recorded issuance are unchanged.
    let claim = claim_of(&admin, "node-g").await.unwrap();
    assert_eq!(claim.csr_uid, first_uid);
    assert_eq!(recovery_pem(&claim, &again), Some(pem.clone()));
    assert_eq!(condition(&again, "Approved"), Some(REASON_RECOVERED));
    eventually("node-g Ready", WAIT, || node_ready(&admin, "node-g")).await;
    assert!(g.shutdown().await.is_none());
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
        .filter(|c| {
            // Client certificates only (the kubelet endpoint's serving
            // CSRs are requested as the node too).
            c.0.spec.username == user
                && c.0.spec.signer_name == SIGNER_KUBE_APISERVER_CLIENT_KUBELET
                && c.0.status.certificate.is_some()
        })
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

/// The recovery record `claim` holds for `csr`'s exact PKCS#10 request.
fn recovery_pem(claim: &NodeClaim, csr: &CertificateSigningRequest) -> Option<String> {
    claim
        .issued_recoveries
        .get(&request_sha256(csr)?)
        .map(|r| r.cert_pem.clone())
}

fn cert_not_after(c: &CertificateSigningRequest) -> i64 {
    let pem = String::from_utf8(c.status.certificate.clone().unwrap()).unwrap();
    let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    rk_authn::parse_certificate(&der).unwrap().not_after_unix
}

/// One boxed CSR garbage-collection pass over `csr` at unix `now`.
async fn gc(
    admin: &RemoteClient,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    now: i64,
) -> bool {
    Box::pin(collect_csr_at(admin, &ctx(), cfg, csr, now)).await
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

/// A server WITHOUT `--enable-agent-join` (no background CSR controller
/// races the reconciles a test drives step by step) where bootstrappers and
/// nodes may create CSRs (upstream kubeadm's `system:node-bootstrapper`
/// binding).
async fn start_claims_server(name: &str) -> (PathBuf, ServerHandle, RemoteClient) {
    let dir = test_dir(name);
    let mut config = ServerConfig::for_tests(dir.join("server"));
    "cp".clone_into(&mut config.node_name);
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let crb = br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding",
        "metadata":{"name":"test-node-bootstrapper"},
        "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:node-bootstrapper"},
        "subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:bootstrappers"},
                    {"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:nodes"},
                    {"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"manual-requester"}]}"#;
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
        "probe-".clone_into(&mut csr.metadata.generate_name);
        csr.spec.request = Some(g.csr_pem.into_bytes());
        SIGNER_KUBE_APISERVER_CLIENT_KUBELET.clone_into(&mut csr.spec.signer_name);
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
    (dir, server, admin)
}

/// R2 P1-2 / P1-3: bootstrap node-identity claims are durable API objects
/// created BEFORE approval. A reserved control-plane name is refused with
/// no `Node` object; a request whose issuance was interrupted after
/// approval keeps its claim (a competing CSR for the same name is Denied,
/// its own retry issues idempotently); and the claim outlives the 1 h CSR
/// garbage collection for the full credential validity, then expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_identity_claims_are_durable_and_reserved_names_denied() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-durable")).await;
    let signer = server.pki().signing_ca().unwrap();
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
        Box::pin(acquire_claim(
            &admin,
            &ctx(),
            "node-x",
            &uid,
            now + 600,
            now
        ))
        .await,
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
    let gc_at = completed_gc_at(&first);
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

/// `system:node:<node>` (group `system:nodes`), as a self-renewing node.
fn as_node(node: &str) -> RequestContext {
    let mut id = Identity::new(format!("system:node:{node}"));
    id.groups = vec!["system:nodes".to_owned(), "system:authenticated".to_owned()];
    ctx().with_impersonate(id)
}

/// Creates a kubelet client CSR `name` for `node` as the caller of `rctx`.
async fn create_csr_as(
    admin: &RemoteClient,
    rctx: &RequestContext,
    name: &str,
    node: &str,
) -> (Kube<CertificateSigningRequest>, rk_authn::GeneratedCsr) {
    let g = generate_node_client_csr(node).unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        ..CertificateSigningRequestSpec::default()
    };
    let created = Box::pin(admin.create_typed(rctx, &Kube::new(csr), &CreateOptions::default()))
        .await
        .unwrap();
    (created, g)
}

/// An operator (cluster-admin) approves CSR `name` (retrying RV conflicts).
async fn approve(admin: &RemoteClient, name: &str) {
    for _ in 0..5 {
        let mut c = get::<Kube<CertificateSigningRequest>>(admin, None, name)
            .await
            .unwrap();
        if c.0
            .status
            .conditions
            .iter()
            .any(|cond| cond.type_ == "Approved" && cond.status == "True")
        {
            return;
        }
        c.0.status
            .conditions
            .push(rk_api_certificates::CertificateSigningRequestCondition {
                type_: "Approved".to_owned(),
                status: "True".to_owned(),
                reason: "OperatorApproved".to_owned(),
                message: "approved by an operator".to_owned(),
                ..rk_api_certificates::CertificateSigningRequestCondition::default()
            });
        match admin
            .update_subresource_typed(
                &ctx(),
                &ObjectRef::new(
                    Kube::<CertificateSigningRequest>::gvr(),
                    NamespaceScope::Cluster,
                    name,
                ),
                &Subresource::Custom("approval".to_owned()),
                &c,
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => return,
            Err(e) if e.is_conflict() => continue,
            Err(e) => panic!("approve CSR {name}: {e:?}"),
        }
    }
    panic!("approve CSR {name}: exceeded conflict retries");
}

/// An R2-era issued CSR: approved and issued (valid `validity_secs`)
/// WITHOUT any node-identity claim being recorded.
async fn legacy_issued_csr(
    admin: &RemoteClient,
    signer: &rk_authn::ClusterCa,
    name: &str,
    node: &str,
    validity_secs: u64,
) -> CertificateSigningRequest {
    let (_, g) = Box::pin(create_csr_as(admin, &ctx(), name, node)).await;
    approve(admin, name).await;
    let issued = signer
        .sign_public_key(
            &LeafCertSpec::client(
                format!("system:node:{node}"),
                vec!["system:nodes".to_owned()],
            )
            .with_validity_secs(validity_secs),
            &g.public_key,
            &SystemClock,
        )
        .unwrap();
    let mut c = get::<Kube<CertificateSigningRequest>>(admin, None, name)
        .await
        .unwrap();
    c.0.status.certificate = Some(issued.cert_pem.into_bytes());
    admin
        .update_status(&ctx(), &c, &UpdateOptions::default())
        .await
        .unwrap();
    csr_named(admin, name).await
}

fn assert_denied_claimed(c: &CertificateSigningRequest, type_: &str) {
    assert_eq!(
        condition(c, type_),
        Some(REASON_NODE_IDENTITY_CLAIMED),
        "{}: {:?}",
        c.metadata.name,
        c.status.conditions
    );
    assert!(c.status.certificate.is_none(), "{}", c.metadata.name);
}

/// R3 P1-2: every claim records its ownership period (`claimedAt`,
/// `ownerGeneration`). Worker 1 queues self-renewals under period 1; its
/// claim expires and worker 2 bootstraps the SAME node name (period 2,
/// new `claimedAt` / `csrUid`). Worker 1's queued renewals are then
/// processed and MUST NOT be issued (pending: `Denied`; already approved:
/// `Failed`), so only worker 2 holds valid credentials for the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_self_renewal_after_claim_takeover_is_denied() {
    let (_dir, server, admin) = Box::pin(start_claims_server("claims-epoch")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let now = unix_now();

    // Worker 1 bootstraps node-s: ownership period 1.
    let w1 = Box::pin(create_bootstrap_csr(&admin, "w1-boot", "node-s")).await;
    assert!(reconcile(&admin, &signer, &cfg, "w1-boot", now).await);
    let w1_boot = csr_named(&admin, "w1-boot").await;
    assert!(w1_boot.status.certificate.is_some());
    let claim1 = claim_of(&admin, "node-s").await.unwrap();
    assert_eq!(claim1.csr_uid, w1.0.metadata.uid);
    assert_eq!((claim1.claimed_at, claim1.owner_generation), (now, 1));
    assert!(claim1.expires_at >= cert_not_after(&w1_boot));

    // Worker 1 queues two self-renewals under period 1 (one stays pending,
    // one is approved but not yet signed).
    let (pending, _) = Box::pin(create_csr_as(
        &admin,
        &as_node("node-s"),
        "w1-renew",
        "node-s",
    ))
    .await;
    assert_eq!(pending.0.spec.username, "system:node:node-s");
    Box::pin(create_csr_as(
        &admin,
        &as_node("node-s"),
        "w1-renew-approved",
        "node-s",
    ))
    .await;
    approve(&admin, "w1-renew-approved").await;

    // Claim 1 expires (worker 1's certificate expired); GC removes its CSR
    // (after confirming the claim) and no Node object exists.
    let t2 = claim1.expires_at + 1;
    assert!(gc(&admin, &cfg, &w1_boot, t2).await);

    // Worker 2 bootstraps node-s: takeover, ownership period 2 at t2.
    let w2 = Box::pin(create_bootstrap_csr(&admin, "w2-boot", "node-s")).await;
    assert!(reconcile(&admin, &signer, &cfg, "w2-boot", t2).await);
    assert!(
        csr_named(&admin, "w2-boot")
            .await
            .status
            .certificate
            .is_some()
    );
    let claim2 = claim_of(&admin, "node-s").await.unwrap();
    assert_eq!(claim2.csr_uid, w2.0.metadata.uid);
    assert_eq!((claim2.claimed_at, claim2.owner_generation), (t2, 2));

    // Worker 1's queued renewals are processed now: never issued.
    assert!(reconcile(&admin, &signer, &cfg, "w1-renew", t2).await);
    assert_denied_claimed(&csr_named(&admin, "w1-renew").await, "Denied");
    assert!(reconcile(&admin, &signer, &cfg, "w1-renew-approved", t2).await);
    assert_denied_claimed(&csr_named(&admin, "w1-renew-approved").await, "Failed");
    // The claim still belongs to worker 2's ownership period.
    assert_eq!(claim_of(&admin, "node-s").await.unwrap(), claim2);
    server.shutdown().await.unwrap();
}

/// R3 P1-3: EVERY issued `kube-apiserver-client-kubelet` certificate is
/// covered by a durable claim, independent of CSR GC: (a) an
/// operator-approved manual request (requester neither the node nor a
/// bootstrapper) creates the claim before its certificate is published,
/// so after the 1 h GC (no Node) a competing bootstrap is still `Denied`;
/// (b) an R2-era issued request WITHOUT a claim gets it backfilled before
/// GC deletes it (and on reconcile), while an already expired one needs
/// none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_issued_kubelet_client_cert_is_claimed_and_backfilled_before_gc() {
    let (_dir, server, admin) = Box::pin(start_claims_server("claims-all")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(4 * 3600),
        ..CsrControllerConfig::default()
    };
    let now = unix_now();

    // (a) Manual, operator-approved request (requester has create-CSR RBAC
    //     only — no `nodeclient`/`selfnodeclient` SAR auto-approval).
    let mut manual_id = Identity::new("manual-requester");
    manual_id.groups = vec!["system:authenticated".to_owned()];
    let manual_ctx = ctx().with_impersonate(manual_id);
    let (m, _) = Box::pin(create_csr_as(&admin, &manual_ctx, "manual-m", "node-m")).await;
    assert!(
        !m.0.spec
            .groups
            .iter()
            .any(|g| g == "system:bootstrappers" || g == "system:nodes")
    );
    assert!(reconcile(&admin, &signer, &cfg, "manual-m", now).await);
    assert!(condition(&csr_named(&admin, "manual-m").await, "Approved").is_none());
    approve(&admin, "manual-m").await;
    assert!(reconcile(&admin, &signer, &cfg, "manual-m", now).await);
    let manual = csr_named(&admin, "manual-m").await;
    let not_after = cert_not_after(&manual);
    let claim = claim_of(&admin, "node-m")
        .await
        .expect("an operator-approved issuance must claim the node");
    assert_eq!(claim.csr_uid, m.0.metadata.uid);
    assert_eq!((claim.claimed_at, claim.owner_generation), (now, 1));
    assert!(claim.expires_at >= not_after);
    let gc_at = completed_gc_at(&manual);
    assert!(gc(&admin, &cfg, &manual, gc_at).await);
    assert!(
        get::<Kube<CertificateSigningRequest>>(&admin, None, "manual-m")
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert!(
        get::<Kube<Node>>(&admin, None, "node-m")
            .await
            .unwrap_err()
            .is_not_found()
    );
    Box::pin(create_bootstrap_csr(&admin, "boot-m", "node-m")).await;
    assert!(reconcile(&admin, &signer, &cfg, "boot-m", gc_at + 1).await);
    assert_denied_claimed(&csr_named(&admin, "boot-m").await, "Denied");

    // (b) R2-era issued requests with NO claim.
    let legacy = Box::pin(legacy_issued_csr(
        &admin,
        &signer,
        "legacy-gc",
        "node-l",
        2 * 3600,
    ))
    .await;
    let rec = Box::pin(legacy_issued_csr(
        &admin,
        &signer,
        "legacy-rec",
        "node-k",
        2 * 3600,
    ))
    .await;
    let old = Box::pin(legacy_issued_csr(
        &admin,
        &signer,
        "legacy-old",
        "node-o",
        600,
    ))
    .await;
    for node in ["node-l", "node-k", "node-o"] {
        assert_eq!(claim_of(&admin, node).await, None, "{node}");
    }
    // GC backfills the claim BEFORE it deletes the request.
    let not_after = cert_not_after(&legacy);
    let gc_at = completed_gc_at(&legacy);
    assert!(gc_at < not_after);
    assert!(gc(&admin, &cfg, &legacy, gc_at).await);
    let claim = claim_of(&admin, "node-l")
        .await
        .expect("GC must backfill the claim of a still-valid certificate");
    assert_eq!(claim.csr_uid, legacy.metadata.uid);
    assert!(claim.expires_at >= not_after);
    assert!(
        get::<Kube<CertificateSigningRequest>>(&admin, None, "legacy-gc")
            .await
            .unwrap_err()
            .is_not_found()
    );
    Box::pin(create_bootstrap_csr(&admin, "boot-l", "node-l")).await;
    assert!(reconcile(&admin, &signer, &cfg, "boot-l", gc_at + 1).await);
    assert_denied_claimed(&csr_named(&admin, "boot-l").await, "Denied");
    // A reconcile of an already issued request backfills too.
    assert!(reconcile(&admin, &signer, &cfg, "legacy-rec", now).await);
    let claim = claim_of(&admin, "node-k").await.unwrap();
    assert_eq!(claim.csr_uid, rec.metadata.uid);
    assert!(claim.expires_at >= cert_not_after(&rec));
    // An expired certificate (past notAfter + slack) needs no claim.
    let expired_at = (cert_not_after(&old) + 300).max(completed_gc_at(&old));
    assert!(gc(&admin, &cfg, &old, expired_at).await);
    assert_eq!(claim_of(&admin, "node-o").await, None);
    server.shutdown().await.unwrap();
}

// --- Astra 6.2 R4 P1 regressions ------------------------------------------

/// Lowercase hex SHA-256 of the (first) certificate DER of `pem`.
fn cert_sha256(pem: &str) -> String {
    let der = rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    sha256_hex(&der)
}

/// An mTLS client authenticated by `cert_pem` + `key_pem` (written `0600`
/// to `path`).
fn cert_client(url: &str, ca: &Path, path: &Path, cert_pem: &str, key_pem: &str) -> RemoteClient {
    write_client_cert(path, cert_pem, key_pem).unwrap();
    RemoteClient::from_config(
        RemoteClientConfig::new(url.to_owned())
            .unwrap()
            .with_ca_file(ca.to_path_buf())
            .with_private_client_cert_files(path, path, Duration::from_secs(3600)),
    )
    .unwrap()
}

/// The server-stamped client-certificate fingerprint on a CSR.
fn stamped_sha256(c: &CertificateSigningRequest) -> Option<String> {
    stamped_extra(c, EXTRA_CLIENT_CERT_SHA256)
}

/// The server-stamped client-certificate KEY digest on a CSR.
fn stamped_pubkey_sha256(c: &CertificateSigningRequest) -> Option<String> {
    stamped_extra(c, EXTRA_CLIENT_CERT_PUBKEY_SHA256)
}

fn stamped_extra(c: &CertificateSigningRequest, key: &str) -> Option<String> {
    c.spec.extra.as_ref()?.get(key)?.as_ref()?.first().cloned()
}

async fn delete_csr(admin: &RemoteClient, name: &str) {
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<CertificateSigningRequest>::gvr(),
                NamespaceScope::Cluster,
                name,
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

/// R4 P1-1: the API server stamps the authenticating client certificate's
/// SHA-256 onto `spec.extra` (never forgeable through impersonation), and
/// every claim records the certificates of its CURRENT ownership
/// generation. After a new owner took node-f over, the OLD owner — still
/// holding a valid certificate of the earlier generation — requests a
/// self-renewal whose `creationTimestamp` is at/after the new `claimedAt`
/// (the TLS-auth-before-timestamp race): it is never issued (pending:
/// `Denied`, approved: `Failed`), while the new owner renews fine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_owner_certificate_cannot_self_renew_in_a_new_ownership_generation() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-fingerprint")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let url = server.server_url().to_owned();

    // Generation 1: worker 1 bootstraps node-f.
    let (w1_boot, g1) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "w1-boot",
        "node-f",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "w1-boot", unix_now()).await);
    let cert1 = issued_pem(&admin, "w1-boot").await.unwrap();
    let claim1 = claim_of(&admin, "node-f").await.unwrap();
    assert_eq!(claim1.owner_generation, 1);
    assert!(claim1.has_fingerprint(&cert_sha256(&cert1)));
    assert_eq!(recovery_pem(&claim1, &w1_boot.0), Some(cert1.clone()));
    let w1 = cert_client(&url, &ca, &dir.join("w1.pem"), &cert1, &g1.key_pem);

    // Within generation 1 the owner renews as itself; the API server
    // stamped the fingerprint of the certificate that authenticated it.
    Box::pin(create_csr_as(&w1, &ctx(), "w1-renew-ok", "node-f")).await;
    let ok = csr_named(&admin, "w1-renew-ok").await;
    assert_eq!(ok.spec.username, "system:node:node-f");
    assert_eq!(stamped_sha256(&ok), Some(cert_sha256(&cert1)));
    assert_eq!(
        stamped_pubkey_sha256(&ok),
        Some(public_key_sha256_hex(&g1.public_key))
    );
    assert!(reconcile(&admin, &signer, &cfg, "w1-renew-ok", unix_now()).await);
    let renewed1 = issued_pem(&admin, "w1-renew-ok").await.unwrap();
    assert!(
        claim_of(&admin, "node-f")
            .await
            .unwrap()
            .has_fingerprint(&cert_sha256(&renewed1))
    );

    // The fingerprint and key-digest extras are server-controlled:
    // impersonating either is a 400, and a bearer / impersonated identity
    // never carries them.
    let g = generate_node_client_csr("node-f").unwrap();
    let mut forged_csr = CertificateSigningRequest::default();
    forged_csr.metadata.name = "forged".to_owned();
    forged_csr.spec.request = Some(g.csr_pem.into_bytes());
    forged_csr.spec.signer_name = SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned();
    forged_csr.spec.usages = vec![usages::CLIENT_AUTH.to_owned()];
    for (key, value) in [
        (EXTRA_CLIENT_CERT_SHA256, cert_sha256(&cert1)),
        (
            EXTRA_CLIENT_CERT_PUBKEY_SHA256,
            public_key_sha256_hex(&g1.public_key),
        ),
    ] {
        let mut forged = Identity::new("system:node:node-f");
        forged.groups = vec!["system:nodes".to_owned(), "system:authenticated".to_owned()];
        forged.extra.insert(key.to_owned(), vec![value]);
        let err = Box::pin(admin.create_typed(
            &ctx().with_impersonate(forged),
            &Kube::new(forged_csr.clone()),
            &CreateOptions::default(),
        ))
        .await
        .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "{key}: {err}");
    }
    Box::pin(create_csr_as(
        &admin,
        &as_node("node-f"),
        "imp-renew",
        "node-f",
    ))
    .await;
    let imp = csr_named(&admin, "imp-renew").await;
    assert_eq!(
        (stamped_sha256(&imp), stamped_pubkey_sha256(&imp)),
        (None, None)
    );
    assert!(reconcile(&admin, &signer, &cfg, "imp-renew", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "imp-renew").await, "Denied");

    // Generation 1 ends (claim expired, its CSRs collected; worker 1 still
    // HOLDS its valid certificates) and worker 2 takes node-f over.
    for name in ["w1-boot", "w1-renew-ok", "imp-renew"] {
        delete_csr(&admin, name).await;
    }
    let mut cm = get::<Kube<ConfigMap>>(
        &admin,
        Some(CLAIM_NAMESPACE),
        &claim_name("node-f").unwrap(),
    )
    .await
    .unwrap();
    cm.0.data.as_mut().unwrap().insert(
        CLAIM_KEY_EXPIRES_AT.to_owned(),
        (unix_now() - 1).to_string(),
    );
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();
    let t2 = unix_now();
    let (_, g2) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "w2-boot",
        "node-f",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "w2-boot", t2).await);
    let cert2 = issued_pem(&admin, "w2-boot").await.unwrap();
    let claim2 = claim_of(&admin, "node-f").await.unwrap();
    assert_eq!((claim2.owner_generation, claim2.claimed_at), (2, t2));
    assert!(claim2.has_fingerprint(&cert_sha256(&cert2)));
    for old in [&cert1, &renewed1] {
        assert!(
            !claim2.has_fingerprint(&cert_sha256(old)),
            "generation reset"
        );
    }

    // The OLD owner's late renewals (created at/after the new claimedAt).
    for name in ["w1-late", "w1-late-approved"] {
        Box::pin(create_csr_as(&w1, &ctx(), name, "node-f")).await;
        let c = csr_named(&admin, name).await;
        assert!(c.metadata.creation_timestamp.unix_seconds() >= claim2.claimed_at);
        assert_eq!(stamped_sha256(&c), Some(cert_sha256(&cert1)));
    }
    approve(&admin, "w1-late-approved").await;
    assert!(reconcile(&admin, &signer, &cfg, "w1-late", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "w1-late").await, "Denied");
    assert!(reconcile(&admin, &signer, &cfg, "w1-late-approved", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "w1-late-approved").await, "Failed");
    assert_eq!(claim_of(&admin, "node-f").await.unwrap(), claim2);

    // The new owner renews as itself.
    let w2 = cert_client(&url, &ca, &dir.join("w2.pem"), &cert2, &g2.key_pem);
    Box::pin(create_csr_as(&w2, &ctx(), "w2-renew", "node-f")).await;
    assert!(reconcile(&admin, &signer, &cfg, "w2-renew", unix_now()).await);
    let renewed2 = issued_pem(&admin, "w2-renew").await.unwrap();
    let claim3 = claim_of(&admin, "node-f").await.unwrap();
    assert_eq!(claim3.owner_generation, 2);
    assert!(claim3.has_fingerprint(&cert_sha256(&renewed2)));
    assert_eq!(
        recovery_pem(&claim3, &csr_named(&admin, "w2-renew").await),
        Some(renewed2)
    );
    server.shutdown().await.unwrap();
}

/// R4 P1-2: the agent's renewal was issued, then it crashed before
/// installing the certificate; while it was down the renewal CSR was
/// garbage-collected and the OLD certificate expired. On restart it falls
/// back to its bootstrap token, re-creates the EXACT pending request (the
/// Node exists, so a fresh bootstrap would be denied) and gets back the
/// EXACT still-valid renewed certificate, installs it and becomes Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_issued_while_down_is_recovered_after_gc_and_old_cert_expiry() {
    let dir = test_dir("recover");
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
    let cfg = agent_config(&url, &ca, "node-v", &dir, "10.244.7.0/24", 0.7);
    let a = Box::pin(start_agent(cfg.clone())).await.unwrap();
    eventually("node-v Ready", WAIT, || node_ready(&admin, "node-v")).await;

    // Renewal persisted + submitted over mTLS, issued; the agent "crashes"
    // before installing it.
    let pending = Box::pin(submit_enrollment(
        a.client(),
        &cfg.data_dir,
        "node-v",
        cfg.cert_expiration,
    ))
    .await
    .unwrap();
    let renewed = eventually("renewal issued", WAIT, || {
        issued_pem(&admin, &pending.csr_name)
    })
    .await;
    let renewal = csr_named(&admin, &pending.csr_name).await;
    assert_eq!(renewal.spec.username, "system:node:node-v");
    assert!(stamped_sha256(&renewal).is_some());
    assert!(a.shutdown().await.is_none());
    let claim = claim_of(&admin, "node-v").await.unwrap();
    assert_eq!(recovery_pem(&claim, &renewal), Some(renewed.clone()));
    assert!(claim.has_fingerprint(&cert_sha256(&renewed)));

    // While down: the renewal CSR is garbage-collected and the installed
    // (old) certificate expires.
    delete_csr(&admin, &pending.csr_name).await;
    let old = generate_node_client_csr("node-v").unwrap();
    // (Signed by a throwaway CA valid back then: only its expiry matters.)
    let past = FixedClock::new(unix_now() - 7200);
    let expired = rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &past)
        .unwrap()
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-v", vec!["system:nodes".to_owned()])
                .with_validity_secs(600),
            &old.public_key,
            &past,
        )
        .unwrap();
    write_client_cert(&cfg.client_cert_path(), &expired.cert_pem, &old.key_pem).unwrap();
    assert!(
        get::<Kube<Node>>(&admin, None, "node-v").await.is_ok(),
        "the Node exists: a fresh bootstrap would be denied"
    );

    // Restart with the pending file + bootstrap token.
    let r = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let again = csr_named(&admin, &pending.csr_name).await;
    assert!(
        again
            .spec
            .groups
            .iter()
            .any(|g| g == "system:bootstrappers")
    );
    assert_eq!(condition(&again, "Approved"), Some(REASON_RECOVERED));
    assert_eq!(
        again.status.certificate.as_deref(),
        Some(renewed.as_bytes()),
        "the EXACT already-issued certificate is returned"
    );
    assert_eq!(
        r.rotation().current().unwrap().serial_hex,
        inspect_client_cert(&renewed, "node-v").unwrap().serial_hex
    );
    let on_disk = std::fs::read_to_string(cfg.client_cert_path()).unwrap();
    assert!(on_disk.starts_with(renewed.trim_end()) && on_disk.contains(pending.key_pem.trim()));
    assert!(
        !cfg.data_dir
            .join("pki")
            .join(PENDING_ENROLLMENT_FILE)
            .exists()
    );
    eventually("node-v kubelet Ready again", WAIT, || async {
        r.kubelet_ready().then_some(())
    })
    .await;
    eventually("node-v Ready", WAIT, || node_ready(&admin, "node-v")).await;
    assert!(r.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// R4 P1-3: overlapping enrollments sharing one `<data-dir>` serialize on
/// the exclusive `pki/.enroll.lock` flock (a separate open file
/// description per attempt, exactly as across processes): while another
/// holder has the lock, neither attempt generates a key, writes a pending
/// enrollment or submits a request; afterwards exactly one key + CSR is
/// generated and issued, and the second attempt shares the installed
/// winner instead of overwriting the pending enrollment with its own key
/// (which would lose the key of the CSR that won the claim).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_enrollments_sharing_a_data_dir_serialize_on_the_enroll_lock() {
    let dir = test_dir("enroll-lock");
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
    let cfg = agent_config(&url, &ca, "node-c", &dir, "10.244.8.0/24", 0.7);
    // Another agent process is mid-enrollment on this data dir (holds the
    // lock); two more enrollments start meanwhile.
    let held = {
        let d = cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || EnrollLock::acquire(&d))
            .await
            .unwrap()
            .unwrap()
    };
    let spawn_enrollment = || {
        let (client, dir, exp) = (
            bootstrap_client(&url, &ca, TOKEN),
            cfg.data_dir.clone(),
            cfg.cert_expiration,
        );
        tokio::spawn(async move {
            Box::pin(bootstrap_client_certificate(&client, &dir, "node-c", exp)).await
        })
    };
    let (tx, ty) = (spawn_enrollment(), spawn_enrollment());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // Both wait for the lock: no key generated, no pending enrollment
    // written, no request submitted.
    assert!(!tx.is_finished() && !ty.is_finished());
    assert!(
        !cfg.data_dir
            .join("pki")
            .join(PENDING_ENROLLMENT_FILE)
            .exists()
    );
    assert_eq!(csrs_for_node(&admin, "node-c").await.len(), 0);
    drop(held);
    let (x, y) = (tx.await.unwrap(), ty.await.unwrap());
    let (x, y) = (x.unwrap(), y.unwrap());
    assert_eq!(x.serial_hex, y.serial_hex, "both share the single winner");
    let on_disk = std::fs::read_to_string(cfg.client_cert_path()).unwrap();
    assert_eq!(
        inspect_client_cert(&on_disk, "node-c").unwrap().serial_hex,
        x.serial_hex
    );
    let pki = cfg.data_dir.join("pki");
    assert!(!pki.join(PENDING_ENROLLMENT_FILE).exists());
    let lock_mode = {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(pki.join(ENROLL_LOCK_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(lock_mode, 0o600);
    // Exactly ONE request for node-c was ever submitted (and issued).
    let mine = csrs_for_node(&admin, "node-c").await;
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(condition(&mine[0], "Denied").is_none());
    // The installed key belongs to the issued certificate: the agent
    // starts on it without enrolling again.
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    assert_eq!(serial_hex_of(&agent), x.serial_hex);
    eventually("node-c Ready", WAIT, || node_ready(&admin, "node-c")).await;
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// Every client-certificate CSR whose PKCS#10 subject is `system:node:<node>`.
async fn csrs_for_node(admin: &RemoteClient, node: &str) -> Vec<CertificateSigningRequest> {
    let cn = format!("system:node:{node}");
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
            c.spec.signer_name == SIGNER_KUBE_APISERVER_CLIENT_KUBELET
                && c.spec
                    .request
                    .as_deref()
                    .and_then(|r| rk_authn::parse_csr_pem(r).ok())
                    .and_then(|p| p.subject_cn)
                    .is_some_and(|got| got == cn)
        })
        .collect()
}

/// When a completed request is GC-due: `gc_due` measures the completed TTL
/// from its latest `Approved` / `Denied` / `Failed` condition, not from
/// creation. F-154: an approval that crossed a second boundary made
/// `creation + 3600` one second early, and the test flaked.
fn completed_gc_at(csr: &CertificateSigningRequest) -> i64 {
    let ttl = i64::try_from(CsrControllerConfig::default().completed_ttl.as_secs()).unwrap();
    let done = csr
        .status
        .conditions
        .iter()
        .filter(|c| matches!(c.type_.as_str(), "Approved" | "Denied" | "Failed"))
        .map(|c| c.last_update_time.unix_seconds())
        .max()
        .unwrap_or(0);
    done.max(csr.metadata.creation_timestamp.unix_seconds()) + ttl
}

fn serial_hex_of(agent: &AgentHandle) -> String {
    agent.rotation().current().unwrap().serial_hex
}

/// R4 P1-4: CSR GC deletes carry the inspected snapshot's `uid` +
/// `resourceVersion` preconditions: a request modified after the snapshot,
/// or deleted and re-created under the same name, is left untouched (and
/// re-evaluated on the next sweep).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csr_gc_deletes_are_preconditioned_on_uid_and_resource_version() {
    let (_dir, server, admin) = Box::pin(start_claims_server("gc-preconditions")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(4 * 3600),
        ..CsrControllerConfig::default()
    };
    Box::pin(create_bootstrap_csr(&admin, "gc-p", "node-gp")).await;
    assert!(reconcile(&admin, &signer, &cfg, "gc-p", unix_now()).await);
    let snap = csr_named(&admin, "gc-p").await;
    assert!(snap.status.certificate.is_some());
    let gc_at = completed_gc_at(&snap);
    assert!(gc_due(&snap, gc_at, &cfg));

    // Modified after the snapshot: new resourceVersion.
    let mut live = get::<Kube<CertificateSigningRequest>>(&admin, None, "gc-p")
        .await
        .unwrap();
    live.0
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("touched".to_owned(), "1".to_owned());
    admin
        .update_typed(&ctx(), &live, &UpdateOptions::default())
        .await
        .unwrap();
    assert!(!gc(&admin, &cfg, &snap, gc_at).await);
    let still = csr_named(&admin, "gc-p").await;
    assert_eq!(still.metadata.uid, snap.metadata.uid);

    // Deleted and re-created under the same name: new uid.
    delete_csr(&admin, "gc-p").await;
    Box::pin(create_bootstrap_csr(&admin, "gc-p", "node-gq")).await;
    assert!(!gc(&admin, &cfg, &still, gc_at).await);
    let recreated = csr_named(&admin, "gc-p").await;
    assert_ne!(recreated.metadata.uid, still.metadata.uid);

    // The CURRENT snapshot is collected once due (pending: 24 h).
    let due = recreated.metadata.creation_timestamp.unix_seconds() + 24 * 3600;
    assert!(gc(&admin, &cfg, &recreated, due).await);
    assert!(
        get::<Kube<CertificateSigningRequest>>(&admin, None, "gc-p")
            .await
            .unwrap_err()
            .is_not_found()
    );
    server.shutdown().await.unwrap();
}

/// R4 P1-5: a malformed claim `ConfigMap` NEVER covers an issued
/// certificate: GC refuses to delete a GC-due issued request whose
/// certificate is still valid (its only live record) until a well-formed
/// claim covering the node and `notAfter` exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_never_treats_a_malformed_claim_as_covering_an_issued_cert() {
    let (_dir, server, admin) = Box::pin(start_claims_server("gc-malformed")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(4 * 3600),
        ..CsrControllerConfig::default()
    };
    let legacy = Box::pin(legacy_issued_csr(
        &admin,
        &signer,
        "mal-gc",
        "node-mf",
        2 * 3600,
    ))
    .await;
    let claim = claim_name("node-mf").unwrap();
    let mut cm = ConfigMap::default();
    cm.metadata.name.clone_from(&claim);
    cm.metadata.namespace = CLAIM_NAMESPACE.to_owned();
    cm.metadata.labels = Some(BTreeMap::from([(
        CLAIM_LABEL.to_owned(),
        "true".to_owned(),
    )]));
    cm.data = Some(BTreeMap::from([
        (CLAIM_KEY_NODE.to_owned(), "node-mf".to_owned()),
        (CLAIM_KEY_CSR_UID.to_owned(), "someone".to_owned()),
        (CLAIM_KEY_EXPIRES_AT.to_owned(), "not-a-number".to_owned()),
    ]));
    let malformed = Box::pin(admin.create_typed(&ctx(), &Kube::new(cm), &CreateOptions::default()))
        .await
        .unwrap();
    assert_eq!(claim_of(&admin, "node-mf").await, None, "malformed");

    let not_after = cert_not_after(&legacy);
    let gc_at = completed_gc_at(&legacy);
    assert!(gc_at < not_after && gc_due(&legacy, gc_at, &cfg));
    assert!(!gc(&admin, &cfg, &legacy, gc_at).await);
    assert_eq!(
        csr_named(&admin, "mal-gc").await.metadata.uid,
        legacy.metadata.uid
    );
    // A reconcile neither deletes nor hot-loops on it, and leaves the
    // malformed claim for an operator.
    assert!(reconcile(&admin, &signer, &cfg, "mal-gc", gc_at).await);
    let after = get::<Kube<ConfigMap>>(&admin, Some(CLAIM_NAMESPACE), &claim)
        .await
        .unwrap();
    assert_eq!(after.0.data, malformed.0.data);

    // Once an operator removes the malformed claim, GC backfills a
    // well-formed one covering the certificate and only then deletes.
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<ConfigMap>::gvr(),
                NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
                &claim,
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let current = csr_named(&admin, "mal-gc").await;
    assert!(gc(&admin, &cfg, &current, gc_at).await);
    let backfilled = claim_of(&admin, "node-mf").await.unwrap();
    assert!(backfilled.expires_at >= not_after);
    assert!(backfilled.has_fingerprint(&cert_sha256(
        &String::from_utf8(legacy.status.certificate.clone().unwrap()).unwrap()
    )));
    server.shutdown().await.unwrap();
}

// --- Astra 6.2 R5 P1 regressions ------------------------------------------

/// Rewrites the claim of `node` into its R4 (pre-fingerprint) shape: no
/// `certFingerprints`, no tracking marker, no recovery records.
async fn downgrade_claim_to_r4(admin: &RemoteClient, node: &str) {
    let mut cm = get::<Kube<ConfigMap>>(admin, Some(CLAIM_NAMESPACE), &claim_name(node).unwrap())
        .await
        .unwrap();
    let data = cm.0.data.as_mut().unwrap();
    for key in [
        CLAIM_KEY_CERT_FINGERPRINTS,
        CLAIM_KEY_FINGERPRINTS_TRACKED,
        CLAIM_KEY_ISSUED_RECOVERIES,
        CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING,
    ] {
        data.remove(key);
    }
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();
}

/// R5 P1-1: a claim persisted by R4 (no `certFingerprints`) whose issuing
/// CSR was already garbage-collected is migrated by the LIVE node's first
/// self-renewal: the server-stamped fingerprint of its authenticating
/// certificate is pinned into the current generation (resourceVersion
/// preconditioned) and the renewal is issued. A later takeover resets the
/// fingerprints, so the old certificate can never renew (or migrate) again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_r4_claim_is_migrated_by_the_live_nodes_self_renewal() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r4-migrate")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let url = server.server_url().to_owned();

    // R4 era: node-l bootstrapped, its CSR then garbage-collected; the
    // claim carries no fingerprints at all.
    let (_, g1) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "l-boot",
        "node-l",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "l-boot", unix_now()).await);
    let cert1 = issued_pem(&admin, "l-boot").await.unwrap();
    delete_csr(&admin, "l-boot").await;
    downgrade_claim_to_r4(&admin, "node-l").await;
    let legacy_cm = get::<Kube<ConfigMap>>(
        &admin,
        Some(CLAIM_NAMESPACE),
        &claim_name("node-l").unwrap(),
    )
    .await
    .unwrap();
    let legacy = claim_of(&admin, "node-l").await.unwrap();
    assert!(legacy.is_legacy() && !legacy.has_fingerprint(&cert_sha256(&cert1)));

    // The live node renews with its (R4-issued) certificate.
    let w1 = cert_client(&url, &ca, &dir.join("l1.pem"), &cert1, &g1.key_pem);
    Box::pin(create_csr_as(&w1, &ctx(), "l-renew", "node-l")).await;
    let renew = csr_named(&admin, "l-renew").await;
    assert_eq!(stamped_sha256(&renew), Some(cert_sha256(&cert1)));
    // R6 P1-1: the stamped key digest is the digest of the claim's
    // ownerPublicKey bytes (the bootstrap key cert1 was issued for).
    assert_eq!(
        stamped_pubkey_sha256(&renew),
        Some(public_key_sha256_hex(&g1.public_key))
    );
    assert!(legacy.owner_key_matches(&public_key_sha256_hex(&g1.public_key)));
    assert!(reconcile(&admin, &signer, &cfg, "l-renew", unix_now()).await);
    let renew = csr_named(&admin, "l-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    let renewed = issued_pem(&admin, "l-renew").await.unwrap();
    let migrated_cm = get::<Kube<ConfigMap>>(
        &admin,
        Some(CLAIM_NAMESPACE),
        &claim_name("node-l").unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(
        migrated_cm.0.metadata.resource_version,
        legacy_cm.0.metadata.resource_version
    );
    let migrated = NodeClaim::from_config_map(&migrated_cm.0).unwrap();
    assert!(!migrated.is_legacy() && migrated.fingerprints_tracked);
    assert!(migrated.has_fingerprint(&cert_sha256(&cert1)), "pinned");
    assert!(migrated.has_fingerprint(&cert_sha256(&renewed)));
    assert_eq!(
        (migrated.owner_generation, migrated.csr_uid.as_str()),
        (legacy.owner_generation, legacy.csr_uid.as_str())
    );

    // Takeover after expiry: the new generation starts with fresh
    // fingerprints; the old certificate is rejected (never re-migrated).
    delete_csr(&admin, "l-renew").await;
    let mut cm = migrated_cm;
    cm.0.data.as_mut().unwrap().insert(
        CLAIM_KEY_EXPIRES_AT.to_owned(),
        (unix_now() - 1).to_string(),
    );
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "l2-boot",
        "node-l",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "l2-boot", unix_now()).await);
    let cert2 = issued_pem(&admin, "l2-boot").await.unwrap();
    let taken = claim_of(&admin, "node-l").await.unwrap();
    assert_eq!(taken.owner_generation, legacy.owner_generation + 1);
    assert!(taken.has_fingerprint(&cert_sha256(&cert2)));
    for old in [&cert1, &renewed] {
        assert!(!taken.has_fingerprint(&cert_sha256(old)), "reset");
    }
    Box::pin(create_csr_as(&w1, &ctx(), "l-old", "node-l")).await;
    assert!(reconcile(&admin, &signer, &cfg, "l-old", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "l-old").await, "Denied");
    assert_eq!(claim_of(&admin, "node-l").await.unwrap(), taken);
    server.shutdown().await.unwrap();
}

/// The raw `legacyOwnerMigrationPending` value of `node`'s claim.
async fn migration_pending_flag(admin: &RemoteClient, node: &str) -> Option<String> {
    let cm = get::<Kube<ConfigMap>>(admin, Some(CLAIM_NAMESPACE), &claim_name(node).unwrap())
        .await
        .ok()?;
    cm.0.data?
        .get(CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING)
        .cloned()
}

/// R6 P1-2: `legacyOwnerMigrationPending` is tracked separately from
/// `certFingerprints` / `issuedRecoveries`. An R4 claim (its CSR already
/// garbage-collected) records an UNRELATED operator-approved certificate
/// for the same node; the migration stays pending, a certificate of
/// another key pair (not the claim's `ownerPublicKey`) is still rejected,
/// and the live legacy node (matching `ownerPublicKey`) migrates its
/// fingerprint and renews cleanly, clearing the flag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_owner_migration_survives_an_unrelated_operator_issuance() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r6-pending")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let url = server.server_url().to_owned();

    // R4 era: node-p bootstrapped, its CSR then garbage-collected.
    let (_, g1) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "p-boot",
        "node-p",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "p-boot", unix_now()).await);
    let cert1 = issued_pem(&admin, "p-boot").await.unwrap();
    delete_csr(&admin, "p-boot").await;
    downgrade_claim_to_r4(&admin, "node-p").await;
    assert!(claim_of(&admin, "node-p").await.unwrap().is_legacy());

    // An operator issues an unrelated certificate for node-p: recorded in
    // the claim (tracking marker set) WITHOUT ending the pending migration.
    Box::pin(create_csr_as(&admin, &ctx(), "op-node-p", "node-p")).await;
    approve(&admin, "op-node-p").await;
    assert!(reconcile(&admin, &signer, &cfg, "op-node-p", unix_now()).await);
    let op_pem = issued_pem(&admin, "op-node-p").await.unwrap();
    let after_op = claim_of(&admin, "node-p").await.unwrap();
    assert!(after_op.has_fingerprint(&cert_sha256(&op_pem)));
    assert!(after_op.fingerprints_tracked && after_op.is_legacy());
    assert_eq!(
        migration_pending_flag(&admin, "node-p").await.as_deref(),
        Some("true")
    );

    // A node-p certificate of ANOTHER key pair (never recorded, not the
    // claim's ownerPublicKey) cannot migrate itself in.
    let intruder_key = generate_node_client_csr("node-p").unwrap();
    let intruder_cert = signer
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-p", vec!["system:nodes".to_owned()])
                .with_validity_secs(600),
            &intruder_key.public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem;
    let intruder = cert_client(
        &url,
        &ca,
        &dir.join("intruder.pem"),
        &intruder_cert,
        &intruder_key.key_pem,
    );
    Box::pin(create_csr_as(&intruder, &ctx(), "p-intruder", "node-p")).await;
    assert!(reconcile(&admin, &signer, &cfg, "p-intruder", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "p-intruder").await, "Denied");
    assert!(claim_of(&admin, "node-p").await.unwrap().is_legacy());

    // The live legacy node (cert1, ownerPublicKey's key pair) migrates and
    // renews cleanly.
    let w1 = cert_client(&url, &ca, &dir.join("p1.pem"), &cert1, &g1.key_pem);
    Box::pin(create_csr_as(&w1, &ctx(), "p-renew", "node-p")).await;
    assert!(reconcile(&admin, &signer, &cfg, "p-renew", unix_now()).await);
    let renew = csr_named(&admin, "p-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    let renewed = issued_pem(&admin, "p-renew").await.unwrap();
    let migrated = claim_of(&admin, "node-p").await.unwrap();
    assert!(!migrated.is_legacy() && !migrated.legacy_owner_migration_pending);
    for pem in [&cert1, &op_pem, &renewed] {
        assert!(migrated.has_fingerprint(&cert_sha256(pem)));
    }
    assert_eq!(
        migration_pending_flag(&admin, "node-p").await.as_deref(),
        Some("false")
    );
    server.shutdown().await.unwrap();
}

// --- Astra 6.2 R7 P1 regressions ------------------------------------------

/// The raw claim `ConfigMap` of `node`.
async fn claim_cm(admin: &RemoteClient, node: &str) -> Kube<ConfigMap> {
    get::<Kube<ConfigMap>>(admin, Some(CLAIM_NAMESPACE), &claim_name(node).unwrap())
        .await
        .unwrap()
}

/// A CA-signed kubelet client certificate for `cn` over `public_key`.
fn signed_client_cert(signer: &rk_authn::ClusterCa, cn: &str, public_key: &[u8]) -> String {
    signer
        .sign_public_key(
            &LeafCertSpec::client(cn, vec!["system:nodes".to_owned()]).with_validity_secs(3600),
            public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem
}

/// One boxed operator pin of `certificate` into `node`'s claim at unix
/// `now`, guarded by `generation` + `resource_version`.
async fn pin(
    admin: &RemoteClient,
    ca_pem: &str,
    node: &str,
    certificate: &[u8],
    (generation, resource_version): (u64, &str),
    now: i64,
) -> Result<PinOutcome, PinError> {
    let req = PinRequest {
        node,
        certificate,
        cluster_ca_pem: Some(ca_pem),
        expected_owner_generation: generation,
        expected_resource_version: resource_version,
    };
    Box::pin(pin_installed_certificate(admin, &ctx(), &req, now)).await
}

/// R7 P1-1: under R4 a self-renewal generated a FRESH key while the claim
/// kept the bootstrap `ownerPublicKey`; once that renewal CSR was
/// garbage-collected the live node presents its rotated key, which the
/// strict automatic migration (rightly) refuses. An operator pins the
/// certificate installed on the node (its kubelet client cert + key file):
/// a stale `ownerGeneration` or `resourceVersion`, a certificate for
/// another node, an expired / foreign-CA certificate and a missing claim
/// are rejected without any write; the correctly guarded pin records the
/// fingerprint, ends the pending migration, and the rotated-key node then
/// self-renews end-to-end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotated_key_legacy_node_is_recovered_by_an_operator_pin() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r7-pin")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, &ca_pem).unwrap();
    let url = server.server_url().to_owned();

    // R4 era: node-k bootstrapped with key g1, then self-renewed with a
    // FRESH key g2 (the claim kept ownerPublicKey = g1); both CSRs were
    // garbage-collected and the claim records no fingerprints.
    let (_, g1) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "k-boot",
        "node-k",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "k-boot", unix_now()).await);
    delete_csr(&admin, "k-boot").await;
    downgrade_claim_to_r4(&admin, "node-k").await;
    let g2 = generate_node_client_csr("node-k").unwrap();
    let cert2 = signed_client_cert(&signer, "system:node:node-k", &g2.public_key);
    let legacy = claim_of(&admin, "node-k").await.unwrap();
    assert!(legacy.is_legacy());
    assert!(legacy.owner_key_matches(&public_key_sha256_hex(&g1.public_key)));
    assert!(!legacy.owner_key_matches(&public_key_sha256_hex(&g2.public_key)));

    // 1. The live node (rotated key) is denied automatic renewal.
    let installed_file = dir.join("k2.pem");
    let w2 = cert_client(&url, &ca, &installed_file, &cert2, &g2.key_pem);
    Box::pin(create_csr_as(&w2, &ctx(), "k-denied", "node-k")).await;
    let denied = csr_named(&admin, "k-denied").await;
    assert_eq!(
        stamped_pubkey_sha256(&denied),
        Some(public_key_sha256_hex(&g2.public_key))
    );
    assert!(reconcile(&admin, &signer, &cfg, "k-denied", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "k-denied").await, "Denied");
    assert_eq!(claim_of(&admin, "node-k").await.unwrap(), legacy);

    // The operator reads the claim, then something else modifies it.
    let installed = std::fs::read(&installed_file).unwrap();
    let generation = legacy.owner_generation;
    let rv_read = claim_cm(&admin, "node-k").await.0.metadata.resource_version;
    let mut touched = claim_cm(&admin, "node-k").await;
    touched
        .0
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert("example.com/touched".to_owned(), "1".to_owned());
    admin
        .update_typed(&ctx(), &touched, &UpdateOptions::default())
        .await
        .unwrap();
    let current = claim_cm(&admin, "node-k").await;
    let rv = current.0.metadata.resource_version.clone();
    assert_ne!(rv, rv_read);

    // 2. A stale ownerGeneration or resourceVersion never overwrites.
    let now = unix_now();
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        &installed,
        (generation + 1, &rv),
        now,
    )
    .await;
    assert_eq!(
        r,
        Err(PinError::StaleOwnerGeneration {
            expected: generation + 1,
            actual: generation
        })
    );
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        &installed,
        (generation, &rv_read),
        now,
    )
    .await;
    assert_eq!(r, Err(PinError::Conflict { expected: rv_read }));
    let r = pin(&admin, &ca_pem, "node-k", &installed, (generation, ""), now).await;
    assert!(matches!(r, Err(PinError::Conflict { .. })), "{r:?}");

    // 3. Another node's certificate, an expired or foreign-CA one, and a
    // node without a claim are rejected.
    let other = signed_client_cert(&signer, "system:node:node-z", &g2.public_key);
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        other.as_bytes(),
        (generation, &rv),
        now,
    )
    .await;
    assert!(matches!(r, Err(PinError::WrongSubject { .. })), "{r:?}");
    let after_expiry = cert_not_after_pem(&cert2) + 1;
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        &installed,
        (generation, &rv),
        after_expiry,
    )
    .await;
    assert!(matches!(r, Err(PinError::NotValid { .. })), "{r:?}");
    let foreign_ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
            .unwrap();
    let foreign = signed_client_cert(&foreign_ca, "system:node:node-k", &g2.public_key);
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        foreign.as_bytes(),
        (generation, &rv),
        now,
    )
    .await;
    assert!(matches!(r, Err(PinError::Untrusted(_))), "{r:?}");
    let r = pin(
        &admin,
        &ca_pem,
        "node-k",
        b"not a certificate",
        (generation, &rv),
        now,
    )
    .await;
    assert!(matches!(r, Err(PinError::MalformedCertificate(_))), "{r:?}");
    let nowhere = signed_client_cert(&signer, "system:node:node-none", &g2.public_key);
    let r = pin(
        &admin,
        &ca_pem,
        "node-none",
        nowhere.as_bytes(),
        (generation, &rv),
        now,
    )
    .await;
    assert_eq!(r, Err(PinError::ClaimNotFound));
    let unchanged = claim_cm(&admin, "node-k").await;
    assert_eq!(unchanged.0.metadata.resource_version, rv, "no write");
    assert!(
        NodeClaim::from_config_map(&unchanged.0)
            .unwrap()
            .is_legacy()
    );

    // 4. The correctly guarded pin of the INSTALLED certificate succeeds.
    let pinned = pin(
        &admin,
        &ca_pem,
        "node-k",
        &installed,
        (generation, &rv),
        now,
    )
    .await
    .unwrap();
    assert_eq!(pinned.fingerprint.sha256, cert_sha256(&cert2));
    let stored = claim_cm(&admin, "node-k").await;
    assert_eq!(stored.0.metadata.resource_version, pinned.resource_version);
    assert_ne!(pinned.resource_version, rv);
    let claim = NodeClaim::from_config_map(&stored.0).unwrap();
    assert_eq!(claim, pinned.claim);
    assert!(claim.has_fingerprint(&cert_sha256(&cert2)) && claim.fingerprints_tracked);
    assert!(!claim.is_legacy());
    assert_eq!(
        migration_pending_flag(&admin, "node-k").await.as_deref(),
        Some("false")
    );
    assert_eq!(
        (
            claim.owner_generation,
            claim.csr_uid.as_str(),
            claim.owner_public_key.as_str()
        ),
        (
            legacy.owner_generation,
            legacy.csr_uid.as_str(),
            legacy.owner_public_key.as_str()
        )
    );
    // ... and the live rotated-key node self-renews end-to-end.
    Box::pin(create_csr_as(&w2, &ctx(), "k-renew", "node-k")).await;
    assert!(reconcile(&admin, &signer, &cfg, "k-renew", unix_now()).await);
    let renew = csr_named(&admin, "k-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    let renewed = issued_pem(&admin, "k-renew").await.unwrap();
    let after = claim_of(&admin, "node-k").await.unwrap();
    assert!(after.has_fingerprint(&cert_sha256(&renewed)) && !after.is_legacy());
    assert_eq!(after.owner_generation, legacy.owner_generation);
    server.shutdown().await.unwrap();
}

/// R8 P1-2: a claim already holding [`MAX_CLAIM_FINGERPRINTS`]
/// fingerprints that ALL expire later than the installed certificate:
/// pinning evicts the earliest-expiring EXISTING entry, never the
/// certificate just pinned (nor, later, the renewal just issued), so the
/// rotated-key node self-renews afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pin_at_fingerprint_capacity_keeps_the_installed_certificate() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r8-pin-cap")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, &ca_pem).unwrap();
    let url = server.server_url().to_owned();
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-boot",
        "node-c",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-boot", unix_now()).await);
    delete_csr(&admin, "c-boot").await;
    // The node's key rotated (g2); its certificate is unrecorded and the
    // claim is full of fingerprints expiring strictly LATER than it.
    let g2 = generate_node_client_csr("node-c").unwrap();
    let cert2 = signed_client_cert(&signer, "system:node:node-c", &g2.public_key);
    let not_after = cert_not_after_pem(&cert2);
    let held = claim_cm(&admin, "node-c").await;
    let mut full = NodeClaim::from_config_map(&held.0).unwrap();
    full.cert_fingerprints = (0..MAX_CLAIM_FINGERPRINTS)
        .map(|i| CertFingerprint {
            sha256: format!("{i:064x}"),
            not_after: not_after + 1_000 + i64::try_from(i).unwrap(),
        })
        .collect();
    full.fingerprints_tracked = true;
    full.legacy_owner_migration_pending = false;
    let mut cm = Kube(full.to_config_map(&claim_name("node-c").unwrap()));
    cm.0.metadata = held.0.metadata.clone();
    let rv = admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap()
        .0
        .metadata
        .resource_version;
    let installed_file = dir.join("c2.pem");
    let w2 = cert_client(&url, &ca, &installed_file, &cert2, &g2.key_pem);
    let installed = std::fs::read(&installed_file).unwrap();

    let pinned = pin(
        &admin,
        &ca_pem,
        "node-c",
        &installed,
        (full.owner_generation, &rv),
        unix_now(),
    )
    .await
    .unwrap();
    let stored = claim_of(&admin, "node-c").await.unwrap();
    assert_eq!(stored, pinned.claim);
    assert!(stored.has_fingerprint(&cert_sha256(&cert2)));
    assert_eq!(stored.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(
        !stored.has_fingerprint(&format!("{:064x}", 0)),
        "earliest evicted"
    );

    Box::pin(create_csr_as(&w2, &ctx(), "c-renew", "node-c")).await;
    assert!(reconcile(&admin, &signer, &cfg, "c-renew", unix_now()).await);
    let renew = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    let renewed = issued_pem(&admin, "c-renew").await.unwrap();
    let after = claim_of(&admin, "node-c").await.unwrap();
    assert!(after.has_fingerprint(&cert_sha256(&renewed)));
    assert_eq!(after.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    server.shutdown().await.unwrap();
}

/// R9 P1-1: on a full 64-fingerprint claim, pinning a shorter-lived installed
/// certificate evicts an existing fingerprint whose issued CSR still exists;
/// subsequent backfill (restart / GC) for that evicted CSR MUST NOT evict the
/// newly pinned certificate, and the node's next self-renewal succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backfill_for_evicted_csr_never_evicts_pinned_certificate() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r9-bf-cap")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, &ca_pem).unwrap();
    let url = server.server_url().to_owned();
    let now = unix_now();
    // Bootstrap node-bf and KEEP the issued CSR `c-boot` on the server.
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-boot",
        "node-bf",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-boot", now).await);
    let boot_csr = csr_named(&admin, "c-boot").await;
    let boot_pem = issued_pem(&admin, "c-boot").await.unwrap();
    let evicted_fp = cert_sha256(&boot_pem);
    let evicted_not_after = cert_not_after_pem(&boot_pem);

    // Fill the claim to 64 active fingerprints with `c-boot` as the earliest-
    // expiring entry (so pinning a shorter-lived installed cert evicts it).
    let held = claim_cm(&admin, "node-bf").await;
    let mut full = NodeClaim::from_config_map(&held.0).unwrap();
    full.cert_fingerprints = std::iter::once(CertFingerprint {
        sha256: evicted_fp.clone(),
        not_after: evicted_not_after,
    })
    .chain((1..MAX_CLAIM_FINGERPRINTS).map(|i| CertFingerprint {
        sha256: format!("{i:064x}"),
        not_after: evicted_not_after + 1_000 + i64::try_from(i).unwrap(),
    }))
    .collect();
    full.fingerprints_tracked = true;
    full.legacy_owner_migration_pending = false;
    let mut cm = Kube(full.to_config_map(&claim_name("node-bf").unwrap()));
    cm.0.metadata = held.0.metadata.clone();
    let rv = admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap()
        .0
        .metadata
        .resource_version;

    // Sign a SHORTER-lived installed cert (1800s vs 3600s) and pin it: this
    // evicts `evicted_fp` (`c-boot`) from the 64-entry claim.
    let g2 = generate_node_client_csr("node-bf").unwrap();
    let cert2 = signer
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-bf", vec!["system:nodes".to_owned()])
                .with_validity_secs(1800),
            &g2.public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem;
    let cert2_fp = cert_sha256(&cert2);
    assert!(cert_not_after_pem(&cert2) < evicted_not_after);
    let installed_file = dir.join("bf-c2.pem");
    let w2 = cert_client(&url, &ca, &installed_file, &cert2, &g2.key_pem);
    let installed = std::fs::read(&installed_file).unwrap();
    pin(
        &admin,
        &ca_pem,
        "node-bf",
        &installed,
        (full.owner_generation, &rv),
        now,
    )
    .await
    .unwrap();
    let pinned = claim_of(&admin, "node-bf").await.unwrap();
    assert!(pinned.has_fingerprint(&cert2_fp));
    assert!(!pinned.has_fingerprint(&evicted_fp), "evicted by pin");
    assert_eq!(pinned.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);

    // Restart / GC backfill runs for the still-existing issued CSR `c-boot`:
    // MUST NOT evict the newly pinned certificate `cert2_fp`.
    assert_eq!(
        Box::pin(backfill_issued_claim(&admin, &ctx(), &boot_csr, now)).await,
        ExtendOutcome::Covered
    );
    assert!(reconcile(&admin, &signer, &cfg, "c-boot", now).await);
    let after_bf = claim_of(&admin, "node-bf").await.unwrap();
    assert_eq!(after_bf.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(
        after_bf.has_fingerprint(&cert2_fp),
        "backfill must leave the pinned certificate in the claim"
    );
    assert!(after_bf.expires_at >= evicted_not_after);

    // The node's next self-renewal authenticated with the pinned cert succeeds.
    Box::pin(create_csr_as(&w2, &ctx(), "c-renew", "node-bf")).await;
    assert!(reconcile(&admin, &signer, &cfg, "c-renew", now).await);
    let renew = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    assert!(issued_pem(&admin, "c-renew").await.is_some());
    server.shutdown().await.unwrap();
}

/// Thin [`RkClient`] wrapper that fails CSR `/status` updates (simulating a
/// controller crash after the claim write and before CSR status publication).
struct FailCsrStatus<C> {
    inner: C,
}

impl<C: RkClient> RkClient for FailCsrStatus<C> {
    type Watch = C::Watch;
    type TypedWatch<T: rk_client_api::ResourceObject> = C::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let fail = *subresource == Subresource::Status
            && target.gvr.resource == "certificatesigningrequests";
        async move {
            if fail {
                return Err(ClientError::transport(
                    "simulated crash before CSR status publication",
                ));
            }
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
                .await
        }
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn watch_typed<T: rk_client_api::ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed(ctx, namespace, opts)
    }
}

/// R9 P1-2: on a full 64-fingerprint claim where the installed cert
/// (`presented`) expires earliest, recording the replacement cert during
/// self-renewal protects BOTH `presented` and the replacement from eviction;
/// if the controller crashes between the claim write and CSR status
/// publication, restarting completes the approved CSR instead of marking it
/// `Failed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_self_renewal_at_capacity_keeps_presented_and_completes_on_restart() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r9-sr-cap")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, &ca_pem).unwrap();
    let url = server.server_url().to_owned();
    let now = unix_now();

    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-boot",
        "node-sr",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-boot", now).await);
    delete_csr(&admin, "c-boot").await;

    // Installed cert (`presented`) expires EARLIEST among the 64 active
    // fingerprints in the claim.
    let g1 = generate_node_client_csr("node-sr").unwrap();
    let cert1 = signer
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-sr", vec!["system:nodes".to_owned()])
                .with_validity_secs(1800),
            &g1.public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem;
    let presented_fp = cert_sha256(&cert1);
    let presented_not_after = cert_not_after_pem(&cert1);

    let held = claim_cm(&admin, "node-sr").await;
    let mut full = NodeClaim::from_config_map(&held.0).unwrap();
    full.cert_fingerprints = std::iter::once(CertFingerprint {
        sha256: presented_fp.clone(),
        not_after: presented_not_after,
    })
    .chain((1..MAX_CLAIM_FINGERPRINTS).map(|i| CertFingerprint {
        sha256: format!("{i:064x}"),
        not_after: presented_not_after + 1_000 + i64::try_from(i).unwrap(),
    }))
    .collect();
    full.fingerprints_tracked = true;
    full.legacy_owner_migration_pending = false;
    let mut cm = Kube(full.to_config_map(&claim_name("node-sr").unwrap()));
    cm.0.metadata = held.0.metadata.clone();
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();

    // Node submits a self-renewal authenticated with `cert1` (`presented`).
    let installed_file = dir.join("sr-c1.pem");
    let w1 = cert_client(&url, &ca, &installed_file, &cert1, &g1.key_pem);
    Box::pin(create_csr_as(&w1, &ctx(), "c-renew", "node-sr")).await;

    // Pass 1: controller approves CSR and writes the updated claim, then
    // crashes right before CSR status publication.
    let crashing = FailCsrStatus {
        inner: admin.clone(),
    };
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx(),
            &signer,
            &cfg,
            "c-renew",
            now
        ))
        .await
    );
    let mid_csr = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&mid_csr, "Approved").is_some()
            && condition(&mid_csr, "Failed").is_none()
            && mid_csr.status.certificate.is_none(),
        "approved but interrupted before status publication: {:?}",
        mid_csr.status
    );
    let mid_claim = claim_of(&admin, "node-sr").await.unwrap();
    let req_digest = request_sha256(&mid_csr).unwrap();
    let mid_replacement_pem = &mid_claim
        .issued_recoveries
        .get(&req_digest)
        .expect("replacement recorded in claim before status publication")
        .cert_pem;
    let mid_replacement_fp = cert_sha256(mid_replacement_pem);
    assert_eq!(mid_claim.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(
        mid_claim.has_fingerprint(&presented_fp),
        "presented fingerprint must remain in claim after claim write"
    );
    assert!(
        mid_claim.has_fingerprint(&mid_replacement_fp),
        "replacement fingerprint must remain in claim after claim write"
    );
    assert!(
        !mid_claim.has_fingerprint(&format!("{:064x}", 1_usize)),
        "earliest-expiring OTHER entry must be evicted"
    );

    // Pass 2 (controller restart): completes the approved CSR without marking
    // it `Failed`, and publishes the exact issued certificate already persisted
    // in the claim during Pass 1.
    assert!(reconcile(&admin, &signer, &cfg, "c-renew", now).await);
    let done = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&done, "Denied").is_none() && condition(&done, "Failed").is_none(),
        "{:?}",
        done.status.conditions
    );
    let issued = issued_pem(&admin, "c-renew")
        .await
        .expect("restarted controller must issue the certificate");
    assert_eq!(
        issued, *mid_replacement_pem,
        "restarted controller must publish the exact PEM written into the claim in Pass 1"
    );
    let final_claim = claim_of(&admin, "node-sr").await.unwrap();
    assert!(final_claim.has_fingerprint(&presented_fp));
    assert!(final_claim.has_fingerprint(&cert_sha256(&issued)));
    assert_eq!(final_claim.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    server.shutdown().await.unwrap();
}

/// R10 P1: a node submits its self-renewal CSR while its old certificate is
/// valid; the controller processes the approved CSR AFTER the old certificate
/// expires (writing the replacement cert & recovery entry into the claim and
/// pruning the expired `presented` fingerprint), crashes before CSR status
/// publication, and restarts. The retry must recover and publish the EXACT PEM
/// written into the claim during Pass 1 rather than failing the `presented`
/// check, while a mismatched request or a takeover (new `ownerGeneration`)
/// must NOT recover another request's or generation's PEM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_self_renewal_after_presented_expiry_recovers_exact_pem() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r10-sr-exp")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(7200),
        ..CsrControllerConfig::default()
    };
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, &ca_pem).unwrap();
    let url = server.server_url().to_owned();
    let now = unix_now();

    // 1. Bootstrap node-sr-exp and install a short-lived client cert valid now.
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-boot",
        "node-sr-exp",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-boot", now).await);
    delete_csr(&admin, "c-boot").await;

    let g1 = generate_node_client_csr("node-sr-exp").unwrap();
    let cert1 = signer
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-sr-exp", vec!["system:nodes".to_owned()])
                .with_validity_secs(1800),
            &g1.public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem;
    let presented_fp = cert_sha256(&cert1);
    let presented_not_after = cert_not_after_pem(&cert1);
    let after_old_expiry = presented_not_after + 60;

    let held = claim_cm(&admin, "node-sr-exp").await;
    let mut claim = NodeClaim::from_config_map(&held.0).unwrap();
    claim.cert_fingerprints = vec![CertFingerprint {
        sha256: presented_fp.clone(),
        not_after: presented_not_after,
    }];
    claim.expires_at = presented_not_after;
    claim.fingerprints_tracked = true;
    claim.legacy_owner_migration_pending = false;
    claim.issued_recoveries.clear();
    let mut cm = Kube(claim.to_config_map(&claim_name("node-sr-exp").unwrap()));
    cm.0.metadata = held.0.metadata.clone();
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();

    // Node submits both `c-renew` and a second distinct request `c-renew-other`
    // while `cert1` is still valid over real mTLS.
    let w1 = cert_client(&url, &ca, &dir.join("sr-exp-c1.pem"), &cert1, &g1.key_pem);
    Box::pin(create_csr_as(&w1, &ctx(), "c-renew", "node-sr-exp")).await;
    Box::pin(create_csr_as(&w1, &ctx(), "c-renew-other", "node-sr-exp")).await;
    approve(&admin, "c-renew-other").await;

    // Pass 1: process `c-renew` AFTER `cert1` expired, persist replacement in
    // claim (pruning expired `presented_fp`), crash before CSR status update.
    let crashing = FailCsrStatus {
        inner: admin.clone(),
    };
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx(),
            &signer,
            &cfg,
            "c-renew",
            after_old_expiry,
        ))
        .await
    );
    let mid_csr = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&mid_csr, "Approved").is_some()
            && condition(&mid_csr, "Failed").is_none()
            && mid_csr.status.certificate.is_none(),
        "approved but interrupted before status publication: {:?}",
        mid_csr.status
    );
    let mid_claim = claim_of(&admin, "node-sr-exp").await.unwrap();
    assert!(
        !mid_claim.has_fingerprint(&presented_fp),
        "expired presented fingerprint must be pruned during Pass 1"
    );
    let req_digest = request_sha256(&mid_csr).unwrap();
    let mid_replacement_pem = mid_claim
        .issued_recoveries
        .get(&req_digest)
        .expect("replacement recorded in claim before status publication")
        .cert_pem
        .clone();
    assert!(mid_claim.has_fingerprint(&cert_sha256(&mid_replacement_pem)));

    // Mismatched approved self-renewal (`c-renew-other`, different PKCS#10)
    // MUST NOT recover `c-renew`'s PEM after `presented_fp` was pruned.
    assert!(reconcile(&admin, &signer, &cfg, "c-renew-other", after_old_expiry + 5).await);
    let other_done = csr_named(&admin, "c-renew-other").await;
    assert_denied_claimed(&other_done, "Failed");
    assert!(other_done.status.certificate.is_none());

    // Pass 2 (restart): `c-renew` recovers and publishes the EXACT PEM written
    // into the claim during Pass 1.
    assert!(reconcile(&admin, &signer, &cfg, "c-renew", after_old_expiry + 10).await);
    let done = csr_named(&admin, "c-renew").await;
    assert!(
        condition(&done, "Denied").is_none() && condition(&done, "Failed").is_none(),
        "{:?}",
        done.status.conditions
    );
    let issued = issued_pem(&admin, "c-renew")
        .await
        .expect("restarted controller must publish the recovered certificate");
    assert_eq!(
        issued, mid_replacement_pem,
        "retry must publish the EXACT PEM written into the claim in Pass 1"
    );

    // 2. Takeover (new `ownerGeneration`): an interrupted gen-1 self-renewal
    // MUST NOT recover gen-1's PEM once another owner has taken over the claim.
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-boot-2",
        "node-sr-takeover",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-boot-2", now).await);
    delete_csr(&admin, "c-boot-2").await;

    let g2 = generate_node_client_csr("node-sr-takeover").unwrap();
    let cert2 = signer
        .sign_public_key(
            &LeafCertSpec::client(
                "system:node:node-sr-takeover",
                vec!["system:nodes".to_owned()],
            )
            .with_validity_secs(1800),
            &g2.public_key,
            &SystemClock,
        )
        .unwrap()
        .cert_pem;
    let fp2 = cert_sha256(&cert2);
    let not_after2 = cert_not_after_pem(&cert2);
    let after_expiry2 = not_after2 + 60;

    let held2 = claim_cm(&admin, "node-sr-takeover").await;
    let mut claim2 = NodeClaim::from_config_map(&held2.0).unwrap();
    claim2.cert_fingerprints = vec![CertFingerprint {
        sha256: fp2.clone(),
        not_after: not_after2,
    }];
    claim2.expires_at = not_after2;
    claim2.fingerprints_tracked = true;
    claim2.legacy_owner_migration_pending = false;
    claim2.issued_recoveries.clear();
    let mut cm2 = Kube(claim2.to_config_map(&claim_name("node-sr-takeover").unwrap()));
    cm2.0.metadata = held2.0.metadata.clone();
    admin
        .update_typed(&ctx(), &cm2, &UpdateOptions::default())
        .await
        .unwrap();

    let w2 = cert_client(&url, &ca, &dir.join("sr-exp-c2.pem"), &cert2, &g2.key_pem);
    Box::pin(create_csr_as(
        &w2,
        &ctx(),
        "c-takeover-renew",
        "node-sr-takeover",
    ))
    .await;
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx(),
            &signer,
            &cfg,
            "c-takeover-renew",
            after_expiry2,
        ))
        .await
    );
    let t_mid_claim = claim_of(&admin, "node-sr-takeover").await.unwrap();
    let t_req_digest = request_sha256(&csr_named(&admin, "c-takeover-renew").await).unwrap();
    let t_mid_pem = t_mid_claim
        .issued_recoveries
        .get(&t_req_digest)
        .expect("gen-1 replacement recorded before status crash")
        .cert_pem
        .clone();
    let takeover_at = cert_not_after_pem(&t_mid_pem) + 60;

    // A new bootstrap owner takes over the claim (`owner_generation` 1 -> 2).
    Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "c-new-owner",
        "node-sr-takeover",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "c-new-owner", takeover_at).await);
    let gen2_claim = claim_of(&admin, "node-sr-takeover").await.unwrap();
    assert_eq!(gen2_claim.owner_generation, 2);

    // Even at `after_expiry2 + 10` (while `t_mid_pem` itself would still be
    // unexpired), gen-1's approved CSR MUST fail and NOT recover gen-1's PEM.
    assert!(
        reconcile(
            &admin,
            &signer,
            &cfg,
            "c-takeover-renew",
            after_expiry2 + 10
        )
        .await
    );
    let t_done = csr_named(&admin, "c-takeover-renew").await;
    assert_denied_claimed(&t_done, "Failed");
    assert!(t_done.status.certificate.is_none());
    server.shutdown().await.unwrap();
}

/// `notAfter` (unix seconds) of the first certificate of `pem`.
fn cert_not_after_pem(pem: &str) -> i64 {
    let der = rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    rk_authn::parse_certificate(&der).unwrap().not_after_unix
}

/// R7 P1-2: an R6-persisted claim — tracked (`certFingerprintsTracked`
/// set while recording an UNRELATED operator certificate) but WITHOUT the
/// `legacyOwnerMigrationPending` key — is still pending its one-time owner
/// migration: a non-owner key is denied, the bootstrap owner key (matching
/// `ownerPublicKey`) migrates cleanly (flag persisted `"false"`), and
/// afterwards an unrecorded certificate — even of the owner key — is denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_r6_claim_without_pending_flag_allows_one_owner_migration() {
    let (dir, server, admin) = Box::pin(start_claims_server("claims-r7-r6flag")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(3600),
        ..CsrControllerConfig::default()
    };
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let url = server.server_url().to_owned();

    // R4 era bootstrap of node-q (CSR collected), then an R6 operator
    // issuance recorded with the tracking marker but no pending flag.
    let (_, g1) = Box::pin(create_csr_as(
        &admin,
        &as_bootstrapper(),
        "q-boot",
        "node-q",
    ))
    .await;
    assert!(reconcile(&admin, &signer, &cfg, "q-boot", unix_now()).await);
    let cert1 = issued_pem(&admin, "q-boot").await.unwrap();
    delete_csr(&admin, "q-boot").await;
    downgrade_claim_to_r4(&admin, "node-q").await;
    Box::pin(create_csr_as(&admin, &ctx(), "op-node-q", "node-q")).await;
    approve(&admin, "op-node-q").await;
    assert!(reconcile(&admin, &signer, &cfg, "op-node-q", unix_now()).await);
    let op_pem = issued_pem(&admin, "op-node-q").await.unwrap();
    let mut cm = claim_cm(&admin, "node-q").await;
    let data = cm.0.data.as_mut().unwrap();
    assert_eq!(
        data.get(CLAIM_KEY_FINGERPRINTS_TRACKED).map(String::as_str),
        Some("true")
    );
    data.remove(CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING);
    admin
        .update_typed(&ctx(), &cm, &UpdateOptions::default())
        .await
        .unwrap();
    let r6 = claim_of(&admin, "node-q").await.unwrap();
    assert_eq!(migration_pending_flag(&admin, "node-q").await, None);
    assert!(r6.fingerprints_tracked && r6.has_fingerprint(&cert_sha256(&op_pem)));
    assert!(!r6.has_fingerprint(&cert_sha256(&cert1)));
    assert!(r6.is_legacy(), "absent flag => pending, even when tracked");

    // 1. A non-owner key pair is still denied (no write).
    let intruder_key = generate_node_client_csr("node-q").unwrap();
    let intruder_cert = signed_client_cert(&signer, "system:node:node-q", &intruder_key.public_key);
    let intruder = cert_client(
        &url,
        &ca,
        &dir.join("intruder.pem"),
        &intruder_cert,
        &intruder_key.key_pem,
    );
    Box::pin(create_csr_as(&intruder, &ctx(), "q-intruder", "node-q")).await;
    assert!(reconcile(&admin, &signer, &cfg, "q-intruder", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "q-intruder").await, "Denied");
    assert_eq!(claim_of(&admin, "node-q").await.unwrap(), r6);
    assert_eq!(migration_pending_flag(&admin, "node-q").await, None);

    // 2. The bootstrap owner key completes its one-time migration.
    let w1 = cert_client(&url, &ca, &dir.join("q1.pem"), &cert1, &g1.key_pem);
    Box::pin(create_csr_as(&w1, &ctx(), "q-renew", "node-q")).await;
    assert!(reconcile(&admin, &signer, &cfg, "q-renew", unix_now()).await);
    let renew = csr_named(&admin, "q-renew").await;
    assert!(
        condition(&renew, "Denied").is_none() && condition(&renew, "Failed").is_none(),
        "{:?}",
        renew.status.conditions
    );
    let renewed = issued_pem(&admin, "q-renew").await.unwrap();
    let migrated = claim_of(&admin, "node-q").await.unwrap();
    assert!(!migrated.is_legacy());
    for pem in [&cert1, &op_pem, &renewed] {
        assert!(migrated.has_fingerprint(&cert_sha256(pem)));
    }
    assert_eq!(
        (migrated.owner_generation, migrated.csr_uid.as_str()),
        (r6.owner_generation, r6.csr_uid.as_str())
    );
    assert_eq!(
        migration_pending_flag(&admin, "node-q").await.as_deref(),
        Some("false")
    );

    // 3. Afterwards an unrecorded certificate — even of the owner key —
    // is denied.
    let cert1b = signed_client_cert(&signer, "system:node:node-q", &g1.public_key);
    let w1b = cert_client(&url, &ca, &dir.join("q1b.pem"), &cert1b, &g1.key_pem);
    Box::pin(create_csr_as(&w1b, &ctx(), "q-again", "node-q")).await;
    assert!(reconcile(&admin, &signer, &cfg, "q-again", unix_now()).await);
    assert_denied_claimed(&csr_named(&admin, "q-again").await, "Denied");
    assert_eq!(claim_of(&admin, "node-q").await.unwrap(), migrated);
    server.shutdown().await.unwrap();
}

/// R5 P1-2: recovery records are keyed by request digest. The agent's
/// renewal was issued, then it went down before installing it; an
/// operator meanwhile approved ANOTHER certificate for the same node; the
/// renewal CSR was garbage-collected and the old certificate expired. On
/// restart the agent re-creates its EXACT persisted renewal request and
/// still recovers its EXACT renewed certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_is_recovered_after_a_later_operator_issuance_for_the_node() {
    let dir = test_dir("recover-multi");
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
    let cfg = agent_config(&url, &ca, "node-w", &dir, "10.244.10.0/24", 0.7);
    let a = Box::pin(start_agent(cfg.clone())).await.unwrap();
    eventually("node-w Ready", WAIT, || node_ready(&admin, "node-w")).await;

    // Renewal persisted + submitted over mTLS and issued; the agent goes
    // down before installing it.
    let pending = Box::pin(submit_enrollment(
        a.client(),
        &cfg.data_dir,
        "node-w",
        cfg.cert_expiration,
    ))
    .await
    .unwrap();
    let renewed = eventually("renewal issued", WAIT, || {
        issued_pem(&admin, &pending.csr_name)
    })
    .await;
    let renewal = csr_named(&admin, &pending.csr_name).await;
    assert!(a.shutdown().await.is_none());

    // An operator approves another certificate for node-w meanwhile.
    let (operator_pem, _) = Box::pin(operator_issued(&admin, "op-node-w", "node-w")).await;
    let operator_csr = csr_named(&admin, "op-node-w").await;
    let claim = claim_of(&admin, "node-w").await.unwrap();
    assert_eq!(recovery_pem(&claim, &operator_csr), Some(operator_pem));
    assert_eq!(
        recovery_pem(&claim, &renewal),
        Some(renewed.clone()),
        "the later issuance must not displace the renewal's record"
    );

    // While down: both CSRs garbage-collected, the old certificate expired.
    delete_csr(&admin, &pending.csr_name).await;
    delete_csr(&admin, "op-node-w").await;
    let old = generate_node_client_csr("node-w").unwrap();
    let past = FixedClock::new(unix_now() - 7200);
    let expired = rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &past)
        .unwrap()
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-w", vec!["system:nodes".to_owned()])
                .with_validity_secs(600),
            &old.public_key,
            &past,
        )
        .unwrap();
    write_client_cert(&cfg.client_cert_path(), &expired.cert_pem, &old.key_pem).unwrap();

    // Restart: the EXACT persisted renewal request recovers its cert.
    let r = Box::pin(start_agent(cfg.clone())).await.unwrap();
    let again = csr_named(&admin, &pending.csr_name).await;
    assert_eq!(condition(&again, "Approved"), Some(REASON_RECOVERED));
    assert_eq!(
        again.status.certificate.as_deref(),
        Some(renewed.as_bytes())
    );
    assert_eq!(
        r.rotation().current().unwrap().serial_hex,
        inspect_client_cert(&renewed, "node-w").unwrap().serial_hex
    );
    let on_disk = std::fs::read_to_string(cfg.client_cert_path()).unwrap();
    assert!(on_disk.starts_with(renewed.trim_end()) && on_disk.contains(pending.key_pem.trim()));
    eventually("node-w Ready", WAIT, || node_ready(&admin, "node-w")).await;
    assert!(r.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// R5 P1-3: a well-formed claim `ConfigMap` naming ANOTHER node never
/// covers an issued certificate: backfill is stale (the claim is neither
/// rewritten to this node nor extended) and GC refuses to delete the
/// still-valid issued request until a claim of the right node covers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_never_backfills_a_claim_naming_another_node() {
    let (_dir, server, admin) = Box::pin(start_claims_server("gc-wrong-node")).await;
    let signer = server.pki().signing_ca().unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(4 * 3600),
        ..CsrControllerConfig::default()
    };
    let legacy = Box::pin(legacy_issued_csr(
        &admin,
        &signer,
        "wn-gc",
        "node-wn",
        2 * 3600,
    ))
    .await;
    let claim = claim_name("node-wn").unwrap();
    let foreign = NodeClaim {
        node: "node-other".to_owned(),
        csr_uid: "someone-else".to_owned(),
        expires_at: unix_now() + 60,
        claimed_at: 1,
        owner_generation: 1,
        owner_public_key: "ab".repeat(32),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    let written = Box::pin(admin.create_typed(
        &ctx(),
        &Kube::new(foreign.to_config_map(&claim)),
        &CreateOptions::default(),
    ))
    .await
    .unwrap();
    assert_eq!(claim_of(&admin, "node-wn").await, Some(foreign.clone()));

    let not_after = cert_not_after(&legacy);
    let gc_at = completed_gc_at(&legacy);
    assert!(gc_at < not_after && gc_due(&legacy, gc_at, &cfg));
    assert!(!gc(&admin, &cfg, &legacy, gc_at).await);
    assert_eq!(
        csr_named(&admin, "wn-gc").await.metadata.uid,
        legacy.metadata.uid
    );
    let after = get::<Kube<ConfigMap>>(&admin, Some(CLAIM_NAMESPACE), &claim)
        .await
        .unwrap();
    assert_eq!(after.0.data, written.0.data, "never rewritten / extended");
    assert_eq!(
        after
            .0
            .data
            .as_ref()
            .unwrap()
            .get(CLAIM_KEY_NODE)
            .map(String::as_str),
        Some("node-other")
    );

    // Once the foreign claim is removed, GC backfills the right node's
    // claim and only then deletes.
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<ConfigMap>::gvr(),
                NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
                &claim,
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let current = csr_named(&admin, "wn-gc").await;
    assert!(gc(&admin, &cfg, &current, gc_at).await);
    let backfilled = claim_of(&admin, "node-wn").await.unwrap();
    assert_eq!(backfilled.node, "node-wn");
    assert!(backfilled.expires_at >= not_after);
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
        .gated_output()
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

/// A network namespace (a worker node's or a Pod's) held open by a
/// `sleep` child of `unshare -n`.
struct Netns {
    holder: std::process::Child,
    pid: String,
}

impl Netns {
    fn new() -> Self {
        let holder = std::process::Command::new("unshare")
            .args(["-n", "sleep", "3600"])
            .gated_spawn()
            .unwrap();
        let pid = holder.id().to_string();
        let own = std::fs::read_link("/proc/self/ns/net").unwrap();
        let path = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + WAIT;
        while std::fs::read_link(&path).ok().is_none_or(|p| p == own) {
            assert!(Instant::now() < deadline, "netns never appeared");
            std::thread::sleep(Duration::from_millis(10));
        }
        let ns = Self { holder, pid };
        ns.ip(&["link", "set", "lo", "up"]);
        ns
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/{}/ns/net", self.pid))
    }

    /// Runs `args` inside this network namespace.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut cmd = vec!["nsenter", "-t", self.pid.as_str(), "-n"];
        cmd.extend_from_slice(args);
        sh(&cmd)
    }

    fn ip(&self, args: &[&str]) -> String {
        let mut cmd = vec!["ip"];
        cmd.extend_from_slice(args);
        self.run(&cmd).unwrap_or_else(|e| panic!("{e}"))
    }

    /// A router: IPv4 forwarding on, reverse-path filtering off.
    fn make_router(&self) {
        self.run(&[
            "sh",
            "-c",
            "echo 1 > /proc/sys/net/ipv4/ip_forward && \
             echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter && \
             echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter",
        ])
        .unwrap();
    }

    /// A veth pair `here_if` (`here_cidr`, in `self`) <-> `there_if`
    /// (`there_cidr`, in `there`).
    fn veth(&self, here_if: &str, here_cidr: &str, there: &Self, there_if: &str, there_cidr: &str) {
        self.ip(&[
            "link",
            "add",
            here_if,
            "type",
            "veth",
            "peer",
            "name",
            there_if,
            "netns",
            there.pid.as_str(),
        ]);
        self.ip(&["addr", "add", here_cidr, "dev", here_if]);
        self.ip(&["link", "set", here_if, "up"]);
        there.ip(&["addr", "add", there_cidr, "dev", there_if]);
        there.ip(&["link", "set", there_if, "up"]);
    }
}

impl Drop for Netns {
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

/// `GET` from `from` to `to` until `200 <want>` (`Ok`), or the last
/// result once `timeout` elapsed (`Err`).
async fn get_until_200(
    from: &Path,
    to: SocketAddrV4,
    want: &str,
    timeout: Duration,
) -> Result<(), Result<(u16, String), String>> {
    let deadline = Instant::now() + timeout;
    loop {
        let p = from.to_path_buf();
        let got = tokio::task::spawn_blocking(move || http_get_from_netns(&p, to))
            .await
            .unwrap();
        if got == Ok((200, want.to_owned())) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(got);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// One `GET` from `from` to `to` (blocking pool).
async fn get_once(from: &Path, to: SocketAddrV4) -> Result<(u16, String), String> {
    let p = from.to_path_buf();
    tokio::task::spawn_blocking(move || http_get_from_netns(&p, to))
        .await
        .unwrap()
}

/// R3 P1-4: a ROUTED two-worker topology of four real network namespaces:
///
/// ```text
/// pod-a-netns 10.244.1.2/24 --veth-- 10.244.1.1/24 node-a-netns 172.30.0.1/30
///                                                        |  inter-worker veth
/// pod-b-netns 10.244.2.2/24 --veth-- 10.244.2.1/24 node-b-netns 172.30.0.2/30
/// ```
///
/// Each Pod netns is attached ONLY to its own worker's netns; the workers
/// are connected only by the dedicated inter-worker link with static routes
/// (`10.244.2.0/24 via 172.30.0.2` on node-a, `10.244.1.0/24 via
/// 172.30.0.1` on node-b) and IPv4 forwarding. Each agent's `rk-proxy`
/// programs the KERNEL `nf_tables` of its own worker netns
/// (`AgentProxy::NftablesInNetns`) from the EndpointSlices of the server's
/// production controller. `pod-a` reaches `pod-b` over HTTP (a) at its Pod
/// IP and (b) at the Service's ClusterIP, DNAT-ed in node-a-netns, both
/// across node-a -> node-b. Removing node-a's inter-worker route makes BOTH
/// fail (the traffic really crossed that link); restoring it heals both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_netns_pod_to_pod_ip_and_cluster_ip_via_kernel_nftables() {
    const TEST: &str = "real_netns_pod_to_pod_ip_and_cluster_ip_via_kernel_nftables";
    const ROUTE_A_TO_B: [&str; 5] = ["route", "add", "10.244.2.0/24", "via", "172.30.0.2"];
    if !require_netns(TEST) {
        return;
    }
    must(&["ip", "link", "set", "lo", "up"]);

    // The two worker network namespaces and their routed inter-worker link.
    let (node_a, node_b) = (Netns::new(), Netns::new());
    node_a.make_router();
    node_b.make_router();
    node_a.veth("rk-ab", "172.30.0.1/30", &node_b, "rk-ba", "172.30.0.2/30");
    node_a.ip(&ROUTE_A_TO_B);
    node_b.ip(&["route", "add", "10.244.1.0/24", "via", "172.30.0.1"]);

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
    // Each worker's rk-proxy programs the kernel nf_tables of ITS netns.
    let mut cfg_a = agent_config(&url, &ca, "node-a", &dir, "10.244.1.0/24", 0.7);
    cfg_a.proxy = AgentProxy::NftablesInNetns(node_a.path());
    let a = Box::pin(start_agent(cfg_a)).await.unwrap();
    let mut cfg_b = agent_config(&url, &ca, "node-b", &dir, "10.244.2.0/24", 0.7);
    cfg_b.proxy = AgentProxy::NftablesInNetns(node_b.path());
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
    assert_eq!(
        (ip_a, ip_b),
        (Ipv4Addr::new(10, 244, 1, 2), Ipv4Addr::new(10, 244, 2, 2))
    );
    let vip = Box::pin(create_service(&admin, "web-b", ("pod", "pod-b"))).await;
    eprintln!("{TEST}: pod-a {ip_a}, pod-b {ip_b}, Service web-b ClusterIP {vip}");

    // Each Pod netns hangs off ONLY its own worker netns.
    let (pod_a, pod_b) = (Netns::new(), Netns::new());
    node_a.veth(
        "rk-pa",
        "10.244.1.1/24",
        &pod_a,
        "eth0",
        &format!("{ip_a}/24"),
    );
    pod_a.ip(&["route", "add", "default", "via", "10.244.1.1"]);
    node_b.veth(
        "rk-pb",
        "10.244.2.1/24",
        &pod_b,
        "eth0",
        &format!("{ip_b}/24"),
    );
    pod_b.ip(&["route", "add", "default", "via", "10.244.2.1"]);
    serve_in_netns(&pod_b.path(), SocketAddrV4::new(ip_b, 8080), "pod-b");
    eprintln!(
        "{TEST}: node-a-netns routes:\n{}node-b-netns routes:\n{}",
        node_a.ip(&["-4", "route", "show"]),
        node_b.ip(&["-4", "route", "show"])
    );

    // (1) Pod A -> Pod B at its Pod IP: node-a -> node-b -> pod-b.
    let direct = SocketAddrV4::new(ip_b, 8080);
    let from_a = pod_a.path();
    assert_eq!(
        get_until_200(&from_a, direct, "pod-b", WAIT).await,
        Ok(()),
        "pod-a -> pod-b Pod IP"
    );

    // (2) Pod A -> ClusterIP: kernel DNAT in node-a-netns (node-a's
    //     rk-proxy), then routed node-a -> node-b -> pod-b.
    for (name, agent) in [("node-a", &a), ("node-b", &b)] {
        assert!(
            tokio::time::timeout(WAIT, agent.proxy().unwrap().wait_synced())
                .await
                .unwrap(),
            "{name} proxy must sync"
        );
    }
    let via_vip = get_until_200(&from_a, vip, "pod-b", WAIT).await;
    let ruleset_a = node_a.run(&["nft", "list", "ruleset"]).unwrap();
    assert_eq!(
        via_vip,
        Ok(()),
        "pod-a -> ClusterIP {vip} -> pod-b; node-a-netns kernel ruleset:\n{ruleset_a}"
    );
    let table = format!("table inet {RUSTKUBE_TABLE}");
    assert!(
        ruleset_a.contains(&table),
        "node-a's rk-proxy must have programmed node-a-netns' KERNEL nf_tables:\n{ruleset_a}"
    );
    assert!(
        node_b
            .run(&["nft", "list", "ruleset"])
            .unwrap()
            .contains(&table),
        "node-b's rk-proxy programs node-b-netns"
    );
    assert!(
        !must(&["nft", "list", "ruleset"]).contains(&table),
        "the control-plane / test namespace carries no dataplane rules"
    );
    eprintln!(
        "{TEST}: HTTP 200 from pod-b via Pod IP {direct} and via ClusterIP {vip} \
         (kernel DNAT in node-a-netns), routed node-a-netns -> node-b-netns"
    );

    // (3) Negative proof: without node-a's inter-worker route BOTH fail ...
    node_a.ip(&["route", "del", "10.244.2.0/24", "via", "172.30.0.2"]);
    let (no_route_ip, no_route_vip) = (
        get_once(&from_a, direct).await,
        get_once(&from_a, vip).await,
    );
    eprintln!(
        "{TEST}: inter-worker route removed: Pod IP -> {no_route_ip:?}; ClusterIP -> \
         {no_route_vip:?}"
    );
    assert!(no_route_ip.is_err(), "Pod IP must fail without the route");
    assert!(
        no_route_vip.is_err(),
        "ClusterIP must fail without the route"
    );
    // ... and restoring it heals both.
    node_a.ip(&ROUTE_A_TO_B);
    assert_eq!(
        get_until_200(&from_a, direct, "pod-b", WAIT).await,
        Ok(()),
        "Pod IP after restoring the route"
    );
    assert_eq!(
        get_until_200(&from_a, vip, "pod-b", WAIT).await,
        Ok(()),
        "ClusterIP after restoring the route"
    );
    eprintln!("{TEST}: inter-worker route restored: Pod IP and ClusterIP HTTP 200 again");

    drop((pod_a, pod_b));
    assert!(a.shutdown().await.is_none());
    assert!(b.shutdown().await.is_none());
    server.shutdown().await.unwrap();
    drop((node_a, node_b));
}

// --- Upstream-style join with a pre-minted node kubeconfig ---------------

/// Registration taint of the K3s-interop worker (`--register-with-taints`).
const INTEROP_TAINT: &str = "rustkube.io/interop";

/// Writes `<dir>/<node>.kubeconfig` (+ its certificate / key files) the way
/// an operator hands a K3s / kubeadm node its credential: server, cluster
/// CA and the node's client certificate + key as FILE references.
fn write_node_kubeconfig(
    dir: &Path,
    server: &str,
    ca: &Path,
    node: &str,
    cert_pem: &str,
    key_pem: &str,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let (cert, key) = (
        dir.join(format!("{node}.crt")),
        dir.join(format!("{node}.key")),
    );
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let kubeconfig = dir.join(format!("{node}.kubeconfig"));
    let yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: upstream\n  cluster:\n    \
         server: {server}\n    certificate-authority: {ca}\nusers:\n- name: {node}\n  user:\n    \
         client-certificate: {cert}\n    client-key: {key}\ncontexts:\n- name: {node}\n  \
         context:\n    cluster: upstream\n    user: {node}\ncurrent-context: {node}\n",
        ca = ca.display(),
        cert = cert.display(),
        key = key.display(),
    );
    std::fs::write(&kubeconfig, yaml).unwrap();
    std::fs::set_permissions(&kubeconfig, std::fs::Permissions::from_mode(0o600)).unwrap();
    kubeconfig
}

/// A hostNetwork Pod pinned (via `nodeSelector`, so through the scheduler)
/// to `node`, tolerating [`INTEROP_TAINT`] only when `tolerate`.
fn interop_pod(name: &str, node: &str, tolerate: bool) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            host_network: true,
            automount_service_account_token: Some(false),
            node_selector: Some(BTreeMap::from([(
                "kubernetes.io/hostname".to_owned(),
                node.to_owned(),
            )])),
            tolerations: if tolerate {
                vec![Toleration {
                    key: INTEROP_TAINT.to_owned(),
                    operator: "Equal".to_owned(),
                    value: "k3s".to_owned(),
                    effect: "NoSchedule".to_owned(),
                    toleration_seconds: None,
                }]
            } else {
                Vec::new()
            },
            containers: Some(vec![Container {
                name: "app".to_owned(),
                image: "registry.k8s.io/pause:3.10".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// `first-pod-on-k3s-node`, hermetic half: the control plane runs in
/// agent-join mode with ZERO bootstrap tokens (like K3s, nothing
/// auto-approves a bootstrap CSR); an operator mints the node's client
/// certificate (an approved `kube-apiserver-client-kubelet` CSR signed by
/// the cluster CA) and hands the agent a plain node kubeconfig
/// (`--kubeconfig`). The agent registers a TAINTED and labelled Node,
/// heartbeats its Lease, runs a tolerating hostNetwork Pod the scheduler
/// placed on it to Ready (a non-tolerating one stays unscheduled), never
/// enrolls or rotates (no CSR as `system:node:<name>`, no `pki/` state),
/// refuses a kubeconfig for another node before any request, and a node
/// deleted by the operator (deregistration) stays deleted once the agent
/// stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_kubeconfig_joins_a_tainted_labelled_worker_without_enrollment() {
    let dir = test_dir("node-kubeconfig");
    let server = Box::pin(SingleNodeServer::start(join_config(&dir, Vec::new())))
        .await
        .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let node = "k3s-w1";
    let user = format!("system:node:{node}");
    let (cert_pem, key_pem) = Box::pin(operator_issued(&admin, "op-k3s-w1", node)).await;
    let kubeconfig =
        write_node_kubeconfig(&dir, server.server_url(), &ca, node, &cert_pem, &key_pem);
    let csrs_before = csrs_by(&admin, &user).await;

    let mut cfg = AgentConfig::new(BootstrapSource::NodeKubeconfig(kubeconfig.clone()), node);
    cfg.data_dir = dir.join(node);
    cfg.runtime = AgentRuntime::Fake;
    cfg.lease_renew_interval = Some(Duration::from_millis(300));
    cfg.taints = vec![TaintSpec {
        key: INTEROP_TAINT.to_owned(),
        value: "k3s".to_owned(),
        effect: "NoSchedule".to_owned(),
    }];
    cfg.labels = BTreeMap::from([("rustkube.io/pool".to_owned(), "interop".to_owned())]);
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    assert_eq!(agent.cert_path(), kubeconfig.as_path());
    // (`pki/` may hold the kubelet endpoint's serving pair.)
    let pki = dir.join(node).join("pki");
    for enrollment in [
        rustkube::agent::CLIENT_CERT_FILE,
        PENDING_ENROLLMENT_FILE,
        ENROLL_LOCK_FILE,
    ] {
        assert!(
            !pki.join(enrollment).exists(),
            "a static credential writes no enrollment state ({enrollment})"
        );
    }

    // Node Ready (and no longer not-ready-tainted), with the registration
    // taint and labels.
    let n = eventually("k3s-w1 Ready", WAIT, || node_ready(&admin, node)).await;
    assert!(
        n.spec
            .taints
            .iter()
            .any(|t| t.key == INTEROP_TAINT && t.value == "k3s" && t.effect == "NoSchedule"),
        "{:?}",
        n.spec.taints
    );
    let labels = n.metadata.labels.clone().unwrap_or_default();
    assert_eq!(
        labels.get("rustkube.io/pool").map(String::as_str),
        Some("interop")
    );
    assert_eq!(
        labels.get("kubernetes.io/hostname").map(String::as_str),
        Some(node)
    );

    // Lease heartbeat.
    let first = eventually("k3s-w1 Lease", WAIT, || lease_renew(&admin, node)).await;
    eventually("k3s-w1 Lease renewal", WAIT, || async {
        let now = lease_renew(&admin, node).await;
        (now.is_some() && now.as_ref() != Some(&first)).then_some(())
    })
    .await;

    // A tolerating hostNetwork Pod is scheduled onto the tainted node and
    // reaches Ready with a container ID; a non-tolerating one does not land.
    for (name, tolerate) in [("interop", true), ("intolerant", false)] {
        admin
            .create_typed(
                &ctx(),
                &interop_pod(name, node, tolerate),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }
    let p = eventually("interop Pod Ready", WAIT, || async {
        let p = running_on(&admin, "interop").await?;
        let ready = p
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True");
        ready.then_some(p)
    })
    .await;
    assert_eq!(p.spec.node_name, node);
    assert_eq!(p.status.host_ip, "127.0.0.1");
    assert_eq!(p.status.pod_ip, p.status.host_ip, "hostNetwork pod IP");
    let c = p.status.container_statuses.first().unwrap();
    assert!(c.ready && c.started == Some(true), "{c:?}");
    assert!(c.container_id.starts_with("rustkube://"), "{c:?}");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let intolerant: Kube<Pod> = get(&admin, Some(NS), "intolerant").await.unwrap();
    assert!(
        intolerant.0.spec.node_name.is_empty(),
        "a Pod without the toleration must not land on the tainted node"
    );

    // Static credential: never rotated, no CSR ever submitted as the node.
    agent.rotate_now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(agent.rotation().rotations(), 0);
    assert_eq!(agent.rotation().failures(), 0);
    assert_eq!(csrs_by(&admin, &user).await, csrs_before);
    assert!(agent.kubelet_ready());

    // A kubeconfig for another node is refused before any request.
    let mut other = AgentConfig::new(BootstrapSource::NodeKubeconfig(kubeconfig), "k3s-w2");
    other.data_dir = dir.join("k3s-w2");
    let err = Box::pin(start_agent(other)).await.unwrap_err().to_string();
    assert!(err.contains("system:node:k3s-w2"), "{err}");
    assert!(
        get::<Kube<Node>>(&admin, None, "k3s-w2")
            .await
            .is_err_and(|e| e.is_not_found())
    );

    // Clean stop + operator deregistration.
    assert!(agent.shutdown().await.is_none());
    admin
        .delete_typed::<Kube<Node>>(
            &ctx(),
            NamespaceScope::Cluster,
            node,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        get::<Kube<Node>>(&admin, None, node)
            .await
            .is_err_and(|e| e.is_not_found()),
        "a stopped agent never re-registers its Node"
    );
    server.shutdown().await.unwrap();
}

/// Non-empty `spec.podCIDR` of Node `name`.
async fn pod_cidr_of(admin: &RemoteClient, name: &str) -> Option<String> {
    let n: Kube<Node> = get(admin, None, name).await.ok()?;
    Some(n.0.spec.pod_cidr).filter(|c| !c.is_empty())
}

/// F-104 Node IPAM + the worker default pod network: the server's own Node
/// and a standalone agent registering WITHOUT `--pod-cidr` get distinct
/// `/24` blocks of `--pod-cidr` (the server's the first, where its old
/// host-local range started); the worker's network task, over the agent's
/// own `system:node` mTLS identity, writes the default conflist over the
/// worker's block (routes off: no netlink here) and quiesces it while
/// another Node collides (F-158); a block is reused only after its Node is
/// deleted, and a podCIDR set at registration is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_ipam_assigns_distinct_pod_cidrs_and_the_worker_writes_its_conflist() {
    use rk_informer::ShutdownController;
    use rustkube_server_single::node_network::{
        ConflistMode, Masquerade, NodeNetworkConfig, run as run_node_network,
    };

    let dir = test_dir("ipam");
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

    let mut cfg = agent_config(&url, &ca, "node-a", &dir, "10.244.99.0/24", 0.7);
    cfg.pod_cidr = None;
    let a = Box::pin(start_agent(cfg)).await.unwrap();
    let cp = eventually("cp podCIDR", WAIT, || pod_cidr_of(&admin, "cp")).await;
    let wa = eventually("node-a podCIDR", WAIT, || pod_cidr_of(&admin, "node-a")).await;
    assert_eq!(cp, "10.244.0.0/24");
    assert_eq!(wa, "10.244.1.0/24");
    eventually("node-a Ready", WAIT, || node_ready(&admin, "node-a")).await;

    // The worker's default network, as `rustkube agent` runs it.
    let net_cfg = |data: &Path| NodeNetworkConfig {
        node_name: "node-a".to_owned(),
        data_dir: data.to_path_buf(),
        conflist: ConflistMode::Follow,
        routes: false,
        masquerade: Masquerade::Off,
        // F-141: the conflist is written only for one node block of
        // the trusted policy (the server's default 10.244.0.0/16, /24).
        pod_network: Some(
            rustkube_server_single::node_ipam::NodeCidrPolicy::new(
                "10.244.0.0/16".parse().unwrap(),
                24,
            )
            .unwrap(),
        ),
        component: "rustkube-agent",
        backend: rustkube_server_single::pod_overlay::PodNetworkBackend::HostGw,
        vxlan: rustkube_server_single::pod_overlay::VxlanSettings::default(),
        add_gate: None,
        underlay: None,
        advert: None,
    };
    let data = dir.join("node-a-net");
    let net = ShutdownController::new();
    let task = tokio::spawn(Box::pin(run_node_network(
        a.client().clone(),
        net_cfg(&data),
        net.signal(),
    )));
    let conflist = data.join("cni/net.d/10-rustkube.conflist");
    let raw = eventually("node-a conflist", WAIT, || {
        let p = conflist.clone();
        async move { std::fs::read_to_string(p).ok() }
    })
    .await;
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["plugins"][0]["type"], "ptp");
    assert_eq!(v["plugins"][0]["ipam"]["type"], "host-local");
    // Pod sources survive cross-node traffic (`pod_masq` owns egress SNAT).
    assert_eq!(v["plugins"][0]["ipMasq"], false);
    assert_eq!(
        v["plugins"][0]["ipam"]["ranges"][0][0]["subnet"],
        "10.244.1.0/24"
    );
    assert_eq!(
        v["plugins"][0]["ipam"]["dataDir"],
        data.join("cni/ipam").display().to_string()
    );
    assert_eq!(v["plugins"][1]["type"], "portmap");
    // F-158: the RUNNING worker stops new CNI ADDs once another Node
    // claims its block (its conflist removed, leases kept) and resumes
    // once the collision is gone.
    let mut ghost = Node::default();
    ghost.metadata.name = "ghost".to_owned();
    ghost.spec.pod_cidr = "10.244.1.0/24".to_owned();
    ghost.spec.pod_cidrs = vec!["10.244.1.0/24".to_owned()];
    admin
        .create_typed(&ctx(), &Kube::new(ghost), &CreateOptions::default())
        .await
        .unwrap();
    eventually("node-a quiesced", WAIT, || {
        let p = conflist.clone();
        async move { (!p.exists()).then_some(()) }
    })
    .await;
    admin
        .delete_typed::<Kube<Node>>(
            &ctx(),
            NamespaceScope::Cluster,
            "ghost",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("node-a conflist rewritten", WAIT, || {
        let p = conflist.clone();
        async move { p.exists().then_some(()) }
    })
    .await;
    net.shutdown();
    task.await.unwrap();

    // A podCIDR set at registration is kept (and never handed out).
    let cfg_b = agent_config(&url, &ca, "node-b", &dir, "10.244.2.0/24", 0.7);
    let b = Box::pin(start_agent(cfg_b)).await.unwrap();
    eventually("node-b Ready", WAIT, || node_ready(&admin, "node-b")).await;
    assert_eq!(
        pod_cidr_of(&admin, "node-b").await.as_deref(),
        Some("10.244.2.0/24")
    );

    // F-158: a network pass that finds its Node deleted (an empty range)
    // quiesces too; before F-158 it skipped the pass and the stale
    // conflist kept handing out node-a's block. (Its own task over the
    // admin client outlives node-a's agent.)
    let data2 = dir.join("node-a-net2");
    let conflist2 = data2.join("cni/net.d/10-rustkube.conflist");
    let net2 = ShutdownController::new();
    let task2 = tokio::spawn(Box::pin(run_node_network(
        admin.clone(),
        net_cfg(&data2),
        net2.signal(),
    )));
    eventually("node-a conflist (second network task)", WAIT, || {
        let p = conflist2.clone();
        async move { p.exists().then_some(()) }
    })
    .await;

    // No reuse while node-a exists; its block is free once it is deleted.
    assert!(a.shutdown().await.is_none());
    admin
        .delete_typed::<Kube<Node>>(
            &ctx(),
            NamespaceScope::Cluster,
            "node-a",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("node-a gone", WAIT, || async {
        get::<Kube<Node>>(&admin, None, "node-a")
            .await
            .is_err_and(|e| e.is_not_found())
            .then_some(())
    })
    .await;
    eventually("node-a quiesced once its Node was deleted", WAIT, || {
        let p = conflist2.clone();
        async move { (!p.exists()).then_some(()) }
    })
    .await;
    net2.shutdown();
    task2.await.unwrap();
    let mut cfg_c = agent_config(&url, &ca, "node-c", &dir, "unused", 0.7);
    cfg_c.pod_cidr = None;
    let c = Box::pin(start_agent(cfg_c)).await.unwrap();
    let wc = eventually("node-c podCIDR", WAIT, || pod_cidr_of(&admin, "node-c")).await;
    assert_eq!(wc, "10.244.1.0/24", "node-a's released block");
    assert!(b.shutdown().await.is_none());
    assert!(c.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// Wave 5 Issue 4: safe migration flow for an imported pre-existing `Node`
/// preserving both the `NodeIdentityAlreadyClaimed` bootstrap protection AND
/// live `selfnodeclient` certificate rotation:
///
/// 1. A pre-existing imported `Node` with stale K3s status (`Ready=True` with
///    an old `lastHeartbeatTime` and K3s `kubeletVersion`) already reports
///    `Ready` before any RustKube worker joins, so `Ready` alone is NOT a valid
///    join signal.
/// 2. A bootstrap-token CSR for the pre-existing node name is still Denied
///    with `NodeIdentityAlreadyClaimed` (identity protection preserved) and
///    points operators at the CSR pre-seed path.
/// 3. An operator (`system:masters`) submitting and approving a
///    `kubernetes.io/kube-apiserver-client-kubelet` CSR for that node gets a
///    signed certificate AND establishes the durable `rk-node-claim-*` record.
/// 4. Pre-seeding `<data-dir>/pki/kubelet-client-current.pem` with that
///    operator-approved certificate + key lets `rustkube agent` join with the
///    preserved `Node` UID, publish a fresh post-join signal (strictly newer
///    `Ready` `lastHeartbeatTime`, RustKube `kubeletVersion`, and a fresh
///    `kube-node-lease/<node>` `renewTime`), AND automatically rotate its
///    certificate via `selfnodeclient`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imported_existing_node_operator_csr_preserves_identity_and_rotates() {
    use std::os::unix::fs::PermissionsExt as _;

    const NODE: &str = "imported-worker-1";
    const STALE_KUBELET_VERSION: &str = "v1.31.4+k3s1";
    const STALE_HEARTBEAT_SECS: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z
    let dir = test_dir("imported-node-op-csr");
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
    let boot = bootstrap_client(&url, &ca, TOKEN);

    // 1. Seed a pre-existing Node with stale K3s Ready=True status and old
    //    heartbeat (as `migrate import-snapshot` leaves it verbatim).
    let mut pre = Node::default();
    NODE.clone_into(&mut pre.metadata.name);
    pre.spec.pod_cidr = "10.244.9.0/24".to_owned();
    let mut created = admin
        .create_typed(&ctx(), &Kube::new(pre), &CreateOptions::default())
        .await
        .unwrap();
    let pre_uid = created.0.metadata.uid.clone();
    assert!(!pre_uid.is_empty());

    let stale_time = Time::from_unix_seconds(STALE_HEARTBEAT_SECS);
    created.0.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: stale_time,
        last_transition_time: stale_time,
        reason: "KubeletReady".to_owned(),
        message: "stale k3s kubelet status".to_owned(),
    }];
    STALE_KUBELET_VERSION.clone_into(&mut created.0.status.node_info.kubelet_version);
    let node_ref = ObjectRef::new(
        Kube::<Node>::gvr(),
        NamespaceScope::Cluster,
        NODE.to_owned(),
    );
    admin
        .update_subresource_typed(
            &ctx(),
            &node_ref,
            &Subresource::Status,
            &created,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();

    // Immediately after seeding status, the Node already carries Ready=True with
    // the stale K3s heartbeat and kubeletVersion even though no RustKube worker
    // has joined and no claim exists yet.
    let imported = get::<Kube<Node>>(&admin, None, NODE).await.unwrap();
    let stale_ready = imported
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .expect("seeded Ready condition");
    assert_eq!(
        stale_ready.status, "True",
        "stale imported Ready=True should be visible before any worker joins"
    );
    assert_eq!(
        stale_ready.last_heartbeat_time.unix_seconds(),
        STALE_HEARTBEAT_SECS
    );
    assert_eq!(
        imported.0.status.node_info.kubelet_version,
        STALE_KUBELET_VERSION
    );
    assert!(
        claim_of(&admin, NODE).await.is_none(),
        "no durable node claim should exist before operator CSR issuance"
    );

    // 2. Bootstrap-token CSR for the existing node name is still Denied with
    //    `NodeIdentityAlreadyClaimed` (by design) and includes the operator-CSR hint.
    let err = Box::pin(request_node_client_certificate(&boot, NODE, None))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Denied") && err.contains("NodeIdentityAlreadyClaimed"),
        "expected NodeIdentityAlreadyClaimed, got: {err}"
    );
    assert!(
        err.contains(SIGNER_KUBE_APISERVER_CLIENT_KUBELET)
            && err.contains("kubelet-client-current.pem"),
        "expected actionable operator-CSR hint in denial error, got: {err}"
    );

    // 3. Operator (`system:masters`) submits and approves a kubelet-client CSR
    //    for the existing node; CSR controller signs it and creates its claim.
    let g = generate_node_client_csr(NODE).unwrap();
    let mut csr = CertificateSigningRequest::default();
    "op-migrate-imported-worker-1".clone_into(&mut csr.metadata.name);
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.clone().into_bytes()),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        expiration_seconds: Some(600),
        ..CertificateSigningRequestSpec::default()
    };
    let submitted = admin
        .create_typed(&ctx(), &Kube::new(csr), &CreateOptions::default())
        .await
        .unwrap();
    approve(&admin, &submitted.0.metadata.name).await;
    let issued_cert = eventually("operator-approved CSR signed", WAIT, || {
        issued_pem(&admin, &submitted.0.metadata.name)
    })
    .await;
    let claim = eventually("durable claim created by operator issuance", WAIT, || {
        claim_of(&admin, NODE)
    })
    .await;
    assert_eq!(claim.csr_uid, submitted.0.metadata.uid);

    // 4. Pre-seed `<data-dir>/pki/kubelet-client-current.pem` and start agent
    //    with a short rotation fraction (~3s of a 600s cert).
    let mut cfg = agent_config(&url, &ca, NODE, &dir, "10.244.9.0/24", 0.005);
    cfg.pod_cidr = None;
    let cert_path = cfg.client_cert_path();
    let pki_dir = cert_path.parent().unwrap();
    std::fs::create_dir_all(pki_dir).unwrap();
    std::fs::set_permissions(pki_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let combined = format!("{}\n{}", issued_cert.trim(), g.key_pem.trim());
    std::fs::write(&cert_path, &combined).unwrap();
    std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let join_started_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed();
    let agent = Box::pin(start_agent(cfg)).await.unwrap();
    let serial0 = agent.rotation().current().unwrap().serial_hex;
    let expected_serial = inspect_client_cert(&issued_cert, NODE).unwrap().serial_hex;
    assert_eq!(
        serial0, expected_serial,
        "agent must reuse the pre-seeded operator-approved cert without bootstrap CSR"
    );

    // Wait for fresh post-join verification signals (never trusting stale Ready):
    // strictly newer Ready lastHeartbeatTime, RustKube kubeletVersion, and preserved UID.
    let want_version = default_kubelet_version();
    let live_node = eventually("imported-worker-1 fresh post-join heartbeat", WAIT, || {
        let admin = admin.clone();
        let want_version = want_version.clone();
        async move {
            let n = node_ready(&admin, NODE).await?;
            let fresh_hb = n.status.conditions.iter().any(|c| {
                c.type_ == "Ready"
                    && c.status == "True"
                    && c.last_heartbeat_time.unix_seconds() > STALE_HEARTBEAT_SECS
                    && c.last_heartbeat_time.unix_seconds() >= join_started_secs
            });
            (fresh_hb && n.status.node_info.kubelet_version == want_version).then_some(n)
        }
    })
    .await;
    assert_eq!(
        live_node.metadata.uid, pre_uid,
        "existing Node identity (UID) must be preserved"
    );
    assert_ne!(
        live_node.status.node_info.kubelet_version,
        STALE_KUBELET_VERSION
    );

    // Verify fresh kube-node-lease/<node> renewTime for the joined worker.
    let lease_renew_secs = eventually("imported-worker-1 fresh node lease", WAIT, || {
        let admin = admin.clone();
        async move {
            let l: Kube<Lease> = get(&admin, Some(NODE_LEASE_NAMESPACE), NODE).await.ok()?;
            if l.0.spec.holder_identity.as_deref() != Some(NODE) {
                return None;
            }
            let secs = l.0.spec.renew_time.as_ref()?.unix_seconds();
            (secs > STALE_HEARTBEAT_SECS && secs >= join_started_secs).then_some(secs)
        }
    })
    .await;
    assert!(lease_renew_secs >= join_started_secs);

    // 5. Verify live `selfnodeclient` certificate rotation succeeds!
    let serial1 = eventually("selfnodeclient rotation", Duration::from_secs(20), || {
        let rot = agent.rotation();
        let s0 = serial0.clone();
        async move {
            let cur = rot.current()?.serial_hex;
            (cur != s0).then_some(cur)
        }
    })
    .await;
    assert_ne!(serial1, serial0);

    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_service_emitted_agent_flags_join_with_ca_and_restart_without_token_file() {
    use rustkube::service::{DEFAULT_BIN, Mode, render};
    use std::os::unix::fs::PermissionsExt as _;

    let dir = test_dir("install-svc-join");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let tok_file = dir.join("join-token");
    std::fs::write(&tok_file, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(&tok_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let node = "svc-worker-1";

    let units = render(
        &Mode::Agent {
            join: url.clone(),
            ca_cert: ca.clone(),
            token_file: tok_file.clone(),
            node_name: Some(node.to_owned()),
        },
        Path::new(DEFAULT_BIN),
        false,
    )
    .unwrap();
    let agent_unit = &units[1].1;
    assert!(!agent_unit.contains(TOKEN), "token leaked into unit file");
    let exec_line = agent_unit
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap();
    let mut tokens: Vec<String> = exec_line
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(tokens.pop().as_deref(), Some("$RUSTKUBE_AGENT_ARGS"));
    tokens.push("--fake-runtime".to_owned());
    let rustkube::agent::AgentCommand::Run(mut cfg) =
        rustkube::agent::parse_args(&tokens[2..]).unwrap()
    else {
        panic!("expected Run");
    };
    cfg.data_dir = dir.join("agent-data");
    cfg.proxy = AgentProxy::Off;
    cfg.network_policy = rustkube::agent::AgentNetpol::Off;
    cfg.pod_cidr = Some("10.244.42.0/24".to_owned());
    cfg.kubelet_port = Some(0);

    // 1. Fresh join using the real emitted flags + 0600 token file succeeds.
    let agent = Box::pin(start_agent(*cfg.clone())).await.unwrap();
    eventually("svc-worker-1 Ready", WAIT, || node_ready(&admin, node)).await;
    assert!(agent.shutdown().await.is_none());

    // 2. Restart after removing the bootstrap token file succeeds using the enrolled cert.
    std::fs::remove_file(&tok_file).unwrap();
    let restarted = Box::pin(start_agent(*cfg)).await.unwrap();
    eventually("svc-worker-1 Ready after restart", WAIT, || {
        node_ready(&admin, node)
    })
    .await;
    assert!(restarted.shutdown().await.is_none());

    // 3. Fresh join with a missing CA cert fails closed (no trust of unauthenticated server).
    let bad_ca = dir.join("missing-ca.crt");
    std::fs::write(&tok_file, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(&tok_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bad_units = render(
        &Mode::Agent {
            join: url,
            ca_cert: bad_ca,
            token_file: tok_file,
            node_name: Some("svc-worker-bad-ca".to_owned()),
        },
        Path::new(DEFAULT_BIN),
        false,
    )
    .unwrap();
    let bad_exec = bad_units[1]
        .1
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap();
    let mut bad_tokens: Vec<String> = bad_exec
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    bad_tokens.pop();
    let rustkube::agent::AgentCommand::Run(mut bad_cfg) =
        rustkube::agent::parse_args(&bad_tokens[2..]).unwrap()
    else {
        panic!("expected Run");
    };
    bad_cfg.data_dir = dir.join("agent-bad-ca");
    bad_cfg.runtime = AgentRuntime::Fake;
    assert!(
        Box::pin(start_agent(*bad_cfg)).await.is_err(),
        "agent must fail closed when CA cert is missing"
    );

    server.shutdown().await.unwrap();
}

/// End-to-end regression for the 10 s worker-join `Ready` delay:
/// a real `Kubelet<UnifiedKubeletEnv>` using production `NodePodNetwork::Cni` +
/// `CniAddGate::closed()` joins a real `SingleNodeServer` over mTLS with a 60 s
/// `node_status_update_frequency` (so periodic polling cannot mask a missed
/// wakeup). When `node_network::run` observes `node_ipam`'s `spec.podCIDR`,
/// writes `10-rustkube.conflist`, and opens `CniAddGate`, the Node must flip
/// `Ready=False -> True` within 3 s; a colliding Node claiming the same
/// `podCIDR` must flip it back to `Ready=False (NetworkReady=false)` within
/// 3 s; deleting the colliding Node must recover `Ready=True` within 3 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_with_closed_cni_add_gate_becomes_ready_immediately_when_node_network_opens_gate() {
    use rk_cni::{CniRuntime, CniRuntimeConfig};
    use rk_informer::ShutdownController;
    use rk_kubelet::adapters::{CniAddGate, CniNetwork};
    use rk_kubelet::fake::{FakeImages, FakeRuntime, FakeVolumes};
    use rk_kubelet::{Deps, Kubelet, KubeletConfig, SystemClock};
    use rustkube_server_single::NodeClient;
    use rustkube_server_single::kubelet_env::{
        NodeImageService, NodePodNetwork, NodePodRuntime, NodeVolumeManager, UnifiedKubeletEnv,
    };
    use rustkube_server_single::node_network::{
        ConflistMode, Masquerade, NodeNetworkConfig, run as run_node_network,
    };

    let dir = test_dir("fast-cni-gate-ready");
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

    // Enroll a real `system:node:<NODE>` mTLS client via CSR + admin approval
    // (same identity `rustkube agent` uses after TLS bootstrap).
    const NODE: &str = "fast-ready-w1";
    let g = generate_node_client_csr(NODE).unwrap();
    let csr = CertificateSigningRequest {
        metadata: ObjectMeta {
            name: format!("node-csr-{NODE}"),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(g.csr_pem.into_bytes()),
            signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
            usages: vec![
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
            expiration_seconds: Some(600),
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    };
    let submitted = admin
        .create_typed(&ctx(), &Kube::new(csr), &CreateOptions::default())
        .await
        .unwrap();
    approve(&admin, &submitted.0.metadata.name).await;
    let issued_cert = eventually("worker client CSR signed", WAIT, || {
        issued_pem(&admin, &submitted.0.metadata.name)
    })
    .await;
    let worker_client = RemoteClient::from_config(
        RemoteClientConfig::new(&url)
            .unwrap()
            .with_ca_pem(server.pki().ca_cert_pem())
            .with_client_cert_pem(issued_cert, g.key_pem.as_str()),
    )
    .unwrap();

    // Build production `NodePodNetwork::Cni(CniNetwork)` with a closed
    // `CniAddGate` and a 60 s `node_status_update_frequency`.
    let data = dir.join("worker-data");
    let conf_dir = data.join("cni/net.d");
    let bin_dir = dir.join("cni-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let gate = CniAddGate::closed();
    let cni_net = Arc::new(
        CniNetwork::new(CniRuntime::new(CniRuntimeConfig {
            conf_dir,
            bin_dirs: vec![bin_dir],
            state_dir: data.join("cni"),
            ..CniRuntimeConfig::default()
        }))
        .with_add_gate(gate.clone()),
    );

    let clock: Arc<dyn rk_kubelet::Clock> = Arc::new(SystemClock);
    let mut kcfg = KubeletConfig::new(NODE);
    kcfg.root_dir = data.join("kubelet");
    kcfg.log_root = data.join("logs");
    kcfg.internal_ips = vec!["127.0.0.1".to_owned()];
    kcfg.node_status_update_frequency = Duration::from_secs(60);
    std::fs::create_dir_all(&kcfg.root_dir).unwrap();
    std::fs::create_dir_all(&kcfg.log_root).unwrap();

    let deps = Deps::<UnifiedKubeletEnv> {
        client: Arc::new(NodeClient::Remote(worker_client.clone())),
        runtime: Arc::new(NodePodRuntime::Fake(Arc::new(FakeRuntime::new(
            Arc::clone(&clock),
        )))),
        images: Arc::new(NodeImageService::Fake(Arc::new(FakeImages::default()))),
        volumes: Arc::new(NodeVolumeManager::Fake(Arc::new(FakeVolumes::default()))),
        network: Arc::new(NodePodNetwork::Cni(cni_net)),
        clock,
    };
    let kubelet = Kubelet::new(deps, kcfg).unwrap();
    Box::pin(kubelet.start()).await.unwrap();

    // Confirm the Node registered as NotReady (NetworkReady=false) and let
    // `node_status_loop` enter its 60 s sleep before spawning `node_network`.
    let node_cond_ready = |admin: RemoteClient| async move {
        let n: Kube<Node> = get(&admin, None, NODE).await.ok()?;
        n.0.status
            .conditions
            .into_iter()
            .find(|c| c.type_ == "Ready")
    };
    let initial = eventually("worker registered NotReady", WAIT, || {
        let admin = admin.clone();
        async move {
            let c = node_cond_ready(admin).await?;
            (c.status == "False" && c.message.contains("NetworkReady=false")).then_some(c)
        }
    })
    .await;
    assert_eq!(initial.status, "False");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 1. Spawn `node_network::run` with `add_gate`: once `node_ipam` assigns
    //    `spec.podCIDR` and the conflist is written, `Ready=True` must appear
    //    well under 3 s (nowhere near the 60 s poll interval).
    let net_shutdown = ShutdownController::new();
    let net_cfg = NodeNetworkConfig {
        node_name: NODE.to_owned(),
        data_dir: data.clone(),
        conflist: ConflistMode::Follow,
        routes: false,
        masquerade: Masquerade::Off,
        pod_network: Some(
            rustkube_server_single::node_ipam::NodeCidrPolicy::new(
                "10.244.0.0/16".parse().unwrap(),
                24,
            )
            .unwrap(),
        ),
        component: "rustkube-agent",
        backend: rustkube_server_single::pod_overlay::PodNetworkBackend::HostGw,
        vxlan: rustkube_server_single::pod_overlay::VxlanSettings::default(),
        add_gate: Some(gate),
        underlay: None,
        advert: None,
    };
    let t_spawn = Instant::now();
    let net_task = tokio::spawn(Box::pin(run_node_network(
        worker_client,
        net_cfg,
        net_shutdown.signal(),
    )));

    let fast_budget = Duration::from_secs(3);
    let ready_node = eventually(
        "worker Ready immediately after gate open",
        fast_budget,
        || node_ready(&admin, NODE),
    )
    .await;
    let open_elapsed = t_spawn.elapsed();
    assert!(
        open_elapsed < fast_budget,
        "worker Ready waited on poll timer instead of CniAddGate wakeup: {open_elapsed:?}"
    );
    let assigned_cidr = ready_node.spec.pod_cidr.clone();
    assert!(!assigned_cidr.is_empty(), "node_ipam must assign podCIDR");

    // 2. Inject a CIDR collision (`ghost` claiming the same podCIDR):
    //    `node_network::run` closes `CniAddGate`, and the Node must report
    //    `Ready=False (NetworkReady=false)` within 3 s (never waiting 60 s).
    let mut ghost = Node::default();
    ghost.metadata.name = "fast-ready-ghost".to_owned();
    ghost.spec.pod_cidr = assigned_cidr.clone();
    ghost.spec.pod_cidrs = vec![assigned_cidr];
    let t_collide = Instant::now();
    admin
        .create_typed(&ctx(), &Kube::new(ghost), &CreateOptions::default())
        .await
        .unwrap();
    eventually(
        "worker NotReady immediately on CIDR collision",
        fast_budget,
        || {
            let admin = admin.clone();
            async move {
                let c = node_cond_ready(admin).await?;
                (c.status == "False" && c.message.contains("NetworkReady=false")).then_some(c)
            }
        },
    )
    .await;
    assert!(t_collide.elapsed() < fast_budget);

    // 3. Remove the colliding Node: `node_network::run` re-opens `CniAddGate`
    //    and the Node recovers `Ready=True` within 3 s.
    let t_recover = Instant::now();
    admin
        .delete(
            &ctx(),
            &ObjectRef::cluster(
                GroupVersionResource::new("", "v1", "nodes"),
                "fast-ready-ghost",
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually(
        "worker Ready immediately after collision clears",
        fast_budget,
        || node_ready(&admin, NODE),
    )
    .await;
    assert!(t_recover.elapsed() < fast_budget);

    net_shutdown.shutdown();
    net_task.await.unwrap();
    kubelet.shutdown().await;
    server.shutdown().await.unwrap();
}
