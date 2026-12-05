//! Two-node `rustkube agent` join over real mTLS against a real
//! `rustkube-server-single` in agent-join mode (`--bootstrap-token`):
//! CSR TLS bootstrap, the graph-backed Node authorizer, `NodeRestriction`,
//! live client-certificate rotation, and Node / Pod / Service /
//! EndpointSlice propagation across both workers.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, ConfigMapVolumeSource, Container, ContainerPort, LocalObjectReference, Node, Pod,
    PodSpec, Secret, SecretVolumeSource, Service, ServicePort, ServiceSpec, Volume, VolumeSource,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_authn::csr::usages;
use rk_authn::{SIGNER_KUBE_APISERVER_CLIENT_KUBELET, generate_node_client_csr};
use rk_client_api::ResourceObject as _;
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope, ObjectRef,
    RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rk_controller_manager::resource::Kube;
use rk_controller_manager::{ControllerManager, ControllerManagerConfig, ControllerName};
use rustkube::agent::{AgentConfig, AgentHandle, AgentRuntime, BootstrapSource, start_agent};
use rustkube_server_single::{AgentJoin, ServerConfig, SingleNodeServer};
use zeroize::Zeroizing;

const TOKEN: &str = "abcdef.0123456789abcdef";
const NS: &str = "default";
const WAIT: Duration = Duration::from_secs(30);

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

/// A web Pod pinned (via `nodeSelector`, so through the scheduler) to `node`
/// mounting Secret `secret` and ConfigMap `cm`.
fn pod(name: &str, node: &str, secret: &str, cm: &str) -> Kube<Pod> {
    let mut m = meta(name, NS);
    m.labels = Some(BTreeMap::from([("app".to_owned(), "web".to_owned())]));
    Kube::new(Pod {
        metadata: m,
        spec: PodSpec {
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
    cfg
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
    let mut config = ServerConfig::for_tests(dir.join("server"));
    config.node_name = "cp".to_owned();
    config.agent_join = Some(AgentJoin {
        bootstrap_tokens: vec![TOKEN.to_owned()],
        kubelet_cert_ttl: Duration::from_secs(3600),
    });
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();

    // 1. Both agents TLS-bootstrap via CSR and register over mTLS. Node A
    //    rotates at 0.5 % of a 600 s certificate (every ~3 s).
    let a = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "node-a",
        &dir,
        "10.244.1.0/24",
        0.005,
    )))
    .await
    .unwrap();
    let b = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        "node-b",
        &dir,
        "10.244.2.0/24",
        0.7,
    )))
    .await
    .unwrap();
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

    // 2. Pods on both nodes (scheduled through rk-scheduler) mounting
    //    node-private Secrets / ConfigMaps.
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
            &pod("p1", "node-a", "s1", "c1"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    admin
        .create_typed(
            &ctx(),
            &pod("p2", "node-b", "s2", "c2"),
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
    admin
        .create_typed(
            &ctx(),
            &Kube::new(Service {
                metadata: meta("web", NS),
                spec: ServiceSpec {
                    selector: Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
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

    // 8. Deleting P1 revokes A's access to S1 (graph edge removed).
    admin
        .delete(
            &ctx(),
            &ObjectRef::new(
                Kube::<Pod>::gvr(),
                NamespaceScope::Namespaced(NS.to_owned()),
                "p1",
            ),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("node-a losing access to s1", WAIT, || async {
        get::<Kube<Secret>>(ca_client, Some(NS), "s1")
            .await
            .err()
            .filter(|e| e.status_code() == Some(403))
            .map(|_| ())
    })
    .await;
    get::<Kube<Secret>>(b.client(), Some(NS), "s2")
        .await
        .unwrap();

    b.shutdown().await;
    a.shutdown().await;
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
