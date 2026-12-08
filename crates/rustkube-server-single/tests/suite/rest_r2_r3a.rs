//! REST R2/R3a regressions: v11 migration conflicts, CSR approver SAR, HPA on
//! malformed adapters, front-proxy CA durability and CSR binding migration.

use super::*;

/// R2 P1-4: the v11 migration must verify existing role rules and binding
/// roleRef/subjects before creating any missing counterpart; a broader
/// admin-edited role must NOT be bound, both objects stay untouched, and
/// the conflict is reported before recording v11.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_v11_migration_refuses_conflicting_existing_role_without_binding() {
    use rk_api_rbac::PolicyRule;
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V10_DEVICE_TAINT_EVICTION,
        ROLE_CONTROLLER_MANAGER_REST,
    };

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // Delete the binding and replace the role with broader admin rules, then
    // rewind the migration marker to v10.
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let broader = vec![PolicyRule {
        verbs: Some(vec!["*".to_owned()]),
        api_groups: vec![String::new()],
        resources: vec!["secrets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }];
    role.0.rules = Some(broader.clone());
    remote
        .update_typed(&ctx, &role, &UpdateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // Upgrade boot MUST fail reporting the conflict instead of binding the broader role.
    let err = SingleNodeServer::start(durable())
        .await
        .expect_err("v11 migration must refuse to bind a conflicting admin-edited role");
    let msg = err.to_string();
    assert!(
        msg.contains(ROLE_CONTROLLER_MANAGER_REST) || msg.contains("conflict"),
        "error should explain the v11 conflict: {msg}"
    );

    // Inspect durable store directly: the v10 marker must stay and the
    // missing binding must NOT have been created.
    let store_dir = dir.path().join("store");
    let mut wal_cfg = rk_wal::LinuxStoreConfig::new(store_dir.join("wal"));
    wal_cfg.allow_volatile = true;
    wal_cfg.sync = rk_wal::SyncChoice::Fixed(rk_wal::SyncMode::BufferedFdatasync);
    wal_cfg.geometry = rk_wal::Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    let (store, _) = rk_raft_store::RaftStore::open_linux(
        wal_cfg,
        store_dir.join("checkpoints"),
        rk_raft_store::RaftConfig::default(),
    )
    .unwrap();
    assert_eq!(
        stored_value(&store, KEY_RBAC_MIGRATION_MARKER).await,
        Some(MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec()),
        "v11 marker must not be recorded on conflict"
    );
    let binding_key = format!("/registry/clusterrolebindings/{ROLE_CONTROLLER_MANAGER_REST}");
    assert!(
        stored_value(&store, binding_key.as_bytes()).await.is_none(),
        "missing ClusterRoleBinding must not be created for a conflicting role"
    );
    store.shutdown();
}

/// R2 P1-5: CSR auto-approval evaluates `nodeclient` / `selfnodeclient` via
/// SubjectAccessReview: a user granted `create certificatesigningrequests/nodeclient`
/// is auto-approved and issued, whereas a user with only `create certificatesigningrequests`
/// stays pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_5_csr_approver_evaluates_subject_access_review() {
    use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // Create RBAC for two non-bootstrap users:
    // - `sar-allowed`: create CSRs + create certificatesigningrequests/nodeclient
    // - `sar-denied`: create CSRs ONLY (no nodeclient/selfnodeclient)
    let mut cr_csr = ClusterRole::default();
    cr_csr.metadata.name = "test-create-csr".to_owned();
    cr_csr.rules = Some(vec![PolicyRule {
        verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
        api_groups: vec!["certificates.k8s.io".to_owned()],
        resources: vec!["certificatesigningrequests".to_owned()],
        ..PolicyRule::default()
    }]);
    admin
        .create_typed(&ctx, &CrObj(cr_csr), &CreateOptions::default())
        .await
        .unwrap();
    let mut crb_csr = ClusterRoleBinding::default();
    crb_csr.metadata.name = "test-create-csr".to_owned();
    crb_csr.role_ref = RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "test-create-csr".to_owned(),
    };
    crb_csr.subjects = vec![
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "sar-allowed".to_owned(),
            namespace: String::new(),
        },
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "sar-denied".to_owned(),
            namespace: String::new(),
        },
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "system:node:sar-revoked-node".to_owned(),
            namespace: String::new(),
        },
    ];
    admin
        .create_typed(&ctx, &CrbObj(crb_csr), &CreateOptions::default())
        .await
        .unwrap();

    let mut crb_nodeclient = ClusterRoleBinding::default();
    crb_nodeclient.metadata.name = "test-allow-nodeclient".to_owned();
    crb_nodeclient.role_ref = RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "system:certificates.k8s.io:certificatesigningrequests:nodeclient".to_owned(),
    };
    crb_nodeclient.subjects = vec![Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "sar-allowed".to_owned(),
        namespace: String::new(),
    }];
    admin
        .create_typed(&ctx, &CrbObj(crb_nodeclient), &CreateOptions::default())
        .await
        .unwrap();

    let client_for = |user: &str| {
        let leaf = h.pki().issue_client_cert(user, Vec::new()).unwrap();
        let kc = rk_authn::AdminKubeconfig {
            cluster_name: "rk".to_owned(),
            server_url: h.server_url().to_owned(),
            context_name: "ctx".to_owned(),
            user_name: user.to_owned(),
            ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
            client_cert_pem: leaf.cert_pem,
            client_key_pem: leaf.key_pem,
        };
        let p = dir.path().join(format!("{user}.kubeconfig"));
        std::fs::write(&p, kc.to_yaml().unwrap()).unwrap();
        RemoteClient::from_kubeconfig_file(&p).unwrap()
    };
    let allowed_client = client_for("sar-allowed");
    let denied_client = client_for("sar-denied");

    // Wait until RBAC syncer publishes the new bindings.
    eventually(
        "RBAC syncs test bindings",
        Duration::from_secs(10),
        || async {
            let req = csr_object(
                "sar-allowed-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-worker-ok", false),
            );
            allowed_client
                .create_typed(&ctx, &req, &CreateOptions::default())
                .await
                .ok()
        },
    )
    .await;

    denied_client
        .create_typed(
            &ctx,
            &csr_object(
                "sar-denied-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-worker-no", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Allowed requester MUST be auto-approved and issued.
    let issued = eventually(
        "SAR-allowed kubelet client CSR is auto-approved and issued",
        Duration::from_secs(15),
        || async {
            let c = admin
                .get_typed::<CsrObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    "sar-allowed-csr",
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            c.0.status.certificate.clone()
        },
    )
    .await;
    assert!(!issued.is_empty());

    // Denied requester MUST remain pending with no conditions and no cert.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let denied = admin
        .get_typed::<CsrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "sar-denied-csr",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        denied.0.status.conditions.is_empty(),
        "SAR-denied requester must stay pending: {:?}",
        denied.0.status
    );
    assert!(denied.0.status.certificate.is_none());

    // Revoking `selfnodeclient` RBAC stops an otherwise eligible node renewal!
    admin
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            rustkube_server_single::authz::BINDING_NODE_AUTOAPPROVE_ROTATION,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let node_leaf = h
        .pki()
        .issue_client_cert(
            "system:node:sar-revoked-node",
            vec!["system:nodes".to_owned()],
        )
        .unwrap();
    let node_kc = rk_authn::AdminKubeconfig {
        cluster_name: "rk".to_owned(),
        server_url: h.server_url().to_owned(),
        context_name: "ctx".to_owned(),
        user_name: "system:node:sar-revoked-node".to_owned(),
        ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
        client_cert_pem: node_leaf.cert_pem,
        client_key_pem: node_leaf.key_pem,
    };
    let node_kc_path = dir.path().join("node-revoked.kubeconfig");
    std::fs::write(&node_kc_path, node_kc.to_yaml().unwrap()).unwrap();
    let node_client = RemoteClient::from_kubeconfig_file(&node_kc_path).unwrap();
    // Wait until RBAC syncer observes deletion of selfnodeclient binding, then submit CSR.
    tokio::time::sleep(Duration::from_millis(600)).await;
    node_client
        .create_typed(
            &ctx,
            &csr_object(
                "sar-revoked-self-csr",
                "kubernetes.io/kube-apiserver-client-kubelet",
                &["digital signature", "client auth"],
                node_csr_pem("sar-revoked-node", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let revoked_csr = admin
        .get_typed::<CsrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "sar-revoked-self-csr",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        revoked_csr.0.status.conditions.is_empty(),
        "revoking selfnodeclient permission must stop node self-renewal auto-approval: {:?}",
        revoked_csr.0.status
    );
    assert!(revoked_csr.0.status.certificate.is_none());

    h.shutdown().await.unwrap();
}

/// R2 P1-8 (end-to-end): a malformed `200 OK` metrics adapter response (wrong
/// JSON shape or invalid quantity) must cause HPA to mark `ScalingActive=False`
/// and HOLD replicas rather than scaling down to `minReplicas`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_8_hpa_holds_replicas_on_malformed_adapter_response() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use rk_api_autoscaling::autoscaling_v2::{
        CrossVersionObjectReference, ExternalMetricSource, HPAScalingRules,
        HorizontalPodAutoscaler, HorizontalPodAutoscalerBehavior, HorizontalPodAutoscalerSpec,
        MetricIdentifier, MetricSpec, MetricTarget,
    };
    use rk_api_meta::wellknown::Quantity;
    use rk_controller_manager::resource::Kube;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::IpAddr;
    use std::sync::atomic::AtomicU8;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let kc = h.pki().admin_kubeconfig(h.server_url());
    let addr: SocketAddr = h
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();

    let front_ca_pem = eventually(
        "front-proxy CA published",
        Duration::from_secs(15),
        || async {
            let cm = remote
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;

    // Mode 0: healthy external metric (30 -> scale to 3). Mode 1: malformed 200 OK JSON.
    let mode = Arc::new(AtomicU8::new(0));
    let ext_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "malformed-ext-ca".to_owned(),
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let ext_ip = discover_non_loopback_ipv4();
    let ext_leaf = ext_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "malformed-ext.kube-system.svc",
                vec![
                    "malformed-ext.kube-system.svc".to_owned(),
                    "localhost".to_owned(),
                ],
                vec![IpAddr::V4(ext_ip)],
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let front_ca_der = rk_authn::decode_pem_all(&front_ca_pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(front_ca_der))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(ext_leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ext_leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(ext_ip), 0))
        .await
        .unwrap();
    let ext_port = listener.local_addr().unwrap().port();
    let mode_srv = Arc::clone(&mode);
    let adapter_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let mode_conn = Arc::clone(&mode_srv);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let m = mode_conn.load(Ordering::Acquire);
                        async move {
                            let path = req.uri().path().trim_end_matches('/');
                            let body = if path == "/apis/external.metrics.k8s.io/v1beta1" {
                                serde_json::json!({
                                    "kind": "APIResourceList",
                                    "apiVersion": "v1",
                                    "groupVersion": "external.metrics.k8s.io/v1beta1",
                                    "resources": [{
                                        "name": "*",
                                        "singularName": "",
                                        "namespaced": true,
                                        "kind": "ExternalMetricValueList",
                                        "verbs": ["get", "list"]
                                    }]
                                })
                            } else if m == 0 {
                                serde_json::json!({
                                    "kind": "ExternalMetricValueList",
                                    "apiVersion": "external.metrics.k8s.io/v1beta1",
                                    "metadata": {},
                                    "items": [{
                                        "metricName": "depth",
                                        "metricLabels": {},
                                        "timestamp": "2026-01-01T00:00:00Z",
                                        "value": "30"
                                    }]
                                })
                            } else {
                                // Malformed 200 OK response (wrong kind / missing items array).
                                serde_json::json!({ "status": "broken-adapter" })
                            };
                            Ok::<_, core::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body.to_string())))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    for (path, doc) in [
        (
            "/api/v1/namespaces/kube-system/services",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "malformed-ext", "namespace": "kube-system" },
                "spec": { "ports": [{ "name": "https", "port": 443, "targetPort": ext_port, "protocol": "TCP" }] }
            }),
        ),
        (
            "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices",
            serde_json::json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "malformed-ext-1",
                    "namespace": "kube-system",
                    "labels": { "kubernetes.io/service-name": "malformed-ext" }
                },
                "addressType": "IPv4",
                "ports": [{ "name": "https", "port": ext_port, "protocol": "TCP" }],
                "endpoints": [{ "addresses": [ext_ip.to_string()], "conditions": { "ready": true } }]
            }),
        ),
        (
            "/apis/apiregistration.k8s.io/v1/apiservices",
            serde_json::json!({
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": { "name": "v1beta1.external.metrics.k8s.io" },
                "spec": {
                    "group": "external.metrics.k8s.io",
                    "version": "v1beta1",
                    "groupPriorityMinimum": 100,
                    "versionPriority": 100,
                    "caBundle": base64_std(ext_ca.cert_pem().as_bytes()),
                    "service": { "namespace": "kube-system", "name": "malformed-ext", "port": 443 }
                }
            }),
        ),
    ] {
        let (st, b) = raw_https_post_json(
            addr,
            path,
            &kc.ca_cert_pem,
            Some((&kc.client_cert_pem, &kc.client_key_pem)),
            &doc.to_string(),
        )
        .await;
        assert_eq!(st, 201, "{path}: {b}");
    }

    eventually(
        "external metrics APIService ready",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc.ca_cert_pem,
                Some((&kc.client_cert_pem, &kc.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    // Create Deployment (1 replica) + HPA (min=1, max=5, stabilization=0, External AverageValue 10).
    let labels = BTreeMap::from([("app".to_owned(), "hold-web".to_owned())]);
    let mut dep = rk_api_apps::Deployment::default();
    dep.metadata.name = "hold-web".to_owned();
    dep.metadata.namespace = "default".to_owned();
    dep.spec.replicas = Some(1);
    dep.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..Default::default()
    }));
    dep.spec.template.metadata.labels = Some(labels);
    dep.spec.template.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    }]);
    remote
        .create_typed(&ctx, &Kube::new(dep), &CreateOptions::default())
        .await
        .unwrap();

    let mut hpa = HorizontalPodAutoscaler::default();
    hpa.metadata.name = "hold-web".to_owned();
    hpa.metadata.namespace = "default".to_owned();
    hpa.spec = HorizontalPodAutoscalerSpec {
        scale_target_ref: CrossVersionObjectReference {
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
            name: "hold-web".to_owned(),
        },
        min_replicas: Some(1),
        max_replicas: 5,
        metrics: vec![MetricSpec {
            type_: "External".to_owned(),
            external: Some(Box::new(ExternalMetricSource {
                metric: MetricIdentifier {
                    name: "depth".to_owned(),
                    selector: None,
                },
                target: MetricTarget {
                    type_: "AverageValue".to_owned(),
                    average_value: Some(Quantity::parse("10").unwrap()),
                    ..MetricTarget::default()
                },
            })),
            ..MetricSpec::default()
        }],
        behavior: Some(Box::new(HorizontalPodAutoscalerBehavior {
            scale_down: Some(Box::new(HPAScalingRules {
                stabilization_window_seconds: Some(0),
                ..HPAScalingRules::default()
            })),
            ..HorizontalPodAutoscalerBehavior::default()
        })),
    };
    remote
        .create_typed(&ctx, &Kube::new(hpa), &CreateOptions::default())
        .await
        .unwrap();

    // Scales up to 3 on valid metric (30 / 10 = 3).
    eventually(
        "Deployment scales to 3",
        Duration::from_secs(30),
        || async {
            let d = remote
                .get_typed::<Kube<rk_api_apps::Deployment>>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "hold-web",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            (d.0.spec.replicas == Some(3)).then_some(())
        },
    )
    .await;

    // Now switch adapter to malformed 200 OK JSON: HPA MUST report ScalingActive=False
    // and HOLD at 3 replicas (never scale down to 1!).
    mode.store(1, Ordering::Release);
    eventually(
        "HPA records ScalingActive=False on malformed adapter response",
        Duration::from_secs(30),
        || async {
            let o = remote
                .get_typed::<Kube<HorizontalPodAutoscaler>>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "hold-web",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            o.0.status
                .conditions
                .iter()
                .any(|c| c.type_ == "ScalingActive" && c.status == "False")
                .then_some(())
        },
    )
    .await;
    // Wait across another sync window and verify replicas never drop below 3.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let d = remote
        .get_typed::<Kube<rk_api_apps::Deployment>>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "hold-web",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        d.0.spec.replicas,
        Some(3),
        "malformed adapter response must hold replicas at 3, not scale down"
    );

    adapter_task.abort();
    h.shutdown().await.unwrap();
}

/// R2 P1-10: a fresh shipped server started with `--enable-metrics-api` serves
/// the built-in `metrics.k8s.io/v1beta1` provider (`rk-metrics-api`) without
/// installing any external APIService override.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_10_shipped_server_serves_builtin_metrics_api_without_override() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.enable_metrics_api = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let kc = h.pki().admin_kubeconfig(h.server_url());
    let addr: SocketAddr = h
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();

    let (status, body) = raw_https_get(
        addr,
        "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods",
        &kc.ca_cert_pem,
        Some((&kc.client_cert_pem, &kc.client_key_pem)),
    )
    .await;
    assert_eq!(
        status, 200,
        "built-in metrics.k8s.io/v1beta1 must be wired on shipped server: {body}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["kind"], "PodMetricsList", "{body}");

    let (nstatus, nbody) = raw_https_get(
        addr,
        "/apis/metrics.k8s.io/v1beta1/nodes",
        &kc.ca_cert_pem,
        Some((&kc.client_cert_pem, &kc.client_key_pem)),
    )
    .await;
    assert_eq!(
        nstatus, 200,
        "built-in NodeMetricsList must return 200: {nbody}"
    );
    let nparsed: serde_json::Value = serde_json::from_str(&nbody).unwrap();
    assert_eq!(nparsed["kind"], "NodeMetricsList", "{nbody}");

    h.shutdown().await.unwrap();
}

/// R2 P1-11: durable-server restart persists the front-proxy CA on disk so an
/// already-running mTLS extension adapter (pinned to the first boot's CA)
/// continues accepting authenticated requests after server restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_11_durable_server_restart_preserves_front_proxy_ca_for_running_adapter() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::IpAddr;

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = true;
        cfg
    };

    // Boot 1: wait for kube-system/extension-apiserver-authentication ConfigMap.
    let h1 = SingleNodeServer::start(durable()).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let front_ca_pem = eventually(
        "extension-apiserver-authentication ConfigMap published",
        Duration::from_secs(15),
        || async {
            let cm = remote1
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;

    // Stand up an mTLS extension server pinned to Boot 1's front-proxy CA ONLY.
    let ext_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "ext-ca".to_owned(),
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let ext_ip = discover_non_loopback_ipv4();
    let ext_leaf = ext_ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::server(
                "ext-adapter.kube-system.svc",
                vec![
                    "ext-adapter.kube-system.svc".to_owned(),
                    "localhost".to_owned(),
                ],
                vec![IpAddr::V4(ext_ip)],
            ),
            &rk_authn::SystemClock,
        )
        .unwrap();
    let front_ca_der = rk_authn::decode_pem_all(&front_ca_pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(front_ca_der))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(ext_leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ext_leaf.key_pkcs8_der.to_vec())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(ext_ip), 0))
        .await
        .unwrap();
    let ext_port = listener.local_addr().unwrap().port();
    let adapter_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().trim_end_matches('/');
                        let body = if path == "/apis/external.metrics.k8s.io/v1beta1" {
                            serde_json::json!({
                                "kind": "APIResourceList",
                                "apiVersion": "v1",
                                "groupVersion": "external.metrics.k8s.io/v1beta1",
                                "resources": [{
                                    "name": "*",
                                    "singularName": "",
                                    "namespaced": true,
                                    "kind": "ExternalMetricValueList",
                                    "verbs": ["get", "list"]
                                }]
                            })
                        } else {
                            serde_json::json!({
                                "kind": "ExternalMetricValueList",
                                "apiVersion": "external.metrics.k8s.io/v1beta1",
                                "metadata": {},
                                "items": [{
                                    "metricName": "depth",
                                    "metricLabels": {},
                                    "timestamp": "2026-01-01T00:00:00Z",
                                    "value": "5"
                                }]
                            })
                        };
                        Ok::<_, core::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    },
                );
                let _served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    // Register Service + EndpointSlice + APIService on Boot 1.
    let kc1 = h1.pki().admin_kubeconfig(h1.server_url());
    let addr1: SocketAddr = h1
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let svc_doc = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": "ext-adapter", "namespace": "kube-system" },
        "spec": { "ports": [{ "name": "https", "port": 443, "targetPort": ext_port, "protocol": "TCP" }] }
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/api/v1/namespaces/kube-system/services",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &svc_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");
    let slice_doc = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "ext-adapter-1",
            "namespace": "kube-system",
            "labels": { "kubernetes.io/service-name": "ext-adapter" }
        },
        "addressType": "IPv4",
        "ports": [{ "name": "https", "port": ext_port, "protocol": "TCP" }],
        "endpoints": [{ "addresses": [ext_ip.to_string()], "conditions": { "ready": true } }]
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &slice_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");
    let ca_b64 = base64_std(ext_ca.cert_pem().as_bytes());
    let api_svc_doc = serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": "v1beta1.external.metrics.k8s.io" },
        "spec": {
            "group": "external.metrics.k8s.io",
            "version": "v1beta1",
            "groupPriorityMinimum": 100,
            "versionPriority": 100,
            "caBundle": ca_b64,
            "service": { "namespace": "kube-system", "name": "ext-adapter", "port": 443 }
        }
    });
    let (st, b) = raw_https_post_json(
        addr1,
        "/apis/apiregistration.k8s.io/v1/apiservices",
        &kc1.ca_cert_pem,
        Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
        &api_svc_doc.to_string(),
    )
    .await;
    assert_eq!(st, 201, "{b}");

    eventually(
        "APIService serves on Boot 1",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr1,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc1.ca_cert_pem,
                Some((&kc1.client_cert_pem, &kc1.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    // Restart the durable server while the adapter keeps running with Boot 1's CA!
    h1.shutdown().await.unwrap();
    let h2 = SingleNodeServer::start(durable()).await.unwrap();
    let kc2 = h2.pki().admin_kubeconfig(h2.server_url());
    let addr2: SocketAddr = h2
        .server_url()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(h2.kubeconfig_path()).unwrap();
    let front_ca_pem_2 = eventually(
        "ConfigMap available after restart",
        Duration::from_secs(15),
        || async {
            let cm = remote2
                .get_typed::<CmObj>(
                    &ctx,
                    NamespaceScope::namespaced("kube-system"),
                    "extension-apiserver-authentication",
                    &GetOptions::default(),
                )
                .await
                .ok()?;
            cm.0.data
                .as_ref()?
                .get("requestheader-client-ca-file")
                .cloned()
        },
    )
    .await;
    assert_eq!(
        front_ca_pem_2, front_ca_pem,
        "front-proxy CA must persist unchanged across durable server restart"
    );

    eventually(
        "already-running adapter continues accepting requests after server restart",
        Duration::from_secs(20),
        || async {
            let (s, _) = raw_https_get(
                addr2,
                "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/depth",
                &kc2.ca_cert_pem,
                Some((&kc2.client_cert_pem, &kc2.client_key_pem)),
            )
            .await;
            (s == 200).then_some(())
        },
    )
    .await;

    adapter_task.abort();
    h2.shutdown().await.unwrap();
}

fn discover_non_loopback_ipv4() -> std::net::Ipv4Addr {
    for target in ["192.0.2.1:80", "10.255.255.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    if !v4.ip().is_loopback() && !v4.ip().is_unspecified() {
                        return *v4.ip();
                    }
                }
            }
        }
    }
    panic!("no non-loopback IPv4 interface available for EndpointSlice test")
}

/// R3a P1-1(c): On a `v11` store where an administrator narrowed/customized OR
/// deleted `system:rk-controller-manager:controllers-rest`, the later (`v12`)
/// upgrade strictly preserves those admin revocations/customizations without
/// overwriting or recreating them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_1_v11_admin_revocations_and_customizations_preserved() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V11_CONTROLLERS_REST, ROLE_CONTROLLER_MANAGER_REST,
        controller_manager_rest_cluster_role,
    };
    use rustkube_server_single::rbac_migration::latest_marker;

    // Case 1: Admin narrowed the rest role (removed its first rule) on a v11 store.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let mut role = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let mut narrowed = controller_manager_rest_cluster_role().rules.unwrap();
        narrowed.remove(0); // admin revoked the first grant
        role.0.rules = Some(narrowed.clone());
        remote
            .update_typed(&ctx, &role, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let after = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_CONTROLLER_MANAGER_REST,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            after.0.rules,
            Some(narrowed),
            "admin-narrowed rest role must be preserved untouched across the v12 upgrade"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Case 2: Admin deleted the rest role and binding on a v11 store.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        delete_rest_rbac(&remote).await;
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(
            rest_rbac_exists(&remote).await,
            (false, false),
            "admin-deleted rest role/binding on a v11 store must NOT be recreated"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        h.shutdown().await.unwrap();
    }
}

/// R3a P1-2: Before creating each CSR auto-approval `ClusterRoleBinding`, the
/// migration must verify the referenced `ClusterRole`'s live `rules` match the
/// exact stock rules AND `aggregationRule` is absent. A widened target role or
/// an `aggregationRule`-bearing target role must cause that binding to be
/// skipped rather than widening permissions for all nodes or bootstrappers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3a_p1_2_csr_binding_migration_skips_widened_or_aggregated_target_roles() {
    use rk_api_meta::LabelSelector;
    use rk_api_rbac::{AggregationRule, PolicyRule};
    use rustkube_server_single::authz::{
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION,
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V11_CONTROLLERS_REST,
    };
    use rustkube_server_single::rbac_migration::latest_marker;

    const ROLE_NODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:nodeclient";
    const ROLE_SELFNODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient";

    // Subtest 1: `nodeclient` has widened rules (secrets access), and
    // `selfnodeclient` has an `aggregationRule` -> NEITHER binding is created.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        // Simulate a durably pre-v12 (`v11`) store with widened/aggregated
        // target roles so v12 genuinely attempts CSR binding installation.
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }

        // Widen `nodeclient` rules.
        let mut nc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_NODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
            verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["secrets".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        });
        remote
            .update_typed(&ctx, &nc, &UpdateOptions::default())
            .await
            .unwrap();

        // Add `aggregationRule` to `selfnodeclient` while keeping stock rules.
        let mut snc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_SELFNODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        let mut match_labels = BTreeMap::new();
        match_labels.insert("rbac.example.com/aggregate".to_owned(), "true".to_owned());
        snc.0.aggregation_rule = Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![LabelSelector {
                match_labels: Some(match_labels),
                match_expressions: Vec::new(),
            }],
        }));
        remote
            .update_typed(&ctx, &snc, &UpdateOptions::default())
            .await
            .unwrap();

        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        // Upgrade boot must skip BOTH bindings rather than granting widened/aggregated roles.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "must NOT bind widened nodeclient ClusterRole to system:bootstrappers"
        );
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "must NOT bind aggregationRule-bearing selfnodeclient ClusterRole to system:nodes"
        );
        assert_eq!(
            stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        h.shutdown().await.unwrap();
    }

    // Subtest 2: Only `nodeclient` is widened while `selfnodeclient` remains
    // stock -> bootstrap binding is skipped, rotation binding IS created.
    {
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let ctx = RequestContext::new(Identity::apiserver());
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

        // Simulate a durably pre-v12 (`v11`) store with widened/aggregated
        // target roles so v12 genuinely attempts CSR binding installation.
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, b, &DeleteOptions::default())
                .await
                .unwrap();
        }
        let mut nc = remote
            .get_typed::<CrObj>(
                &ctx,
                NamespaceScope::Cluster,
                ROLE_NODECLIENT,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
            verbs: Some(vec!["*".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["pods".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        });
        remote
            .update_typed(&ctx, &nc, &UpdateOptions::default())
            .await
            .unwrap();
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V11_CONTROLLERS_REST.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "widened nodeclient binding must be skipped"
        );
        assert!(
            remote
                .get_typed::<CrbObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &GetOptions::default(),
                )
                .await
                .is_ok(),
            "unmodified stock selfnodeclient binding must still be created"
        );
        h.shutdown().await.unwrap();
    }
}
