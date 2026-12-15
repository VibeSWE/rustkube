//! Degraded bring-up and deferred bootstrap (R5-R8): corrupt RBAC recovery,
//! admin cordons, impersonation denial and terminal shutdown readiness.

use super::*;

/// Extra in-process unit test for live `degraded_bringup` polling after a
/// corrupt RBAC key is removed directly from the store (the shipped-binary
/// operator repair gate is [`r5_p1_2_restart_with_corrupt_rbac_serves_https_for_masters_repair`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_2_in_process_degraded_bringup_recovers_after_corrupt_rbac_removed() {
    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    remote1
        .create_typed(
            &admin_ctx,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "carol-cm".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![rk_api_rbac::PolicyRule {
                    verbs: Some(vec!["list".to_owned()]),
                    api_groups: vec![String::new()],
                    resources: vec!["configmaps".to_owned()],
                    resource_names: Vec::new(),
                    non_resource_urls: Vec::new(),
                }]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote1
        .create_typed(
            &admin_ctx,
            &CrbObj(ClusterRoleBinding {
                type_meta: ClusterRoleBinding::type_meta(),
                metadata: ObjectMeta {
                    name: "carol-cm".to_owned(),
                    ..ObjectMeta::default()
                },
                subjects: vec![rk_api_rbac::Subject {
                    kind: "User".to_owned(),
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    name: "carol".to_owned(),
                    namespace: String::new(),
                }],
                role_ref: rk_api_rbac::RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    kind: "ClusterRole".to_owned(),
                    name: "carol-cm".to_owned(),
                },
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    let corrupt_key = b"/registry/clusterroles/corrupt-rbac-entry";
    let inject_corrupt = |data_dir: PathBuf| async move {
        let store = open_durable_store_direct(&data_dir);
        store
            .txn(TxnRequest::put(
                corrupt_key.as_slice(),
                b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    };
    inject_corrupt(dir.path().to_path_buf()).await;

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .expect("corrupt persisted RBAC must NOT abort startup (HTTPS repair must stay reachable)");
    assert!(!handle.is_ready(), "degraded boot must not report Ready");
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
    assert_eq!(
        code, 503,
        "/readyz must be 503 while corrupt RBAC is on disk: {body}"
    );

    let lb = handle.loopback();
    let carol_ctx = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let ns_default = NamespaceScope::Namespaced("default".to_owned());
    let denied = lb
        .list_typed::<CmObj>(&carol_ctx, ns_default.clone(), &ListOptions::default())
        .await
        .expect_err("non-admin RBAC must fail closed during degraded boot");
    assert_eq!(denied.status_code(), Some(403));
    assert!(format!("{denied:?}").contains(RBAC_UNHEALTHY_DENY_REASON));

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    // Upstream v1.37.3: ClusterRole lacks `CorruptObjectDeleterProvider`, so API
    // unsafe delete returns 500 before storage; remove the corrupt RBAC key directly.
    let err = remote
        .delete_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "corrupt-rbac-entry",
            &DeleteOptions {
                ignore_store_read_error_with_cluster_breaking_potential: Some(true),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(corrupt_key.as_slice(), None))
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 200 && handle.is_ready() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "/readyz must recover to 200 after repair (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    lb.list_typed::<CmObj>(&carol_ctx, ns_default, &ListOptions::default())
        .await
        .expect("persisted carol grant must be enforced again after recovery");
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "after-repair"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "after-repair",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pod.spec.node_name, "degraded-node");
    handle.shutdown().await.unwrap();

    // Shutting down while still degraded cancels the background bringup cleanly
    // and releases the WAL lock.
    inject_corrupt(dir.path().to_path_buf()).await;
    let degraded = SingleNodeServer::start(durable_cfg(dir.path(), "degraded-node"))
        .await
        .unwrap();
    assert!(!degraded.is_ready());
    tokio::time::timeout(Duration::from_secs(5), degraded.shutdown())
        .await
        .expect("degraded shutdown must not hang")
        .unwrap();
    drop(open_durable_store_direct(dir.path()));
}

/// [R6 P1-1/P1-2] Shared driver: corrupts `ClusterRoleBinding/system:node`
/// (`corrupt_binding`) or `ClusterRole/system:node` on a `v2-complete` store,
/// restarts (HTTPS MUST bind degraded: bootstrap is deferred), break-glass
/// deletes it, waits until the syncer's clean snapshot WITHOUT it made the
/// kubelet's Node registration `403`, then recreates it and asserts
/// `degraded_bringup` retries to `/readyz` `200` + a Running Pod with NO restart.
#[allow(clippy::cognitive_complexity)]
async fn degraded_recovery_through_missing_system_node(node: &str, corrupt_binding: bool) {
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    let key: &[u8] = if corrupt_binding {
        b"/registry/clusterrolebindings/system:node"
    } else {
        b"/registry/clusterroles/system:node"
    };
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::put(
            key,
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt system:node RBAC must NOT abort startup (bootstrap is deferred)");
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let readyz = || raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds);
    let (code, body) = readyz().await;
    assert_eq!(
        code, 503,
        "degraded HTTPS must be reachable with /readyz 503: {body}"
    );
    let carol = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let denied = handle
        .loopback()
        .list_typed::<CmObj>(
            &carol,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err("non-admin RBAC must fail closed while degraded");
    assert_eq!(denied.status_code(), Some(403));

    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let break_glass = DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        ..DeleteOptions::default()
    };
    let scope = NamespaceScope::Cluster;
    let api_err = if corrupt_binding {
        remote
            .delete_typed::<CrbObj>(&admin, scope, "system:node", &break_glass)
            .await
            .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider")
    } else {
        remote
            .delete_typed::<CrObj>(&admin, scope, "system:node", &break_glass)
            .await
            .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider")
    };
    assert_eq!(api_err.status_code(), Some(500), "{api_err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(key, None))
        .await
        .unwrap();

    // Clean snapshot WITHOUT the object -> deferred bootstrap succeeds, but the
    // kubelet's Node registration is denied: bringup must keep retrying.
    let node_user = format!("system:node:{node}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !handle.audit().any(|r| {
        r.username == node_user
            && r.resource == "nodes"
            && r.verb == "create"
            && r.status_code == 403
    }) {
        assert!(
            Instant::now() < deadline,
            "kubelet Node registration must hit 403"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !handle.is_ready(),
        "cannot be Ready while system:node RBAC is missing"
    );
    assert_eq!(readyz().await.0, 503);

    let created = if corrupt_binding {
        let crb = bootstrap_cluster_role_bindings(node)
            .into_iter()
            .find(|b| b.metadata.name == "system:node")
            .unwrap();
        remote
            .create_typed(&admin, &CrbObj(crb), &CreateOptions::default())
            .await
            .map(drop)
    } else {
        let cr = bootstrap_cluster_roles()
            .into_iter()
            .find(|r| r.metadata.name == "system:node")
            .unwrap();
        remote
            .create_typed(&admin, &CrObj(cr), &CreateOptions::default())
            .await
            .map(drop)
    };
    created.expect("admin must recreate system:node RBAC");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, _) = readyz().await;
        if code == 200 && handle.is_ready() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "degraded_bringup must retry to /readyz 200 with NO restart (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    remote
        .create_typed(
            &admin,
            &sample_pod("default", "r6-pod"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod =
        wait_for_pod_running(&remote, &admin, "default", "r6-pod", Duration::from_secs(5)).await;
    assert_eq!(pod.spec.node_name, node);
    handle.shutdown().await.unwrap();
    drop(open_durable_store_direct(dir.path()));
}

/// [R6 P1-1] Corrupt `ClusterRoleBinding/system:node` (read by bootstrap) on a
/// `v2-complete` store no longer aborts startup before HTTPS binds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_1_corrupt_system_node_binding_defers_bootstrap_and_recovers() {
    Box::pin(degraded_recovery_through_missing_system_node(
        "r6-binding-node",
        true,
    ))
    .await;
}

/// [R6 P1-2] Deleting corrupt `ClusterRole/system:node` then recreating it after
/// the kubelet's Node registration was denied `403` recovers with NO restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_p1_2_corrupt_system_node_role_retries_bringup_after_403() {
    Box::pin(degraded_recovery_through_missing_system_node(
        "r6-role-node",
        false,
    ))
    .await;
}

async fn set_admin_cordon<C: RkClient>(client: &C, ctx: &RequestContext, node: &str) {
    for _ in 0..20 {
        let mut n = client
            .get_typed::<NodeObj>(ctx, NamespaceScope::Cluster, node, &GetOptions::default())
            .await
            .unwrap();
        n.0.spec.unschedulable = true;
        match client
            .update_typed(ctx, &n, &UpdateOptions::default())
            .await
        {
            Ok(_) => return,
            Err(e) if e.is_conflict() => {}
            Err(e) => panic!("cordon {node}: {e:?}"),
        }
    }
    panic!("cordon {node}: too many conflicts");
}

/// [R5 P1-3] `alpha -> beta -> alpha`: the controller-applied abandoned-node
/// cordon is lifted on rename back (ordinary Pods schedule onto `alpha`), while an
/// administrator's own cordon (no controller annotation) is preserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_3_rename_back_lifts_controller_cordon_but_preserves_admin_cordon() {
    use rustkube_server_single::controllers::ANNOTATION_ABANDONED_CORDON;
    let dir = TempDir::new().unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let cordon_annotated = |n: &Node| {
        n.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ANNOTATION_ABANDONED_CORDON))
            .is_some_and(|v| v == "true")
    };
    let get_alpha = |h: &rustkube_server_single::ServerHandle| {
        let lb = h.loopback();
        let ctx = RequestContext::new(Identity::apiserver());
        async move {
            lb.get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "alpha",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0
        }
    };

    // (a) Controller cordon round trip.
    SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    let beta = SingleNodeServer::start(durable_cfg(dir.path(), "beta"))
        .await
        .unwrap();
    let alpha = get_alpha(&beta).await;
    assert!(
        alpha.spec.unschedulable && cordon_annotated(&alpha),
        "abandoned alpha must carry the controller cordon"
    );
    beta.shutdown().await.unwrap();

    let back = SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap();
    let alpha = get_alpha(&back).await;
    assert!(
        !alpha.spec.unschedulable && !cordon_annotated(&alpha),
        "renaming back must lift the controller-applied cordon: {:?}",
        alpha.metadata.annotations
    );
    let remote = RemoteClient::from_kubeconfig_file(back.kubeconfig_path()).unwrap();
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "back-on-alpha"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let pod = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "back-on-alpha",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pod.spec.node_name, "alpha");

    // (b) Admin cordon survives alpha -> beta -> alpha.
    set_admin_cordon(&remote, &admin_ctx, "alpha").await;
    back.shutdown().await.unwrap();
    let beta = SingleNodeServer::start(durable_cfg(dir.path(), "beta"))
        .await
        .unwrap();
    let alpha = get_alpha(&beta).await;
    assert!(
        alpha.spec.unschedulable && !cordon_annotated(&alpha),
        "admin cordon must not be claimed by the controller"
    );
    beta.shutdown().await.unwrap();
    let back = SingleNodeServer::start(durable_cfg(dir.path(), "alpha"))
        .await
        .unwrap();
    let alpha = get_alpha(&back).await;
    assert!(
        alpha.spec.unschedulable,
        "admin cordon on the active node must be preserved"
    );
    back.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------
// Astra 6.2 R7 P1 regressions
// ---------------------------------------------------------------------------

const CORRUPT_PROTOBUF: &[u8] = b"\xff\xff\xff\xff\x00corrupt-protobuf";

/// Writes `key = CORRUPT_PROTOBUF` directly into the (closed) durable store.
async fn inject_corrupt_key(data_dir: &std::path::Path, key: &'static [u8]) {
    let store = open_durable_store_direct(data_dir);
    store
        .txn(TxnRequest::put(key, CORRUPT_PROTOBUF))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

fn break_glass() -> DeleteOptions {
    DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        ..DeleteOptions::default()
    }
}

/// [R7 P1-1] The startup-only `BootstrapPhaseAuthorizer` (which grants RBAC
/// `create`/`update`/`bind`/`escalate` to `system:rk-bootstrap`) lives ONLY
/// in the internal bootstrap pipeline: even with its gate raised (exactly
/// what every deferred bootstrap attempt does) an HTTPS caller impersonating
/// `system:rk-bootstrap`, or presenting a `system:rk-bootstrap` client cert,
/// and the shared in-process `Loopback` are all denied its grants. The RAII
/// guard lowers the gate on drop, panic unwind, and future cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_1_https_bootstrap_impersonation_denied_during_deferred_bootstrap() {
    // (a) RAII guard: scope exit, panic unwind, and future cancellation.
    let gate = BootstrapPhaseGate::new();
    assert!(!gate.is_active());
    {
        let _active = gate.activate();
        assert!(gate.is_active());
    }
    assert!(!gate.is_active(), "guard drop must lower the gate");
    let unwind_gate = gate.clone();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _active = unwind_gate.activate();
        panic!("simulated panic inside a bootstrap attempt");
    }));
    assert!(unwound.is_err());
    assert!(!gate.is_active(), "panic unwind must lower the gate");
    let cancel_gate = gate.clone();
    let stuck_attempt = async move {
        let _active = cancel_gate.activate();
        core::future::pending::<()>().await;
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(20), stuck_attempt)
            .await
            .is_err()
    );
    assert!(
        !gate.is_active(),
        "dropping a cancelled attempt future must lower the gate"
    );

    // (b) HTTPS never holds the bootstrap authorizer.
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .create_typed(
            &admin,
            &CrObj(ClusterRole {
                type_meta: ClusterRole::type_meta(),
                metadata: ObjectMeta {
                    name: "r7-impersonate-bootstrap".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![
                    rule(&["impersonate"], "", &["users"], &["system:rk-bootstrap"]),
                    rule(&["impersonate"], "", &["groups"], &["system:authenticated"]),
                ]),
                aggregation_rule: None,
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed(
            &admin,
            &user_binding(
                "r7-impersonate-bootstrap",
                "mallory",
                "r7-impersonate-bootstrap",
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let mallory_cert = handle
        .pki()
        .issue_client_cert("mallory", vec!["system:authenticated".to_owned()])
        .unwrap();
    let mallory = remote_for_cert(&handle, &mallory_cert);
    let as_bootstrap =
        RequestContext::new(Identity::default()).with_impersonate(bootstrap_identity());
    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let bootstrap_direct = remote_for_cert(&handle, &bootstrap_cert);
    let plain = RequestContext::new(Identity::default());

    // Impersonation itself is accepted: the persisted narrow
    // `ClusterRole/system:rk-bootstrap` grants `get namespaces`.
    wait_until("impersonated rk-bootstrap get namespace", || async {
        mallory
            .get_typed::<NsObj>(
                &as_bootstrap,
                NamespaceScope::Cluster,
                "default",
                &GetOptions::default(),
            )
            .await
            .is_ok()
    })
    .await;

    let active = handle.bootstrap_phase_gate().activate();
    assert!(handle.bootstrap_phase_gate().is_active());
    let escalated = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "r7-escalated".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rule(&["*"], "*", &["*"], &[])]),
        aggregation_rule: None,
    });
    let grab = user_binding("r7-mallory-admin", "mallory", "cluster-admin");
    for (who, client, ctx) in [
        ("impersonated", &mallory, &as_bootstrap),
        ("client-cert", &bootstrap_direct, &plain),
    ] {
        let listed = client
            .list_typed::<CrObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await
            .expect_err("bootstrap-phase `list clusterroles` must never reach HTTPS");
        assert_eq!(listed.status_code(), Some(403), "{who}: {listed:?}");
        let bound = client
            .create_typed(ctx, &grab, &CreateOptions::default())
            .await
            .expect_err("bootstrap-phase `bind` must never reach HTTPS");
        assert_eq!(bound.status_code(), Some(403), "{who}: {bound:?}");
        let esc = client
            .create_typed(ctx, &escalated, &CreateOptions::default())
            .await
            .expect_err("bootstrap-phase `escalate` must never reach HTTPS");
        assert_eq!(esc.status_code(), Some(403), "{who}: {esc:?}");
    }
    // The shared in-process Loopback (scheduler/kubelet/controllers) never holds it either.
    let lb_denied = handle
        .loopback()
        .create_typed(
            &RequestContext::new(bootstrap_identity()),
            &grab,
            &CreateOptions::default(),
        )
        .await
        .expect_err("shared Loopback must never hold the bootstrap authorizer");
    assert_eq!(lb_denied.status_code(), Some(403));
    drop(active);
    assert!(!handle.bootstrap_phase_gate().is_active());

    for name in ["r7-mallory-admin"] {
        let err = remote
            .get_typed::<CrbObj>(
                &admin,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
            .expect_err("no privileged binding may have been created");
        assert_eq!(err.status_code(), Some(404));
    }
    let err = remote
        .get_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-escalated",
            &GetOptions::default(),
        )
        .await
        .expect_err("no escalated role may have been created");
    assert_eq!(err.status_code(), Some(404));
    assert!(handle.is_ready());
    handle.shutdown().await.unwrap();
}

/// [R7 P1-2] `v2-complete` store restarted under a NEW node name with an
/// unrelated corrupt RBAC entry: after the admin repairs it, the syncer
/// publishes the persisted `ClusterRoleBinding/system:node` still binding the
/// OLD node -- external RBAC must stay fail-closed until deferred bootstrap
/// stripped that subject and the post-bootstrap snapshot is published.
/// Deferred bootstrap is held deterministically by a `default/kubernetes`
/// Service with a mismatched clusterIP until the admin deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_2_renamed_node_with_corrupt_rbac_stays_denied_until_bootstrap_reconciles() {
    let (old, new) = ("r7-old-node", "r7-new-node");
    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());
    let default_ns = NamespaceScope::Namespaced("default".to_owned());
    {
        let h1 = SingleNodeServer::start(durable_cfg(dir.path(), old))
            .await
            .unwrap();
        let r1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
        let svc = r1
            .get_typed::<SvcObj>(
                &admin,
                default_ns.clone(),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        r1.delete_typed::<SvcObj>(
            &admin,
            default_ns.clone(),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
        let mut mismatched = svc.clone();
        mismatched.0.metadata = ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        mismatched.0.spec.cluster_ip = "10.96.0.50".to_owned();
        mismatched.0.spec.cluster_ips = vec!["10.96.0.50".to_owned()];
        r1.create_typed(&admin, &mismatched, &CreateOptions::default())
            .await
            .unwrap();
        h1.shutdown().await.unwrap();
    }
    inject_corrupt_key(dir.path(), b"/registry/clusterroles/r7-corrupt-unrelated").await;

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), new))
        .await
        .expect("corrupt RBAC must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let node_cert = |n: &str| {
        handle
            .pki()
            .issue_client_cert(
                &format!("system:node:{n}"),
                vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
            )
            .unwrap()
    };
    let (old_cert, new_cert) = (node_cert(old), node_cert(new));
    let old_creds = Some((old_cert.cert_pem.as_str(), old_cert.key_pem.as_str()));
    let new_creds = Some((new_cert.cert_pem.as_str(), new_cert.key_pem.as_str()));
    let addr = handle.local_addr();
    let (code, _) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
    assert_eq!(code, 403, "old node denied while RBAC is corrupt");

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let err = remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-corrupt-unrelated",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterroles/r7-corrupt-unrelated".as_slice(),
            None,
        ))
        .await
        .unwrap();
    let healthy = Arc::clone(handle.rbac_syncer_healthy());
    wait_until("RBAC syncer publishes the repaired snapshot", || {
        let healthy = Arc::clone(&healthy);
        async move { healthy.load(Ordering::Acquire) }
    })
    .await;

    // The published snapshot still binds the OLD node (bootstrap is held) ...
    let crb = remote
        .get_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{old}")),
        "precondition: stale subject still persisted while deferred bootstrap is held"
    );
    // ... yet external RBAC stays fail-closed for every non-masters caller.
    let bootstrap_cert = handle
        .pki()
        .issue_client_cert(
            "system:rk-bootstrap",
            vec!["system:authenticated".to_owned()],
        )
        .unwrap();
    let bootstrap_creds = Some((
        bootstrap_cert.cert_pem.as_str(),
        bootstrap_cert.key_pem.as_str(),
    ));
    for _ in 0..10 {
        assert!(!handle.bootstrap_reconciled() && !handle.is_ready());
        let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
        assert_eq!(code, 403, "renamed-away node must stay denied: {body}");
        assert!(body.contains(RBAC_AWAITING_BOOTSTRAP_DENY_REASON), "{body}");
        let (code, _) = raw_https_get(addr, "/api/v1/nodes", &ca, new_creds).await;
        assert_eq!(code, 403, "no non-masters RBAC before reconciliation");
        // [R7 P1-1] during a REAL deferred bootstrap retry, with the gate held
        // raised, a `system:rk-bootstrap` client cert still gets nothing.
        let active = handle.bootstrap_phase_gate().activate();
        let (code, _) = raw_https_get(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &ca,
            bootstrap_creds,
        )
        .await;
        drop(active);
        assert_eq!(code, 403, "bootstrap grants never reach HTTPS");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Release deferred bootstrap: it recreates the Service, strips the stale
    // subject, publishes the post-bootstrap snapshot, then lifts the gate.
    remote
        .delete_typed::<SvcObj>(&admin, default_ns, "kubernetes", &DeleteOptions::default())
        .await
        .unwrap();
    wait_until("/readyz 200 after deferred bootstrap", || async {
        raw_https_get(addr, "/readyz", &ca, new_creds).await.0 == 200 && handle.is_ready()
    })
    .await;
    assert!(handle.bootstrap_reconciled());
    let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, old_creds).await;
    assert_eq!(
        code, 403,
        "old node must stay denied after convergence: {body}"
    );
    let (code, body) = raw_https_get(addr, "/api/v1/nodes", &ca, new_creds).await;
    assert_eq!(code, 200, "active node allowed after convergence: {body}");
    let crb = remote
        .get_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{new}"))
    );
    assert!(
        !crb.0
            .subjects
            .iter()
            .any(|s| s.name == format!("system:node:{old}"))
    );
    handle.shutdown().await.unwrap();
}

/// [R7 P1-3] A pre-marker store whose ONLY persisted RBAC entry is corrupt
/// boots with plan `UpgradePreMarker`; break-glass deleting that entry must
/// NOT re-plan `Full` on the now-empty store (which would recreate every
/// default role/binding the admin deleted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_3_pre_marker_corrupt_last_rbac_delete_keeps_upgrade_plan_not_full() {
    let node = "r7-premarker-node";
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    // Pre-marker store: drop the marker and EVERY RBAC object, keep one corrupt entry.
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        loop {
            let page = store.list_page(prefix, None, 256, None).await.unwrap();
            if page.entries.is_empty() {
                break;
            }
            for e in &page.entries {
                store
                    .txn(TxnRequest::delete(e.key.to_vec(), None))
                    .await
                    .unwrap();
            }
        }
    }
    store
        .txn(TxnRequest::put(
            b"/registry/clusterrolebindings/r7-only-corrupt".as_slice(),
            CORRUPT_PROTOBUF,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt-only pre-marker store must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let err = remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-only-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterrolebindings/r7-only-corrupt".as_slice(),
            None,
        ))
        .await
        .unwrap();

    let store = handle.store().clone();
    wait_until(
        "deferred UpgradePreMarker bootstrap commits v2-complete",
        || {
            let store = store.clone();
            async move {
                matches!(
                    store.get(KEY_BOOTSTRAP_MARKER, None).await,
                    Ok((Some(e), _)) if e.value.as_ref() == MARKER_V3_COMPLETE
                )
            }
        },
    )
    .await;
    wait_until("post-bootstrap RBAC reconciled", || async {
        handle.bootstrap_reconciled()
    })
    .await;
    let (cache, _) = load_rbac_from_store_consistent(handle.store())
        .await
        .unwrap();
    let crs = remote
        .list_typed::<CrObj>(&admin, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    let crbs = remote
        .list_typed::<CrbObj>(&admin, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap();
    assert!(
        crs.items.is_empty() && crbs.items.is_empty(),
        "UpgradePreMarker must never recreate admin-deleted RBAC (got {} roles, {} bindings: {cache:?})",
        crs.items.len(),
        crbs.items.len()
    );
    // Bootstrap still ensured the non-RBAC objects.
    remote
        .get_typed::<NsObj>(
            &admin,
            NamespaceScope::Cluster,
            "kube-system",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        !handle.is_ready(),
        "no node RBAC: the node can never become Ready"
    );
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang while bringup retries")
        .unwrap();
}

/// [R8 P1-3] The `UpgradePreMarker` plan is DURABLE across restarts: a
/// pre-marker store whose only RBAC entry is corrupt persists
/// `"v2-upgrade-pending"` before HTTPS accepts; after the admin break-glass
/// deletes that entry and the server restarts BEFORE deferred bootstrap
/// commits `"v2-complete"` (held by a mismatched `default/kubernetes`
/// Service), the now-empty store must still plan `UpgradePreMarker` (never
/// `Full`, which would recreate every admin-deleted default role/binding).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_3_pre_marker_restart_after_deleting_last_corrupt_rbac_before_v2_complete_stays_upgrade_not_full()
 {
    const SVC_KEY: &[u8] = b"/registry/services/specs/default/kubernetes";
    let node = "r8-premarker-node";
    let dir = TempDir::new().unwrap();
    let admin = RequestContext::new(Identity::default());
    let default_ns = NamespaceScope::Namespaced("default".to_owned());
    {
        // Blocker: a `default/kubernetes` Service with a mismatched clusterIP
        // makes every (deferred) bootstrap attempt fail before `v2-complete`.
        let h1 = SingleNodeServer::start(durable_cfg(dir.path(), node))
            .await
            .unwrap();
        let r1 = RemoteClient::from_kubeconfig_file(h1.kubeconfig_path()).unwrap();
        let svc = r1
            .get_typed::<SvcObj>(
                &admin,
                default_ns.clone(),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        r1.delete_typed::<SvcObj>(
            &admin,
            default_ns.clone(),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
        let mut mismatched = svc.clone();
        mismatched.0.metadata = ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        mismatched.0.spec.cluster_ip = "10.96.0.51".to_owned();
        mismatched.0.spec.cluster_ips = vec!["10.96.0.51".to_owned()];
        r1.create_typed(&admin, &mismatched, &CreateOptions::default())
            .await
            .unwrap();
        h1.shutdown().await.unwrap();
    }
    // Pre-marker store: drop the marker and EVERY RBAC object, keep one corrupt entry.
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        loop {
            let page = store.list_page(prefix, None, 256, None).await.unwrap();
            if page.entries.is_empty() {
                break;
            }
            for e in &page.entries {
                store
                    .txn(TxnRequest::delete(e.key.to_vec(), None))
                    .await
                    .unwrap();
            }
        }
    }
    store
        .txn(TxnRequest::put(
            b"/registry/clusterrolebindings/r8-only-corrupt".as_slice(),
            CORRUPT_PROTOBUF,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Boot #2 (degraded): plan `UpgradePreMarker` is persisted pre-HTTPS.
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("corrupt-only pre-marker store must boot degraded");
    assert!(!handle.is_ready() && !handle.bootstrap_reconciled());
    let marker = handle
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap()
        .0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_UPGRADE_PENDING.to_vec()),
        "UpgradePreMarker plan must be persisted before HTTPS accepts"
    );
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let err = remote
        .delete_typed::<CrbObj>(
            &admin,
            NamespaceScope::Cluster,
            "r8-only-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRoleBinding lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterrolebindings/r8-only-corrupt".as_slice(),
            None,
        ))
        .await
        .unwrap();
    let healthy = Arc::clone(handle.rbac_syncer_healthy());
    wait_until(
        "RBAC syncer publishes the repaired (empty) snapshot",
        || {
            let healthy = Arc::clone(&healthy);
            async move { healthy.load(Ordering::Acquire) }
        },
    )
    .await;
    // Let several deferred bootstrap attempts run against the blocker.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let marker = handle
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap()
        .0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_UPGRADE_PENDING.to_vec()),
        "deferred bootstrap is held: v2-complete must NOT be committed yet"
    );
    assert!(!handle.bootstrap_reconciled());
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang while bringup retries")
        .unwrap();

    // Remove the blocker offline; the RBAC store is now completely EMPTY.
    let store = open_durable_store_direct(dir.path());
    store.txn(TxnRequest::delete(SVC_KEY, None)).await.unwrap();
    let mut rbac_left = 0;
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        rbac_left += store
            .list_page(prefix, None, 256, None)
            .await
            .unwrap()
            .entries
            .len();
    }
    assert_eq!(rbac_left, 0, "precondition: zero persisted RBAC objects");
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Boot #3 on the SAME data dir: must stay `UpgradePreMarker`, never `Full`.
    // `UpgradePreMarker` bootstrap runs pre-HTTPS (as `system:rk-bootstrap`)
    // and commits `v2-complete`, but with ZERO RBAC (the admin deleted it all)
    // the node controller can never be authorized, so startup itself fails
    // closed -- exactly like R7 P1-3's never-Ready node. Under the old
    // in-memory-only plan this boot re-planned `Full`, recreated every default
    // role/binding, and started successfully.
    // (`v2-complete` commits pre-HTTPS, BEFORE the startup deadline starts.)
    let mut cfg3 = durable_cfg(dir.path(), node);
    cfg3.startup_timeout = Duration::from_secs(2);
    let boot3 = SingleNodeServer::start(cfg3).await;
    assert!(
        boot3.is_err(),
        "zero-RBAC store must never be silently re-bootstrapped with default RBAC"
    );
    let store = open_durable_store_direct(dir.path());
    let marker = store.get(KEY_BOOTSTRAP_MARKER, None).await.unwrap().0;
    assert_eq!(
        marker.map(|e| e.value.to_vec()),
        Some(MARKER_V3_COMPLETE.to_vec()),
        "UpgradePreMarker bootstrap converges to v3-complete"
    );
    let (cache, _) = load_rbac_from_store_consistent(&store).await.unwrap();
    let mut rbac_after = Vec::new();
    for prefix in [
        b"/registry/clusterroles/".as_slice(),
        b"/registry/clusterrolebindings/".as_slice(),
        b"/registry/roles/".as_slice(),
        b"/registry/rolebindings/".as_slice(),
    ] {
        for e in store
            .list_page(prefix, None, 256, None)
            .await
            .unwrap()
            .entries
        {
            rbac_after.push(String::from_utf8_lossy(&e.key).into_owned());
        }
    }
    assert!(
        rbac_after.is_empty(),
        "restart must never re-plan Full and recreate admin-deleted RBAC (got {rbac_after:?}: {cache:?})"
    );
    // Bootstrap still re-ensured the (blocker-free) `default/kubernetes` Service.
    assert!(
        store.get(SVC_KEY, None).await.unwrap().0.is_some(),
        "UpgradePreMarker bootstrap recreates default/kubernetes"
    );
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
}

/// [R7 P1-4] Shutdown readiness is TERMINAL: once `begin_shutdown()` ran (the
/// first step of `ServerHandle::shutdown`), a degraded bringup that completes
/// `wait_node_schedulable` afterwards can never flip `/readyz` back to `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_4_shutdown_readiness_is_terminal_against_concurrent_bringup() {
    let node = "r7-drain-node";
    let dir = TempDir::new().unwrap();
    SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    inject_corrupt_key(dir.path(), b"/registry/clusterroles/r7-drain-corrupt").await;
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    assert!(!handle.is_ready());

    // Shutdown begins while the degraded bringup is still pending.
    handle.pipeline().begin_shutdown();
    let admin = RequestContext::new(Identity::default());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let err = remote
        .delete_typed::<CrObj>(
            &admin,
            NamespaceScope::Cluster,
            "r7-drain-corrupt",
            &break_glass(),
        )
        .await
        .expect_err("ClusterRole lacks upstream CorruptObjectDeleterProvider");
    assert_eq!(err.status_code(), Some(500), "{err:?}");
    handle
        .store()
        .txn(TxnRequest::delete(
            b"/registry/clusterroles/r7-drain-corrupt".as_slice(),
            None,
        ))
        .await
        .unwrap();

    // Bringup runs to completion: the Node becomes Ready and untainted, i.e.
    // `wait_node_schedulable` succeeds and bringup attempts `mark_ready()`.
    wait_until("node Ready=True and schedulable", || async {
        remote
            .get_typed::<NodeObj>(
                &admin,
                NamespaceScope::Cluster,
                node,
                &GetOptions::default(),
            )
            .await
            .is_ok_and(|n| {
                node_is_ready(&n.0)
                    && !n
                        .0
                        .spec
                        .taints
                        .iter()
                        .any(|t| t.key == "node.kubernetes.io/not-ready")
            })
    })
    .await;
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let end = Instant::now() + Duration::from_millis(400);
    while Instant::now() < end {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        assert_eq!(
            code, 503,
            "/readyz must stay 503 once shutdown began: {body}"
        );
        assert!(!handle.is_ready());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!handle.pipeline().mark_ready(), "SHUTTING_DOWN is terminal");
    assert!(handle.pipeline().readiness().is_shutting_down());
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown must not hang")
        .unwrap();
}

/// RC16FC-07-R3-4: a start that will not run `rk-proxy` retires the Service
/// proxy table a previous run from its data dir kept BEFORE serving anything,
/// the degraded (corrupt RBAC) boot included, which returns its handle without
/// ever starting the add-ons; it fails closed when the table cannot be retired
/// (a live owner holds the table lock here); so does a degraded boot that
/// would run `rk-proxy`. A stop that takes the pods
/// retires a kept table even though no `rk-proxy` run was held; a default stop
/// (pods detached, kept) does not touch it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fc07_r3_4_degraded_boot_and_terminal_stop_retire_the_kept_proxy_table() {
    use rk_proxy::rk_proxy_nft::{OWNER_MARKER_PREFIX, RUSTKUBE_TABLE, TableOwnership};
    use rustkube_server_single::proxy_owner::{OWNER_MARKER_FILE, load_or_persist_owner_marker};

    let dir = TempDir::new().unwrap();
    let cfg = || durable_cfg(dir.path(), "kept-node");
    SingleNodeServer::start(cfg())
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    inject_corrupt_key(dir.path(), b"/registry/clusterroles/corrupt-rbac-entry").await;
    let marker = format!("{OWNER_MARKER_PREFIX}r3-4-kept");
    let keep_marker = || load_or_persist_owner_marker(dir.path(), marker.as_bytes()).unwrap();
    let retire_err = "retire rk-proxy nftables table";

    keep_marker();
    let held = TableOwnership::acquire(RUSTKUBE_TABLE).unwrap();
    let err = SingleNodeServer::start(cfg())
        .await
        .map(drop)
        .expect_err("a degraded start without rk-proxy retires the kept table first");
    assert!(err.to_string().contains(retire_err), "{err}");
    // Verifier `degraded_boot_retires`: a start that WOULD run rk-proxy (proxy
    // enabled, a real runtime) but boots degraded retires it too, immediately
    // (no rk-proxy runs until the repair), before touching the runtime.
    let mut proxy_cfg = cfg();
    proxy_cfg.enable_proxy = true;
    proxy_cfg.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-runtime.sock"),
    };
    let err = SingleNodeServer::start(proxy_cfg)
        .await
        .map(drop)
        .expect_err("a degraded start with rk-proxy configured retires the kept table first");
    assert!(err.to_string().contains(retire_err), "{err}");
    drop(held);

    // No kept table: the degraded boot serves (not ready).
    std::fs::remove_file(dir.path().join(OWNER_MARKER_FILE)).unwrap();
    let handle = SingleNodeServer::start(cfg()).await.unwrap();
    assert!(!handle.is_ready(), "degraded");
    // A default stop keeps a table kept meanwhile: nothing to retire.
    keep_marker();
    let held = TableOwnership::acquire(RUSTKUBE_TABLE).unwrap();
    handle.shutdown().await.unwrap();
    drop(held);

    std::fs::remove_file(dir.path().join(OWNER_MARKER_FILE)).unwrap();
    let handle = SingleNodeServer::start(cfg()).await.unwrap();
    assert!(!handle.is_ready(), "degraded");
    keep_marker();
    let held = TableOwnership::acquire(RUSTKUBE_TABLE).unwrap();
    let err = handle
        .shutdown_tearing_down_pods()
        .await
        .expect_err("a stop taking the pods retires the kept table without a held proxy");
    assert!(err.to_string().contains(retire_err), "{err}");
    drop(held);
}

async fn get_node<C: RkClient>(c: &C, name: &str) -> Option<rk_api_core::Node> {
    c.get_typed::<NodeObj>(
        &RequestContext::new(Identity::apiserver()),
        NamespaceScope::Cluster,
        name,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|n| n.0)
}

/// The D25 admission policy: denies creating Node `d25-cp` unless the
/// object carries the `d25-replacement` label (the kubelet's registration
/// is refused; the test's replacement is not).
const D25_POLICY: &str = "d25-hold-registration";

/// F-326 D25: the degraded bring-up claims the local block, then (here)
/// the kubelet's registration is refused by an admission policy, which
/// holds it between the claim and its start. Meanwhile the local Node is
/// replaced by one naming the OTHER block, consistently. The degraded kubelet was configured with the
/// validated claim, so its registration refuses the replaced Node exactly
/// as on healthy startup and the kubelet is withheld, releasing the pin:
/// the claimed block goes to an empty joined worker (a /23 pool of /24s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d25_a_degraded_claim_is_enforced_by_its_kubelet_or_released() {
    let node = "d25-cp";
    let dir = TempDir::new().unwrap();
    let cfg = || {
        let mut c = durable_cfg(dir.path(), node);
        c.pod_cidr = "10.244.0.0/23".parse().unwrap();
        c.node_cidr_mask_size = Some(24);
        c.agent_join = Some(rustkube_server_single::AgentJoin::default());
        c
    };
    let admin = RequestContext::new(Identity::default());
    let first = SingleNodeServer::start(cfg()).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while get_node(&first.loopback(), "d25-cp")
        .await
        .is_none_or(|n| n.spec.pod_cidr != "10.244.0.0/24")
    {
        assert!(Instant::now() < deadline, "cp registered with .0");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let kc_yaml = std::fs::read_to_string(first.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let policy = serde_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": D25_POLICY},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [""], "apiVersions": ["v1"],
                "operations": ["CREATE"], "resources": ["nodes"]
            }]},
            "validations": [{
                "expression": "object.metadata.name != 'd25-cp' || \
                    (has(object.metadata.labels) && 'd25-replacement' in object.metadata.labels)",
                "message": "d25: registration held"
            }]
        }
    });
    let binding = serde_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": D25_POLICY},
        "spec": {"policyName": D25_POLICY, "validationActions": ["Deny"]}
    });
    for (path, body) in [
        ("validatingadmissionpolicies", &policy),
        ("validatingadmissionpolicybindings", &binding),
    ] {
        let path = format!("/apis/admissionregistration.k8s.io/v1/{path}");
        let (code, text) = raw_https_post_json(
            first.local_addr(),
            &path,
            &kc.ca_cert_pem,
            creds,
            &body.to_string(),
        )
        .await;
        assert_eq!(code, 201, "create {path}: {text}");
    }
    first.shutdown().await.unwrap();

    let key: &[u8] = b"/registry/clusterroles/system:node";
    let store = open_durable_store_direct(dir.path());
    store
        .txn(TxnRequest::put(
            key,
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();
    let handle = SingleNodeServer::start(cfg()).await.unwrap();
    handle
        .store()
        .txn(TxnRequest::delete(key, None))
        .await
        .unwrap();
    // The claim is decided before the kubelet registers: wait for the
    // refused registration.
    let node_user = format!("system:node:{node}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !handle.audit().any(|r| {
        r.username == node_user
            && r.resource == "nodes"
            && r.verb == "create"
            && r.status_code >= 400
            && r.status_code != 409
    }) {
        assert!(
            Instant::now() < deadline,
            "the kubelet's registration is refused by the policy"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    remote
        .delete_typed::<NodeObj>(
            &admin,
            NamespaceScope::Cluster,
            node,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut cp = rk_api_core::Node::default();
    cp.metadata.name = node.to_owned();
    cp.metadata.labels = Some(
        [("d25-replacement".to_owned(), "true".to_owned())]
            .into_iter()
            .collect(),
    );
    cp.spec.pod_cidr = "10.244.1.0/24".to_owned();
    cp.spec.pod_cidrs = vec!["10.244.1.0/24".to_owned()];
    remote
        .create_typed(&admin, &Typed(cp), &CreateOptions::default())
        .await
        .unwrap();
    let cr = bootstrap_cluster_roles()
        .into_iter()
        .find(|r| r.metadata.name == "system:node")
        .unwrap();
    remote
        .create_typed(&admin, &CrObj(cr), &CreateOptions::default())
        .await
        .unwrap();
    for path in [
        "validatingadmissionpolicybindings",
        "validatingadmissionpolicies",
    ] {
        let path = format!("/apis/admissionregistration.k8s.io/v1/{path}/{D25_POLICY}");
        let res = raw_https_request(
            handle.local_addr(),
            "DELETE",
            &path,
            &kc.ca_cert_pem,
            creds,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(res.0, 200, "delete {path}: {}", res.1);
    }
    let mut w = rk_api_core::Node::default();
    w.metadata.name = "d25-w".to_owned();
    remote
        .create_typed(&admin, &Typed(w), &CreateOptions::default())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let w = get_node(&handle.loopback(), "d25-w").await;
        if w.as_ref().is_some_and(|n| !n.spec.pod_cidr.is_empty()) {
            assert_eq!(
                w.map(|n| n.spec.pod_cidrs),
                Some(vec!["10.244.0.0/24".to_owned()]),
                "w gets the block the withheld kubelet's claim held"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "w has no block 15 s after the local kubelet met the replaced Node: {w:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let cp = get_node(&handle.loopback(), "d25-cp").await.unwrap();
    assert_eq!(cp.spec.pod_cidrs, vec!["10.244.1.0/24".to_owned()]);
    handle.shutdown().await.unwrap();
    drop(open_durable_store_direct(dir.path()));
}

/// The D26 admission policy: denies every update of Node `d26-w` itself
/// that leaves it tainted (its `/status` is not matched), so the health
/// barrier's taint write fails.
const D26_POLICY: &str = "d26-hold-barrier";

/// F-326 D26, through the shipped server under both health owners: a
/// joined worker imported from before a restart (untainted, `Ready=True`
/// and Lease ten minutes old) has its barrier taint write refused by an
/// admission policy at startup, while its `Ready=Unknown` lands through
/// `/status`. A Pod pinned to it, created once the scheduler runs, never
/// binds there; once the policy is gone the barrier lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d26_no_pod_binds_to_an_imported_worker_whose_barrier_failed() {
    for controllers in [false, true] {
        let dir = TempDir::new().unwrap();
        let cfg = || {
            let mut c = durable_cfg(dir.path(), "d26-cp");
            c.agent_join = Some(rustkube_server_single::AgentJoin::default());
            c.enable_controllers = controllers;
            c.coredns = false;
            c
        };
        let admin = RequestContext::new(Identity::default());
        let first = SingleNodeServer::start(cfg()).await.unwrap();
        let kc_yaml = std::fs::read_to_string(first.kubeconfig_path()).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        let policy = serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": D26_POLICY},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {"resourceRules": [{
                    "apiGroups": [""], "apiVersions": ["v1"],
                    "operations": ["UPDATE"], "resources": ["nodes"]
                }]},
                "validations": [{
                    "expression": "object.metadata.name != 'd26-w' || !has(object.spec.taints) || size(object.spec.taints) == 0",
                    "message": "d26: barrier held"
                }]
            }
        });
        let binding = serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": D26_POLICY},
            "spec": {"policyName": D26_POLICY, "validationActions": ["Deny"]}
        });
        let remote = RemoteClient::from_kubeconfig_file(first.kubeconfig_path()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let old = i64::try_from(now).unwrap() - 600;
        let mut w = Node::default();
        w.metadata.name = "d26-w".to_owned();
        w.metadata.labels = Some(BTreeMap::from([(
            "kubernetes.io/hostname".to_owned(),
            "d26-w".to_owned(),
        )]));
        remote
            .create_typed(&admin, &Typed(w), &CreateOptions::default())
            .await
            .unwrap();
        // `TaintNodesByCondition` taints a new Node `not-ready`, and the
        // health owner keeps it so while it has no Ready condition: install
        // the policy, wait until it refuses a taint on d26-w, then clear the
        // taints (an imported worker from before the restart is untainted),
        // which the policy allows.
        for (path, body) in [
            ("validatingadmissionpolicies", &policy),
            ("validatingadmissionpolicybindings", &binding),
        ] {
            let path = format!("/apis/admissionregistration.k8s.io/v1/{path}");
            let (code, text) = raw_https_post_json(
                first.local_addr(),
                &path,
                &kc.ca_cert_pem,
                creds,
                &body.to_string(),
            )
            .await;
            assert_eq!(code, 201, "create {path}: {text}");
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        for i in 0.. {
            let mut probe = get_node(&first.loopback(), "d26-w").await.unwrap();
            probe.spec.taints = vec![rk_api_core::Taint {
                key: "d26.example/probe".to_owned(),
                value: format!("{i}"),
                effect: "NoSchedule".to_owned(),
                time_added: None,
            }];
            match remote
                .update_typed(&admin, &Typed(probe), &UpdateOptions::default())
                .await
            {
                Err(e) if format!("{e:?}").contains("d26: barrier held") => break,
                res => assert!(
                    Instant::now() < deadline,
                    "the policy never refused a taint on d26-w: {res:?}"
                ),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        for _ in 0..20 {
            let mut w = get_node(&first.loopback(), "d26-w").await.unwrap();
            w.spec.taints.clear();
            match remote
                .update_typed(&admin, &Typed(w), &UpdateOptions::default())
                .await
            {
                Ok(_) => break,
                Err(e) if e.is_conflict() => {}
                Err(e) => panic!("untaint d26-w: {e:?}"),
            }
        }
        let mut w = get_node(&first.loopback(), "d26-w").await.unwrap();
        assert!(w.spec.taints.is_empty(), "d26-w untainted: {w:?}");
        w.status.conditions = vec![rk_api_core::NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_heartbeat_time: rk_api_meta::Time::from_unix_seconds(old),
            last_transition_time: rk_api_meta::Time::from_unix_seconds(old),
            reason: "KubeletReady".to_owned(),
            message: "kubelet is posting ready status".to_owned(),
        }];
        w.status.allocatable = Some(BTreeMap::from([
            ("cpu".to_owned(), Quantity::parse("4").unwrap()),
            ("memory".to_owned(), Quantity::parse("8Gi").unwrap()),
            ("pods".to_owned(), Quantity::parse("110").unwrap()),
        ]));
        w.status.capacity = w.status.allocatable.clone();
        remote
            .update_status(&admin, &Typed(w), &UpdateOptions::default())
            .await
            .unwrap();
        let mut lease = Lease::default();
        lease.metadata.name = "d26-w".to_owned();
        lease.metadata.namespace = "kube-node-lease".to_owned();
        lease.spec.holder_identity = Some("d26-w".to_owned());
        lease.spec.lease_duration_seconds = Some(40);
        lease.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(old, 0));
        remote
            .create_typed(&admin, &Typed(lease), &CreateOptions::default())
            .await
            .unwrap();
        first.shutdown().await.unwrap();

        let handle = SingleNodeServer::start(cfg()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let mut pod = Pod::default();
        pod.metadata.name = "to-d26-w".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.node_selector = Some(BTreeMap::from([(
            "kubernetes.io/hostname".to_owned(),
            "d26-w".to_owned(),
        )]));
        pod.spec.automount_service_account_token = Some(false);
        pod.spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            image: "registry.k8s.io/pause:3.10".to_owned(),
            ..Container::default()
        }]);
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Err(e) = remote
            .create_typed(&admin, &Typed(pod.clone()), &CreateOptions::default())
            .await
        {
            assert!(Instant::now() < deadline, "create the Pod: {e}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let bound_to = || async {
            remote
                .get_typed::<PodObj>(
                    &admin,
                    NamespaceScope::namespaced("default"),
                    "to-d26-w",
                    &GetOptions::default(),
                )
                .await
                .map(|p| p.0.spec.node_name)
                .unwrap_or_default()
        };
        let watch_until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < watch_until {
            let node = bound_to().await;
            assert!(
                node.is_empty(),
                "controllers={controllers}: the Pod bound to {node} while its barrier failed"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let w = get_node(&handle.loopback(), "d26-w").await.unwrap();
        let has_barrier = |n: &Node| {
            n.spec.taints.iter().any(|t| {
                t.effect == "NoSchedule"
                    && (t.key == "node.kubernetes.io/unreachable"
                        || t.key == "node.kubernetes.io/not-ready")
            })
        };
        assert!(
            !has_barrier(&w),
            "controllers={controllers}: refused: {w:?}"
        );
        assert_eq!(
            w.status
                .conditions
                .iter()
                .find(|c| c.type_ == "Ready")
                .map(|c| c.status.as_str()),
            Some("Unknown"),
            "controllers={controllers}: Ready=Unknown landed through /status"
        );
        for path in [
            "validatingadmissionpolicybindings",
            "validatingadmissionpolicies",
        ] {
            let path = format!("/apis/admissionregistration.k8s.io/v1/{path}/{D26_POLICY}");
            let res = raw_https_request(
                handle.local_addr(),
                "DELETE",
                &path,
                &kc.ca_cert_pem,
                creds,
                &[],
            )
            .await
            .unwrap();
            assert_eq!(res.0, 200, "delete {path}: {}", res.1);
        }
        let deadline = Instant::now() + Duration::from_secs(45);
        while !get_node(&handle.loopback(), "d26-w")
            .await
            .is_some_and(|n| has_barrier(&n))
        {
            assert!(
                Instant::now() < deadline,
                "controllers={controllers}: the barrier never landed once the policy was gone"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(bound_to().await, "", "controllers={controllers}: tainted");
        handle.shutdown().await.unwrap();
        drop(open_durable_store_direct(dir.path()));
    }
}

/// F-326 D30, through the shipped server under both health owners: a
/// joined worker imported from before a restart, untainted with
/// `Ready=True` ten minutes old, whose Lease `renewTime` alone is fresh
/// (now, or an hour in the future) and that no kubelet writes after the
/// restart. A `renewTime` read at startup proves nothing: a Pod pinned to
/// it stays pending until the Lease is renewed after the scheduler
/// started, then binds there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d30_a_fresh_lease_read_at_startup_is_no_renewal() {
    let unix_now = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        i64::try_from(now).unwrap()
    };
    for (controllers, ahead) in [(false, 0), (true, 0), (false, 3600), (true, 3600)] {
        let case = format!("controllers={controllers} renewTime=now+{ahead}s");
        let dir = TempDir::new().unwrap();
        let cfg = || {
            let mut c = durable_cfg(dir.path(), "d30-cp");
            c.agent_join = Some(rustkube_server_single::AgentJoin::default());
            c.enable_controllers = controllers;
            c.coredns = false;
            c
        };
        let admin = RequestContext::new(Identity::default());
        let first = SingleNodeServer::start(cfg()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(first.kubeconfig_path()).unwrap();
        let old = unix_now() - 600;
        let mut w = Node::default();
        w.metadata.name = "d30-w".to_owned();
        w.metadata.labels = Some(BTreeMap::from([(
            "kubernetes.io/hostname".to_owned(),
            "d30-w".to_owned(),
        )]));
        remote
            .create_typed(&admin, &Typed(w), &CreateOptions::default())
            .await
            .unwrap();
        let mut lease = Lease::default();
        lease.metadata.name = "d30-w".to_owned();
        lease.metadata.namespace = "kube-node-lease".to_owned();
        lease.spec.holder_identity = Some("d30-w".to_owned());
        lease.spec.lease_duration_seconds = Some(40);
        lease.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(unix_now() + ahead, 0));
        remote
            .create_typed(&admin, &Typed(lease), &CreateOptions::default())
            .await
            .unwrap();
        // The node controller writes the new Node too: conflicts retried.
        for attempt in 0.. {
            let mut w = get_node(&first.loopback(), "d30-w").await.unwrap();
            w.status.conditions = vec![rk_api_core::NodeCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_heartbeat_time: rk_api_meta::Time::from_unix_seconds(old),
                last_transition_time: rk_api_meta::Time::from_unix_seconds(old),
                reason: "KubeletReady".to_owned(),
                message: "kubelet is posting ready status".to_owned(),
            }];
            w.status.allocatable = Some(BTreeMap::from([
                ("cpu".to_owned(), Quantity::parse("4").unwrap()),
                ("memory".to_owned(), Quantity::parse("8Gi").unwrap()),
                ("pods".to_owned(), Quantity::parse("110").unwrap()),
            ]));
            w.status.capacity = w.status.allocatable.clone();
            match remote
                .update_status(&admin, &Typed(w), &UpdateOptions::default())
                .await
            {
                Ok(_) => break,
                Err(e) if e.is_conflict() && attempt < 20 => {}
                Err(e) => panic!("{case}: d30-w status: {e:?}"),
            }
        }
        // `TaintNodesByCondition` tainted the new Node `not-ready`; a live
        // imported worker from before the restart is untainted.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut w = get_node(&first.loopback(), "d30-w").await.unwrap();
            if w.spec.taints.is_empty() {
                break;
            }
            w.spec.taints.clear();
            match remote
                .update_typed(&admin, &Typed(w), &UpdateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if e.is_conflict() => {}
                Err(e) => panic!("{case}: untaint d30-w: {e:?}"),
            }
            assert!(Instant::now() < deadline, "{case}: d30-w stays tainted");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        first.shutdown().await.unwrap();

        let handle = SingleNodeServer::start(cfg()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let mut pod = Pod::default();
        pod.metadata.name = "to-d30-w".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.spec.node_selector = Some(BTreeMap::from([(
            "kubernetes.io/hostname".to_owned(),
            "d30-w".to_owned(),
        )]));
        pod.spec.automount_service_account_token = Some(false);
        pod.spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            image: "registry.k8s.io/pause:3.10".to_owned(),
            ..Container::default()
        }]);
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Err(e) = remote
            .create_typed(&admin, &Typed(pod.clone()), &CreateOptions::default())
            .await
        {
            assert!(Instant::now() < deadline, "{case}: create the Pod: {e}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let bound_to = || async {
            remote
                .get_typed::<PodObj>(
                    &admin,
                    NamespaceScope::namespaced("default"),
                    "to-d30-w",
                    &GetOptions::default(),
                )
                .await
                .map(|p| p.0.spec.node_name)
                .unwrap_or_default()
        };
        let watch_until = Instant::now() + Duration::from_secs(6);
        while Instant::now() < watch_until {
            let node = bound_to().await;
            assert!(
                node.is_empty(),
                "D30 {case}: the Pod bound to {node} before any Lease renewal"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Two advancing renewals, as a live kubelet writes them: after the
        // backward step from a future renewTime the first is only a
        // candidate (F-326 D37), the second is progress.
        for step in 0..2 {
            for _ in 0..20 {
                let mut lease = remote
                    .get_typed::<LeaseObj>(
                        &admin,
                        NamespaceScope::namespaced("kube-node-lease"),
                        "d30-w",
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap();
                lease.0.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(
                    unix_now() + step,
                    500_000_000,
                ));
                match remote
                    .update_typed(&admin, &lease, &UpdateOptions::default())
                    .await
                {
                    Ok(_) => break,
                    Err(e) if e.is_conflict() => {}
                    Err(e) => panic!("{case}: renew the Lease: {e:?}"),
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let node = bound_to().await;
            if node == "d30-w" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "D30 {case}: the Pod never bound to d30-w after its renewal ({node:?})"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        handle.shutdown().await.unwrap();
        drop(open_durable_store_direct(dir.path()));
    }
}
