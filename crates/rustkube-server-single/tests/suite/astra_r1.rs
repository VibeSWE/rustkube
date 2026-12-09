//! Astra 6.2 R1 regressions: readiness, persisted RBAC, private state dirs, PKI
//! hardening, request auditing, service CIDR flags and node/SA reconciliation.

use super::*;

// ===========================================================================
// Astra 6.2 R1 Regression Tests (7 P1 + 9 P2 = 16 dedicated tests)
// ===========================================================================

/// [P1-1] Default runtime socket matches `rustkube-kubelet-rt` (`/run/rustkube/rt.sock`),
/// `/readyz` returns `503` throughout startup until Node is Ready=True, and readiness
/// timeout (e.g. unavailable `rustkube-rt` socket) returns `Err(...)` with clean cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_readiness_503_timeout_error_and_default_runtime_socket() {
    assert_eq!(DEFAULT_RUNTIME_SOCKET, "/run/rustkube/rt.sock");
    assert_eq!(
        rustkube_kubelet_rt::RtRuntimeConfig::default().socket,
        std::path::PathBuf::from(DEFAULT_RUNTIME_SOCKET)
    );

    let dir = TempDir::new().unwrap();
    let free_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let bind_addr: SocketAddr = format!("127.0.0.1:{free_port}").parse().unwrap();

    // Pre-bootstrap PKI so our probe task has the CA + admin cert to hit `/readyz` mid-startup.
    let mut pre_cfg = ServerConfig::for_tests(dir.path());
    pre_cfg.bind_addr = bind_addr;
    let pre_pki = ClusterPki::load_or_bootstrap(&pre_cfg).unwrap();
    let ca_pem = pre_pki.ca_cert_pem().to_owned();
    let admin_kc = pre_pki.admin_kubeconfig(&format!("https://127.0.0.1:{free_port}"));

    let mut rt_cfg = ServerConfig::for_tests(dir.path());
    rt_cfg.storage = StorageMode::Durable;
    rt_cfg.bind_addr = bind_addr;
    rt_cfg.metrics_bind_addr = None;
    rt_cfg.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-rt.sock"),
    };
    rt_cfg.startup_timeout = Duration::from_millis(800);

    let probe_ca = ca_pem.clone();
    let probe_cert = admin_kc.client_cert_pem.clone();
    let probe_key = admin_kc.client_key_pem.to_string();
    let probe_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok((code, _body)) = raw_https_request(
                bind_addr,
                "GET",
                "/readyz",
                &probe_ca,
                Some((&probe_cert, &probe_key)),
                &[],
            )
            .await
            {
                return Some(code);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    });

    let err = SingleNodeServer::start(rt_cfg)
        .await
        .expect_err("startup MUST fail with Err on unavailable runtime socket / readiness timeout");
    assert_eq!(
        err.kind(),
        ErrorKind::Kubelet,
        "expected Kubelet timeout error, got {err}"
    );
    assert!(
        err.message().contains("timed out"),
        "expected timeout message, got: {}",
        err.message()
    );

    let saw_readyz_code = probe_task.await.unwrap();
    assert_eq!(
        saw_readyz_code,
        Some(503),
        "/readyz must return 503 while server startup has not reached Ready=True"
    );

    // Verify clean shutdown released the durable WAL lock by booting cleanly on the same data_dir.
    let mut ok_cfg = ServerConfig::for_tests(dir.path());
    ok_cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(ok_cfg).await.unwrap();
    handle.shutdown().await.unwrap();
}

/// [P1-2] External HTTPS listeners do NOT serve traffic while only compiled bootstrap
/// defaults are loaded: a persisted restriction on a built-in ClusterRole is enforced
/// with `403` from the very first external HTTPS request after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_2_persisted_rbac_restriction_enforced_from_first_https_request() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let bound_addr = handle1.local_addr();
    let ca_pem = handle1.pki().ca_cert_pem().to_owned();

    let alice_cert = handle1
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = (alice_cert.cert_pem.clone(), alice_cert.key_pem.to_string());

    // Before restriction, built-in `system:discovery` grants `system:authenticated` GET `/apis`.
    let (code_before, _) = raw_https_get(
        bound_addr,
        "/apis",
        &ca_pem,
        Some((&alice_creds.0, &alice_creds.1)),
    )
    .await;
    assert_eq!(
        code_before, 200,
        "alice should initially be allowed GET /apis"
    );

    // Persist a restriction removing `/apis` from built-in `ClusterRole/system:discovery`.
    let remote = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let mut discovery_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    discovery_cr.0.rules = Some(Vec::new());
    remote
        .update_typed(&admin_ctx, &discovery_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, _) = raw_https_get(
            bound_addr,
            "/apis",
            &ca_pem,
            Some((&alice_creds.0, &alice_creds.1)),
        )
        .await;
        if code == 403 {
            break;
        }
        assert!(Instant::now() < deadline, "restriction did not take effect");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle1.shutdown().await.unwrap();

    // Restart on the exact same data_dir and bind_addr, racing external HTTPS requests
    // as `alice` to guarantee the VERY FIRST accepted HTTPS request returns 403 (never 200!).
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.bind_addr = bound_addr;

    let probe_ca = ca_pem.clone();
    let probe_cert = alice_creds.0.clone();
    let probe_key = alice_creds.1.clone();
    let racer = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok((code, _)) = raw_https_request(
                bound_addr,
                "GET",
                "/apis",
                &probe_ca,
                Some((&probe_cert, &probe_key)),
                &[],
            )
            .await
            {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("never connected to restarted server");
    });

    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let first_code = racer.await.unwrap();
    assert_eq!(
        first_code, 403,
        "persisted RBAC restriction MUST be enforced as 403 from the very first HTTPS request"
    );
    handle2.shutdown().await.unwrap();
}

/// [P1-3] Deleting a bootstrap ClusterRoleBinding persists across restart and never
/// survives in the live authorizer (empty initial cache + single-revision consistent sync).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_3_deleted_bootstrap_binding_never_survives_restart_and_consistent_rbac_sync() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();

    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let alice = handle1
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = (alice.cert_pem.clone(), alice.key_pem.to_string());
    let ca_pem = handle1.pki().ca_cert_pem().to_owned();

    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, _) = raw_https_get(
            handle1.local_addr(),
            "/apis",
            &ca_pem,
            Some((&alice_creds.0, &alice_creds.1)),
        )
        .await;
        if code == 403 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "live RBAC sync did not drop deleted binding"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let (code_after, _) = raw_https_get(
        handle2.local_addr(),
        "/apis",
        &ca_pem,
        Some((&alice_creds.0, &alice_creds.1)),
    )
    .await;
    assert_eq!(
        code_after, 403,
        "deleted bootstrap binding must NOT survive restart into live authorizer"
    );

    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let get_err = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        get_err.status_code(),
        Some(404),
        "deleted bootstrap binding must remain 404 after restart"
    );

    let fresh_store = rk_authz::SnapshotStore::new(rk_authz::RbacObjectCache::new().compile());
    let cache = Box::pin(rustkube_server_single::bootstrap::refresh_rbac_snapshot(
        &handle2.loopback(),
        &fresh_store,
    ))
    .await
    .unwrap();
    let snap = cache.compile();
    let groups = ["system:authenticated".to_owned()];
    let user = rk_authz::UserInfo::new("alice", &groups);
    let req = rk_authz::AuthzRequest {
        user,
        verb: "get",
        namespace: "",
        target: rk_authz::Target::NonResource { path: "/apis" },
    };
    assert_ne!(
        snap.authorize(&req),
        rk_authz::Decision::Allow,
        "consistent single-RV snapshot must not grant deleted system:discovery binding"
    );

    handle2.shutdown().await.unwrap();
}

/// [P1-4] Least-privilege internal identities (no `system:masters` bypass) and
/// node-scoped Secret authorization (allowing ONLY Secrets bound to Pods on `<node-name>`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_least_privilege_internal_identities_and_node_secret_scoping() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "scoped-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let lb = handle.loopback();

    for name in ["bound-secret", "unbound-secret"] {
        let sec = SecretObj(Secret {
            type_meta: Secret::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        });
        remote
            .create_typed(&admin_ctx, &sec, &CreateOptions::default())
            .await
            .unwrap();
    }

    let mut pod = sample_pod("default", "secret-consumer");
    pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "bound-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote
        .create_typed(&admin_ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "secret-consumer",
        Duration::from_secs(5),
    )
    .await;

    // 1. `system:kube-scheduler` cannot read Secrets -> 403.
    let sched_ctx = RequestContext::new(Identity::kube_scheduler());
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &sched_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:kube-scheduler must be denied Secret reads"
    );

    // 2. `system:node:scoped-node` CAN get `bound-secret`, CANNOT get `unbound-secret`, CANNOT list Secrets.
    let node_ctx = RequestContext::new(Identity::node("scoped-node").unwrap());
    let got_bound = lb
        .get_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "bound-secret",
            &GetOptions::default(),
        )
        .await;
    assert!(
        got_bound.is_ok(),
        "system:node:scoped-node must be allowed to read a Secret referenced by a Pod bound to it: {got_bound:?}"
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:node:scoped-node must be denied reading an unbound Secret"
    );
    assert_eq!(
        lb.list_typed::<SecretObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "system:node:scoped-node must be denied listing Secrets"
    );

    // 3. `system:controller:node-controller` cannot read Secrets or create Pods -> 403.
    let nc_ctx = RequestContext::new(node_controller_identity());
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &nc_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.create_typed(
            &nc_ctx,
            &sample_pod("default", "nc-denied"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 4. `kube-system/service-account-controller` cannot read Secrets, delete SAs, or create Pods -> 403.
    let sa_ctx = RequestContext::new(serviceaccount_controller_identity());
    assert_eq!(
        lb.list_typed::<SecretObj>(&sa_ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await
            .unwrap_err()
            .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.delete_typed::<SaObj>(
            &sa_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "default",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.create_typed(
            &sa_ctx,
            &sample_pod("default", "sa-denied"),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 5. `system:rk-rbac-syncer` is read-only on RBAC: cannot mutate ClusterRoles or read Secrets/Pods -> 403.
    let syncer_ctx = RequestContext::new(rbac_syncer_identity());
    assert_eq!(
        lb.delete_typed::<CrObj>(
            &syncer_ctx,
            NamespaceScope::Cluster,
            "view",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &syncer_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.list_typed::<PodObj>(
            &syncer_ctx,
            NamespaceScope::Cluster,
            &ListOptions::default()
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    // 6. `system:rk-bootstrap` post-startup cannot mutate RBAC or read Secrets -> 403.
    let boot_ctx = RequestContext::new(bootstrap_identity());
    assert_eq!(
        lb.delete_typed::<CrObj>(
            &boot_ctx,
            NamespaceScope::Cluster,
            "view",
            &DeleteOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_typed::<SecretObj>(
            &boot_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unbound-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );

    handle.shutdown().await.unwrap();
}

/// [P1-5] Production `RuntimeMode::Rt` constructs `HostVolumeManager` with
/// memory-backed (`tmpfs`) pod volumes enabled (`memory_backed = true`).
#[test]
fn p1_5_rt_mode_enables_memory_backed_tmpfs_volumes() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::new(dir.path());
    assert!(matches!(cfg.runtime, RuntimeMode::Rt { .. }));
    let mgr = build_rt_volume_manager(&cfg);
    let dbg = format!("{mgr:?}");
    assert!(
        dbg.contains("memory_backed: true"),
        "production Rt HostVolumeManager must enable memory_backed (tmpfs) volumes, got: {dbg}"
    );
}

/// [P1-6] State directories are `0700` and RaftStore checkpoint files containing
/// Secrets are created with mode `0600` (even under ambient `umask 022`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_private_0700_state_dirs_and_0600_checkpoint_files() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("state-root");
    let mut cfg = ServerConfig::for_tests(&data_dir);
    cfg.storage = StorageMode::Durable;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut sdata = BTreeMap::new();
    sdata.insert("token".to_owned(), Some(b"super-secret-value".to_vec()));
    let secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "ckpt-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(sdata),
        ..Secret::default()
    });
    remote
        .create_typed(&ctx, &secret, &CreateOptions::default())
        .await
        .unwrap();
    let ckpt_idx = handle.store().checkpoint().await.unwrap();
    assert!(ckpt_idx > 0, "checkpoint must publish a non-zero index");

    for d in [
        data_dir.clone(),
        data_dir.join("pki"),
        data_dir.join("store"),
        data_dir.join("store/wal"),
        data_dir.join("store/checkpoints"),
    ] {
        let mode = std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "state dir {} must be mode 0700", d.display());
    }

    let mut found_ckpt = false;
    for entry in std::fs::read_dir(data_dir.join("store/checkpoints")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".chk") {
            let mode = std::fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "checkpoint file {} must be mode 0600",
                entry.path().display()
            );
            found_ckpt = true;
        }
    }
    assert!(found_ckpt, "expected at least one .chk checkpoint file");

    for entry in std::fs::read_dir(data_dir.join("store/wal")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().ends_with(".wal") {
            let mode = std::fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode & 0o077,
                0,
                "WAL segment {} must have no group/world permissions (got {:04o})",
                entry.path().display(),
                mode
            );
        }
    }

    handle.shutdown().await.unwrap();
}

/// [P1-7] Reused PKI private keys and `admin.kubeconfig` validate permissions
/// (`0600`) and file type (regular file, never symlink), removing the unvalidated
/// byte-equality fast path.
#[test]
fn p1_7_validates_perms_and_file_type_on_pki_keys_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let pki = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let pki_dir = cfg.pki_dir();

    // 1. Group/world-readable `0644` private key MUST be rejected fail-closed.
    for key_name in ["ca.key", "apiserver.key", "admin.key", "sa.key"] {
        let key_path = pki_dir.join(key_name);
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ClusterPki::load_or_bootstrap(&cfg).expect_err("0644 private key must fail");
        assert_eq!(err.kind(), ErrorKind::Pki, "{key_name}: {err}");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 2. Symlink private key MUST be rejected fail-closed.
    let decoy = dir.path().join("decoy.key");
    std::fs::write(&decoy, std::fs::read(pki_dir.join("sa.key")).unwrap()).unwrap();
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(pki_dir.join("sa.key")).unwrap();
    std::os::unix::fs::symlink(&decoy, pki_dir.join("sa.key")).unwrap();
    let err = ClusterPki::load_or_bootstrap(&cfg).expect_err("symlink private key must fail");
    assert_eq!(err.kind(), ErrorKind::Pki);
    std::fs::remove_file(pki_dir.join("sa.key")).unwrap();
    std::fs::copy(&decoy, pki_dir.join("sa.key")).unwrap();
    std::fs::set_permissions(
        pki_dir.join("sa.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    // 3. `0644` `admin.kubeconfig` with IDENTICAL YAML bytes must NOT be skipped;
    // it must be atomically secured back to `0600`.
    let kc_path = cfg.kubeconfig_path();
    let url = "https://127.0.0.1:6443";
    pki.write_admin_kubeconfig(&kc_path, url).unwrap();
    std::fs::set_permissions(&kc_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    pki.write_admin_kubeconfig(&kc_path, url).unwrap();
    let mode = std::fs::symlink_metadata(&kc_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "0644 admin.kubeconfig with identical bytes must be atomically secured to 0600"
    );

    // 4. Symlink `admin.kubeconfig` MUST be rejected fail-closed.
    let target = dir.path().join("other.kubeconfig");
    std::fs::write(&target, std::fs::read(&kc_path).unwrap()).unwrap();
    std::fs::remove_file(&kc_path).unwrap();
    std::os::unix::fs::symlink(&target, &kc_path).unwrap();
    let err = pki
        .write_admin_kubeconfig(&kc_path, url)
        .expect_err("symlink admin.kubeconfig must fail");
    assert_eq!(err.kind(), ErrorKind::Pki);
}

/// [P2-1] Full leaf cert validation (CA signature, key-pair match, SANs, admin
/// CN/O identity) on PKI reuse, plus IPv6 bracketing for `--advertise-host`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_1_leaf_cert_san_keypair_identity_and_ipv6_url_validation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.advertise_host = Some("127.0.0.1".to_owned());
    let _pki1 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_v1 = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();

    // 1. Changing `--advertise-host` forces serving leaf regeneration with the new DNS SAN.
    cfg.advertise_host = Some("api.cluster.local".to_owned());
    let pki2 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_v2 = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    assert_ne!(
        cert_v1, cert_v2,
        "apiserver.crt must regenerate when required SANs change"
    );
    let cert_ders =
        rk_authn::decode_pem_all(&String::from_utf8(cert_v2).unwrap(), "CERTIFICATE").unwrap();
    let parsed = rk_authn::parse_certificate(&cert_ders[0]).unwrap();
    assert!(
        parsed.dns_names.iter().any(|d| d == "api.cluster.local"),
        "regenerated apiserver.crt must include updated advertise_host SAN"
    );

    // 2. Mismatched `apiserver.key` triggers atomic leaf regeneration.
    let rogue = pki2
        .issue_client_cert("rogue", vec!["system:authenticated".to_owned()])
        .unwrap();
    let key_path = cfg.pki_dir().join("apiserver.key");
    std::fs::write(&key_path, rogue.key_pem.as_bytes()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cert_before_mismatch = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    let _pki3 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let cert_after_mismatch = std::fs::read(cfg.pki_dir().join("apiserver.crt")).unwrap();
    assert_ne!(
        cert_before_mismatch, cert_after_mismatch,
        "mismatched apiserver cert/key pair must be regenerated"
    );

    // 3. Reused `admin.crt`+`admin.key` with wrong CN/O (`CN=rogue`) must be rejected
    // and regenerated as `CN=kubernetes-admin, O=system:masters`.
    let admin_cert_path = cfg.pki_dir().join("admin.crt");
    let admin_key_path = cfg.pki_dir().join("admin.key");
    std::fs::write(&admin_cert_path, rogue.cert_pem.as_bytes()).unwrap();
    std::fs::write(&admin_key_path, rogue.key_pem.as_bytes()).unwrap();
    std::fs::set_permissions(&admin_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pki4 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
    let kc = pki4.admin_kubeconfig("https://127.0.0.1:6443");
    let verified = kc.verify(&rk_authn::SystemClock).unwrap();
    assert_eq!(verified.username, "kubernetes-admin");
    assert!(verified.groups.iter().any(|g| g == "system:masters"));

    // 4. Bare IPv6 `--advertise-host ::1` is bracketed in `server_url()` and `admin.kubeconfig`.
    let dir6 = TempDir::new().unwrap();
    let mut cfg6 = ServerConfig::for_tests(dir6.path());
    cfg6.storage = StorageMode::Ephemeral;
    cfg6.advertise_host = Some("::1".to_owned());
    let handle6 = SingleNodeServer::start(cfg6).await.unwrap();
    let expected_url = format!("https://[::1]:{}", handle6.local_addr().port());
    assert_eq!(handle6.server_url(), expected_url);
    let kc_yaml = std::fs::read_to_string(handle6.kubeconfig_path()).unwrap();
    let parsed_kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    assert_eq!(parsed_kc.server_url, expected_url);
    handle6.shutdown().await.unwrap();
}

/// [P2-2] Concurrent PKI initialization is serialized via `.init.lock`, and an
/// interrupted first CA bootstrap (`ca.key` without `ca.crt`) recovers cleanly
/// while missing `ca.key` with existing `ca.crt` fails closed.
#[test]
fn p2_2_serialized_pki_init_and_interrupted_ca_recovery() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());

    let mut threads = Vec::new();
    for _ in 0..6 {
        let c = cfg.clone();
        threads.push(std::thread::spawn(move || {
            let pki = ClusterPki::load_or_bootstrap(&c).unwrap();
            (pki.ca_cert_der().to_vec(), pki.admin_cert_pem().to_owned())
        }));
    }
    let results: Vec<(Vec<u8>, String)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    for (ca, admin) in &results[1..] {
        assert_eq!(ca, &results[0].0, "concurrent PKI init must produce one CA");
        assert_eq!(
            admin, &results[0].1,
            "concurrent PKI init must produce one admin cert"
        );
    }

    let dir2 = TempDir::new().unwrap();
    let cfg2 = ServerConfig::for_tests(dir2.path());
    let pki_dir2 = cfg2.pki_dir();
    std::fs::create_dir_all(&pki_dir2).unwrap();
    std::fs::set_permissions(&pki_dir2, std::fs::Permissions::from_mode(0o700)).unwrap();
    let orphan_key = pki_dir2.join("ca.key");
    std::fs::write(&orphan_key, b"orphan-interrupted-key").unwrap();
    std::fs::set_permissions(&orphan_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let recovered = ClusterPki::load_or_bootstrap(&cfg2).unwrap();
    assert!(!recovered.ca_cert_der().is_empty());

    std::fs::remove_file(pki_dir2.join("ca.key")).unwrap();
    let err =
        ClusterPki::load_or_bootstrap(&cfg2).expect_err("ca.crt without ca.key must fail closed");
    assert_eq!(err.kind(), ErrorKind::Pki);
}

/// [P2-3] Durable top-down ancestor directory creation for nested `--data-dir`
/// and external `--kubeconfig` paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_3_durable_ancestor_dir_creation_for_data_and_kubeconfig() {
    let dir = TempDir::new().unwrap();
    let nested_data = dir.path().join("deep/a/b/data");
    let nested_kc = dir.path().join("ext/x/y/admin.kubeconfig");

    let mut cfg = ServerConfig::for_tests(&nested_data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.kubeconfig_out = Some(nested_kc.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert!(nested_kc.is_file());
    for d in [
        dir.path().join("deep"),
        dir.path().join("deep/a"),
        dir.path().join("deep/a/b"),
        nested_data.clone(),
        dir.path().join("ext"),
        dir.path().join("ext/x"),
        dir.path().join("ext/x/y"),
    ] {
        let mode = std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "ancestor dir {} must be 0700", d.display());
    }
    let kc_mode = std::fs::symlink_metadata(&nested_kc)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(kc_mode, 0o600);
    handle.shutdown().await.unwrap();
}

/// [P2-4] Complete single-event request-outcome auditing (401, 405, 403, 413,
/// admission-denied Loopback writes with separate authz decision vs outcome)
/// and tracked audit-file write error reporting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_4_complete_request_outcome_auditing_metrics_and_write_error_tracking() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.audit_log_path = Some(audit_path.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let alice = handle
        .pki()
        .issue_client_cert("alice", vec!["system:authenticated".to_owned()])
        .unwrap();
    let alice_creds = Some((alice.cert_pem.as_str(), alice.key_pem.as_str()));

    let (code_401, _) = raw_https_request(
        handle.local_addr(),
        "GET",
        "/api/v1/nodes",
        &ca_pem,
        None,
        &[("authorization", "Bearer invalid.token.here")],
    )
    .await
    .unwrap();
    assert_eq!(code_401, 401);

    let (anon_403, _) = raw_https_get(handle.local_addr(), "/api/v1/nodes", &ca_pem, None).await;
    assert_eq!(anon_403, 403);

    let (code_405, _) = raw_https_request(
        handle.local_addr(),
        "POST",
        "/version",
        &ca_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code_405, 405);

    let (code_403, _) = raw_https_get(handle.local_addr(), "/metrics", &ca_pem, alice_creds).await;
    assert_eq!(code_403, 403);

    let (code_413, _) = raw_https_request(
        handle.local_addr(),
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &ca_pem,
        admin_creds,
        &[("content-length", "10000000")],
    )
    .await
    .unwrap();
    assert_eq!(code_413, 413);

    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());
    let mut bad_sa_pod = sample_pod("default", "audit-admission-denied");
    bad_sa_pod.0.spec.service_account_name = "missing-sa-for-audit".to_owned();
    let adm_err = lb
        .create_typed(&admin_ctx, &bad_sa_pod, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(adm_err.status_code(), Some(403));

    let records = handle.audit().snapshot();
    assert!(
        records.iter().any(|r| r.username.is_empty()
            && r.groups.is_empty()
            && r.path == "/api/v1/nodes"
            && r.decision == AuditDecision::NotEvaluated
            && r.status_code == 401),
        "invalid-credential 401 must be audited with empty user and groups"
    );
    assert!(
        records.iter().any(|r| r.username == "system:anonymous"
            && r.path == "/api/v1/nodes"
            && r.decision == AuditDecision::Deny
            && r.status_code == 403),
        "anonymous RBAC-denied 403 must be audited"
    );
    assert!(
        records.iter().any(|r| r.path == "/version"
            && r.decision == AuditDecision::Allow
            && r.status_code == 405),
        "/version 405 must be audited after authorization"
    );
    assert!(
        records.iter().any(|r| r.username == "alice"
            && r.path == "/metrics"
            && r.decision == AuditDecision::Deny
            && r.status_code == 403),
        "unauthorized /metrics 403 must be audited"
    );
    assert!(
        records
            .iter()
            .any(|r| r.path == "/api/v1/namespaces/default/configmaps"
                && r.decision == AuditDecision::Allow
                && r.status_code == 413),
        "oversized-body 413 must be audited after route authorization"
    );
    assert!(
        records.iter().any(|r| r.username == "system:apiserver"
            && r.resource == "pods"
            && r.verb == "create"
            && r.decision == AuditDecision::Allow
            && r.status_code == 403),
        "admission-denied Loopback write must record authz Allow separately from outcome 403"
    );

    let ro_path = dir.path().join("readonly-audit.jsonl");
    std::fs::write(&ro_path, b"").unwrap();
    let ro_file = std::fs::File::open(&ro_path).unwrap();
    let err_sink = AuditSink::with_file(16, ro_file);
    assert_eq!(err_sink.write_errors(), 0);
    err_sink.record_completion(AuditCompletion {
        username: "test".to_owned(),
        uid: String::new(),
        groups: Vec::new(),
        extra: std::collections::BTreeMap::new(),
        verb: "get".to_owned(),
        resource_request: false,
        api_group: String::new(),
        api_version: String::new(),
        resource: String::new(),
        subresource: String::new(),
        namespace: String::new(),
        name: String::new(),
        path: "/healthz".to_owned(),
        field_selector: String::new(),
        label_selector: String::new(),
        decision: AuditDecision::Allow,
        status_code: 200,
        duration: Duration::from_micros(42),
        reason: String::new(),
        access_review: None,
        annotations: BTreeMap::new(),
        impersonated_user: None,
        impersonation_constraint: String::new(),
    });
    assert_eq!(
        err_sink.write_errors(),
        1,
        "audit file write errors must be counted and surfaced"
    );
    assert!(err_sink.last_write_error().is_some());

    handle.shutdown().await.unwrap();
}

/// `--service-cidr` selects the range the API server's ClusterIP allocator
/// serves: `default/kubernetes` takes its first host, auto-allocation and
/// explicit ClusterIPs follow the configured range, and an address of the
/// default `10.96.0.0/12` range is rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_cidr_flag_configures_the_cluster_ip_allocator() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.service_cidr = "10.43.0.0/16".parse().unwrap();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let kubernetes = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kubernetes.0.spec.cluster_ip, "10.43.0.1");

    let svc = |name: &str, ip: &str| {
        let mut s = kubernetes.clone();
        s.0.metadata = ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        s.0.spec.cluster_ip = ip.to_owned();
        s.0.spec.cluster_ips = if ip.is_empty() {
            Vec::new()
        } else {
            vec![ip.to_owned()]
        };
        s
    };
    let dns = remote
        .create_typed(&ctx, &svc("dns", "10.43.0.10"), &CreateOptions::default())
        .await
        .expect("an explicit ClusterIP of the configured range is accepted");
    assert_eq!(dns.0.spec.cluster_ip, "10.43.0.10");
    let auto = remote
        .create_typed(&ctx, &svc("auto", ""), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        auto.0.spec.cluster_ip.starts_with("10.43."),
        "auto-allocated from the configured range: {}",
        auto.0.spec.cluster_ip
    );
    let err = remote
        .create_typed(&ctx, &svc("other", "10.96.0.10"), &CreateOptions::default())
        .await
        .expect_err("an address of the default range is outside the configured one");
    assert!(err.is_invalid(), "{err}");
    assert!(
        err.to_string()
            .contains("The range of valid IPs is 10.43.0.0/16"),
        "{err}"
    );
    handle.shutdown().await.unwrap();
}

/// The `--service-cidr` ARGUMENT of the shipped entry point reaches the
/// ClusterIP allocator (shadow-mirror R18 P1-15): a `rustkube-server-single`
/// SUBPROCESS started with `--service-cidr 10.43.0.0/16` allocates and
/// accepts addresses of that range only. (The in-process test above assigns
/// `ServerConfig::service_cidr` directly and would stay green without the
/// argument-parser arm.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_cidr_argument_of_the_server_binary_configures_the_allocator() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    struct ChildGuard(Option<std::process::Child>);
    impl ChildGuard {
        fn kill_and_reap(&mut self) {
            if let Some(mut child) = self.0.take() {
                drop(child.kill());
                drop(child.wait());
            }
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_reap();
        }
    }

    let dir = TempDir::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--ephemeral",
            "--no-metrics",
            "--bind-addr=127.0.0.1:0",
            "--service-cidr",
            "10.43.0.0/16",
        ])
        .arg(format!("--data-dir={}", dir.path().join("data").display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = ChildGuard(Some(child));
    let ready = match tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            let mut out = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                if out.read_line(&mut line).unwrap() == 0 {
                    return None;
                }
                if line.contains("kubeconfig=") {
                    return Some(line);
                }
            }
        }),
    )
    .await
    {
        Ok(joined) => joined.unwrap(),
        Err(_elapsed) => {
            guard.kill_and_reap();
            panic!("rustkube-server-single did not print readiness line within 30s");
        }
    };
    let Some(ready) = ready else {
        let mut child = guard.0.take().unwrap();
        child.kill().ok();
        panic!(
            "server exited before it was ready: {:?}",
            child.wait_with_output()
        );
    };
    let kubeconfig = ready
        .split_whitespace()
        .find_map(|w| w.strip_prefix("kubeconfig="))
        .unwrap_or_else(|| panic!("kubeconfig= missing in {ready:?}"))
        .to_owned();
    let remote = RemoteClient::from_kubeconfig_file(&kubeconfig).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let kubernetes = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kubernetes.0.spec.cluster_ip, "10.43.0.1");
    let svc = |name: &str, ip: &str| {
        let mut s = kubernetes.clone();
        s.0.metadata = ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        };
        s.0.spec.cluster_ip = ip.to_owned();
        s.0.spec.cluster_ips = if ip.is_empty() {
            Vec::new()
        } else {
            vec![ip.to_owned()]
        };
        s
    };
    let auto = remote
        .create_typed(&ctx, &svc("auto", ""), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        auto.0.spec.cluster_ip.starts_with("10.43."),
        "auto-allocated from the --service-cidr range: {}",
        auto.0.spec.cluster_ip
    );
    let explicit = remote
        .create_typed(&ctx, &svc("dns", "10.43.0.10"), &CreateOptions::default())
        .await
        .expect("an explicit ClusterIP of the --service-cidr range is accepted");
    assert_eq!(explicit.0.spec.cluster_ip, "10.43.0.10");
    let err = remote
        .create_typed(&ctx, &svc("other", "10.96.0.10"), &CreateOptions::default())
        .await
        .expect_err("an address of the default range is outside --service-cidr");
    assert!(err.is_invalid(), "{err}");
    assert!(
        err.to_string()
            .contains("The range of valid IPs is 10.43.0.0/16"),
        "{err}"
    );
    guard.kill_and_reap();
}

/// A restart with a `--service-cidr` that no longer contains a persisted
/// Service ClusterIP is refused, naming the Service and the range — also
/// when the narrower range keeps the same first host, so the
/// `default/kubernetes` check alone would pass (shadow-mirror R18 P1-8).
/// The previous range still starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_service_outside_a_narrowed_service_cidr_refuses_startup() {
    let dir = TempDir::new().unwrap();
    let durable = |cidr: &str| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.service_cidr = cidr.parse().unwrap();
        cfg
    };
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let mut wide = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "kubernetes", &GetOptions::default())
        .await
        .unwrap();
    wide.0.metadata = ObjectMeta {
        name: "wide".to_owned(),
        namespace: "default".to_owned(),
        ..ObjectMeta::default()
    };
    wide.0.spec.cluster_ip = "10.100.0.10".to_owned();
    wide.0.spec.cluster_ips = vec!["10.100.0.10".to_owned()];
    let _created = remote
        .create_typed(&ctx, &wide, &CreateOptions::default())
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    // Same first host (10.96.0.1): only the new check can refuse it.
    let Err(err) = SingleNodeServer::start(durable("10.96.0.0/16")).await else {
        panic!("a range that excludes a persisted ClusterIP must refuse startup");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/wide")
            && text.contains("10.100.0.10")
            && text.contains("outside --service-cidr 10.96.0.0/16"),
        "{text}"
    );

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "wide", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept.0.spec.cluster_ip, "10.100.0.10");

    // R19 P2-1: remove `wide` and create a Service at `10.96.255.255`, which is
    // a valid host in `10.96.0.0/12` but becomes the broadcast address of the
    // narrowed `10.96.0.0/16`. Restart under `/16` MUST refuse it, while `/12`
    // recovers cleanly.
    remote
        .delete_typed::<SvcObj>(&ctx, default_ns(), "wide", &DeleteOptions::default())
        .await
        .unwrap();
    let mut bcast = kept;
    bcast.0.metadata = ObjectMeta {
        name: "bcast".to_owned(),
        namespace: "default".to_owned(),
        ..ObjectMeta::default()
    };
    bcast.0.spec.cluster_ip = "10.96.255.255".to_owned();
    bcast.0.spec.cluster_ips = vec!["10.96.255.255".to_owned()];
    let _created = remote
        .create_typed(&ctx, &bcast, &CreateOptions::default())
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let Err(err) = SingleNodeServer::start(durable("10.96.0.0/16")).await else {
        panic!("a host that becomes the narrowed CIDR's broadcast address must refuse startup");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/bcast")
            && text.contains("10.96.255.255")
            && text.contains("outside --service-cidr 10.96.0.0/16"),
        "{text}"
    );

    let handle = SingleNodeServer::start(durable("10.96.0.0/12"))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept_bcast = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "bcast", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept_bcast.0.spec.cluster_ip, "10.96.255.255");
    handle.shutdown().await.unwrap();
}

/// A restart that replaces or removes the secondary IPv6 `--service-cidr`
/// while a persisted dual-stack (`RequireDualStack`) Service holds an IPv6
/// ClusterIP is refused on startup, while restoring the original IPv6 range
/// starts cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_dual_stack_ipv6_service_outside_or_missing_secondary_cidr_refuses_startup() {
    use rk_api_core::{ServicePort, ServiceSpec};
    use rk_api_meta::IntOrString;

    let dir = TempDir::new().unwrap();
    let durable = |v6: Option<&str>| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.service_cidr = "10.96.0.0/12".parse().unwrap();
        cfg.secondary_service_cidr = v6.map(|c| c.parse().unwrap());
        cfg
    };
    let ctx = RequestContext::new(Identity::default());
    let default_ns = || NamespaceScope::Namespaced("default".to_owned());

    let handle = SingleNodeServer::start(durable(Some("fd00:10:100::/112")))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let dual = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "dual".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            ip_family_policy: Some("RequireDualStack".to_owned()),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let created = remote
        .create_typed(&ctx, &dual, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.spec.cluster_ips.len(), 2, "{:?}", created.0.spec);
    let v6_ip = created.0.spec.cluster_ips[1].clone();
    assert!(
        v6_ip.starts_with("fd00:10:100::"),
        "expected allocated IPv6 address in fd00:10:100::/112, got {v6_ip}"
    );
    handle.shutdown().await.unwrap();

    // Case 1: same IPv4 CIDR, replaced secondary IPv6 CIDR -> startup refused.
    let Err(err) = SingleNodeServer::start(durable(Some("fd00:10:200::/112"))).await else {
        panic!("a replaced secondary IPv6 CIDR must refuse startup for persisted IPv6 ClusterIPs");
    };
    let text = err.to_string();
    assert!(
        text.contains("default/dual")
            && text.contains(&v6_ip)
            && text.contains("outside --service-cidr fd00:10:200::/112"),
        "{text}"
    );

    // Case 2: same IPv4 CIDR, removed secondary IPv6 CIDR -> startup refused.
    let Err(err) = SingleNodeServer::start(durable(None)).await else {
        panic!(
            "removing the secondary IPv6 CIDR must refuse startup for persisted IPv6 ClusterIPs"
        );
    };
    let text = err.to_string();
    assert!(
        text.contains("default/dual")
            && text.contains(&v6_ip)
            && text.contains("no IPv6 Service CIDR is configured"),
        "{text}"
    );

    // Restoring the original IPv4 + IPv6 ranges recovers cleanly.
    let handle = SingleNodeServer::start(durable(Some("fd00:10:100::/112")))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let kept = remote
        .get_typed::<SvcObj>(&ctx, default_ns(), "dual", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(kept.0.spec.cluster_ips, created.0.spec.cluster_ips);
    handle.shutdown().await.unwrap();
}

/// [P2-5 / P1-4] `--service-cidr` validates upstream CIDR size rules (`>= 8`
/// addresses), and persisted `default/kubernetes` Service `clusterIP`, `port`,
/// `targetPort`, and `protocol` are validated/reconciled on restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_5_service_cidr_validation_and_persisted_kubernetes_service_check() {
    let dir = TempDir::new().unwrap();
    let mut bad_cfg = ServerConfig::for_tests(dir.path());
    bad_cfg.service_cidr = "10.100.0.0/30".parse().unwrap();
    assert_eq!(
        bad_cfg.validate().unwrap_err().kind(),
        ErrorKind::Config,
        "CIDR smaller than /29 (< 8 addresses) must be rejected at config validation"
    );

    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut svc = remote1
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    svc.0.spec.ports[0].port = 8443;
    svc.0.spec.ports[0].protocol = "UDP".to_owned();
    remote1
        .update_typed(&ctx, &svc, &UpdateOptions::default())
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let svc2 = remote2
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(svc2.0.spec.cluster_ip, "10.96.0.1");
    assert_eq!(svc2.0.spec.ports[0].port, 443);
    assert_eq!(svc2.0.spec.ports[0].protocol, "TCP");
    assert_eq!(
        svc2.0.spec.ports[0].target_port,
        rk_api_meta::IntOrString::from_int(i32::from(handle2.local_addr().port()))
    );

    remote2
        .delete_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut wrong_svc = svc2;
    wrong_svc.0.metadata.resource_version.clear();
    wrong_svc.0.metadata.uid.clear();
    wrong_svc.0.spec.cluster_ip = "10.96.0.99".to_owned();
    wrong_svc.0.spec.cluster_ips = vec!["10.96.0.99".to_owned()];
    remote2
        .create_typed(&ctx, &wrong_svc, &CreateOptions::default())
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let mut cfg3 = ServerConfig::for_tests(dir.path());
    cfg3.storage = StorageMode::Durable;
    let err = SingleNodeServer::start(cfg3)
        .await
        .expect_err("persisted default/kubernetes Service with wrong ClusterIP must fail closed");
    assert_eq!(err.kind(), ErrorKind::Bootstrap);
}

/// [P1-4] Shipped server accepts custom Service CIDRs (`/28`, dual-stack `v4,v6`)
/// and `--service-node-port-range`, threads them into the API pipeline, and
/// serves both explicit and auto-allocated Services in those ranges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_configured_service_cidr_node_port_range_and_dual_stack_end_to_end() {
    use rk_api_core::{Service, ServicePort, ServiceSpec};
    use rk_api_meta::{IntOrString, ObjectMeta};
    use rustkube_server_single::cli::{Command, parse_args};

    let dir = TempDir::new().unwrap();
    let Command::RunSingleNode(mut cfg) = parse_args([
        "server",
        "--single-node",
        "--ephemeral",
        "--fake-runtime",
        "--no-controllers",
        "--no-proxy",
        "--bind-addr",
        "127.0.0.1:0",
        "--metrics-bind-addr",
        "127.0.0.1:0",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--service-cidr",
        "10.100.0.0/28,fd00:10:100::/112",
        "--service-node-port-range",
        "31000-31031",
    ])
    .unwrap() else {
        panic!("expected RunSingleNode");
    };
    cfg.startup_timeout = Duration::from_secs(5);

    let handle = SingleNodeServer::start(*cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // `default/kubernetes` gets first host of `10.100.0.0/28` (`10.100.0.1`).
    let k8s_svc = remote
        .get_typed::<SvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(k8s_svc.0.spec.cluster_ip, "10.100.0.1");

    // Explicit ClusterIP 10.100.0.5 and NodePort 31001 succeed.
    let explicit = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "p1-4-np".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: "10.100.0.5".to_owned(),
            ports: vec![ServicePort {
                port: 80,
                node_port: 31001,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let created = remote
        .create_typed(&ctx, &explicit, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.spec.cluster_ip, "10.100.0.5");
    assert_eq!(created.0.spec.ports[0].node_port, 31001);

    // Dual-stack `RequireDualStack` allocates both IPv4 (`10.100.0.0/28`) and IPv6 (`fd00:10:100::/112`).
    let dual = SvcObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "p1-4-dual".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            type_: "ClusterIP".to_owned(),
            ip_family_policy: Some("RequireDualStack".to_owned()),
            ports: vec![ServicePort {
                port: 80,
                protocol: "TCP".to_owned(),
                target_port: IntOrString::from_int(80),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    });
    let dual_out = remote
        .create_typed(&ctx, &dual, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(dual_out.0.spec.ip_families, vec!["IPv4", "IPv6"]);
    assert_eq!(dual_out.0.spec.cluster_ips.len(), 2);
    let v4_cidr: rk_apiserver::alloc::IpCidr = "10.100.0.0/28".parse().unwrap();
    let v6_cidr: rk_apiserver::alloc::IpCidr = "fd00:10:100::/112".parse().unwrap();
    assert!(v4_cidr.contains_usable(dual_out.0.spec.cluster_ips[0].parse().unwrap()));
    assert!(v6_cidr.contains_usable(dual_out.0.spec.cluster_ips[1].parse().unwrap()));

    // Out-of-range NodePort (30001 outside 31000-31031) is rejected with 422.
    let mut bad_np = explicit.clone();
    bad_np.0.metadata.name = "p1-4-bad-np".to_owned();
    bad_np.0.spec.cluster_ip.clear();
    bad_np.0.spec.ports[0].node_port = 30001;
    let err = remote
        .create_typed(&ctx, &bad_np, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status().map(|s| s.code), Some(422), "{err}");

    // Out-of-range ClusterIP (10.96.0.5 outside 10.100.0.0/28) is rejected with 422.
    let mut bad_ip = explicit;
    bad_ip.0.metadata.name = "p1-4-bad-ip".to_owned();
    bad_ip.0.spec.cluster_ip = "10.96.0.5".to_owned();
    bad_ip.0.spec.ports[0].node_port = 31002;
    let err = remote
        .create_typed(&ctx, &bad_ip, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status().map(|s| s.code), Some(422), "{err}");

    handle.shutdown().await.unwrap();
}

/// [P2-6] Restarting with a different `--node-name` reconciles
/// `ClusterRoleBinding/system:node` so stale previous node subjects are removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_6_reconciles_system_node_subject_on_node_name_change() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "node-alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    handle1.shutdown().await.unwrap();

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "node-beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();

    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let crb = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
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
            .any(|s| s.kind == "User" && s.name == "system:node:node-beta"),
        "active node subject must be bound"
    );
    assert!(
        !crb.0
            .subjects
            .iter()
            .any(|s| s.kind == "User" && s.name == "system:node:node-alpha"),
        "stale previous node subject must be removed on node-name change"
    );

    let stale_ctx = RequestContext::new(Identity::node("node-alpha").unwrap());
    let err = handle2
        .loopback()
        .list_typed::<NodeObj>(&stale_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403));

    handle2.shutdown().await.unwrap();
}

/// [P2-7] Node controller reconciles `node.kubernetes.io/not-ready:NoSchedule`
/// bidirectionally: adds when `Ready=False`/`Unknown` and removes when `Ready=True`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_7_bidirectional_not_ready_taint_reconciliation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "taint-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let mut node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "taint-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(node_is_ready(&node.0));
    assert!(
        !rustkube_server_single::controllers::node_has_not_ready_taint(&node.0),
        "Ready=True node must not carry not-ready taint"
    );

    for c in &mut node.0.status.conditions {
        if c.type_ == "Ready" {
            c.status = "False".to_owned();
        }
    }
    let body = node.encode(ContentFormat::Protobuf).unwrap();
    let node_ref = ObjectRef::new(NodeObj::gvr(), NamespaceScope::Cluster, "taint-node");
    remote
        .update_subresource(
            &ctx,
            &node_ref,
            &Subresource::Status,
            body,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let cur = remote
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "taint-node",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if rustkube_server_single::controllers::node_has_not_ready_taint(&cur.0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node controller did not add not-ready:NoSchedule taint when Ready=False"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let mut node_again = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "taint-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for c in &mut node_again.0.status.conditions {
        if c.type_ == "Ready" {
            c.status = "True".to_owned();
        }
    }
    let body2 = node_again.encode(ContentFormat::Protobuf).unwrap();
    remote
        .update_subresource(
            &ctx,
            &node_ref,
            &Subresource::Status,
            body2,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let cur = remote
            .get_typed::<NodeObj>(
                &ctx,
                NamespaceScope::Cluster,
                "taint-node",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if !rustkube_server_single::controllers::node_has_not_ready_taint(&cur.0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node controller did not remove not-ready:NoSchedule taint when Ready=True"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [P2-8] Default ServiceAccount controller watches ServiceAccounts (recreating
/// deleted `default` SA in an active namespace) AND retries failed creates with
/// bounded exponential backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_8_default_sa_controller_recreates_deleted_sa_and_retries_backoff() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let ns1 = NsObj(Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "sa-watch-ns".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    remote
        .create_typed(&ctx, &ns1, &CreateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let orig_uid = loop {
        if let Ok(sa) = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
        {
            break sa.0.metadata.uid;
        }
        assert!(Instant::now() < deadline, "initial default SA not created");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    remote
        .delete_typed::<SaObj>(
            &ctx,
            NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
            "default",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(sa) = remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-watch-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
        {
            if sa.0.metadata.uid != orig_uid {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "default SA controller did not recreate deleted default ServiceAccount"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let orig_cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "system:controller:service-account-controller",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let mut restricted_cr = orig_cr.clone();
    if let Some(rules) = &mut restricted_cr.0.rules {
        for r in rules.iter_mut() {
            if let Some(verbs) = &mut r.verbs {
                verbs.retain(|v| v != "create");
            }
        }
    }
    remote
        .update_typed(&ctx, &restricted_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let sa_ctrl_ctx = RequestContext::new(serviceaccount_controller_identity());
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let probe = SaObj(ServiceAccount {
            type_meta: ServiceAccount::type_meta(),
            metadata: ObjectMeta {
                name: "probe-sa".to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..ServiceAccount::default()
        });
        if handle
            .loopback()
            .create_typed(&sa_ctrl_ctx, &probe, &CreateOptions::default())
            .await
            .is_err_and(|e| e.status_code() == Some(403))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SA controller create revoke did not sync"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let ns2 = NsObj(Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "sa-retry-ns".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    remote
        .create_typed(&ctx, &ns2, &CreateOptions::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-retry-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
            .is_err(),
        "default SA should not exist while create is denied"
    );

    let mut restored_cr = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            "system:controller:service-account-controller",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    restored_cr.0.rules = orig_cr.0.rules;
    remote
        .update_typed(&ctx, &restored_cr, &UpdateOptions::default())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if remote
            .get_typed::<SaObj>(
                &ctx,
                NamespaceScope::Namespaced("sa-retry-ns".to_owned()),
                "default",
                &GetOptions::default(),
            )
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "default SA controller backoff retry did not create sa-retry-ns/default after error cleared"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [P2-9] Startup honors early shutdown/SIGTERM cancellation via `ShutdownSignal`,
/// aborting startup waits promptly, draining partially started components, and
/// closing `RaftStore` (releasing the WAL flock).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_9_cancellable_startup_drains_and_releases_wal_lock() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-rt.sock"),
    };
    cfg.startup_timeout = Duration::from_secs(30);

    let ctl = ShutdownController::new();
    let cancel_ctl = ctl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel_ctl.shutdown();
    });

    let started = Instant::now();
    let err = SingleNodeServer::start_with_shutdown(cfg, ctl.signal())
        .await
        .expect_err("cancelled startup must return Err");
    let elapsed = started.elapsed();
    assert_eq!(
        err.kind(),
        ErrorKind::Cancelled,
        "expected Cancelled error, got {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "cancelled startup took {elapsed:?} (should abort promptly instead of waiting 30s)"
    );

    let mut ok_cfg = ServerConfig::for_tests(dir.path());
    ok_cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(ok_cfg).await.unwrap();
    handle.shutdown().await.unwrap();
}

async fn netpol_node_grant_exists(kubeconfig: &std::path::Path) -> bool {
    let remote = RemoteClient::from_kubeconfig_file(kubeconfig).unwrap();
    let ctx = RequestContext::new(Identity::default());
    match remote
        .get_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            rustkube_server_single::authz::ROLE_NETWORK_POLICY_AGENT,
            &GetOptions::default(),
        )
        .await
    {
        Ok(_) => true,
        Err(e) if e.is_not_found() => false,
        Err(e) => panic!("get netpol binding: {e}"),
    }
}

/// The node-wide NetworkPolicy read grant (cluster-wide Pods/Namespaces for
/// every node identity) exists only while the server runs
/// `--network-policy=native`, and switching back to `off` removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netpol_node_grant_follows_network_policy_mode() {
    let dir = TempDir::new().unwrap();
    let start = |mode| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.network_policy = mode;
        SingleNodeServer::start(cfg)
    };
    let mut seen = Vec::new();
    for mode in [
        rk_proxy::NetworkPolicyMode::Off,
        rk_proxy::NetworkPolicyMode::Native,
        rk_proxy::NetworkPolicyMode::Off,
    ] {
        let handle = start(mode).await.unwrap();
        seen.push(netpol_node_grant_exists(handle.kubeconfig_path()).await);
        handle.shutdown().await.unwrap();
    }
    assert_eq!(seen, [false, true, false]);
}

/// F-085 under native-by-default: the grant uses upstream bootstrap-RBAC
/// `autoupdate` semantics. Labelled `rbac-defaults` and annotated
/// `autoupdate: "true"`, a deleted role or an edited binding is repaired by the
/// next native start; an administrator's `autoupdate: "false"` is left alone,
/// by `native` and by `off` alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netpol_node_grant_has_upstream_autoupdate_semantics() {
    use rk_proxy::NetworkPolicyMode::{Native, Off};
    let dir = TempDir::new().unwrap();
    let name = rustkube_server_single::authz::ROLE_NETWORK_POLICY_AGENT;
    let ctx = RequestContext::new(Identity::default());
    let start = |mode| {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.network_policy = mode;
        SingleNodeServer::start(cfg)
    };
    let binding = |remote: RemoteClient| {
        let ctx = ctx.clone();
        async move {
            remote
                .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap()
        }
    };
    let nodes = rustkube_server_single::authz::network_policy_agent_cluster_role_binding().subjects;

    let h = start(Native).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let mut b = binding(remote.clone()).await;
    let meta = &b.0.metadata;
    assert_eq!(
        meta.labels.as_ref().unwrap()["kubernetes.io/bootstrapping"],
        "rbac-defaults"
    );
    assert_eq!(
        meta.annotations.as_ref().unwrap()["rbac.authorization.kubernetes.io/autoupdate"],
        "true"
    );
    assert_eq!(b.0.subjects, nodes);
    // Tampered (autoupdate still "true"): subjects emptied, role deleted.
    b.0.subjects.clear();
    remote
        .update_typed(&ctx, &b, &UpdateOptions::default())
        .await
        .unwrap();
    remote
        .delete_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            name,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h = start(Native).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let mut b = binding(remote.clone()).await;
    assert_eq!(b.0.subjects, nodes, "native start repairs the binding");
    remote
        .get_typed::<CrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
        .expect("native start recreates the role");
    // Administrator opt-out: autoupdate "false" plus an emptied binding.
    b.0.subjects.clear();
    b.0.metadata.annotations.as_mut().unwrap().insert(
        "rbac.authorization.kubernetes.io/autoupdate".to_owned(),
        "false".to_owned(),
    );
    remote
        .update_typed(&ctx, &b, &UpdateOptions::default())
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    for mode in [Native, Off] {
        let h = start(mode).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let b = binding(remote).await;
        assert!(
            b.0.subjects.is_empty(),
            "{mode:?} touched an opted-out binding"
        );
        h.shutdown().await.unwrap();
    }
}
