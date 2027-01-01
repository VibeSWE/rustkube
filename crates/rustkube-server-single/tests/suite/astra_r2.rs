//! Astra 6.2 R2 regressions: versioned bootstrap marker, RBAC syncer retries,
//! node-scoped authorizer, restart health, init lock and node rename taints.

use super::*;

// ===========================================================================
// Astra 6.2 R2 Regression Tests (6 P1 + 4 P2 = 10 dedicated tests)
// ===========================================================================

/// [R2 P1-1] Durable versioned bootstrap completion marker supports interrupted
/// bootstrap recovery AND upgrades from older stores, while preserving deliberate
/// RBAC deletions once the current version marker has been written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_1_versioned_bootstrap_marker_interrupted_upgrade_and_deletion_preservation() {
    // 1. Interrupted bootstrap: ONLY Namespace/kube-system persisted (no marker, no RBAC).
    let dir = TempDir::new().unwrap();
    let store_dir = dir.path().join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");
    std::fs::create_dir_all(&wal_dir).unwrap();
    std::fs::create_dir_all(&ckpt_dir).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&wal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
    wal_cfg.geometry = Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    wal_cfg.allow_volatile = true;
    let (store, _) = RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
    let kube_sys = Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: "kube-system".to_owned(),
            uid: "interrupted-kube-system-uid".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    let mut encoded = Vec::new();
    rk_wire::encode_protobuf(&kube_sys, &mut encoded).unwrap();
    store
        .txn(TxnRequest::create(
            "/registry/namespaces/kube-system",
            encoded,
        ))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .unwrap();

    // Restart must complete all roles/bindings, write server-private v2 marker, and become Ready.
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "bootstrap-r2-node".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    let (marker_entry, _) = handle1
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    let marker_entry = marker_entry.expect("server-private internal bootstrap marker must exist");
    assert_eq!(
        marker_entry.value.as_ref(),
        MARKER_V3_COMPLETE,
        "completed (interrupted-first-boot recovery) bootstrap must commit `v3-complete`"
    );
    // Must NOT store the bootstrap marker as a normal kube-system ConfigMap.
    let cm_err = remote1
        .get_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        cm_err.status_code(),
        Some(404),
        "bootstrap marker must not live in kube-system ConfigMaps"
    );
    for role in [
        "system:node",
        "system:rk-rbac-syncer",
        "system:controller:node-controller",
        "system:discovery",
    ] {
        remote1
            .get_typed::<CrObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                role,
                &GetOptions::default(),
            )
            .await
            .unwrap();
    }

    // 2. [R4 P1-1] Simulated PRE-MARKER store (e.g. an R3 store): NO private marker
    // key, persisted RBAC present, admin deleted
    // `ClusterRoleBinding/system:kube-controller-manager`, and `ClusterRole/system:node`
    // is still the broad upstream `node_rules()`. A tampered `kube-system` ConfigMap
    // claiming an interrupted/legacy bootstrap must have ZERO effect.
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    remote1
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    node_cr.0.rules = Some(rk_authz::bootstrap::node_rules());
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    let mut tamper_data = BTreeMap::new();
    tamper_data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), "0".to_owned());
    tamper_data.insert("state".to_owned(), "in-progress".to_owned());
    remote1
        .create_typed(
            &admin_ctx,
            &CmObj(ConfigMap {
                type_meta: ConfigMap::type_meta(),
                metadata: ObjectMeta {
                    name: "rustkube-single-bootstrap".to_owned(),
                    namespace: "kube-system".to_owned(),
                    ..ObjectMeta::default()
                },
                data: Some(tamper_data),
                ..ConfigMap::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let (_, plan_pre) = load_rbac_from_store_consistent(handle1.store())
        .await
        .unwrap();
    assert_eq!(
        plan_pre,
        BootstrapPlan::UpgradePreMarker,
        "absent marker + non-empty persisted RBAC must be classified as a pre-marker store"
    );
    handle1.shutdown().await.unwrap();

    // Restart: must NOT recreate the admin-deleted binding, must narrow
    // `system:node`, and must commit `v2-complete`.
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "bootstrap-r2-node".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();

    let kcm_err = remote2
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:kube-controller-manager",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        kcm_err.status_code(),
        Some(404),
        "pre-marker store upgrade must NEVER recreate admin-deleted ClusterRoleBinding/system:kube-controller-manager"
    );
    for ns in ["kube-system", "default"] {
        remote2
            .get_typed::<NsObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                ns,
                &GetOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("pre-marker upgrade must ensure Namespace/{ns}: {e}"));
    }

    let narrowed_node_cr = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for rule in narrowed_node_cr.0.rules.unwrap_or_default() {
        for res in &rule.resources {
            let base = res.split_once('/').map_or(res.as_str(), |(b, _)| b);
            assert!(
                !matches!(
                    base,
                    "secrets" | "configmaps" | "persistentvolumeclaims" | "persistentvolumes"
                ),
                "upgrade must strip {res:?} from ClusterRole/system:node"
            );
        }
    }
    let (marker2_entry, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker2_entry.map(|e| parse_bootstrap_marker(&e.value)),
        Some(BootstrapMarker::Complete),
        "pre-marker upgrade must commit `v2-complete`"
    );
    remote2
        .delete_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    // 3. Deliberate deletion of a bootstrap binding AFTER v2 marker is written
    // must be preserved across restart, AND a kube-system ConfigMap writer
    // creating/modifying/deleting ConfigMaps cannot spoof or reset the bootstrap version.
    remote2
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut spoof_data = BTreeMap::new();
    spoof_data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), "0".to_owned());
    let spoof_cm = CmObj(ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "rustkube-single-bootstrap".to_owned(),
            namespace: "kube-system".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(spoof_data),
        ..ConfigMap::default()
    });
    remote2
        .create_typed(&admin_ctx, &spoof_cm, &CreateOptions::default())
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();

    let mut cfg3 = ServerConfig::for_tests(dir.path());
    cfg3.storage = StorageMode::Durable;
    cfg3.node_name = "bootstrap-r2-node".to_owned();
    let handle3 = SingleNodeServer::start(cfg3).await.unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(handle3.kubeconfig_path()).unwrap();
    let err = remote3
        .get_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:discovery",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(404),
        "deliberate bootstrap binding deletion must be preserved even when kube-system ConfigMap spoofs bootstrap-version=0"
    );
    // Deleting the spoofed ConfigMap also cannot alter or clear the internal marker.
    remote3
        .delete_typed::<CmObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-single-bootstrap",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let (marker3_entry, _) = handle3
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker3_entry.map(|e| parse_bootstrap_marker(&e.value)),
        Some(BootstrapMarker::Complete),
    );
    assert!(
        remote3
            .get_typed::<CrbObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                "system:kube-controller-manager",
                &GetOptions::default(),
            )
            .await
            .is_err_and(|e| e.status_code() == Some(404)),
        "steady-state restart must keep the pre-marker admin deletion"
    );

    // 4. Interrupted first boot recorded by the private marker (`in-progress`) with
    // PARTIAL RBAC persisted: restart MUST complete all waves (recreating the
    // missing `system:discovery` binding) and commit `v2-complete`.
    handle3
        .store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            MARKER_IN_PROGRESS.to_vec(),
        ))
        .await
        .unwrap();
    let (_, plan_ip) = load_rbac_from_store_consistent(handle3.store())
        .await
        .unwrap();
    assert_eq!(plan_ip, BootstrapPlan::Full);
    handle3.shutdown().await.unwrap();

    let mut cfg4 = ServerConfig::for_tests(dir.path());
    cfg4.storage = StorageMode::Durable;
    cfg4.node_name = "bootstrap-r2-node".to_owned();
    let handle4 = SingleNodeServer::start(cfg4).await.unwrap();
    let remote4 = RemoteClient::from_kubeconfig_file(handle4.kubeconfig_path()).unwrap();
    for crb in ["system:discovery", "system:kube-controller-manager"] {
        remote4
            .get_typed::<CrbObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                crb,
                &GetOptions::default(),
            )
            .await
            .unwrap_or_else(|e| {
                panic!("interrupted (`in-progress`) first boot must complete Wave 3 ({crb}): {e}")
            });
    }
    let (marker4_entry, _) = handle4
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(
        marker4_entry.map(|e| e.value.to_vec()),
        Some(MARKER_V3_COMPLETE.to_vec())
    );
    handle4.shutdown().await.unwrap();
}

/// [R4 P1-1] Pure 2-state marker + plan contract (no API-writable input).
#[test]
fn r4_p1_1_bootstrap_marker_and_plan_contract() {
    assert_eq!(
        parse_bootstrap_marker(MARKER_IN_PROGRESS),
        BootstrapMarker::InProgress
    );
    assert_eq!(
        parse_bootstrap_marker(MARKER_V3_COMPLETE),
        BootstrapMarker::Complete
    );
    assert_eq!(
        parse_bootstrap_marker(MARKER_V2_COMPLETE),
        BootstrapMarker::CompleteV2
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(2)),
        BootstrapMarker::CompleteV2,
        "legacy `bootstrap-version=2` still needs the v3 migration"
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::CompleteV2), 40),
        BootstrapPlan::MigrateV3
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(CURRENT_BOOTSTRAP_VERSION)),
        BootstrapMarker::Complete,
        "legacy R3 `bootstrap-version=2` marker is a completed bootstrap"
    );
    assert_eq!(
        parse_bootstrap_marker(&encode_legacy_bootstrap_marker(1)),
        BootstrapMarker::Legacy
    );
    assert_eq!(parse_bootstrap_marker(b"garbage"), BootstrapMarker::Legacy);

    // Marker states.
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Complete), 0),
        BootstrapPlan::Steady
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Complete), 40),
        BootstrapPlan::Steady
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::InProgress), 0),
        BootstrapPlan::Full
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::InProgress), 40),
        BootstrapPlan::Full
    );
    // Absent marker: fresh / interrupted-before-RBAC vs. existing pre-marker store.
    assert_eq!(BootstrapPlan::decide(None, 0), BootstrapPlan::Full);
    assert_eq!(
        BootstrapPlan::decide(None, 1),
        BootstrapPlan::UpgradePreMarker
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::Legacy), 0),
        BootstrapPlan::UpgradePreMarker
    );
    // [R8 P1-3] Persisted `v2-upgrade-pending` is NEVER `Steady` and stays
    // `UpgradePreMarker` even once zero RBAC objects remain.
    assert_eq!(
        parse_bootstrap_marker(MARKER_UPGRADE_PENDING),
        BootstrapMarker::UpgradePending
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::UpgradePending), 0),
        BootstrapPlan::UpgradePreMarker
    );
    assert_eq!(
        BootstrapPlan::decide(Some(BootstrapMarker::UpgradePending), 40),
        BootstrapPlan::UpgradePreMarker
    );
}

/// Barrier-gated fault-injecting [`RbacSnapshotSource`] wired directly into a
/// live [`SingleNodeServer`] for deterministic initial-sync backoff and
/// live HTTPS `/readyz` `503 -> 200` recovery testing (zero manual health toggles).
struct GatedRbacSource {
    store: RaftStore,
    initial_failures_remaining: Arc<AtomicUsize>,
    hold_failure: Arc<AtomicBool>,
    failed_attempts: Arc<AtomicUsize>,
    on_failure: Arc<tokio::sync::Notify>,
}

impl RbacSnapshotSource for GatedRbacSource {
    async fn load_snapshot(&self) -> Result<(rk_authz::RbacObjectCache, Revision), ServerError> {
        let mut cur = self.initial_failures_remaining.load(Ordering::SeqCst);
        while cur > 0 {
            match self.initial_failures_remaining.compare_exchange(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.failed_attempts.fetch_add(1, Ordering::SeqCst);
                    self.on_failure.notify_waiters();
                    return Err(ServerError::new(
                        ErrorKind::Storage,
                        "injected transient initial RBAC snapshot failure",
                    ));
                }
                Err(next) => cur = next,
            }
        }
        if self.hold_failure.load(Ordering::Acquire) {
            self.failed_attempts.fetch_add(1, Ordering::SeqCst);
            self.on_failure.notify_waiters();
            return Err(ServerError::new(
                ErrorKind::Storage,
                "injected held RBAC snapshot refresh failure",
            ));
        }
        load_rbac_snapshot_from_store(&self.store).await
    }
}

/// [R2 P1-2 / R3 F2] Live RBAC syncer:
/// 1. Retries transient failures during initial startup sync with bounded exponential backoff.
/// 2. Holds a live refresh failure until HTTPS `GET /readyz` actually observes `503` (zero
///    manual health flag toggles), then releases the fault and verifies `/readyz` recovers to
///    `200` and enforces the revoked RBAC policy WITHOUT another RBAC write.
/// 3. Reads authoritative storage directly so revoking `system:rk-rbac-syncer` cannot wedge sync.
/// 4. Propagates protobuf decode errors as `Err` (never publishing an incomplete snapshot) and
///    degrades live `/readyz` to `503` while corrupt data is present.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_2_rbac_syncer_retries_transient_failure_and_reads_store_directly() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let initial_failures_remaining = Arc::new(AtomicUsize::new(2));
    let hold_failure = Arc::new(AtomicBool::new(false));
    let failed_attempts = Arc::new(AtomicUsize::new(0));
    let on_failure = Arc::new(tokio::sync::Notify::new());

    let init_ctl = ShutdownController::new();
    let handle = SingleNodeServer::start_with_rbac_source(cfg, init_ctl.signal(), {
        let initial_failures_remaining = Arc::clone(&initial_failures_remaining);
        let hold_failure = Arc::clone(&hold_failure);
        let failed_attempts = Arc::clone(&failed_attempts);
        let on_failure = Arc::clone(&on_failure);
        move |store: &RaftStore| GatedRbacSource {
            store: store.clone(),
            initial_failures_remaining,
            hold_failure,
            failed_attempts,
            on_failure,
        }
    })
    .await
    .expect("transient initial RBAC snapshot failures must retry with backoff instead of aborting startup");

    assert!(
        failed_attempts.load(Ordering::SeqCst) >= 2,
        "startup must have retried through the 2 injected initial snapshot failures"
    );

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code_init, _) =
        raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
    assert_eq!(
        code_init, 200,
        "/readyz must be 200 after initial backoff recovery"
    );

    // 1. Grant `bob` get/list on ConfigMaps via live API and confirm enforcement.
    let cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "bob-cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
        aggregation_rule: None,
    });
    remote
        .create_typed(&admin_ctx, &cr, &CreateOptions::default())
        .await
        .unwrap();
    let crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "bob-cm-reader".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "bob".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "bob-cm-reader".to_owned(),
        },
    });
    remote
        .create_typed(&admin_ctx, &crb, &CreateOptions::default())
        .await
        .unwrap();

    let bob_ctx = RequestContext::new(Identity::new("bob").with_group("system:authenticated"));
    let lb = handle.loopback();
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &bob_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "bob grant did not sync");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Hold an injected failure barrier BEFORE deleting `bob-cm-reader` (the FINAL RBAC write).
    let fails_before = failed_attempts.load(Ordering::SeqCst);
    hold_failure.store(true, Ordering::Release);
    remote
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "bob-cm-reader",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    // Wait via Notify until the live server's syncer hits the injected failure.
    let fail_deadline = Instant::now() + Duration::from_secs(2);
    while failed_attempts.load(Ordering::SeqCst) == fails_before {
        let notified = on_failure.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if failed_attempts.load(Ordering::SeqCst) > fails_before {
            break;
        }
        let remaining = fail_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "live RBAC syncer never hit injected failure"
        );
        let _timed_out = tokio::time::timeout(remaining, notified).await.is_err();
    }

    // Observe a REAL live HTTPS `GET /readyz` returning `503` (zero manual health toggle!).
    let degraded_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 503 {
            assert!(
                body.contains("rbac-syncer"),
                "503 /readyz body must identify rbac-syncer: {body:?}"
            );
            break;
        }
        assert!(
            Instant::now() < degraded_deadline,
            "live HTTPS /readyz never degraded to 503 while RBAC refresh was failing (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // [R4 P1-2] DURING the refresh fault the revoked `bob` MUST be refused
    // (fail closed) instead of being allowed by the stale snapshot that still
    // contains `bob-cm-reader`.
    let bob_during_fault = lb
        .list_typed::<CmObj>(
            &bob_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err(
            "revoked bob must NOT be authorized by the stale RBAC snapshot during the fault",
        );
    assert_eq!(bob_during_fault.status_code(), Some(403));
    assert!(
        format!("{bob_during_fault:?}").contains(RBAC_UNHEALTHY_DENY_REASON),
        "fault-time denial must name the unhealthy RBAC syncer: {bob_during_fault:?}"
    );
    // `system:masters` break-glass still works during the fault (inspect + write RBAC),
    // and the unauthenticated-style probe endpoints keep answering.
    remote
        .list_typed::<CrbObj>(&admin_ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .expect("system:masters must still list RBAC during the RBAC syncer fault");
    let mut bob_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "bob-cm-reader",
            &GetOptions::default(),
        )
        .await
        .expect("system:masters must still read RBAC during the fault");
    bob_cr
        .0
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("repaired-during-fault".to_owned(), "true".to_owned());
    remote
        .update_typed(&admin_ctx, &bob_cr, &UpdateOptions::default())
        .await
        .expect("system:masters must still write RBAC during the fault");
    for probe in ["/healthz", "/livez"] {
        let (code, _) = raw_https_get(handle.local_addr(), probe, &kc.ca_cert_pem, creds).await;
        assert_eq!(
            code, 200,
            "{probe} must keep answering during the RBAC fault"
        );
    }

    // Release the fault barrier and assert `/readyz` recovers to `200` AND enforces
    // `bob`'s revocation WITHOUT issuing another RBAC write!
    hold_failure.store(false, Ordering::Release);
    let recover_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        let bob_res = lb
            .list_typed::<CmObj>(
                &bob_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await;
        if code == 200
            && bob_res
                .as_ref()
                .is_err_and(|e| e.status_code() == Some(403))
        {
            break;
        }
        assert!(
            Instant::now() < recover_deadline,
            "live server failed to recover /readyz=200 + enforce revoked policy without another RBAC write (readyz={code}, bob_res={bob_res:?})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 3. Verify deleting `ClusterRoleBinding/system:rk-rbac-syncer` in storage does NOT
    // break live RBAC sync (syncer reads authoritative storage directly).
    remote
        .delete_typed::<CrbObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:rk-rbac-syncer",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let carol_crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "carol-cm-reader".to_owned(),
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
            name: "bob-cm-reader".to_owned(),
        },
    });
    remote
        .create_typed(&admin_ctx, &carol_crb, &CreateOptions::default())
        .await
        .unwrap();
    let carol_ctx = RequestContext::new(Identity::new("carol").with_group("system:authenticated"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &carol_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "storage-backed RBAC syncer must keep syncing even after system:rk-rbac-syncer binding is deleted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 4. Corrupt protobuf RBAC entry MUST return Err (never publish an incomplete snapshot)
    // and degrade live HTTPS `/readyz` to `503` until removed.
    let corrupt_key = b"/registry/clusterroles/corrupt-rbac-entry";
    handle
        .store()
        .txn(TxnRequest::put(
            corrupt_key.as_slice(),
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    assert!(
        load_rbac_snapshot_from_store(handle.store()).await.is_err(),
        "corrupt protobuf RBAC entry must return Err instead of silently skipping"
    );
    assert!(
        load_rbac_from_store_consistent(handle.store())
            .await
            .is_err(),
        "consistent RBAC load must also reject corrupt protobuf RBAC entry"
    );
    let corrupt_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, body) =
            raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        if code == 503 && body.contains("rbac-syncer") {
            break;
        }
        assert!(
            Instant::now() < corrupt_deadline,
            "live /readyz must degrade to 503 on corrupt RBAC protobuf entry (got {code})"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    // [R4 P1-2] While the corrupt entry keeps the syncer unhealthy, even the still
    // GRANTED `carol` is refused (fail closed: no decision from a stale snapshot).
    let carol_during_fault = lb
        .list_typed::<CmObj>(
            &carol_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect_err("RBAC-dependent requests must fail closed while the syncer is unhealthy");
    assert_eq!(carol_during_fault.status_code(), Some(403));
    assert!(format!("{carol_during_fault:?}").contains(RBAC_UNHEALTHY_DENY_REASON));

    // Upstream v1.37.3 (`pkg/registry/rbac/clusterrole/policybased/storage.go`
    // + `endpoints/handlers/delete.go:147`): neither plain DELETE nor
    // `ignoreStoreReadErrorWithClusterBreakingPotential` removes a corrupt
    // ClusterRole over HTTP (the policybased RBAC wrapper does not implement
    // `CorruptObjectDeleterProvider`, so unsafe delete returns 500 before
    // touching storage); repairing a corrupt RBAC key uses direct store removal.
    assert!(
        remote
            .delete_typed::<CrObj>(
                &admin_ctx,
                NamespaceScope::Cluster,
                "corrupt-rbac-entry",
                &DeleteOptions::default(),
            )
            .await
            .is_err(),
        "plain DELETE of an undecodable object must fail"
    );
    let unsafe_err = remote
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
    assert_eq!(unsafe_err.status_code(), Some(500));
    assert!(
        format!("{unsafe_err:?}")
            .contains("no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential"),
        "{unsafe_err:?}"
    );
    assert!(
        handle
            .store()
            .get(corrupt_key.as_slice(), None)
            .await
            .unwrap()
            .0
            .is_some(),
        "corrupt ClusterRole entry must remain untouched by API unsafe delete"
    );
    handle
        .store()
        .txn(TxnRequest::delete(corrupt_key.as_slice(), None))
        .await
        .unwrap();
    assert!(
        handle
            .store()
            .get(corrupt_key.as_slice(), None)
            .await
            .unwrap()
            .0
            .is_none(),
        "corrupt entry must be gone from storage"
    );
    let clean_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (code, _) = raw_https_get(handle.local_addr(), "/readyz", &kc.ca_cert_pem, creds).await;
        let carol_res = lb
            .list_typed::<CmObj>(
                &carol_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &ListOptions::default(),
            )
            .await;
        if code == 200 && carol_res.is_ok() {
            break;
        }
        assert!(
            Instant::now() < clean_deadline,
            "live /readyz + authorized carol did not recover after the admin repair (readyz={code}, carol={carol_res:?})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [R2 P1-3] `NodeScopedAuthorizer` enforces BOTH group `system:nodes` AND the
/// active configured `<node-name>` (blocking stale renamed node identities and
/// spoofed usernames missing `system:nodes`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_3_node_scoped_authorizer_enforces_group_and_configured_node_name() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    let alpha_secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "alpha-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });
    remote1
        .create_typed(&admin_ctx, &alpha_secret, &CreateOptions::default())
        .await
        .unwrap();

    let mut alpha_pod = sample_pod("default", "alpha-pod");
    alpha_pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "alpha-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote1
        .create_typed(&admin_ctx, &alpha_pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running = wait_for_pod_running(
        &remote1,
        &admin_ctx,
        "default",
        "alpha-pod",
        Duration::from_secs(5),
    )
    .await;
    handle1.shutdown().await.unwrap();

    // Restart with renamed node `alpha` -> `beta`.
    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let lb2 = handle2.loopback();

    // Old `system:node:alpha` MUST get 403 reading `alpha-secret` even though
    // the persisted Pod still names `spec.nodeName == "alpha"`.
    let old_alpha_ctx = RequestContext::new(Identity::node("alpha").unwrap());
    let err_alpha = lb2
        .get_typed::<SecretObj>(
            &old_alpha_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "alpha-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_alpha.status_code(),
        Some(403),
        "renamed old system:node:alpha must get 403 reading Secret referenced by old Pod on alpha"
    );

    // Create a new Secret + Pod bound to `beta`.
    let beta_secret = SecretObj(Secret {
        type_meta: Secret::type_meta(),
        metadata: ObjectMeta {
            name: "beta-secret".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });
    remote2
        .create_typed(&admin_ctx, &beta_secret, &CreateOptions::default())
        .await
        .unwrap();
    let mut beta_pod = sample_pod("default", "beta-pod");
    beta_pod.0.spec.containers.as_mut().unwrap()[0].env_from = vec![EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "beta-secret".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    }];
    remote2
        .create_typed(&admin_ctx, &beta_pod, &CreateOptions::default())
        .await
        .unwrap();
    let _running_beta = wait_for_pod_running(
        &remote2,
        &admin_ctx,
        "default",
        "beta-pod",
        Duration::from_secs(5),
    )
    .await;

    // Active `system:node:beta` WITH group `system:nodes` is allowed.
    let valid_beta_ctx = RequestContext::new(Identity::node("beta").unwrap());
    lb2.get_typed::<SecretObj>(
        &valid_beta_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "beta-secret",
        &GetOptions::default(),
    )
    .await
    .expect("active system:node:beta with group system:nodes must be allowed");

    // Caller with username `system:node:beta` LACKING group `system:nodes` MUST get 403.
    let no_group_beta_ctx =
        RequestContext::new(Identity::new("system:node:beta").with_group("system:authenticated"));
    let err_no_group = lb2
        .get_typed::<SecretObj>(
            &no_group_beta_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "beta-secret",
            &GetOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_no_group.status_code(),
        Some(403),
        "caller system:node:beta lacking group system:nodes must get 403"
    );

    handle2.shutdown().await.unwrap();
}

/// [R2 P1-4] Strips `persistentvolumeclaims/status` (and all secret/cm/pvc/pv
/// subresources) from `ClusterRole/system:node` and enforces PVC + PVC/status
/// access strictly inside `NodeScopedAuthorizer` for PVCs referenced by Pods
/// bound to `<node-name>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_strips_pvc_status_from_system_node_and_scopes_via_node_authorizer() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "pvc-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let lb = handle.loopback();

    // 1. Verify ClusterRole/system:node has NO secrets/configmaps/pvc/pv rules or subresources.
    let node_cr = remote
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    for rule in node_cr.0.rules.unwrap_or_default() {
        for r in &rule.resources {
            let base = r.split_once('/').map_or(r.as_str(), |(b, _)| b);
            assert!(
                !matches!(
                    base,
                    "secrets"
                        | "configmaps"
                        | "persistentvolumeclaims"
                        | "persistentvolumes"
                        | "serviceaccounts"
                ),
                "ClusterRole/system:node must not retain {r:?}"
            );
        }
    }

    // 2. Create `referenced-pvc` and `unreferenced-pvc`.
    for name in ["referenced-pvc", "unreferenced-pvc"] {
        let mut reqs = BTreeMap::new();
        reqs.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        let pvc = PvcObj(PersistentVolumeClaim {
            type_meta: PersistentVolumeClaim::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                access_modes: vec!["ReadWriteOnce".to_owned()],
                resources: VolumeResourceRequirements {
                    requests: Some(reqs),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        });
        remote
            .create_typed(&admin_ctx, &pvc, &CreateOptions::default())
            .await
            .unwrap();
    }

    // 3. Create a Pod referencing `referenced-pvc`, bound to `pvc-node`
    //    directly: the claim is never bound to a volume, so the scheduler's
    //    `VolumeBinding` plugin (rk-controllers-storage) rightly refuses to
    //    schedule it ("unbound immediate PersistentVolumeClaims").
    let mut pod = sample_pod("default", "pvc-consumer");
    pod.0.spec.node_name = "pvc-node".to_owned();
    pod.0.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "referenced-pvc".to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    remote
        .create_typed(&admin_ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cur = remote
            .get_typed::<PodObj>(
                &admin_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "pvc-consumer",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        if cur.0.spec.node_name == "pvc-node" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "pvc-consumer pod was not scheduled to pvc-node"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let node_ctx = RequestContext::new(Identity::node("pvc-node").unwrap());

    // ServiceAccounts are graph-scoped for the local node too (Astra 6.2 R1
    // P1-6): only the ServiceAccount its own Pod runs as is readable.
    remote
        .create_typed(
            &admin_ctx,
            &SaObj(ServiceAccount {
                metadata: ObjectMeta {
                    name: "unreferenced-sa".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        lb.get_typed::<SaObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-sa",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "the local node must not read a ServiceAccount none of its Pods uses"
    );
    let consumer_sa = remote
        .get_typed::<PodObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "pvc-consumer",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .spec
        .service_account_name;
    assert_eq!(
        consumer_sa, "default",
        "ServiceAccount admission defaults it"
    );
    lb.get_typed::<SaObj>(
        &node_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "default",
        &GetOptions::default(),
    )
    .await
    .unwrap();

    let unref_ref = ObjectRef::new(
        PvcObj::gvr(),
        NamespaceScope::Namespaced("default".to_owned()),
        "unreferenced-pvc",
    );
    let ref_ref = ObjectRef::new(
        PvcObj::gvr(),
        NamespaceScope::Namespaced("default".to_owned()),
        "referenced-pvc",
    );

    // Unreferenced PVC: main `get` AND `/status` `get`/`update`/`patch` MUST return 403!
    assert_eq!(
        lb.get_typed::<PvcObj>(
            &node_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403)
    );
    assert_eq!(
        lb.get_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            &GetOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "GET persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );
    let unref_pvc = remote
        .get_typed::<PvcObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "unreferenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        lb.update_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            unref_pvc.encode(ContentFormat::Protobuf).unwrap(),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "UPDATE persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );
    assert_eq!(
        lb.patch_subresource(
            &node_ctx,
            &unref_ref,
            &Subresource::Status,
            PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
            &PatchOptions::default(),
        )
        .await
        .unwrap_err()
        .status_code(),
        Some(403),
        "PATCH persistentvolumeclaims/unreferenced/status MUST be denied with 403"
    );

    // Referenced PVC with live non-terminal Pod: main `get`, `status` `get`/`update`/`patch` MUST succeed!
    lb.get_typed::<PvcObj>(
        &node_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "referenced-pvc",
        &GetOptions::default(),
    )
    .await
    .expect("referenced PVC get must be allowed");
    lb.get_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        &GetOptions::default(),
    )
    .await
    .expect("referenced PVC /status get must be allowed");
    let ref_pvc = remote
        .get_typed::<PvcObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "referenced-pvc",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    lb.update_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        ref_pvc.encode(ContentFormat::Protobuf).unwrap(),
        &UpdateOptions::default(),
    )
    .await
    .expect("referenced PVC /status update must be allowed");
    lb.patch_subresource(
        &node_ctx,
        &ref_ref,
        &Subresource::Status,
        PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
        &PatchOptions::default(),
    )
    .await
    .expect("referenced PVC /status patch must be allowed for live non-terminal Pod");

    // 4. Terminal Pods (`Succeeded` and `Failed`) bound to `pvc-node` MUST NOT authorize
    // `get`, `update`, or `patch` on `persistentvolumeclaims/status`!
    for terminal_phase in ["Succeeded", "Failed"] {
        let lower = terminal_phase.to_ascii_lowercase();
        let pvc_name = format!("terminal-{lower}-pvc");
        let pod_name = format!("terminal-{lower}-pod");
        let mut reqs = BTreeMap::new();
        reqs.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        let term_pvc = PvcObj(PersistentVolumeClaim {
            type_meta: PersistentVolumeClaim::type_meta(),
            metadata: ObjectMeta {
                name: pvc_name.clone(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                access_modes: vec!["ReadWriteOnce".to_owned()],
                resources: VolumeResourceRequirements {
                    requests: Some(reqs),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        });
        let created_pvc = remote
            .create_typed(&admin_ctx, &term_pvc, &CreateOptions::default())
            .await
            .unwrap();

        // Persist the Pod already in its terminal phase (`Succeeded` / `Failed`) bound
        // to `pvc-node` (matching a completed Job Pod in storage that kubelet never
        // restarts or mutates).
        let mut term_pod = sample_pod("default", &pod_name).0;
        term_pod.metadata.uid = format!("terminal-{lower}-pod-uid");
        term_pod.spec.node_name = "pvc-node".to_owned();
        term_pod.spec.restart_policy = "Never".to_owned();
        term_pod.spec.volumes = vec![Volume {
            name: "data".to_owned(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: pvc_name.clone(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        }];
        term_pod.status.phase = terminal_phase.to_owned();
        let mut encoded_pod = Vec::new();
        rk_wire::encode_protobuf(&term_pod, &mut encoded_pod).unwrap();
        handle
            .store()
            .txn(TxnRequest::create(
                format!("/registry/pods/default/{pod_name}"),
                encoded_pod,
            ))
            .await
            .unwrap();

        let term_ref = ObjectRef::new(
            PvcObj::gvr(),
            NamespaceScope::Namespaced("default".to_owned()),
            &pvc_name,
        );
        assert_eq!(
            lb.get_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                &GetOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "GET persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
        assert_eq!(
            lb.update_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                created_pvc.encode(ContentFormat::Protobuf).unwrap(),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "UPDATE persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
        assert_eq!(
            lb.patch_subresource(
                &node_ctx,
                &term_ref,
                &Subresource::Status,
                PatchBody::merge_patch(br#"{"status":{"phase":"Pending"}}"#.to_vec()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err()
            .status_code(),
            Some(403),
            "PATCH persistentvolumeclaims/status MUST be denied when referencing Pod is {terminal_phase}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// [R2 P1-5] Restart of a previously-Ready durable node MUST require live
/// current-process kubelet health AND a fresh `nodes/status` publication before
/// becoming Ready (never satisfied by stale persisted `Ready=True`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_5_restart_requires_live_kubelet_health_and_fresh_status_publication() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "stale-ready-node".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();

    // Strip `nodes/status` update/patch from `ClusterRole/system:node` so on
    // restart the persisted Node STILL has `Ready=True` and no taint, AND
    // the new kubelet cannot publish a fresh `nodes/status` update.
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    if let Some(rules) = &mut node_cr.0.rules {
        for r in rules.iter_mut() {
            r.resources.retain(|res| res != "nodes/status");
        }
        rules.retain(|r| !r.resources.is_empty() || !r.non_resource_urls.is_empty());
    }
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    // Case A: Unavailable runtime socket + denied node-status writes with stale persisted Ready=True.
    let mut cfg_unhealthy = ServerConfig::for_tests(dir.path());
    cfg_unhealthy.storage = StorageMode::Durable;
    cfg_unhealthy.node_name = "stale-ready-node".to_owned();
    cfg_unhealthy.runtime = RuntimeMode::Rt {
        socket: dir.path().join("missing-runtime.sock"),
    };
    cfg_unhealthy.startup_timeout = Duration::from_millis(700);
    let err_rt = SingleNodeServer::start(cfg_unhealthy).await.expect_err(
        "restart with unavailable runtime must NOT report Ready from stale persisted Ready=True",
    );
    assert_eq!(err_rt.kind(), ErrorKind::Kubelet);

    // Case B: Even with healthy Fake runtime, denied `nodes/status` writes must fail readiness!
    let mut cfg_denied_status = ServerConfig::for_tests(dir.path());
    cfg_denied_status.storage = StorageMode::Durable;
    cfg_denied_status.node_name = "stale-ready-node".to_owned();
    cfg_denied_status.startup_timeout = Duration::from_millis(700);
    let err_status = SingleNodeServer::start(cfg_denied_status).await.expect_err(
        "restart when current kubelet cannot publish nodes/status must NOT report Ready",
    );
    assert_eq!(err_status.kind(), ErrorKind::Kubelet);

    // Case C: Rapid same-second restart of a healthy durable node MUST advance the
    // persisted Node `resource_version` (forcing a real storage commit, never elided
    // as a byte-identical no-op) before `Ready` succeeds!
    let dir_fast = TempDir::new().unwrap();
    let mut cfg_fast1 = ServerConfig::for_tests(dir_fast.path());
    cfg_fast1.storage = StorageMode::Durable;
    cfg_fast1.node_name = "same-second-node".to_owned();
    let h_fast1 = SingleNodeServer::start(cfg_fast1).await.unwrap();
    let r_fast1 = RemoteClient::from_kubeconfig_file(h_fast1.kubeconfig_path()).unwrap();
    let node1 = r_fast1
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "same-second-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rv1: u64 = node1.0.metadata.resource_version.parse().unwrap();
    let hb1 = node1
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
        .last_heartbeat_time
        .unix_seconds();
    h_fast1.shutdown().await.unwrap();

    // Immediately restart in the same wall-clock second.
    let mut cfg_fast2 = ServerConfig::for_tests(dir_fast.path());
    cfg_fast2.storage = StorageMode::Durable;
    cfg_fast2.node_name = "same-second-node".to_owned();
    let h_fast2 = SingleNodeServer::start(cfg_fast2).await.unwrap();
    let r_fast2 = RemoteClient::from_kubeconfig_file(h_fast2.kubeconfig_path()).unwrap();
    let node2 = r_fast2
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "same-second-node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rv2: u64 = node2.0.metadata.resource_version.parse().unwrap();
    let hb2 = node2
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
        .last_heartbeat_time
        .unix_seconds();
    assert!(
        rv2 > rv1,
        "rapid same-second restart MUST advance persisted Node resourceVersion (rv1={rv1}, rv2={rv2})"
    );
    assert!(
        hb2 > hb1,
        "rapid same-second restart MUST monotonically advance Ready lastHeartbeatTime (hb1={hb1}, hb2={hb2})"
    );
    h_fast2.shutdown().await.unwrap();
}

/// [R2 P1-6] Never unlink `ca.key` if `ca.crt` is missing while any issued cert,
/// kubeconfig, or store data already exists: fail closed and preserve `ca.key`
/// byte-for-byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_6_never_unlinks_ca_key_when_cluster_artifacts_exist() {
    // 1. Initialized durable cluster with leaves + kubeconfig + store.
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    handle.shutdown().await.unwrap();

    let ca_key_path = cfg.pki_dir().join("ca.key");
    let ca_crt_path = cfg.pki_dir().join("ca.crt");
    let ca_key_bytes = std::fs::read(&ca_key_path).unwrap();
    std::fs::remove_file(&ca_crt_path).unwrap();

    let err = SingleNodeServer::start(cfg.clone())
        .await
        .expect_err("missing ca.crt on initialized cluster must fail closed");
    assert_eq!(err.kind(), ErrorKind::Pki);
    assert!(ca_key_path.is_file(), "ca.key must NOT be deleted");
    assert_eq!(
        std::fs::read(&ca_key_path).unwrap(),
        ca_key_bytes,
        "ca.key must remain byte-for-byte identical"
    );
    assert!(!ca_crt_path.exists(), "must not generate a brand-new CA");

    // 2. Isolated artifact cases: issued leaf only, default kubeconfig, custom kubeconfig
    // under data_dir, and store file only.
    #[derive(Clone, Copy, Debug)]
    enum ArtifactCase {
        Leaf,
        Kubeconfig,
        CustomKubeconfigUnderDataDir,
        Store,
    }
    for case in [
        ArtifactCase::Leaf,
        ArtifactCase::Kubeconfig,
        ArtifactCase::CustomKubeconfigUnderDataDir,
        ArtifactCase::Store,
    ] {
        let d = TempDir::new().unwrap();
        let c = ServerConfig::for_tests(d.path());
        std::fs::create_dir_all(c.pki_dir()).unwrap();
        std::fs::set_permissions(c.pki_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = c.pki_dir().join("ca.key");
        let sentinel = format!("original-ca-key-{case:?}").into_bytes();
        std::fs::write(&key_path, &sentinel).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        match case {
            ArtifactCase::Leaf => {
                std::fs::write(c.pki_dir().join("apiserver.crt"), b"cert").unwrap();
            }
            ArtifactCase::Kubeconfig => {
                std::fs::write(c.kubeconfig_path(), b"kubeconfig").unwrap();
            }
            ArtifactCase::CustomKubeconfigUnderDataDir => {
                std::fs::write(d.path().join("ops-admin.kubeconfig"), b"custom-kubeconfig")
                    .unwrap();
            }
            ArtifactCase::Store => {
                let wal = c.store_dir().join("wal");
                std::fs::create_dir_all(&wal).unwrap();
                std::fs::write(wal.join("000000.wal"), b"wal-bytes").unwrap();
            }
        }

        let err = ClusterPki::load_or_bootstrap(&c)
            .expect_err("missing ca.crt with existing artifact must fail closed");
        assert_eq!(err.kind(), ErrorKind::Pki, "case={case:?}: {err}");
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            sentinel,
            "case={case:?}: ca.key must remain untouched and byte-for-byte identical"
        );
    }

    // 3. True interrupted first CA init (ONLY ca.key + .init.lock + empty subdirs): recovers cleanly!
    let clean_dir = TempDir::new().unwrap();
    let clean_cfg = ServerConfig::for_tests(clean_dir.path());
    std::fs::create_dir_all(clean_cfg.pki_dir()).unwrap();
    std::fs::set_permissions(clean_cfg.pki_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(clean_cfg.store_dir().join("wal")).unwrap();
    let orphan_key = clean_cfg.pki_dir().join("ca.key");
    std::fs::write(&orphan_key, b"orphan-ca-key").unwrap();
    std::fs::set_permissions(&orphan_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    ClusterPki::load_or_bootstrap(&clean_cfg)
        .expect("true orphan ca.key with no other files must recover cleanly");
    assert!(clean_cfg.pki_dir().join("ca.crt").is_file());
}

/// [R2 P2-7] Non-blocking cancellable `.init.lock` acquisition returns
/// immediately on shutdown cancellation even while another holder holds `.init.lock`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_7_nonblocking_cancellable_init_lock_acquisition() {
    let dir = TempDir::new().unwrap();
    let lock_path = dir.path().join(".init.lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive).unwrap();

    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.startup_timeout = Duration::from_secs(30);

    let ctl = ShutdownController::new();
    let cancel_ctl = ctl.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_ctl.shutdown();
    });

    let started = Instant::now();
    let err = SingleNodeServer::start_with_shutdown(cfg, ctl.signal())
        .await
        .expect_err("cancelled startup waiting on .init.lock must return Err");
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), ErrorKind::Cancelled);
    assert!(
        elapsed < Duration::from_millis(500),
        "cancellation while blocked on .init.lock took {elapsed:?} (must be < 500ms)"
    );

    drop(lock_file);
}

/// [R2 P2-8] `create_dir_all_durable` walks every component and `fsync`s
/// `parent(a)` even when `a` already exists (crash-between-mkdir-and-fsync recovery).
#[test]
fn r2_p2_8_create_dir_all_durable_fsyncs_existing_ancestor_parents() {
    let root = TempDir::new().unwrap();
    let dir_a = root.path().join("a");
    let dir_ab = dir_a.join("b");

    // Simulate crash between `mkdir(a)` and `fsync(parent(a))`: `a` already exists.
    std::fs::create_dir(&dir_a).unwrap();

    let mut synced: Vec<PathBuf> = Vec::new();
    create_dir_all_durable_with_sync(&dir_ab, 0o700, &mut |p| {
        synced.push(p.to_path_buf());
        Ok(())
    })
    .unwrap();

    assert!(dir_ab.is_dir());
    assert!(
        synced.iter().any(|p| p == root.path()),
        "parent(a) ({}) MUST be fsynced even when `a` already existed; synced={synced:?}",
        root.path().display()
    );
    assert!(
        synced.iter().any(|p| p == &dir_a),
        "parent(b) ({}) MUST be fsynced; synced={synced:?}",
        dir_a.display()
    );

    // Calling again when BOTH `a` and `b` exist must still sync both `parent(a)` and `parent(b)`.
    let mut synced_again: Vec<PathBuf> = Vec::new();
    create_dir_all_durable_with_sync(&dir_ab, 0o700, &mut |p| {
        synced_again.push(p.to_path_buf());
        Ok(())
    })
    .unwrap();
    assert!(synced_again.iter().any(|p| p == root.path()));
    assert!(synced_again.iter().any(|p| p == &dir_a));
}

/// [R2 P2-9] `AuditingLoopback` preserves the real HTTP status code returned by
/// `ApiPipeline` (including `201 Created` on create-on-update of an absent Lease)
/// and keeps the top-level request verb (`update`) without letting nested
/// internal `create` authorization checks overwrite it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_9_loopback_audit_preserves_top_level_verb_and_201_create_on_update() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let lb = handle.loopback();
    let admin_ctx = RequestContext::new(Identity::apiserver());

    let lease_name = "create-on-update-audit-lease";
    let lease = LeaseObj(Lease {
        type_meta: Lease::type_meta(),
        metadata: ObjectMeta {
            name: lease_name.to_owned(),
            namespace: "kube-node-lease".to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_coordination::LeaseSpec {
            holder_identity: Some("holder-1".to_owned()),
            lease_duration_seconds: Some(40),
            ..rk_api_coordination::LeaseSpec::default()
        },
    });

    // 1. PUT on an absent Lease -> create-on-update -> HTTP 201, verb == "update"!
    let mut created = lb
        .update_typed(&admin_ctx, &lease, &UpdateOptions::default())
        .await
        .unwrap();

    let records = handle.audit().snapshot();
    let cou_rec = records
        .iter()
        .find(|r| r.resource == "leases" && r.name == lease_name)
        .expect("audit record for create-on-update Lease must exist");
    assert_eq!(
        cou_rec.verb, "update",
        "nested internal create authz check must NOT overwrite top-level update verb"
    );
    assert_eq!(cou_rec.decision, AuditDecision::Allow);
    assert_eq!(
        cou_rec.status_code, 201,
        "create-on-update over AuditingLoopback must record real HTTP status 201"
    );

    // 2. Subsequent PUT on the existing Lease -> HTTP 200, verb == "update".
    created.0.spec.holder_identity = Some("holder-2".to_owned());
    lb.update_typed(&admin_ctx, &created, &UpdateOptions::default())
        .await
        .unwrap();

    let records2 = handle.audit().snapshot();
    let lease_recs: Vec<_> = records2
        .iter()
        .filter(|r| r.resource == "leases" && r.name == lease_name)
        .collect();
    assert_eq!(lease_recs.len(), 2);
    assert_eq!(lease_recs[1].verb, "update");
    assert_eq!(lease_recs[1].decision, AuditDecision::Allow);
    assert_eq!(lease_recs[1].status_code, 200);

    // 3. RBAC Role + RoleBinding creation authorized via held-permission coverage
    // (where optional `escalate` / `bind` probes return Deny but coverage succeeds
    // with 201) -> audit records MUST show `Allow` + `201` (NEVER poisoned to `Deny`)!
    let alice_cr = CrObj(ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "alice-rbac-delegate".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![
            rk_api_rbac::PolicyRule {
                verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
                api_groups: vec!["rbac.authorization.k8s.io".to_owned()],
                resources: vec!["roles".to_owned(), "rolebindings".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
            rk_api_rbac::PolicyRule {
                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["configmaps".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            },
        ]),
        aggregation_rule: None,
    });
    lb.create_typed(&admin_ctx, &alice_cr, &CreateOptions::default())
        .await
        .unwrap();
    let alice_crb = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "alice-rbac-delegate".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "alice".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: "alice-rbac-delegate".to_owned(),
        },
    });
    lb.create_typed(&admin_ctx, &alice_crb, &CreateOptions::default())
        .await
        .unwrap();

    let alice_ctx = RequestContext::new(Identity::new("alice").with_group("system:authenticated"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while lb
        .list_typed::<CmObj>(
            &alice_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &ListOptions::default(),
        )
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "alice RBAC grant did not sync");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let alice_role = RoleObj(Role {
        type_meta: Role::type_meta(),
        metadata: ObjectMeta {
            name: "alice-covered-role".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
    });
    lb.create_typed(&alice_ctx, &alice_role, &CreateOptions::default())
        .await
        .expect("alice must create Role via permission coverage without escalate");

    let alice_rb = RoleBindingObj(RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: "alice-covered-binding".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "bob".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "Role".to_owned(),
            name: "alice-covered-role".to_owned(),
        },
    });
    lb.create_typed(&alice_ctx, &alice_rb, &CreateOptions::default())
        .await
        .expect("alice must create RoleBinding via permission coverage without bind");

    let rbac_recs = handle.audit().snapshot();
    let role_rec = rbac_recs
        .iter()
        .find(|r| r.username == "alice" && r.resource == "roles" && r.verb == "create")
        .expect("audit record for alice Role create must exist");
    assert_eq!(
        role_rec.decision,
        AuditDecision::Allow,
        "denied optional escalate probe must NOT poison audit decision when Role create succeeds"
    );
    assert_eq!(role_rec.status_code, 201);

    let rb_rec = rbac_recs
        .iter()
        .find(|r| r.username == "alice" && r.resource == "rolebindings" && r.verb == "create")
        .expect("audit record for alice RoleBinding create must exist");
    assert_eq!(
        rb_rec.decision,
        AuditDecision::Allow,
        "denied optional bind probe must NOT poison audit decision when RoleBinding create succeeds"
    );
    assert_eq!(rb_rec.status_code, 201);

    // 4. Pending delete on an object carrying a finalizer -> audit record MUST show 202!
    let fin_cm = CmObj(ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "finalizer-pending-del".to_owned(),
            namespace: "default".to_owned(),
            finalizers: vec!["example.com/hold".to_owned()],
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    });
    lb.create_typed(&admin_ctx, &fin_cm, &CreateOptions::default())
        .await
        .unwrap();
    lb.delete_typed::<CmObj>(
        &admin_ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "finalizer-pending-del",
        &DeleteOptions {
            orphan_dependents: Some(false),
            ..DeleteOptions::default()
        },
    )
    .await
    .unwrap();
    let del_recs = handle.audit().snapshot();
    let del_rec = del_recs
        .iter()
        .find(|r| {
            r.resource == "configmaps" && r.name == "finalizer-pending-del" && r.verb == "delete"
        })
        .expect("audit record for pending delete must exist");
    assert_eq!(del_rec.decision, AuditDecision::Allow);
    assert_eq!(
        del_rec.status_code, 202,
        "pending delete on object with finalizer must record HTTP 202 in audit"
    );

    handle.shutdown().await.unwrap();
}

/// [R2 P2-10 / R3 F7] Single-node rename taints abandoned former Node(s) with
/// `node.kubernetes.io/not-ready:NoSchedule` BEFORE starting `rk-scheduler` so
/// even a pending Pod already persisted in storage before restart is scheduled
/// ONLY onto the new active Node (never onto the abandoned former Node).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_10_taints_abandoned_former_node_on_rename_blocking_scheduling() {
    let dir = TempDir::new().unwrap();
    let mut cfg1 = ServerConfig::for_tests(dir.path());
    cfg1.storage = StorageMode::Durable;
    cfg1.node_name = "alpha".to_owned();
    let handle1 = SingleNodeServer::start(cfg1).await.unwrap();
    handle1.shutdown().await.unwrap();

    // Persist an unscheduled pending Pod directly into durable storage while
    // abandoned Node `alpha` is still stored as Ready=True and untainted!
    {
        let store_dir = dir.path().join("store");
        let mut wal_cfg = LinuxStoreConfig::new(store_dir.join("wal"));
        wal_cfg.geometry = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _) = RaftStore::open_linux(
            wal_cfg,
            store_dir.join("checkpoints"),
            RaftConfig::default(),
        )
        .unwrap();
        let mut pending_pod = sample_pod("default", "persisted-pending-pod").0;
        pending_pod.metadata.uid = "persisted-pending-pod-uid".to_owned();
        pending_pod.spec.node_name.clear();
        // Direct Raft writes bypass Pod creation. Seed the same Pending phase
        // and immutable QoS class the API would persist before kubelet sync.
        rk_apiserver::ApiKind::prepare_for_create(&mut pending_pod);
        let mut encoded = Vec::new();
        rk_wire::encode_protobuf(&pending_pod, &mut encoded).unwrap();
        store
            .txn(TxnRequest::create(
                "/registry/pods/default/persisted-pending-pod",
                encoded,
            ))
            .await
            .unwrap();

        // [R4 P1-3] A persisted pending Pod that tolerates `not-ready:NoSchedule`
        // (AND every taint via a blanket `operator: Exists`) AND selects the
        // abandoned node's hostname must NEVER bind to `alpha` after rename.
        let mut tolerant_pod = sample_pod("default", "persisted-tolerant-alpha").0;
        tolerant_pod.metadata.uid = "persisted-tolerant-alpha-uid".to_owned();
        tolerant_pod.spec.node_name.clear();
        let mut sel = BTreeMap::new();
        sel.insert("kubernetes.io/hostname".to_owned(), "alpha".to_owned());
        tolerant_pod.spec.node_selector = Some(sel);
        tolerant_pod.spec.tolerations = vec![
            Toleration {
                key: "node.kubernetes.io/not-ready".to_owned(),
                operator: "Exists".to_owned(),
                effect: "NoSchedule".to_owned(),
                ..Toleration::default()
            },
            Toleration {
                operator: "Exists".to_owned(),
                ..Toleration::default()
            },
        ];
        let mut encoded = Vec::new();
        rk_apiserver::ApiKind::prepare_for_create(&mut tolerant_pod);
        rk_wire::encode_protobuf(&tolerant_pod, &mut encoded).unwrap();
        store
            .txn(TxnRequest::create(
                "/registry/pods/default/persisted-tolerant-alpha",
                encoded,
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    let mut cfg2 = ServerConfig::for_tests(dir.path());
    cfg2.storage = StorageMode::Durable;
    cfg2.node_name = "beta".to_owned();
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    // Persisted pending Pod MUST be scheduled ONLY onto `beta` (never onto `alpha`)!
    let scheduled_persisted = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "persisted-pending-pod",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        scheduled_persisted.spec.node_name, "beta",
        "persisted pending Pod must be scheduled ONLY onto new active node `beta`, never abandoned `alpha`"
    );

    // Abandoned `alpha` MUST carry `node.kubernetes.io/not-ready:NoSchedule`.
    let alpha_node = remote
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "alpha",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        rustkube_server_single::controllers::node_has_not_ready_taint(&alpha_node.0),
        "abandoned former node `alpha` must be tainted with not-ready:NoSchedule"
    );
    assert!(
        alpha_node.0.spec.unschedulable,
        "abandoned former node `alpha` must be cordoned (`spec.unschedulable = true`)"
    );

    // Active `beta` is Ready=True without `not-ready` taint.
    let beta_node = remote
        .get_typed::<NodeObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "beta",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(node_is_ready(&beta_node.0));
    assert!(!rustkube_server_single::controllers::node_has_not_ready_taint(&beta_node.0));

    // Submit a Pod selecting ONLY `alpha` -> MUST NOT be scheduled onto `alpha`!
    let mut alpha_only = sample_pod("default", "pinned-to-alpha");
    let mut selector = BTreeMap::new();
    selector.insert("kubernetes.io/hostname".to_owned(), "alpha".to_owned());
    alpha_only.0.spec.node_selector = Some(selector);
    remote
        .create_typed(&admin_ctx, &alpha_only, &CreateOptions::default())
        .await
        .unwrap();

    // Submit a normal Pod -> scheduled to `beta` and becomes Running (proving scheduler is active).
    remote
        .create_typed(
            &admin_ctx,
            &sample_pod("default", "sched-to-beta"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let running_beta = wait_for_pod_running(
        &remote,
        &admin_ctx,
        "default",
        "sched-to-beta",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(running_beta.spec.node_name, "beta");

    tokio::time::sleep(Duration::from_millis(250)).await;
    let still_pending = remote
        .get_typed::<PodObj>(
            &admin_ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "pinned-to-alpha",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        still_pending.0.spec.node_name.is_empty(),
        "scheduler MUST NOT bind Pod to tainted abandoned node `alpha` (got nodeName={:?})",
        still_pending.0.spec.node_name
    );
    // Poll until the scheduler reports `PodScheduled=False`, asserting on EVERY
    // observation that the tolerant alpha-pinned Pod was never bound.
    let unsched_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let tolerant_pending = remote
            .get_typed::<PodObj>(
                &admin_ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "persisted-tolerant-alpha",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            tolerant_pending.0.spec.node_name.is_empty(),
            "persisted Pod tolerating not-ready (and all taints) + selecting `alpha` MUST stay Unscheduled (got nodeName={:?})",
            tolerant_pending.0.spec.node_name
        );
        if tolerant_pending
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "PodScheduled" && c.status == "False")
        {
            break;
        }
        assert!(
            Instant::now() < unsched_deadline,
            "tolerant alpha-pinned Pod must report PodScheduled=False: {:?}",
            tolerant_pending.0.status.conditions
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    handle2.shutdown().await.unwrap();
}
