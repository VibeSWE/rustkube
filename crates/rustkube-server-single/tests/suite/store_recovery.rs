//! Durable-store recovery (R5/R7/R8): pre-marker narrowing, restart with corrupt
//! RBAC, and the `store delete-key` / WAL slot-sidecar refusal contracts.

use super::*;

/// [R5 P1-1] Pre-marker upgrade narrows the PERSISTED `ClusterRole/system:node`
/// rules in place (stripping `secrets` + `persistentvolumeclaims/status`) and
/// never restores an admin-revoked grant from compiled defaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_1_pre_marker_narrows_persisted_system_node_without_restoring_revoked_grants() {
    let dir = TempDir::new().unwrap();
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), "narrow-node"))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let has = |rules: &[rk_api_rbac::PolicyRule], res: &str, verb: &str| {
        rules.iter().any(|r| {
            r.resources.iter().any(|x| x == res)
                && r.verbs
                    .as_ref()
                    .is_some_and(|v| v.iter().any(|x| x == verb))
        })
    };

    // Broad upstream rules (with `secrets` + `persistentvolumeclaims/status`) where an
    // admin REVOKED `delete` on `pods`.
    let mut rules = rk_authz::bootstrap::node_rules();
    for r in &mut rules {
        if r.resources.iter().any(|x| x == "pods") {
            if let Some(v) = r.verbs.as_mut() {
                v.retain(|x| x != "delete");
            }
        }
    }
    assert!(has(&rules, "secrets", "get") && has(&rules, "persistentvolumeclaims/status", "get"));
    assert!(has(&rules, "pods", "create") && !has(&rules, "pods", "delete"));
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    node_cr.0.rules = Some(rules);
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_BOOTSTRAP_MARKER, None))
        .await
        .unwrap();
    assert_eq!(
        load_rbac_from_store_consistent(handle1.store())
            .await
            .unwrap()
            .1,
        BootstrapPlan::UpgradePreMarker
    );
    handle1.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), "narrow-node"))
        .await
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let narrowed = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .rules
        .unwrap_or_default();
    for res in [
        "secrets",
        "configmaps",
        "persistentvolumeclaims",
        "persistentvolumes",
    ] {
        assert!(
            !narrowed.iter().any(|r| r
                .resources
                .iter()
                .any(|x| x == res || x.starts_with(&format!("{res}/")))),
            "pre-marker upgrade must strip `{res}` (and `{res}/*`) from persisted system:node: {narrowed:?}"
        );
    }
    assert!(
        !has(&narrowed, "pods", "delete"),
        "pre-marker upgrade must NEVER restore the admin-revoked `delete pods` grant"
    );
    assert!(has(&narrowed, "pods", "create") && has(&narrowed, "nodes/status", "patch"));
    assert!(
        narrowed
            .iter()
            .all(|r| !r.resources.is_empty() || !r.non_resource_urls.is_empty())
    );
    let (marker, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(marker.unwrap().value.as_ref(), MARKER_V3_COMPLETE);
    handle2.shutdown().await.unwrap();
}

/// [agent-join R2 P1-4] A store whose bootstrap completed under R1
/// (`v2-complete`) still carries the R1 default `ClusterRole/system:node`
/// rules granting `get` on EVERY ServiceAccount. Booting it runs the
/// versioned v3 migration: exactly those rules are removed in place
/// (an unrelated admin edit survives), `v3-complete` is committed, and the
/// node's `GET` of an unrelated ServiceAccount is `403`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_join_r2_p1_4_v3_migration_narrows_r1_system_node_service_accounts() {
    let dir = TempDir::new().unwrap();
    let node = "mig-node";
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    remote1
        .create_typed(
            &admin_ctx,
            &SaObj(ServiceAccount {
                metadata: ObjectMeta {
                    name: "unrelated".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let node_cert = handle1
        .pki()
        .issue_client_cert(
            &format!("system:node:{node}"),
            vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
        )
        .unwrap();
    let ca = handle1.pki().ca_cert_pem().to_owned();
    let creds = (node_cert.cert_pem.clone(), node_cert.key_pem.to_string());
    let sa_path = "/api/v1/namespaces/default/serviceaccounts/unrelated";
    let (code, body) = raw_https_get(
        handle1.local_addr(),
        sa_path,
        &ca,
        Some((&creds.0, &creds.1)),
    )
    .await;
    assert_eq!(code, 403, "a fresh v3 store never grants it: {body}");

    // Recreate the R1 state: the R1 default ServiceAccount rules plus an
    // unrelated admin edit, under the R1 `v2-complete` marker.
    let admin_edit = rk_api_rbac::PolicyRule {
        verbs: Some(vec!["get".to_owned()]),
        api_groups: vec!["example.com".to_owned()],
        resources: vec!["widgets".to_owned()],
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    };
    let mut node_cr = remote1
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let rules = node_cr.0.rules.get_or_insert_with(Vec::new);
    rules.extend(r1_service_account_rules());
    rules.push(admin_edit.clone());
    let r1_rules = rules.clone();
    remote1
        .update_typed(&admin_ctx, &node_cr, &UpdateOptions::default())
        .await
        .unwrap();
    let addr1 = handle1.local_addr();
    wait_until("R1 system:node grants the unrelated SA", || {
        let (ca, creds) = (ca.clone(), creds.clone());
        async move {
            raw_https_get(addr1, sa_path, &ca, Some((&creds.0, &creds.1)))
                .await
                .0
                == 200
        }
    })
    .await;
    handle1
        .store()
        .txn(TxnRequest::put(
            KEY_BOOTSTRAP_MARKER,
            MARKER_V2_COMPLETE.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        load_rbac_from_store_consistent(handle1.store())
            .await
            .unwrap()
            .1,
        BootstrapPlan::MigrateV3
    );
    handle1.shutdown().await.unwrap();

    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let (code, body) = raw_https_get(
        handle2.local_addr(),
        sa_path,
        &ca,
        Some((&creds.0, &creds.1)),
    )
    .await;
    assert_eq!(
        code, 403,
        "migrated store must deny the unrelated SA: {body}"
    );
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let migrated = remote2
        .get_typed::<CrObj>(
            &admin_ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0
        .rules
        .unwrap_or_default();
    for r1 in r1_service_account_rules() {
        assert!(!migrated.contains(&r1), "R1 rule {r1:?} must be removed");
    }
    assert!(migrated.contains(&admin_edit), "unrelated admin edit kept");
    let expected: Vec<_> = r1_rules
        .into_iter()
        .filter(|r| !r1_service_account_rules().contains(r))
        .collect();
    assert_eq!(migrated, expected, "only the R1 rules are removed");
    let (marker, _) = handle2
        .store()
        .get(KEY_BOOTSTRAP_MARKER, None)
        .await
        .unwrap();
    assert_eq!(marker.unwrap().value.as_ref(), MARKER_V3_COMPLETE);
    handle2.shutdown().await.unwrap();
}

pub(super) struct SpawnedSingleNode {
    child: Option<std::process::Child>,
    stdout_drain: Option<std::thread::JoinHandle<()>>,
    stderr_drain: Option<std::thread::JoinHandle<()>>,
    stdout_buf: Arc<std::sync::Mutex<String>>,
    stderr_buf: Arc<std::sync::Mutex<String>>,
    api_addr: SocketAddr,
    banner: String,
}

impl SpawnedSingleNode {
    pub(super) async fn start(
        bin: &std::path::Path,
        data_dir: &std::path::Path,
        node: &str,
    ) -> Self {
        Self::start_with_wal(bin, data_dir, node, 4, 4).await
    }

    async fn start_with_wal(
        bin: &std::path::Path,
        data_dir: &std::path::Path,
        node: &str,
        wal_seg_mib: u64,
        wal_slots: u32,
    ) -> Self {
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};

        let mut child = Command::new(bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--wal-segment-mib={wal_seg_mib}"))
            .arg(format!("--wal-slots={wal_slots}"))
            .arg(format!("--node-name={node}"))
            .arg(format!("--data-dir={}", data_dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let stdout_buf = Arc::new(std::sync::Mutex::new(String::new()));
        let stderr_buf = Arc::new(std::sync::Mutex::new(String::new()));
        let (banner_tx, banner_rx) = tokio::sync::oneshot::channel::<String>();

        let out_cap = Arc::clone(&stdout_buf);
        let stdout_drain = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut tx = Some(banner_tx);
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut buf) = out_cap.lock() {
                            if buf.len() < 64 * 1024 {
                                buf.push_str(&line);
                            }
                        }
                        if line.starts_with("rustkube-server-single ")
                            && line.contains(" api=https://")
                        {
                            if let Some(ch) = tx.take() {
                                let _ignored = ch.send(line.clone());
                            }
                        }
                    }
                }
            }
        });
        let err_cap = Arc::clone(&stderr_buf);
        let stderr_drain = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut buf) = err_cap.lock() {
                            if buf.len() < 64 * 1024 {
                                buf.push_str(&line);
                            }
                        }
                    }
                }
            }
        });

        let mut proc_guard = Self {
            child: Some(child),
            stdout_drain: Some(stdout_drain),
            stderr_drain: Some(stderr_drain),
            stdout_buf,
            stderr_buf,
            api_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            banner: String::new(),
        };
        let banner = match tokio::time::timeout(Duration::from_secs(30), banner_rx).await {
            Ok(Ok(line)) => line,
            other => {
                let out = proc_guard.stdout_buf.lock().unwrap().clone();
                let err = proc_guard.stderr_buf.lock().unwrap().clone();
                panic!("server banner wait failed ({other:?})\nstdout:\n{out}\nstderr:\n{err}");
            }
        };
        let api_str = banner
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("api=https://"))
            .unwrap_or_else(|| panic!("banner missing api=https://...: {banner}"));
        proc_guard.api_addr = api_str
            .parse::<SocketAddr>()
            .unwrap_or_else(|e| panic!("parse api addr {api_str:?}: {e}"));
        proc_guard.banner = banner;
        proc_guard
    }

    pub(super) async fn stop_gracefully(mut self) {
        let mut child = self.child.take().unwrap();
        let pid = child.id().to_string();
        let _sig = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM to rustkube-server-single");
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ignored = child.kill();
                let _ignored = child.wait();
                let out = self.stdout_buf.lock().unwrap().clone();
                let err = self.stderr_buf.lock().unwrap().clone();
                panic!("server did not exit within 20s of SIGTERM\nstdout:\n{out}\nstderr:\n{err}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        if let Some(t) = self.stdout_drain.take() {
            let _ignored = t.join();
        }
        if let Some(t) = self.stderr_drain.take() {
            let _ignored = t.join();
        }
        assert!(
            status.success(),
            "server exited non-zero after SIGTERM ({status})\nstdout:\n{}\nstderr:\n{}",
            self.stdout_buf.lock().unwrap(),
            self.stderr_buf.lock().unwrap()
        );
    }
}

impl Drop for SpawnedSingleNode {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ignored = child.kill();
            let _ignored = child.wait();
        }
        if let Some(t) = self.stdout_drain.take() {
            let _ignored = t.join();
        }
        if let Some(t) = self.stderr_drain.take() {
            let _ignored = t.join();
        }
    }
}

/// [R5 P1-2 / A2-B1 R6] End-to-end operator repair gate exercising the shipped
/// `rustkube-server-single` binary (overrideable via `RUSTKUBE_SERVER_SINGLE_BIN`
/// for release-binary verification) with zero in-process server or store repair:
/// 1. Boot durable server, seed a `ServiceAccount` + `ClusterRole`/`ClusterRoleBinding`
///    granting `list` on `configmaps` (but not `secrets`), mint its SA token, stop.
/// 2. Inject undecodable bytes at `/registry/clusterroles/corrupt-rbac-entry`.
/// 3. Restart -> degraded banner + `/readyz` `503` + non-admin RBAC `403` fail-closed.
/// 4. `system:masters` API unsafe-delete returns `500` (upstream v1.37.3 parity);
///    offline `store delete-key` refuses while the running server holds the lock.
/// 5. Stop server -> run `store delete-key --dry-run` (prints key + byte size, keeps key)
///    -> run `store delete-key` (deletes single key durably via WAL).
/// 6. Restart -> `/readyz` `200`, allowed request (`configmaps`) `200`, denied request
///    (`secrets`) `403`, and new Pod reaches `Running`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r5_p1_2_restart_with_corrupt_rbac_serves_https_for_masters_repair() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let kubeconfig_path = data_dir.join("admin.kubeconfig");
    let corrupt_key = "/registry/clusterroles/corrupt-rbac-entry";
    let corrupt_bytes = b"\xff\xff\xff\xff\x00corrupt-protobuf";

    // 1. Boot 1 (healthy): seed SA `default/carol` + RBAC grant for `configmaps` only.
    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot1.banner.contains("ready in"),
        "expected healthy boot1 banner: {}",
        boot1.banner
    );
    let kc_yaml = std::fs::read_to_string(&kubeconfig_path).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/serviceaccounts",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"carol","namespace":"default"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create SA carol: {body}");
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"carol-cm"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["list"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "create ClusterRole carol-cm: {body}");
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"carol-cm"},"subjects":[{"kind":"ServiceAccount","name":"carol","namespace":"default"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"carol-cm"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create ClusterRoleBinding carol-cm: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/serviceaccounts/carol/token",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "mint carol token: {body}");
    let carol_token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["status"]["token"]
        .as_str()
        .expect("carol TokenRequest status.token")
        .to_owned();
    let carol_auth = format!("Bearer {carol_token}");
    let carol_hdr = [("authorization", carol_auth.as_str())];

    // Sanity check before corruption: allowed `configmaps` (200), denied `secrets` (403).
    let (code, body) = raw_https_request(
        boot1.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "pre-corruption carol configmaps: {body}");
    let (code, body) = raw_https_request(
        boot1.api_addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "pre-corruption carol secrets must be 403: {body}"
    );
    boot1.stop_gracefully().await;

    // 2. Offline test fault injection: write undecodable bytes at a ClusterRole key.
    {
        let inject_dir = data_dir.to_path_buf();
        let store = open_durable_store_direct(&inject_dir);
        store
            .txn(TxnRequest::put(
                corrupt_key.as_bytes(),
                corrupt_bytes.as_slice(),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    // 3. Boot 2 (degraded restart): observe degraded `/readyz` 503 and fail-closed RBAC.
    let boot2 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot2.banner.contains("DEGRADED"),
        "expected DEGRADED boot2 banner: {}",
        boot2.banner
    );
    let (code, body) = raw_https_get(boot2.api_addr, "/readyz", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(code, 503, "/readyz must be 503 while degraded: {body}");
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "carol must fail closed while degraded: {body}");
    assert!(
        body.contains(RBAC_UNHEALTHY_DENY_REASON),
        "expected {RBAC_UNHEALTHY_DENY_REASON} in degraded 403 body: {body}"
    );

    // 4. API unsafe-delete as `system:masters` returns upstream 500 before storage.
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "DELETE",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/corrupt-rbac-entry?ignoreStoreReadErrorWithClusterBreakingPotential=true",
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 500,
        "ClusterRole API unsafe-delete must return upstream 500: {body}"
    );
    assert!(
        body.contains("no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential"),
        "unexpected 500 body: {body}"
    );

    // Offline repair CLI MUST refuse while Boot 2 holds the data-dir lock.
    for extra in [&["--dry-run"][..], &[][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg(corrupt_key)
            .output()
            .expect("run store delete-key while server holds lock");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse while server runs; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.to_ascii_lowercase().contains("lock"),
            "expected lock refusal in stderr ({extra:?}): {stderr}"
        );
    }

    // Stop Boot 2 cleanly (proves degraded shutdown releases the WAL lock).
    boot2.stop_gracefully().await;

    // 5. Operator repair via offline `rustkube-server-single store delete-key`.
    // Explicit mismatched geometry (--wal-segment-mib=64 on this 4 MiB store) is refused.
    let bad_geo = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=64",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key with mismatched geometry");
    assert!(
        !bad_geo.status.success(),
        "explicit --wal-segment-mib=64 must be refused on a 4 MiB store"
    );

    let dry = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key --dry-run");
    assert!(
        dry.status.success(),
        "store delete-key --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(
        dry_out.contains("dry-run:")
            && dry_out.contains(corrupt_key)
            && dry_out.contains(&format!("value_bytes={}", corrupt_bytes.len())),
        "unexpected --dry-run output: {dry_out}"
    );

    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run store delete-key");
    assert!(
        del.status.success(),
        "store delete-key failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    let del_out = String::from_utf8_lossy(&del.stdout);
    assert!(
        del_out.contains("deleted:")
            && del_out.contains(corrupt_key)
            && del_out.contains(&format!("value_bytes={}", corrupt_bytes.len())),
        "unexpected delete output: {del_out}"
    );

    // Repeating delete on the already-deleted key fails with key not found.
    let second = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(corrupt_key)
        .output()
        .expect("run second store delete-key");
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("key not found"),
        "expected key not found: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    // 6. Boot 3 (recovered restart): `/readyz` 200 and full RBAC enforcement restored.
    let boot3 = SpawnedSingleNode::start(&bin, data_dir, "degraded-node").await;
    assert!(
        boot3.banner.contains("ready in"),
        "expected healthy boot3 banner after repair: {}",
        boot3.banner
    );
    let (code, body) = raw_https_get(boot3.api_addr, "/readyz", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(
        code, 200,
        "/readyz must return 200 after operator repair: {body}"
    );

    // Allowed request succeeds (`200`) and denied request is still denied (`403`).
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "persisted carol configmaps grant must be restored after repair: {body}"
    );
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &kc.ca_cert_pem,
        None,
        &carol_hdr,
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "RBAC must still deny unauthorized carol secrets list after repair: {body}"
    );

    // Healthy control-plane write + scheduling smoke after recovery.
    let (code, body) = raw_https_post_json(
        boot3.api_addr,
        "/api/v1/namespaces/default/pods",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"after-repair","namespace":"default"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "create pod after repair: {body}");
    let pod_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (c, b) = raw_https_get(
            boot3.api_addr,
            "/api/v1/namespaces/default/pods/after-repair",
            &kc.ca_cert_pem,
            admin_creds,
        )
        .await;
        if c == 200 {
            let v: serde_json::Value = serde_json::from_str(&b).unwrap();
            if v["status"]["phase"] == "Running" && v["spec"]["nodeName"] == "degraded-node" {
                break;
            }
        }
        assert!(
            Instant::now() < pod_deadline,
            "pod after-repair did not reach Running on degraded-node (last {c}: {b})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    boot3.stop_gracefully().await;
}

fn snapshot_tree_sha256(
    root: &std::path::Path,
) -> std::collections::BTreeMap<PathBuf, (u64, String)> {
    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<PathBuf, (u64, String)>,
    ) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_dir() {
                walk(base, &path, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
                let mut hex = String::with_capacity(digest.as_ref().len() * 2);
                for b in digest.as_ref() {
                    use core::fmt::Write as _;
                    write!(hex, "{b:02x}").unwrap();
                }
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.insert(rel, (meta.len(), hex));
            }
        }
    }
    let mut map = std::collections::BTreeMap::new();
    walk(root, root, &mut map);
    map
}

/// [A2-B1 R7 P0] Removing the final WAL segment (`seg-0003.wal`) from a real
/// 4-slot store whose history has reached slot 3 must cause `store delete-key`
/// (both `--dry-run` and real delete) to refuse before opening or writing
/// anything, leaving `seg-0003.wal` absent and every remaining byte untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p0_store_delete_key_refuses_missing_final_wal_segment_without_writing() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");
    std::fs::create_dir_all(&wal_dir).unwrap();
    std::fs::create_dir_all(&ckpt_dir).unwrap();

    // Boot 1 writes the authoritative `<data-dir>/store/wal-geometry` sidecar
    // (4 slots x 1 MiB) and activates slot 0; 3 more opens activate slots 1, 2, 3.
    let seg_len = 1u64 << 20;
    let slots = 4u32;
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "slot4-node", 1, slots).await;
    boot1.stop_gracefully().await;
    for round in 1..4u32 {
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: seg_len,
            slots,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _rep) =
            RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
        let key = format!("/registry/clusterroles/slot-{round}");
        store
            .txn(TxnRequest::put(
                bytes::Bytes::from(key),
                bytes::Bytes::from_static(b"\xff\xff\xff\xff\x00corrupt-slot-payload"),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    // Confirm slot 3 (`seg-0003.wal`) has a valid active SegmentHeader before removing it.
    let seg3_path = wal_dir.join("seg-0003.wal");
    let seg3_bytes = std::fs::read(&seg3_path).unwrap();
    assert_eq!(seg3_bytes.len() as u64, seg_len);
    let hdr = rk_wal::frame::decode_segment_header(seg3_bytes.get(..rk_wal::frame::BLOCK).unwrap())
        .expect("seg-0003.wal must hold an active WAL segment header");
    assert_eq!(hdr.slot, 3);
    assert!(
        hdr.epoch >= 4,
        "expected epoch >= 4 on slot 3, got {}",
        hdr.epoch
    );

    // Remove the final segment and capture exact bytes of every remaining segment + store/.
    std::fs::remove_file(&seg3_path).unwrap();
    assert!(!seg3_path.exists());
    let seg0_before = std::fs::read(wal_dir.join("seg-0000.wal")).unwrap();
    let seg1_before = std::fs::read(wal_dir.join("seg-0001.wal")).unwrap();
    let seg2_before = std::fs::read(wal_dir.join("seg-0002.wal")).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    for extra in [&["--dry-run"][..], &[][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=1",
                "--wal-slots=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg("/registry/clusterroles/slot-0")
            .output()
            .expect("run store delete-key with seg-0003.wal missing");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse when seg-0003.wal is missing; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("seg-0003.wal") && stderr.contains("missing"),
            "expected missing seg-0003.wal error ({extra:?}): {stderr}"
        );
    }

    // Nothing was created or written anywhere in `store/`; remaining segments are byte-identical.
    assert!(
        !seg3_path.exists(),
        "CLI must never recreate missing seg-0003.wal"
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0000.wal")).unwrap(),
        seg0_before
    );
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0001.wal")).unwrap(),
        seg1_before
    );
    assert_eq!(
        std::fs::read(wal_dir.join("seg-0002.wal")).unwrap(),
        seg2_before
    );
}

/// [A2-B1 R7 P1] Repeated `--dry-run` invocations (`N = 8` on a 4-slot ring,
/// enough to wrap the ring twice under the old writable path) must leave every
/// byte of `store/` unchanged (verified by recursive SHA-256) and keep watches
/// from an old revision working (`200`, not `410 Gone`) after reboot. A single
/// real delete appends only the minimum 2 entries (`Noop` + `Delete`) with zero
/// forced checkpoints and preserves the old watch revision as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r7_p1_store_delete_key_dry_run_is_readonly_and_preserves_old_watch_revision() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let kubeconfig_path = data_dir.join("admin.kubeconfig");
    let target_key = "/registry/clusterroles/dryrun-target";

    // Boot 1: create cm-old (capture rv_old), cm-later, and target ClusterRole, then stop.
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(&kubeconfig_path).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-old","namespace":"default"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-old: {body}");
    let rv_old =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .expect("cm-old resourceVersion")
            .to_owned();

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-later","namespace":"default"},"data":{"k":"v2"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-later: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"dryrun-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create dryrun-target: {body}");
    boot1.stop_gracefully().await;

    // Snapshot exact recursive SHA-256 of `store/` before N = 8 dry-runs (2x the 4-slot ring).
    let hashes_before = snapshot_tree_sha256(&store_dir);
    assert_eq!(
        hashes_before.len(),
        5,
        "expected 4 WAL segments + wal-geometry sidecar and 0 checkpoints initially: {hashes_before:?}"
    );

    for run in 0..8usize {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-segment-mib=1",
                "--wal-slots=4",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--dry-run",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .arg(target_key)
            .output()
            .expect("run store delete-key --dry-run");
        assert!(
            out.status.success(),
            "dry-run #{run} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("dry-run:")
                && stdout.contains(target_key)
                && stdout.contains("value_bytes="),
            "dry-run #{run} unexpected output: {stdout}"
        );
    }

    let hashes_after = snapshot_tree_sha256(&store_dir);
    assert_eq!(
        hashes_after, hashes_before,
        "8 dry-runs must leave every byte of store/ bit-for-bit identical"
    );

    // Boot 2: watch from `rv_old` must still succeed (HTTP 200, not 410 Gone) and deliver cm-later.
    let boot2 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot2.banner.contains("ready in"), "{}", boot2.banner);
    let watch_path = format!(
        "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv_old}&timeoutSeconds=1"
    );
    let (code, body) = raw_https_request(
        boot2.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after 8 dry-runs failed: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must deliver cm-later without 410 Gone: {body}"
    );
    boot2.stop_gracefully().await;

    // Real delete appends only term-start Noop + 1 Delete (delta == 2) and writes 0 checkpoints.
    let geo = Geometry {
        segment_len: 1 << 20,
        slots: 4,
    };
    let idx_before_del =
        rustkube_server_single::store_repair::read_only_durable_index(data_dir, geo).unwrap();
    let ckpts_before: Vec<_> = std::fs::read_dir(store_dir.join("checkpoints"))
        .unwrap()
        .collect();
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg(target_key)
        .output()
        .expect("run real store delete-key");
    assert!(
        del.status.success(),
        "real store delete-key failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    let idx_after_del =
        rustkube_server_single::store_repair::read_only_durable_index(data_dir, geo).unwrap();
    assert_eq!(
        idx_after_del,
        idx_before_del + 2,
        "single real delete must append only term-start Noop + 1 Delete"
    );
    let ckpts_after: Vec<_> = std::fs::read_dir(store_dir.join("checkpoints"))
        .unwrap()
        .collect();
    assert_eq!(
        ckpts_after.len(),
        ckpts_before.len(),
        "single real delete with a free WAL slot must not force a checkpoint"
    );

    // Boot 3: target ClusterRole is gone (404), and watch from `rv_old` STILL works (200).
    let boot3 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "dryrun-node", 1, 4).await;
    assert!(boot3.banner.contains("ready in"), "{}", boot3.banner);
    let (code, body) = raw_https_get(
        boot3.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/dryrun-target",
        &kc.ca_cert_pem,
        admin_creds,
    )
    .await;
    assert_eq!(code, 404, "deleted ClusterRole must be 404: {body}");
    let (code, body) = raw_https_request(
        boot3.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after real delete failed: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must survive real delete without 410 Gone: {body}"
    );
    boot3.stop_gracefully().await;
}

/// [A2-B1 R8 P0] A 5-slot store whose newest slot 4 (`seg-0004.wal`) is removed
/// must refuse repair under default CLI flags (using the persisted sidecar),
/// leaving `store/` byte-identical.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_five_slot_store_missing_slot_4_refuses_under_default_flags() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");

    // Boot 1 with 5 slots x 1 MiB (records `<data-dir>/store/wal-geometry`).
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "five-slot-node", 1, 5).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"slot5-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create slot5-target: {body}");
    boot1.stop_gracefully().await;

    // Activate slots 1, 2, 3, 4 so seg-0004.wal holds live history.
    let seg_len = 1u64 << 20;
    for round in 1..5u32 {
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: seg_len,
            slots: 5,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _rep) =
            RaftStore::open_linux(wal_cfg, &ckpt_dir, RaftConfig::default()).unwrap();
        let key = format!("/registry/clusterroles/slot5-round-{round}");
        store
            .txn(TxnRequest::put(
                bytes::Bytes::from(key),
                bytes::Bytes::from_static(b"payload"),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    let seg4_path = wal_dir.join("seg-0004.wal");
    let seg4_bytes = std::fs::read(&seg4_path).unwrap();
    let hdr = rk_wal::frame::decode_segment_header(seg4_bytes.get(..rk_wal::frame::BLOCK).unwrap())
        .expect("seg-0004.wal must have an active WAL segment header");
    assert_eq!(hdr.slot, 4);
    assert!(hdr.epoch >= 5, "expected epoch >= 5, got {}", hdr.epoch);

    // Remove newest slot 4, then invoke CLI with default flags (no --wal-slots / --wal-segment-mib)
    // and also with only --wal-segment-mib=1 (default --wal-slots).
    std::fs::remove_file(&seg4_path).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    for extra in [&[][..], &["--wal-segment-mib=1"][..], &["--dry-run"][..]] {
        let out = std::process::Command::new(&bin)
            .args([
                "store",
                "delete-key",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .args(extra)
            .arg("/registry/clusterroles/slot5-target")
            .output()
            .expect("run store delete-key with slot 4 missing");
        assert!(
            !out.status.success(),
            "store delete-key ({extra:?}) must refuse missing seg-0004.wal; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("seg-0004.wal") && stderr.contains("missing"),
            "expected missing seg-0004.wal error ({extra:?}): {stderr}"
        );
    }

    assert!(!seg4_path.exists(), "seg-0004.wal must not be recreated");
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
}

/// [A2-B1 R8 P0] A legacy store without `<data-dir>/store/wal-geometry` must
/// refuse writable `store delete-key` (while allowing read-only `--dry-run`
/// with an unverified-geometry warning), then one server start records the
/// sidecar and writable repair succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_legacy_store_without_sidecar_refuses_write_until_server_start_records_it() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let sidecar = store_dir.join(rustkube_server_single::store_repair::WAL_GEOMETRY_SIDECAR);

    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "legacy-node", 1, 4).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"legacy-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create legacy-target: {body}");
    boot1.stop_gracefully().await;

    // Simulate a legacy pre-R8 store by removing the sidecar.
    assert!(sidecar.exists(), "server start must write sidecar");
    std::fs::remove_file(&sidecar).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    // Writable repair MUST refuse without sidecar.
    let refused = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run writable store delete-key without sidecar");
    assert!(!refused.status.success());
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("start the server once to record WAL geometry, then retry"),
        "unexpected refusal message: {refused_err}"
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);

    // Dry-run is allowed without sidecar, reports geometry is unverified, and touches nothing.
    let dry = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-segment-mib=1",
            "--wal-slots=4",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--dry-run",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run dry-run store delete-key without sidecar");
    assert!(
        dry.status.success(),
        "dry-run without sidecar failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dry.stderr).contains("geometry is unverified")
            && String::from_utf8_lossy(&dry.stdout).contains("geometry=unverified")
    );
    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);

    // One server start records the sidecar (also verifies shipped discovery + real client GET).
    let boot2 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "legacy-node", 1, 4).await;
    let (disc_code, disc_body) =
        raw_https_get(boot2.api_addr, "/api/v1", &kc.ca_cert_pem, admin_creds).await;
    assert_eq!(disc_code, 200, "discovery /api/v1: {disc_body}");
    assert!(disc_body.contains("\"configmaps\""));
    let (get_code, get_body) = raw_https_get(
        boot2.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/legacy-target",
        &kc.ca_cert_pem,
        admin_creds,
    )
    .await;
    assert_eq!(get_code, 200, "GET legacy-target: {get_body}");
    boot2.stop_gracefully().await;
    assert!(
        sidecar.exists(),
        "server start must backfill missing sidecar"
    );

    // Now writable repair works without passing geometry flags.
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/legacy-target")
        .output()
        .expect("run writable store delete-key after sidecar backfill");
    assert!(
        del.status.success(),
        "writable repair after sidecar backfill failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    assert!(String::from_utf8_lossy(&del.stdout).contains("deleted:"));
}

/// [A2-B1 R8 P0] Starting the server with WAL geometry flags that disagree with
/// `<data-dir>/store/wal-geometry` must be refused before opening/mutating WAL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p0_mismatched_sidecar_refuses_server_start() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");

    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "sidecar-node", 1, 4).await;
    boot1.stop_gracefully().await;
    let tree_before = snapshot_tree_sha256(&store_dir);

    for bad_args in [
        &["--wal-segment-mib=1", "--wal-slots=5"][..],
        &["--wal-segment-mib=2", "--wal-slots=4"][..],
    ] {
        let out = std::process::Command::new(&bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--node-name=sidecar-node",
            ])
            .args(bad_args)
            .arg(format!("--data-dir={}", data_dir.display()))
            .output()
            .expect("run server with mismatched WAL geometry");
        assert!(
            !out.status.success(),
            "server must refuse start with mismatched geometry {bad_args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("WAL geometry sidecar") && stderr.contains("disagrees"),
            "expected sidecar mismatch error ({bad_args:?}): {stderr}"
        );
    }

    assert_eq!(snapshot_tree_sha256(&store_dir), tree_before);
}

/// [A2-B1 R8 P1] When all 4 WAL slots are pinned with uncheckpointed history,
/// writable `store delete-key` must refuse in read-only preflight (avoiding a
/// forced `RingFull` checkpoint at `raft.rs:802`), leaving `store/` hashes
/// unchanged so an old-revision watch still returns `200` on the next boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn r8_p1_store_delete_key_refuses_when_all_slots_pinned_preserving_old_watch() {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let ckpt_dir = store_dir.join("checkpoints");

    // Boot 1 (slot 0): create cm-old (capture rv_old), cm-later, and pinned-target.
    let boot1 = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-old","namespace":"default"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-old: {body}");
    let rv_old =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .expect("cm-old resourceVersion")
            .to_owned();

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/api/v1/namespaces/default/configmaps",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-later","namespace":"default"},"data":{"k":"v2"}}"#,
    )
    .await;
    assert_eq!(code, 201, "create cm-later: {body}");

    let (code, body) = raw_https_post_json(
        boot1.api_addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin_creds,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"pinned-target"},"rules":[]}"#,
    )
    .await;
    assert_eq!(code, 201, "create pinned-target: {body}");
    boot1.stop_gracefully().await;

    // Pin slots 1, 2, 3 with 3 more boots (each open seals prior slot and activates next;
    // zero checkpoints written because entry count << checkpoint_every_entries).
    for _ in 0..3 {
        let b = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
        b.stop_gracefully().await;
    }

    // Confirm 0 checkpoints and all 4 segments active.
    assert_eq!(
        std::fs::read_dir(&ckpt_dir).unwrap().count(),
        0,
        "expected 0 checkpoints so all 4 WAL slots are pinned"
    );
    for slot in 0..4u32 {
        let bytes = std::fs::read(wal_dir.join(format!("seg-{slot:04}.wal"))).unwrap();
        let hdr = rk_wal::frame::decode_segment_header(bytes.get(..rk_wal::frame::BLOCK).unwrap())
            .unwrap_or_else(|| panic!("seg-{slot:04}.wal must be active"));
        assert_eq!(hdr.slot, slot);
    }

    let hashes_before = snapshot_tree_sha256(&store_dir);

    // Writable `store delete-key` MUST refuse before opening RaftStore, leaving store/ untouched.
    let refused = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/pinned-target")
        .output()
        .expect("run store delete-key on all-slots-pinned store");
    assert!(
        !refused.status.success(),
        "store delete-key must refuse when all 4 WAL slots are pinned; stdout={}",
        String::from_utf8_lossy(&refused.stdout)
    );
    let err_text = String::from_utf8_lossy(&refused.stderr);
    assert!(
        err_text.contains("start the server once so it checkpoints, then retry"),
        "unexpected pinned-ring refusal: {err_text}"
    );
    assert_eq!(
        snapshot_tree_sha256(&store_dir),
        hashes_before,
        "refused pinned-ring delete must leave every byte of store/ unchanged"
    );

    // Reboot server: because no checkpoint was forced by the CLI, server replays slots 0..3
    // into MvccCacher and an old-rv watch from `rv_old` STILL returns 200 with cm-later.
    let boot_watch = SpawnedSingleNode::start_with_wal(&bin, data_dir, "pinned-node", 1, 4).await;
    let watch_path = format!(
        "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv_old}&timeoutSeconds=1"
    );
    let (code, body) = raw_https_request(
        boot_watch.api_addr,
        "GET",
        &watch_path,
        &kc.ca_cert_pem,
        admin_creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "watch from old rev after pinned-ring CLI refusal must return 200: {body}"
    );
    assert!(
        body.contains("\"cm-later\"")
            && !body.contains("\"code\":410")
            && !body.contains("Expired"),
        "watch from old rev must deliver cm-later without 410 Gone: {body}"
    );
    boot_watch.stop_gracefully().await;

    // Now that the server boot checkpointed and freed slots, writable `store delete-key` succeeds.
    let del = std::process::Command::new(&bin)
        .args([
            "store",
            "delete-key",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .arg("/registry/clusterroles/pinned-target")
        .output()
        .expect("run store delete-key after server checkpoint");
    assert!(
        del.status.success(),
        "store delete-key after server checkpoint failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    assert!(String::from_utf8_lossy(&del.stdout).contains("deleted:"));
}

/// F-045 (rc1 security): the shipped `rustkube-server-single` binary (overrideable
/// via `RUSTKUBE_SERVER_SINGLE_BIN` for release-binary verification) booted on a
/// store holding a valid deny policy plus ONE undecodable admission entry must
/// not dispatch any write while the policy snapshot is missing:
/// 1. Healthy boot: create the deny-labeled-ConfigMap VAP + binding; stop.
/// 2. Offline: inject undecodable bytes at a `ValidatingAdmissionPolicy` key.
/// 3. Degraded boot: banner names the admission corruption, `/readyz` `503`, the
///    admin's labeled AND unlabeled ConfigMap creates `503` with the objects
///    absent, and no non-repair admission `DELETE` is served.
/// 4. Break-glass API `DELETE` of the undecodable entry (RBAC-authorized admin).
/// 5. Gate lifted: the policy denies the labeled ConfigMap, the unlabeled one is
///    created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn f045_degraded_admission_refuses_writes_until_break_glass_repair() {
    use super::psa_conformance::{
        f045_assert_policy_enforced, f045_assert_writes_refused, f045_create_deny_policy,
    };
    use rk_apiserver::registry::VALIDATINGADMISSIONPOLICIES;

    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let vaps = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";
    let corrupt_key = VALIDATINGADMISSIONPOLICIES.key("", "f045-corrupt");

    // 1. Healthy boot: persist the valid deny policy through the API.
    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "f045-node").await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    f045_create_deny_policy(boot1.api_addr, ca, admin).await;
    boot1.stop_gracefully().await;

    // 2. Offline fault injection: one undecodable admission entry.
    {
        let store = open_durable_store_direct(data_dir);
        store
            .txn(TxnRequest::put(
                corrupt_key.clone().into_bytes(),
                b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
            ))
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    // 3. Degraded boot: every ordinary write fails closed, objects absent.
    let boot2 = SpawnedSingleNode::start(&bin, data_dir, "f045-node").await;
    let addr = boot2.api_addr;
    assert!(
        boot2
            .banner
            .contains("DEGRADED (corrupt persisted admission configuration"),
        "{}",
        boot2.banner
    );
    let (code, body) = raw_https_get(addr, "/readyz", ca, admin).await;
    assert_eq!(code, 503, "/readyz while admission is degraded: {body}");
    f045_assert_writes_refused(addr, ca, admin).await;
    let break_glass = r#"{"kind":"DeleteOptions","apiVersion":"v1","ignoreStoreReadErrorWithClusterBreakingPotential":true}"#;
    for (what, path, opts) in [
        (
            "decodable policy (break-glass)",
            format!("{vaps}/f045-deny-labeled"),
            break_glass,
        ),
        (
            "corrupt policy without break-glass",
            format!("{vaps}/f045-corrupt"),
            "{}",
        ),
        (
            "policy collection (break-glass)",
            vaps.to_owned(),
            break_glass,
        ),
    ] {
        let (code, body) =
            raw_https_method_body(addr, "DELETE", &path, ca, admin, "application/json", opts).await;
        assert_eq!(code, 503, "{what} DELETE while degraded: {body}");
    }
    let (code, body) = raw_https_get(addr, &format!("{vaps}/f045-deny-labeled"), ca, admin).await;
    assert_eq!(
        code, 200,
        "deny policy must survive the degraded window: {body}"
    );
    f045_assert_writes_refused(addr, ca, admin).await;

    // 4. Repair: break-glass DELETE of the undecodable entry only.
    let (code, body) = raw_https_method_body(
        addr,
        "DELETE",
        &format!("{vaps}/f045-corrupt"),
        ca,
        admin,
        "application/json",
        break_glass,
    )
    .await;
    assert_eq!(code, 200, "break-glass admission repair: {body}");

    // 5. Gate lifted; the restored policy decides.
    f045_assert_policy_enforced(addr, ca, admin).await;
    boot2.stop_gracefully().await;
}

/// [RC16FA-01 P0] Shipped-server startup over a WAL whose newest segment holds a damaged
/// frame **followed by later acknowledged frames**: three ConfigMaps are created (each
/// `201`), the server is killed (`SIGKILL`: no shutdown checkpoint, the writes live only in
/// the WAL), and one payload byte of the second ConfigMap's frame is flipped. Truncating
/// there would silently drop the third ConfigMap and reuse its resourceVersion, so the
/// restart must refuse before ever reaching ready, name the damaged segment and offset, and
/// leave every byte of `store/` untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn rc16fa_01_damaged_interior_wal_frame_refuses_startup_without_writing() {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, peek_frame_len};

    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");

    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "walrot-node").await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    for i in 1..=3 {
        let (code, body) = raw_https_post_json(
            boot1.api_addr,
            "/api/v1/namespaces/default/configmaps",
            &kc.ca_cert_pem,
            admin_creds,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"rc16fa01-cm-{i}","namespace":"default"}},"data":{{"k":"rc16fa01-acked-{i}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "create rc16fa01-cm-{i}: {body}");
    }
    drop(boot1); // SIGKILL

    // Newest segment = highest epoch.
    let mut newest: Option<(u64, PathBuf, u32)> = None;
    for entry in std::fs::read_dir(&wal_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|e| e == "wal") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        if let Some(h) = bytes.get(..BLOCK).and_then(decode_segment_header) {
            if newest.as_ref().is_none_or(|n| h.epoch > n.0) {
                newest = Some((h.epoch, path, h.slot));
            }
        }
    }
    let (_, seg_path, slot) = newest.expect("an active WAL segment");
    let mut img = std::fs::read(&seg_path).unwrap();
    let find = |img: &[u8], needle: &[u8]| -> Option<usize> {
        let mut off = BLOCK;
        while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
            let frame = img.get(off..off + flen)?;
            if frame.windows(needle.len()).any(|w| w == needle) {
                return Some(off);
            }
            off += flen;
        }
        None
    };
    let damaged = find(&img, b"rc16fa01-acked-2").expect("cm-2 frame in the newest segment");
    let successor = find(&img, b"rc16fa01-acked-3").expect("cm-3 frame in the newest segment");
    assert!(successor > damaged, "cm-3 is acknowledged after cm-2");
    img[damaged + FRAME_HEADER_LEN + 8] ^= 0x01;
    std::fs::write(&seg_path, &img).unwrap();
    let tree_before = snapshot_tree_sha256(&store_dir);

    let mut child = std::process::Command::new(&bin)
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--no-metrics",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
            "--advertise-host=127.0.0.1",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--wal-segment-mib=4",
            "--wal-slots=4",
            "--node-name=walrot-node",
        ])
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= deadline {
            let _ignored = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "server kept running over a damaged interior WAL frame\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !status.success(),
        "startup must fail\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(" api=https://"),
        "a refused start never reaches ready: {stdout}"
    );
    let seg_name = format!("seg-{slot:04}.wal");
    assert!(
        stderr.contains("rk-wal corrupt")
            && stderr.contains(&seg_name)
            && stderr.contains(&format!("frame offset {damaged}")),
        "expected an interior-damage refusal naming {seg_name} offset {damaged}:\n{stderr}"
    );
    assert_eq!(
        snapshot_tree_sha256(&store_dir),
        tree_before,
        "a refused start modifies nothing in store/"
    );
}

/// Verification only (wal-proof workflow, never lands): the RC16FA-01 known residual. The newest
/// segment's LAST frame (the third acknowledged ConfigMap, no valid successor) is damaged after a
/// `SIGKILL`; recovery still treats it as a torn tail and truncates there, so the restart reaches
/// ready with cm-1 and cm-2 and without cm-3. `torn` zeroes the second half of the frame (a torn
/// write inside the preallocated segment); otherwise one payload byte is flipped.
/// Verification only (rc17 WAL r7 follow-up, audit2 R7-A2): fresh data dirs a case may use to set up its layout
/// premise. A dir is replaced ONLY when the pre-mutation layout check fails (a background frame landed after the
/// target); every check after the mutation counts once.
const WALK_PREMISE_ATTEMPTS: u32 = 5;

async fn rc16fa_01_residual_last_frame(torn: bool) {
    for attempt in 1..=WALK_PREMISE_ATTEMPTS {
        if rc16fa_01_residual_attempt(torn, attempt).await {
            return;
        }
    }
    panic!("cm-3 never the newest segment's last frame in {WALK_PREMISE_ATTEMPTS} fresh data dirs");
}

/// One fixture of [`rc16fa_01_residual_last_frame`]; `false` when the layout premise failed before any mutation.
async fn rc16fa_01_residual_attempt(torn: bool, attempt: u32) -> bool {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, peek_frame_len};
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = walk_tmp();
    let data_dir = dir.path();
    let wal_dir = data_dir.join("store").join("wal");
    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "walres-node").await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    for i in 1..=3 {
        let (code, body) = raw_https_post_json(
            boot1.api_addr,
            "/api/v1/namespaces/default/configmaps",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"walres-cm-{i}","namespace":"default"}},"data":{{"k":"walres-acked-{i}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "create walres-cm-{i}: {body}");
    }
    drop(boot1); // SIGKILL
    let mut newest: Option<(u64, PathBuf)> = None;
    for entry in std::fs::read_dir(&wal_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|e| e == "wal") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        if let Some(h) = bytes.get(..BLOCK).and_then(decode_segment_header) {
            if newest.as_ref().is_none_or(|n| h.epoch > n.0) {
                newest = Some((h.epoch, path));
            }
        }
    }
    let (_, seg_path) = newest.expect("an active WAL segment");
    let mut img = std::fs::read(&seg_path).unwrap();
    let mut frames = Vec::new();
    let mut off = BLOCK;
    while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
        if img.get(off..off + flen).is_none() {
            break;
        }
        frames.push((off, flen));
        off += flen;
    }
    let needle = b"walres-acked-3";
    let (last, flen) = *frames
        .iter()
        .find(|(o, l)| img[*o..*o + *l].windows(needle.len()).any(|w| w == needle))
        .expect("cm-3 frame in the newest segment");
    if frames.last().map(|f| f.0) != Some(last) {
        eprintln!(
            "RESIDUAL premise: attempt {attempt}: cm-3 (offset {last}) is not the last of {} frames (a background frame landed after it): fresh data dir",
            frames.len()
        );
        return false;
    }
    if torn {
        // A torn write loses the frame's tail INCLUDING payload bytes: zero from cm-3's value onward (zeroing only
        // the second half of a 4096-byte frame hit block padding alone and left the record intact).
        let at = img[last..last + flen].windows(needle.len()).position(|w| w == needle).unwrap();
        let from = last + FRAME_HEADER_LEN.max(at);
        img[from..last + flen].fill(0);
    } else {
        // wal-proof r6 (coordinator refinement 2026-12-14): the flip must land in PAYLOAD bytes (a header identity or
        // length field or a record prefix flip is refused by design). Flip a byte of cm-3's value text itself: past the
        // 48-byte frame header and the first 4-byte record prefix, inside the CRC-covered payload.
        let at = img[last..last + flen].windows(needle.len()).position(|w| w == needle).unwrap();
        assert!(at >= FRAME_HEADER_LEN + 4, "setup: cm-3's value sits in the payload (frame offset {at})");
        let plen = u32::from_le_bytes(img[last + 32..last + 36].try_into().unwrap()) as usize;
        assert!(at + needle.len() <= FRAME_HEADER_LEN + plen, "setup: cm-3's value inside payload_len {plen}");
        img[last + at + needle.len() - 1] ^= 0x01; // '3' -> '2' in "walres-acked-3"
        println!("RESIDUAL torn=false: flipped payload byte {} of the frame (cm-3 value text; payload_len {plen})", at + needle.len() - 1);
    }
    std::fs::write(&seg_path, &img).unwrap();
    // wal-proof r6 (coordinator 2026-12-14 ruling): damage after durability to the final frame is an accepted,
    // documented residual and is TRUNCATED, torn or CRC-flipped: startup, retained prefix, append, restart.
    let boot2 = SpawnedSingleNode::start(&bin, data_dir, "walres-node").await;
    assert!(
        boot2.banner.contains("ready in"),
        "restart over a damaged LAST frame must still truncate and start: {}",
        boot2.banner
    );
    let ca = kc.ca_cert_pem.as_str();
    let mut got = Vec::new();
    for i in 1..=3 {
        let (code, _) = raw_https_get(
            boot2.api_addr,
            &format!("/api/v1/namespaces/default/configmaps/walres-cm-{i}"),
            ca,
            admin,
        )
        .await;
        got.push(code);
    }
    println!("RESIDUAL torn={torn} cm codes after restart: {got:?} (frame at {last}, len {flen})");
    let (code_new, body_new) = raw_https_post_json(
        boot2.api_addr,
        "/api/v1/namespaces/default/configmaps",
        ca,
        admin,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"walres-cm-4","namespace":"default"},"data":{"k":"walres-after"}}"#,
    )
    .await;
    boot2.stop_gracefully().await;
    let boot3 = SpawnedSingleNode::start(&bin, data_dir, "walres-node").await;
    assert!(boot3.banner.contains("ready in"), "restart after the post-truncation append: {}", boot3.banner);
    let mut got2 = Vec::new();
    for i in [1, 2, 3, 4] {
        let (code, _) = raw_https_get(
            boot3.api_addr,
            &format!("/api/v1/namespaces/default/configmaps/walres-cm-{i}"),
            ca,
            admin,
        )
        .await;
        got2.push(code);
    }
    boot3.stop_gracefully().await;
    println!("RESIDUAL torn={torn}: append cm-4 -> {code_new}; cm-1..4 after a second restart {got2:?}");
    assert_eq!(
        got,
        vec![200, 200, 404],
        "truncation at the damaged last frame keeps cm-1/cm-2 and drops cm-3"
    );
    assert_eq!(code_new, 201, "the truncated log accepts an append: {body_new}");
    assert_eq!(got2, vec![200, 200, 404, 200], "the append replays after a restart; cm-3 stays gone");
    true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_residual_torn_last_frame_truncates() {
    rc16fa_01_residual_last_frame(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_residual_flipped_last_frame_truncates() {
    rc16fa_01_residual_last_frame(false).await;
}

// ---- Verification only (wal-proof r2 workflow, never lands): RC16FA-01 A2-1 cases on the release binary. ----

/// What the r2 cases do to the newest segment after six acknowledged ConfigMaps (`walr2-cm-1..6`, one frame each,
/// cm-6 the segment's last frame) and a `SIGKILL`.
#[derive(Clone, Copy, Debug)]
enum R2Damage {
    /// CRC field of the last two frames (cm-6's and the one before it; identities and payloads intact).
    LastTwoCrc,
    /// CRC field of the two frames just before cm-6; cm-6 (acknowledged, CRC-valid) follows them.
    TwoCrcThenValid,
    /// CRC field of every frame from cm-3's to the end (>= 4 frames, interleaved non-cm frames included): a damaged
    /// run ending the written data (selected by frame boundaries; wal-proof r5b).
    TrailingRunCrc,
    /// cm-6's frame torn mid-sector: zeroed from a non-512-aligned byte inside cm-6's value to the frame end.
    TornPartialSector,
    /// Out-of-order sector landing with a PARTIAL PREFIX (coordinator 2026-12-14, suspected r6 shape): cm-6 carries a
    /// 3 KiB value so its frame content spans >= 4 sectors; sector 2 of the frame keeps only its first 137 bytes (the
    /// rest zero) while every later sector of the frame landed in full. A torn final append: must truncate.
    TornOutOfOrderPartialPrefix,
    /// cm-6 carries 12 KiB of binaryData (client bytes). At a 4 KiB boundary inside that value sits a complete,
    /// CRC-valid frame image of the same epoch (seq/index one past cm-6's, the records of cm-5), as another WAL's
    /// frame copied into a value would be; cm-6's frame is then torn right after that image. A torn final append:
    /// must truncate and start (audit2 R2-1).
    TornEmbeddedFrame,
    /// wal-proof r3, audit R2-1 cut shapes of that same torn cm-6 write (nested image at block `q` of the frame):
    /// 2 = outer frame through the nested copy's first sector, 3 = outer header block absent (rest up to the nested
    /// copy landed), 4 = only the nested copy landed, 5 = only the nested copy's first sector. All must truncate.
    TornEmbeddedShape(u8),
    /// wal-proof r3, audit R2-2: cm-5's CRC field damaged and bit 0 of cm-6's `seq` flipped (no later frame is
    /// CRC-valid at its expected seq). Both frames were fully written: must refuse, store untouched.
    CrcThenSeqFlip,
}

async fn rc16fa_01_r2_case(damage: R2Damage) {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, encode_frame, peek_frame_len};
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = walk_tmp();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let embedded = matches!(damage, R2Damage::TornEmbeddedFrame | R2Damage::TornEmbeddedShape(_));
    let big6 = matches!(damage, R2Damage::TornOutOfOrderPartialPrefix);
    // wal-proof r7: background writes (leases, events) can land a frame AFTER cm-6 before the SIGKILL (shake
    // 49276759190: cm-6 at frame 145 of 147), which breaks the "cm-6 is the last frame" premise every damage
    // shape relies on. That is a harness race, not a store result: retry in a fresh data dir (up to 5 boots).
    let mut attempt = 0;
    let (kc, seg_path, slot, mut img, frames, pos) = loop {
        attempt += 1;
        if attempt > 1 {
            std::fs::remove_dir_all(data_dir).unwrap();
            std::fs::create_dir_all(data_dir).unwrap();
        }
        let boot1 = SpawnedSingleNode::start(&bin, data_dir, "walr2-node").await;
        assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
        let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
        for i in 1..=6 {
            let (code, body) = raw_https_post_json(
                boot1.api_addr,
                "/api/v1/namespaces/default/configmaps",
                &kc.ca_cert_pem,
                admin,
                &format!(
                    r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"walr2-cm-{i}","namespace":"default"}},"data":{{"k":"walr2-acked-{i}"}}{}}}"#,
                    // 12288 bytes of 'A' (base64 "QUFB" = "AAA")
                    if embedded && i == 6 {
                        format!(r#","binaryData":{{"b":"{}"}}"#, "QUFB".repeat(4096))
                    } else if big6 && i == 6 {
                        // 3000 bytes of 'B' (base64 "QkJC" = "BBB"): non-zero content across several sectors
                        format!(r#","binaryData":{{"p":"{}"}}"#, "QkJC".repeat(1000))
                    } else {
                        String::new()
                    }
                ),
            )
            .await;
            assert_eq!(code, 201, "create walr2-cm-{i}: {body}");
        }
        drop(boot1); // SIGKILL
        let mut newest: Option<(u64, PathBuf, u32)> = None;
        for entry in std::fs::read_dir(&wal_dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.extension().is_some_and(|e| e == "wal") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if let Some(h) = bytes.get(..BLOCK).and_then(decode_segment_header) {
                if newest.as_ref().is_none_or(|n| h.epoch > n.0) {
                    newest = Some((h.epoch, path, h.slot));
                }
            }
        }
        let (_, seg_path, slot) = newest.expect("an active WAL segment");
        let img = std::fs::read(&seg_path).unwrap();
        let mut frames = Vec::new();
        let mut off = BLOCK;
        while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
            if img.get(off..off + flen).is_none() {
                break;
            }
            frames.push((off, flen));
            off += flen;
        }
        // frame index of cm-i (each acknowledged create is its own frame)
        let idx = |i: usize| -> usize {
            let needle = format!("walr2-acked-{i}");
            frames
                .iter()
                .position(|(o, l)| img[*o..*o + *l].windows(needle.len()).any(|w| w == needle.as_bytes()))
                .unwrap_or_else(|| panic!("cm-{i} frame in the newest segment"))
        };
        let pos: Vec<usize> = (1..=6).map(idx).collect();
        if pos[5] == frames.len() - 1 {
            break (kc, seg_path, slot, img, frames, pos);
        }
        eprintln!("R2 premise retry: attempt {attempt}: cm-6 at frame {} of {} (a background frame landed after it)", pos[5], frames.len());
        assert!(attempt < 5, "cm-6 never the newest segment's last frame in 5 boots (last: frame {} of {})", pos[5], frames.len());
    };
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    // Damage is selected by FRAME BOUNDARIES, not by consecutive cm indices: other writes (leases, events) may
    // interleave frames between the cms (wal-proof r4 run 49253591226 saw cm frames [143..146, 150, 151]), so the
    // damaged run is the frames themselves. cm-6 is always the newest segment's last frame (asserted above).
    let crc_frame = |img: &mut Vec<u8>, f: usize| {
        let (o, _) = frames[f];
        img[o + 44] ^= 0xff; // crc32c field (frame header bytes 44..48)
    };
    let (n, p6) = (frames.len(), pos[5]);
    assert!(p6 >= 3, "at least 3 frames before cm-6 (frames {n}, cm frames {pos:?})");
    let (damaged, refuse): (Vec<usize>, bool) = match damage {
        // the last two frames
        R2Damage::LastTwoCrc => (vec![n - 2, n - 1], true),
        // the two frames just before the (valid, acknowledged) last frame cm-6
        R2Damage::TwoCrcThenValid => (vec![p6 - 2, p6 - 1], true),
        // every frame from cm-3's frame to the end (at least the 4 cm frames, plus any interleaved ones)
        R2Damage::TrailingRunCrc => ((pos[2]..n).collect(), true),
        // CRC of the frame before cm-6, then a seq flip in cm-6
        R2Damage::CrcThenSeqFlip => (vec![p6 - 1, p6], true),
        R2Damage::TornPartialSector
        | R2Damage::TornOutOfOrderPartialPrefix
        | R2Damage::TornEmbeddedFrame
        | R2Damage::TornEmbeddedShape(_) => (vec![p6], false),
    };
    let carries = |f: usize| -> String {
        (1..=6).filter(|&i| pos[i - 1] == f).map(|i| format!("cm-{i}")).collect::<Vec<_>>().join(",")
    };
    println!(
        "R2 {damage:?}: damaged frames {damaged:?} of {n} (cms there: {:?}; cm frames {pos:?})",
        damaged.iter().map(|&f| carries(f)).collect::<Vec<_>>()
    );
    if matches!(damage, R2Damage::CrcThenSeqFlip) {
        crc_frame(&mut img, p6 - 1);
        let (o6, _) = frames[pos[5]];
        let seq_before = u64::from_le_bytes(img[o6 + 16..o6 + 24].try_into().unwrap());
        img[o6 + 16] ^= 0x01; // bit 0 of cm-6's seq
        let seq_after = u64::from_le_bytes(img[o6 + 16..o6 + 24].try_into().unwrap());
        println!("R2-2: CRC of the frame before cm-6 damaged; cm-6 seq {seq_before} -> {seq_after}");
    } else if refuse {
        for &f in &damaged {
            crc_frame(&mut img, f);
        }
    } else if embedded {
        let (o, l) = frames[pos[5]];
        let le64 = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let (epoch, seq6, idx6) = (le64(&img, o + 8), le64(&img, o + 16), le64(&img, o + 24));
        // protobuf storage keeps the raw bytes ('A'); a JSON encoding would keep the base64 text ("QUFB")
        let raw = img[o..o + l].windows(BLOCK).position(|w| w.iter().all(|&b| b == b'A'));
        let b64 = img[o..o + l].windows(BLOCK).position(|w| w.chunks(4).all(|c| c == b"QUFB" || c.len() < 4));
        let run = raw.or(b64).expect("cm-6 value run in the frame") + o;
        let q = run.div_ceil(BLOCK) * BLOCK;
        assert!(q + BLOCK <= o + l, "a 4 KiB block inside cm-6's value");
        println!("R2 embedded: value stored as {}", if raw.is_some() { "raw bytes" } else { "base64 text" });
        let (o5, _) = frames[pos[4]];
        let plen5 = u32::from_le_bytes(img[o5 + 32..o5 + 36].try_into().unwrap()) as usize;
        let rc5 = u32::from_le_bytes(img[o5 + 36..o5 + 40].try_into().unwrap());
        let payload5 = img[o5 + FRAME_HEADER_LEN..o5 + FRAME_HEADER_LEN + plen5].to_vec();
        let mut image = vec![0u8; BLOCK];
        let n = encode_frame(&mut image, epoch, seq6 + 1, idx6 + 1, rc5, &payload5).expect("frame image");
        assert_eq!(n, BLOCK, "one-block frame image");
        img[q..q + BLOCK].copy_from_slice(&image);
        img[q + BLOCK..o + l].fill(0);
        if let R2Damage::TornEmbeddedShape(shape) = damage {
            match shape {
                2 => img[q + 512..o + l].fill(0),
                3 => img[o..o + BLOCK].fill(0),
                4 => img[o..q].fill(0),
                5 => {
                    img[o..q].fill(0);
                    img[q + 512..o + l].fill(0);
                }
                other => panic!("unknown R2-1 shape {other}"),
            }
            println!("R2-1 shape {shape}: frame {o}..{} nested image at {q}", o + l);
        }
        println!(
            "R2 embedded: cm-6 frame {o} len {l} (epoch {epoch} seq {seq6} index {idx6}); CRC-valid image seq {} index {} at {q}; zeroed {}..{}",
            seq6 + 1,
            idx6 + 1,
            q + BLOCK,
            o + l
        );
    } else if big6 {
        const SECTOR: usize = 512;
        let (o, l) = frames[pos[5]];
        let content_end = o + img[o..o + l].iter().rposition(|&b| b != 0).expect("cm-6 frame content") + 1;
        assert!(content_end > o + 4 * SECTOR, "cm-6 content spans past sector 3 (frame {o} len {l}, content end {content_end})");
        let (s2, keep) = (o + 2 * SECTOR, 137);
        let later_nonzero = img[s2 + SECTOR..content_end].iter().filter(|&&b| b != 0).count();
        img[s2 + keep..s2 + SECTOR].fill(0);
        println!(
            "R5b out-of-order partial prefix: cm-6 frame {o} len {l} content end {content_end}; sector 2 ({s2}..{}) keeps {keep} bytes, zero after; {later_nonzero} non-zero bytes in the later (landed) sectors",
            s2 + SECTOR
        );
    } else {
        let (o, l) = frames[pos[5]];
        let needle = b"walr2-acked-6";
        let at = img[o..o + l].windows(needle.len()).position(|w| w == needle).unwrap();
        let mut from = o + at + 5;
        if from % 512 == 0 {
            from += 1;
        }
        img[from..o + l].fill(0);
        println!("R2 torn: frame {o} len {l}, zeroed from {from} (sector offset {})", from % 512);
    }
    std::fs::write(&seg_path, &img).unwrap();
    let first = frames[damaged[0]].0;
    if refuse {
        let tree_before = snapshot_tree_sha256(&store_dir);
        let mut child = std::process::Command::new(&bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--wal-segment-mib=4",
                "--wal-slots=4",
                "--node-name=walr2-node",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ignored = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!(
                    "server kept running over {damage:?} (damaged frames {damaged:?})\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let seg_name = format!("seg-{slot:04}.wal");
        println!(
            "R2 {damage:?}: damaged frames {damaged:?} first frame offset {first}; exit {status}; corrupt line: {}",
            stderr.lines().find(|l| l.contains("rk-wal corrupt")).unwrap_or("none")
        );
        assert!(!status.success(), "startup must fail over {damage:?}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(!stdout.contains(" api=https://"), "a refused start never reaches ready: {stdout}");
        assert!(
            stderr.contains("rk-wal corrupt") && stderr.contains(&seg_name),
            "expected a damage refusal naming {seg_name}:\n{stderr}"
        );
        assert_eq!(snapshot_tree_sha256(&store_dir), tree_before, "a refused start modifies nothing in store/");
    } else {
        let boot2 = SpawnedSingleNode::start(&bin, data_dir, "walr2-node").await;
        assert!(
            boot2.banner.contains("ready in"),
            "restart over a torn final frame must truncate and start: {}",
            boot2.banner
        );
        let mut got = Vec::new();
        for i in 1..=6 {
            let (code, _) = raw_https_get(
                boot2.api_addr,
                &format!("/api/v1/namespaces/default/configmaps/walr2-cm-{i}"),
                kc.ca_cert_pem.as_str(),
                admin,
            )
            .await;
            got.push(code);
        }
        println!("R2 {damage:?}: cm codes after restart: {got:?}");
        assert_eq!(got, vec![200, 200, 200, 200, 200, 404], "truncation at the torn final frame drops only cm-6");
        boot2.stop_gracefully().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r2_last_two_crc_damaged_refuses() {
    rc16fa_01_r2_case(R2Damage::LastTwoCrc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r2_two_damaged_then_acked_refuses() {
    rc16fa_01_r2_case(R2Damage::TwoCrcThenValid).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r2_damaged_trailing_run_refuses() {
    rc16fa_01_r2_case(R2Damage::TrailingRunCrc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r2_torn_partial_sector_truncates() {
    rc16fa_01_r2_case(R2Damage::TornPartialSector).await;
}

/// wal-proof r5b (verification only): out-of-order sector landing with a partial prefix in the final frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5b_out_of_order_partial_prefix_sector_truncates() {
    rc16fa_01_r2_case(R2Damage::TornOutOfOrderPartialPrefix).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r2_torn_append_embedding_frame_image_truncates() {
    rc16fa_01_r2_case(R2Damage::TornEmbeddedFrame).await;
}

/// Verification only (wal-proof r3, never lands): a torn write into a RECYCLED slot must truncate. Large ConfigMaps
/// cycle the 4-slot ring until a slot is reused (its header epoch advances); then two small creates land in the
/// active (recycled) segment. The second one's frame is torn mid-sector, and the torn tail holds what the slot held
/// before that write (captured from the live file between the two creates): old-epoch frames, or zeros if recycling
/// zeroes the slot. The restart must reach ready with the first small create and without the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_torn_write_into_recycled_slot_truncates() {
    for attempt in 1..=WALK_PREMISE_ATTEMPTS {
        if walr3_recycled_attempt(attempt).await {
            return;
        }
    }
    panic!("final-2 never the last frame of the recycled slot in {WALK_PREMISE_ATTEMPTS} fresh data dirs");
}

/// One fixture of [`rc16fa_01_r3_torn_write_into_recycled_slot_truncates`]; `false` when the layout premise failed
/// before any mutation.
async fn walr3_recycled_attempt(attempt: u32) -> bool {
    use rk_wal::frame::{BLOCK, decode_segment_header, peek_frame_len};
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let dir = walk_tmp();
    let data_dir = dir.path();
    let wal_dir = data_dir.join("store").join("wal");
    let headers = || -> Vec<(PathBuf, u64, u32)> {
        let mut v = Vec::new();
        for entry in std::fs::read_dir(&wal_dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.extension().is_some_and(|e| e == "wal") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if let Some(h) = bytes.get(..BLOCK).and_then(decode_segment_header) {
                v.push((path, h.epoch, h.slot));
            }
        }
        v
    };
    let boot1 = SpawnedSingleNode::start(&bin, data_dir, "walr3-node").await;
    assert!(boot1.banner.contains("ready in"), "{}", boot1.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let post = |body: String| {
        let ca = kc.ca_cert_pem.clone();
        let addr = boot1.api_addr;
        async move { raw_https_post_json(addr, "/api/v1/namespaces/default/configmaps", &ca, admin, &body).await }
    };
    let mut seen: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut reused = None;
    let big = "QUFB".repeat(204_800); // 614400 bytes of 'A' per ConfigMap
    for i in 1..=80 {
        let (code, body) = post(format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"walr3-big-{i}","namespace":"default"}},"binaryData":{{"b":"{big}"}}}}"#
        ))
        .await;
        assert_eq!(code, 201, "create walr3-big-{i}: {}", body.chars().take(300).collect::<String>());
        for (_, epoch, slot) in headers() {
            match seen.insert(slot, epoch) {
                Some(prev) if prev != epoch && reused.is_none() => reused = Some((slot, prev, epoch, i)),
                _ => {}
            }
        }
        if let Some((slot, ..)) = reused {
            // keep going until the newest segment is the reused slot
            let newest = headers().into_iter().max_by_key(|h| h.1).unwrap();
            if newest.2 == slot {
                break;
            }
        }
    }
    let (rslot, e_old, e_new, at) = reused.expect("a WAL slot was recycled within 80 large writes");
    let (code, b) = post(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"walr3-final-1","namespace":"default"},"data":{"k":"walr3-acked-final-1"}}"#.to_owned()).await;
    assert_eq!(code, 201, "{b}");
    let (seg_path, _, slot) = headers().into_iter().max_by_key(|h| h.1).unwrap();
    let pre = std::fs::read(&seg_path).unwrap(); // the slot's bytes before the torn write
    let (code, b) = post(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"walr3-final-2","namespace":"default"},"data":{"k":"walr3-acked-final-2"}}"#.to_owned()).await;
    assert_eq!(code, 201, "{b}");
    drop(boot1); // SIGKILL
    // RC16FA-01-R7F-A1: final-2 is located across EVERY parsed frame. An acknowledged final-2 that is absent is a
    // loss (the test fails and keeps the data dir); a fresh fixture is built only when a later frame demonstrably
    // follows final-2 (or final-2 demonstrably went to a newer segment).
    let needle = b"walr3-acked-final-2";
    let parse = |img: &[u8]| -> Vec<(usize, usize)> {
        let mut frames = Vec::new();
        let mut off = BLOCK;
        while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
            if img.get(off..off + flen).is_none() {
                break;
            }
            frames.push((off, flen));
            off += flen;
        }
        frames
    };
    let holding = |img: &[u8], frames: &[(usize, usize)]| -> Option<usize> {
        frames.iter().position(|&(o, l)| img[o..o + l].windows(needle.len()).any(|w| w == needle))
    };
    let (seg2, _, slot2) = headers().into_iter().max_by_key(|h| h.1).unwrap();
    if (seg2.clone(), slot2) != (seg_path.clone(), slot) {
        let img2 = std::fs::read(&seg2).unwrap();
        let frames2 = parse(&img2);
        let Some(i) = holding(&img2, &frames2) else {
            panic!(
                "R3 recycled: acknowledged final-2 is in no frame of the newest segment (slot {slot2}, {} frames; final-1's slot {slot}): lost",
                frames2.len()
            );
        };
        eprintln!(
            "R3 recycled premise: attempt {attempt}: final-2 went to a newer segment (slot {slot2} frame {i} of {}, final-1 in slot {slot}): fresh data dir",
            frames2.len()
        );
        return false;
    }
    let mut img = std::fs::read(&seg_path).unwrap();
    let frames = parse(&img);
    let Some(i) = holding(&img, &frames) else {
        panic!("R3 recycled: acknowledged final-2 is in none of the {} frames of the active segment: lost", frames.len());
    };
    if i + 1 != frames.len() {
        eprintln!(
            "R3 recycled premise: attempt {attempt}: final-2 at frame {i} of {} (a later frame follows it): fresh data dir",
            frames.len()
        );
        return false;
    }
    let (o, l) = frames[i];
    let at_n = img[o..o + l].windows(needle.len()).position(|w| w == needle).expect("final-2 bytes in its frame");
    let mut from = o + at_n + 5;
    if from % 512 == 0 {
        from += 1;
    }
    let old_nonzero = pre[from..o + l].iter().filter(|&&b| b != 0).count();
    let after_nonzero = img.get(o + l..).map_or(0, |t| t.iter().filter(|&&b| b != 0).count());
    img[from..o + l].copy_from_slice(&pre[from..o + l]);
    std::fs::write(&seg_path, &img).unwrap();
    println!(
        "R3 recycled: slot {rslot} epoch {e_old} -> {e_new} after big write {at}; active slot {slot}; final-2 frame {o} len {l} torn from {from} (sector offset {}); restored {} old bytes ({old_nonzero} non-zero); non-zero bytes after the frame: {after_nonzero}",
        from % 512,
        o + l - from
    );
    let boot2 = SpawnedSingleNode::start(&bin, data_dir, "walr3-node").await;
    assert!(
        boot2.banner.contains("ready in"),
        "restart over a torn write into a recycled slot must truncate and start: {}",
        boot2.banner
    );
    let mut got = Vec::new();
    for name in ["walr3-big-1", "walr3-final-1", "walr3-final-2"] {
        let (code, _) = raw_https_get(
            boot2.api_addr,
            &format!("/api/v1/namespaces/default/configmaps/{name}"),
            kc.ca_cert_pem.as_str(),
            admin,
        )
        .await;
        got.push(code);
    }
    println!("R3 recycled: codes big-1/final-1/final-2 after restart: {got:?}");
    assert_eq!(got, vec![200, 200, 404], "truncation at the torn final frame drops only final-2");
    boot2.stop_gracefully().await;
    true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_r2_1_shape2_outer_through_nested_first_sector_truncates() {
    rc16fa_01_r2_case(R2Damage::TornEmbeddedShape(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_r2_1_shape3_outer_header_block_absent_truncates() {
    rc16fa_01_r2_case(R2Damage::TornEmbeddedShape(3)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_r2_1_shape4_only_nested_copy_truncates() {
    rc16fa_01_r2_case(R2Damage::TornEmbeddedShape(4)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_r2_1_shape5_only_nested_first_sector_truncates() {
    rc16fa_01_r2_case(R2Damage::TornEmbeddedShape(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_r2_2_crc_then_seq_flip_refuses() {
    rc16fa_01_r2_case(R2Damage::CrcThenSeqFlip).await;
}

/// wal-proof r3 helpers: `(path, epoch, slot, header byte 5 = FORMAT_MINOR)` of every WAL segment with a header.
fn walr3_headers(wal_dir: &std::path::Path) -> Vec<(PathBuf, u64, u32, u8)> {
    use rk_wal::frame::{BLOCK, decode_segment_header};
    let mut v = Vec::new();
    for entry in std::fs::read_dir(wal_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|e| e == "wal") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        if let Some(h) = bytes.get(..BLOCK).and_then(decode_segment_header) {
            v.push((path, h.epoch, h.slot, bytes[5]));
        }
    }
    v.sort_by_key(|h| h.2);
    v
}

/// Verification only (wal-proof r7b; rc17 WAL r7 follow-up R7-A2): a case data dir that outlives a FAILING test (it
/// is dropped while the thread panics) and, with `RK_WAL_KEEP` set, every test; its path is printed when kept, so
/// the workflow keeps the failing WAL images.
struct WalkDir(Option<TempDir>);

impl WalkDir {
    fn path(&self) -> &std::path::Path {
        self.0.as_ref().expect("live data dir").path()
    }
}

impl Drop for WalkDir {
    fn drop(&mut self) {
        if let Some(mut d) = self.0.take() {
            if std::thread::panicking() || std::env::var_os("RK_WAL_KEEP").is_some() {
                d.disable_cleanup(true);
                eprintln!("WALK kept data dir {}", d.path().display());
            }
        }
    }
}

fn walk_tmp() -> WalkDir {
    WalkDir(Some(TempDir::new().unwrap()))
}

fn walr3_bins() -> (PathBuf, PathBuf) {
    let bin = std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_rustkube-server-single")),
        PathBuf::from,
    );
    let old = std::env::var_os("RK_WAL_RC16_BIN").map_or_else(|| bin.clone(), PathBuf::from);
    (bin, old)
}

/// Verification only (audit2 R7-A2): the "old" binary must be a real rc16 executable, not the candidate, and every
/// segment header it wrote must be minor 0 (rc16 never zeroes a slot).
fn walk_assert_rc16_minor0(h0: &[(PathBuf, u64, u32, u8)], bin: &std::path::Path, old: &std::path::Path, what: &str) {
    let real = |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|e| panic!("{what}: {}: {e}", p.display()));
    assert_ne!(real(old), real(bin), "{what}: RK_WAL_RC16_BIN must be a separate rc16 executable, not the candidate");
    assert!(!h0.is_empty(), "{what}: rc16 wrote no segment header");
    let minors: Vec<(u32, u64, u8)> = h0.iter().map(|h| (h.2, h.1, h.3)).collect();
    println!("{what}: rc16 {} wrote headers (slot epoch minor) {minors:?}", old.display());
    assert!(minors.iter().all(|m| m.2 == 0), "{what}: rc16 headers must all be minor 0: {minors:?}");
}

fn walr3_cm(name: &str, b64: &str) -> String {
    format!(r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"{name}","namespace":"default"}},"binaryData":{{"b":"{b64}"}}}}"#)
}

/// Verification only (wal-proof r3, never lands): rc16 data dir -> the r3 binary writes until a WAL slot recycles
/// under it (FORMAT_MINOR 1 headers) -> back to the rc16 binary (`RK_WAL_RC16_BIN`), which must open the dir and
/// serve every object, then accept a write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_upgrade_rc16_r3_rc16_serves() {
    let (bin, old) = walr3_bins();
    let dir = walk_tmp();
    let data_dir = dir.path();
    let wal_dir = data_dir.join("store").join("wal");
    let b = SpawnedSingleNode::start(&old, data_dir, "walup-node").await;
    assert!(b.banner.contains("ready in"), "rc16 first boot: {}", b.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let ca = kc.ca_cert_pem.as_str();
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    for i in 1..=10 {
        let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm(&format!("walup-small-{i}"), "c21hbGw=")).await;
        assert_eq!(code, 201, "rc16 create walup-small-{i}: {body}");
    }
    b.stop_gracefully().await;
    let h0 = walr3_headers(&wal_dir);
    walk_assert_rc16_minor0(&h0, &bin, &old, "UPGRADE");
    let b = SpawnedSingleNode::start(&bin, data_dir, "walup-node").await;
    assert!(b.banner.contains("ready in"), "the binary under test must open the rc16 data dir: {}", b.banner);
    for i in 1..=10 {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walup-small-{i}"), ca, admin).await;
        assert_eq!(code, 200, "walup-small-{i} after the upgrade");
    }
    let big = "QUFB".repeat(204_800);
    let mut seen: std::collections::HashMap<u32, u64> = h0.iter().map(|h| (h.2, h.1)).collect();
    let (mut reused, mut nbig) = (None, 0);
    for i in 1..=120 {
        let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm(&format!("walup-big-{i}"), &big)).await;
        assert_eq!(code, 201, "create walup-big-{i}: {}", body.chars().take(200).collect::<String>());
        nbig = i;
        for (_, epoch, slot, _) in walr3_headers(&wal_dir) {
            if let Some(prev) = seen.insert(slot, epoch) {
                if prev != epoch && reused.is_none() {
                    reused = Some((slot, prev, epoch, i));
                }
            }
        }
        if let Some((_, _, _, at)) = reused {
            if i >= at + 3 {
                break;
            }
        }
    }
    let h1 = walr3_headers(&wal_dir);
    b.stop_gracefully().await;
    let reused = reused.expect("a WAL slot recycled under the binary under test within 120 large writes");
    let b = SpawnedSingleNode::start(&old, data_dir, "walup-node").await;
    println!(
        "UPGRADE: rc16 headers (slot epoch minor) {:?}; after the binary under test {:?}; first recycle {reused:?}; {nbig} big writes; downgrade banner: {}",
        h0.iter().map(|h| (h.2, h.1, h.3)).collect::<Vec<_>>(),
        h1.iter().map(|h| (h.2, h.1, h.3)).collect::<Vec<_>>(),
        b.banner.lines().next().unwrap_or("")
    );
    assert!(b.banner.contains("ready in"), "rc16 must open the data dir written by the binary under test: {}", b.banner);
    let mut bad = Vec::new();
    for i in 1..=10 {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walup-small-{i}"), ca, admin).await;
        if code != 200 {
            bad.push(format!("small-{i}:{code}"));
        }
    }
    for i in 1..=nbig {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walup-big-{i}"), ca, admin).await;
        if code != 200 {
            bad.push(format!("big-{i}:{code}"));
        }
    }
    let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm("walup-after-downgrade", "eA==")).await;
    println!("UPGRADE: rc16 after downgrade: {} objects missing {bad:?}; new write -> {code}", bad.len());
    assert!(bad.is_empty(), "rc16 after the downgrade lost objects: {bad:?}");
    assert_eq!(code, 201, "rc16 after the downgrade accepts writes: {body}");
    b.stop_gracefully().await;
}

/// Verification only (wal-proof r3, never lands): an rc16-written ring (every slot used, minor-0 headers, never
/// zeroed) is taken over by the binary under test, which is SIGKILLed again and again: half the kills land while
/// writes are in flight (the first recycle of the rc16 ring included), half 0..600 ms after the writes stop (the
/// idle next-slot preparation window). Every restart must reach ready and every acknowledged write must survive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r3_kills_during_prepare_and_rc16_ring_recycle_keep_acked_writes() {
    let (bin, old) = walr3_bins();
    let cycles: u32 = std::env::var("RK_WAL_KILL_CYCLES").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let mut seed: u64 = std::env::var("RK_WAL_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64 | 1
    });
    println!("KILLS: seed {seed} cycles {cycles}");
    let mut rnd = move |lo: u64, hi: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        lo + seed % (hi - lo)
    };
    let dir = walk_tmp();
    let data_dir = dir.path().to_path_buf();
    let wal_dir = data_dir.join("store").join("wal");
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    let val = "QUFB".repeat(8192); // 24 KiB per ConfigMap
    let b = SpawnedSingleNode::start(&old, &data_dir, "walk-node").await;
    assert!(b.banner.contains("ready in"), "rc16 first boot: {}", b.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let (ca, cert, key) = (kc.ca_cert_pem.clone(), kc.client_cert_pem.clone(), kc.client_key_pem.clone());
    let mut acked: Vec<String> = Vec::new();
    let mut n = 0u64;
    // rc16 fills the ring (~14 MiB of 16): every slot used, so the next activations are recycles
    let mut rc16_seen: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut rc16_recycles = 0u32;
    loop {
        n += 1;
        let name = format!("walk-{n}");
        let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, Some((cert.as_str(), key.as_str())), &walr3_cm(&name, &val)).await;
        assert_eq!(code, 201, "rc16 create {name}: {}", body.chars().take(200).collect::<String>());
        acked.push(name);
        let h = walr3_headers(&wal_dir);
        for (_, epoch, slot, _) in &h {
            if rc16_seen.insert(*slot, *epoch).is_some_and(|prev| prev != *epoch) {
                rc16_recycles += 1;
            }
        }
        if (n >= 560 && h.len() >= 4) || n > 4000 {
            break;
        }
    }
    let h0 = walr3_headers(&wal_dir);
    walk_assert_rc16_minor0(&h0, &bin, &old, "KILLS");
    let rc16_acked = acked.len();
    println!(
        "KILLS: rc16 ring after {rc16_acked} writes (slot epoch minor) {:?}, {rc16_recycles} recycles under rc16",
        h0.iter().map(|h| (h.2, h.1, h.3)).collect::<Vec<_>>()
    );
    drop(b); // SIGKILL: the binary under test takes over a crashed rc16 ring
    let mut seen: std::collections::HashMap<u32, u64> = h0.iter().map(|h| (h.2, h.1)).collect();
    let (mut recycles, mut kills_write, mut kills_idle, mut last_new) = (0u32, 0u32, 0u32, Vec::<String>::new());
    let mut minors = std::collections::BTreeSet::new();
    for c in 0..cycles {
        let b = SpawnedSingleNode::start(&bin, &data_dir, "walk-node").await;
        assert!(
            b.banner.contains("ready in"),
            "cycle {c}: restart after SIGKILL must reach ready (recycles so far {recycles}): {}",
            b.banner
        );
        let mut lost = Vec::new();
        let sample: Vec<String> = (0..8).map(|_| acked[rnd(0, acked.len() as u64) as usize].clone()).collect();
        for name in last_new.iter().chain(sample.iter()) {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), &ca, Some((cert.as_str(), key.as_str()))).await;
            if code != 200 {
                lost.push(format!("{name}:{code}"));
            }
        }
        assert!(lost.is_empty(), "cycle {c}: acknowledged writes lost after SIGKILL: {lost:?}");
        let fresh = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (addr, f2, ca2, cert2, key2, val2) = (b.api_addr, fresh.clone(), ca.clone(), cert.clone(), key.clone(), val.clone());
        let base = n;
        let writer = tokio::spawn(async move {
            let mut k = base;
            loop {
                k += 1;
                let name = format!("walk-{k}");
                let (code, _) = raw_https_post_json(addr, CMS, &ca2, Some((cert2.as_str(), key2.as_str())), &walr3_cm(&name, &val2)).await;
                if code == 201 {
                    f2.lock().unwrap().push(name);
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(rnd(100, 1500))).await;
        if c % 2 == 0 {
            drop(b); // SIGKILL with writes in flight
            writer.abort();
            kills_write += 1;
        } else {
            writer.abort();
            let _ignored = writer.await;
            tokio::time::sleep(Duration::from_millis(rnd(0, 600))).await;
            drop(b); // SIGKILL in the idle (next-slot preparation) window
            kills_idle += 1;
        }
        last_new = std::mem::take(&mut *fresh.lock().unwrap());
        n = base + 1_000_000; // names a cut request may have used are never reused
        acked.extend(last_new.iter().cloned());
        for (_, epoch, slot, minor) in walr3_headers(&wal_dir) {
            minors.insert(minor);
            if seen.insert(slot, epoch).is_some_and(|prev| prev != epoch) {
                recycles += 1;
            }
        }
    }
    let b = SpawnedSingleNode::start(&bin, &data_dir, "walk-node").await;
    assert!(b.banner.contains("ready in"), "final restart: {}", b.banner);
    let mut lost = Vec::new();
    for name in &acked {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), &ca, Some((cert.as_str(), key.as_str()))).await;
        if code != 200 {
            lost.push(format!("{name}:{code}"));
        }
    }
    println!(
        "KILLS: {} acked writes ({} by rc16 before the takeover), {kills_write} kills with writes in flight, {kills_idle} idle kills, {recycles} slot recycles under the binary under test, header minors seen {minors:?}, lost {}",
        acked.len(),
        rc16_acked,
        lost.len()
    );
    b.stop_gracefully().await;
    assert!(lost.is_empty(), "acknowledged writes lost: {lost:?}");
    assert!(recycles >= 1, "no WAL slot recycled during the kill cycles: inconclusive");
}

// ---- Verification only (wal-proof r4, never lands): RC16FA-01 R3-3 on the first open of an rc16 (minor-0) ring. ----

/// `(offset, len, epoch, seq, first_index, record_count)` of the chain frames of segment image `img` (segment epoch
/// `epoch`): from block 1 while each frame is structurally valid, of that epoch, with a consecutive `seq`.
fn walr4_chain(img: &[u8], epoch: u64) -> Vec<(usize, usize, u64, u64, u64, u32)> {
    use rk_wal::frame::{BLOCK, peek_frame_len};
    let le64 = |at: usize| u64::from_le_bytes(img[at..at + 8].try_into().unwrap());
    let mut v: Vec<(usize, usize, u64, u64, u64, u32)> = Vec::new();
    let mut off = BLOCK;
    while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
        if img.get(off..off + flen).is_none() {
            break;
        }
        let (e, seq, idx) = (le64(off + 8), le64(off + 16), le64(off + 24));
        let rc = u32::from_le_bytes(img[off + 36..off + 40].try_into().unwrap());
        if e != epoch || v.last().is_some_and(|f| f.3 + 1 != seq) {
            break;
        }
        v.push((off, flen, e, seq, idx, rc));
        off += flen;
    }
    v
}

/// Starts `bin` on `data_dir` (the suite's WAL flags) and waits up to 60 s for it to exit by itself. `None` when it was
/// still running (then killed). Returns the exit status, stdout and stderr.
async fn walr4_start_expect_exit(
    bin: &std::path::Path,
    data_dir: &std::path::Path,
    node: &str,
) -> (Option<std::process::ExitStatus>, String, String) {
    let mut child = std::process::Command::new(bin)
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--no-metrics",
            "--no-proxy",
            "--bind-addr=127.0.0.1:0",
            "--advertise-host=127.0.0.1",
            "--wal-fdatasync",
            "--allow-volatile-wal",
            "--wal-segment-mib=4",
            "--wal-slots=4",
        ])
        .arg(format!("--node-name={node}"))
        .arg(format!("--data-dir={}", data_dir.display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break Some(st);
        }
        if Instant::now() >= deadline {
            let _ignored = child.kill();
            break None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let out = child.wait_with_output().unwrap();
    (
        status,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// rc16 (`RK_WAL_RC16_BIN`) writes six ConfigMaps into a fresh dir (minor-0 headers) and is SIGKILLed. At the live tail
/// of the newest segment the harness plants what a torn rc16 write over a recycled, never-zeroed slot leaves when the
/// write's header sector never landed: a previous life's CRC-valid frame (older epoch). It also plants a CRC-valid
/// frame image of the CURRENT epoch with `seq` = the next expected seq: 16 blocks after the tail (inside one frame cap,
/// 1 MiB for 4 MiB v2 segments: a frame copy inside the torn write's own payload, not evidence) or one block past one
/// frame cap (`beyond_cap`: a later durable write, so the stop is damage). Then the binary under test opens the dir
/// (the upgrade).
async fn rc16fa_01_r4_minor0_case(beyond_cap: bool) {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, LEGACY_MAX_FRAME_BYTES, encode_frame};
    const CAP: usize = LEGACY_MAX_FRAME_BYTES; // frame cap of a v2 segment (min(max_frame_len(4 MiB), 1 MiB))
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    let (bin, old) = walr3_bins();
    let dir = walk_tmp();
    let data_dir = dir.path();
    let store_dir = data_dir.join("store");
    let wal_dir = store_dir.join("wal");
    let b = SpawnedSingleNode::start(&old, data_dir, "walm0-node").await;
    assert!(b.banner.contains("ready in"), "rc16 first boot: {}", b.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let ca = kc.ca_cert_pem.as_str();
    for i in 1..=6 {
        let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm(&format!("walm0-cm-{i}"), "bTA=")).await;
        assert_eq!(code, 201, "rc16 create walm0-cm-{i}: {body}");
    }
    drop(b); // SIGKILL: the rc16 ring as a crash leaves it
    let (seg_path, epoch, slot, minor) = walr3_headers(&wal_dir)
        .into_iter()
        .max_by_key(|h| h.1)
        .expect("an active WAL segment");
    assert_eq!(minor, 0, "rc16 writes minor-0 segment headers (slot {slot} epoch {epoch})");
    let mut img = std::fs::read(&seg_path).unwrap();
    let seg_len = img.len();
    let chain = walr4_chain(&img, epoch);
    let &(lo, ll, _, lseq, lidx, lrc) = chain.last().expect("frames in the newest segment");
    let needle = b"walm0-cm-6";
    assert!(
        chain.iter().any(|f| img[f.0..f.0 + f.1].windows(needle.len()).any(|w| w == needle)),
        "cm-6 is durable in the newest segment"
    );
    let s = lo + ll; // the live tail: where the in-flight write would have started
    let (next_seq, next_index) = (lseq + 1, lidx + u64::from(lrc));
    let src = *chain.iter().min_by_key(|f| f.1).unwrap();
    let plen = u32::from_le_bytes(img[src.0 + 32..src.0 + 36].try_into().unwrap()) as usize;
    let payload = img[src.0 + FRAME_HEADER_LEN..src.0 + FRAME_HEADER_LEN + plen].to_vec();
    let frame_of = |e: u64, seq: u64, idx: u64| -> Vec<u8> {
        let mut out = vec![0u8; payload.len() + FRAME_HEADER_LEN + BLOCK];
        let n = encode_frame(&mut out, e, seq, idx, src.5, &payload).expect("frame image");
        out.truncate(n);
        out
    };
    let prev_epoch = epoch.saturating_sub(1);
    let stale = frame_of(prev_epoch, lseq.saturating_sub(3), lidx.saturating_sub(3));
    let succ = frame_of(epoch, next_seq, next_index);
    let succ_at = if beyond_cap { s + CAP + BLOCK } else { s + 16 * BLOCK };
    // within-cap case: another previous-life frame one block past one frame cap, to show recovery leaves bytes beyond
    // one cap alone (a previous life's frame is never evidence)
    let far_at = s + CAP + BLOCK;
    let far = frame_of(prev_epoch, lseq.saturating_sub(2), lidx.saturating_sub(2));
    let need = if beyond_cap { succ_at + succ.len() } else { far_at + far.len() };
    assert!(need <= seg_len, "setup: segment of {seg_len} bytes has no room for the plant up to {need} (tail {s})");
    assert!(stale.len() <= 16 * BLOCK, "setup: the stale frame ({} bytes) overlaps the image", stale.len());
    img[s..s + stale.len()].copy_from_slice(&stale);
    img[succ_at..succ_at + succ.len()].copy_from_slice(&succ);
    if !beyond_cap {
        img[far_at..far_at + far.len()].copy_from_slice(&far);
    }
    std::fs::write(&seg_path, &img).unwrap();
    let planted = format!(
        "slot {slot} epoch {epoch} minor 0, tail {s} (last frame seq {lseq} index {lidx}+{lrc}); previous-life frame epoch {prev_epoch} len {} at the tail; current-epoch seq {next_seq} index {next_index} image len {} at tail+{} ({}); segment {seg_len} bytes",
        stale.len(),
        succ.len(),
        succ_at - s,
        if beyond_cap { "one block past one frame cap" } else { "inside one frame cap" }
    );
    if beyond_cap {
        let tree_before = snapshot_tree_sha256(&store_dir);
        let (status, stdout, stderr) = walr4_start_expect_exit(&bin, data_dir, "walm0-node").await;
        let refused = status.is_some_and(|st| !st.success());
        println!(
            "R4 MINOR0 BEYOND: refused={refused} exit {status:?}; {planted}; corrupt line: {}",
            stderr.lines().find(|l| l.contains("rk-wal corrupt")).unwrap_or("none")
        );
        assert!(status.is_some(), "server kept running over a current-epoch successor beyond one frame cap\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(refused, "startup must fail\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(!stdout.contains(" api=https://"), "a refused start never reaches ready: {stdout}");
        let seg_name = format!("seg-{slot:04}.wal");
        assert!(
            stderr.contains("rk-wal corrupt") && stderr.contains(&seg_name),
            "expected a damage refusal naming {seg_name}:\n{stderr}"
        );
        assert_eq!(snapshot_tree_sha256(&store_dir), tree_before, "a refused start modifies nothing in store/");
        return;
    }
    let b = SpawnedSingleNode::start(&bin, data_dir, "walm0-node").await;
    assert!(b.banner.contains("ready in"), "the upgrade must open the rc16 dir: {}", b.banner);
    let mut bad = Vec::new();
    for i in 1..=6 {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walm0-cm-{i}"), ca, admin).await;
        if code != 200 {
            bad.push(format!("cm-{i}:{code}"));
        }
    }
    let (code_new, body_new) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm("walm0-after-upgrade", "eA==")).await;
    b.stop_gracefully().await;
    // where the first post-upgrade frame (seq next_seq) landed: (slot, offset, epoch)
    let mut landed = Vec::new();
    for (path, e, sl, _) in walr3_headers(&wal_dir) {
        let im = std::fs::read(&path).unwrap();
        if let Some(f) = walr4_chain(&im, e).into_iter().find(|f| f.3 == next_seq) {
            landed.push((sl, f.0, f.2));
        }
    }
    let at_tail = landed.len() == 1
        && landed.iter().all(|&(sl, off, e)| (sl == slot && off == s) || (sl != slot && off == BLOCK && e > epoch));
    let after = std::fs::read(&seg_path).unwrap();
    let wend = walr4_chain(&after, epoch).last().map_or(s, |f| f.0 + f.1).max(s);
    let from = wend.max(s + CAP);
    let changed = |a: usize, z: usize| (a..z.min(after.len())).filter(|&i| after[i] != img[i]).count();
    let (win_changed, beyond_changed) = (changed(s, s + CAP), changed(from, seg_len));
    println!(
        "R4 MINOR0 STALE: result first open: missing {bad:?}; new write -> {code_new}; first post-upgrade frame (slot, offset, epoch) {landed:?}, at the tail: {at_tail}; post-upgrade frames end {wend}; bytes changed in [tail, tail+cap) {win_changed}, in [{from}, end) {beyond_changed}; {planted}"
    );
    assert!(bad.is_empty(), "acknowledged objects missing after the upgrade: {bad:?}");
    assert_eq!(code_new, 201, "the upgraded store accepts writes: {body_new}");
    assert!(at_tail, "truncation must be at the live tail {s}: first post-upgrade frame {landed:?}");
    assert_eq!(beyond_changed, 0, "recovery must not touch bytes beyond one frame cap of the tail (from {from})");
    let b = SpawnedSingleNode::start(&bin, data_dir, "walm0-node").await;
    assert!(b.banner.contains("ready in"), "restart after the upgrade must replay: {}", b.banner);
    let mut bad2 = Vec::new();
    for name in (1..=6).map(|i| format!("walm0-cm-{i}")).chain(std::iter::once("walm0-after-upgrade".to_owned())) {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), ca, admin).await;
        if code != 200 {
            bad2.push(format!("{name}:{code}"));
        }
    }
    println!("R4 MINOR0 STALE: replay after a second restart: missing {bad2:?}");
    b.stop_gracefully().await;
    assert!(bad2.is_empty(), "objects missing after the post-upgrade restart: {bad2:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r4_upgrade_minor0_stale_prev_life_header_truncates_within_cap() {
    rc16fa_01_r4_minor0_case(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r4_upgrade_minor0_successor_beyond_cap_refuses() {
    rc16fa_01_r4_minor0_case(true).await;
}

// ---- Verification only (wal-proof r5, never lands): RC16FA-01 r5 zero-suffix rule, slot retirement / activation. ----

/// `(slot, epoch)` of every WAL segment whose block 0 decodes (reads block 0 only), and the number of `.wal` files.
fn walr5_heads(wal_dir: &std::path::Path) -> (Vec<(u32, u64)>, usize) {
    use rk_wal::frame::{BLOCK, decode_segment_header};
    use std::io::Read as _;
    let (mut v, mut files) = (Vec::new(), 0usize);
    for entry in std::fs::read_dir(wal_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|e| e == "wal") {
            continue;
        }
        files += 1;
        let mut block = vec![0u8; BLOCK];
        let Ok(mut f) = std::fs::File::open(&path) else {
            continue;
        };
        if f.read_exact(&mut block).is_err() {
            continue;
        }
        if let Some(h) = decode_segment_header(&block) {
            v.push((h.slot, h.epoch));
        }
    }
    v.sort_unstable();
    (v, files)
}

/// The newest segment `(slot, epoch)`, the bytes left after its chain frames and the last chain frame's length.
fn walr5_room(wal_dir: &std::path::Path) -> (u32, u64, usize, usize) {
    let (heads, _) = walr5_heads(wal_dir);
    let &(slot, epoch) = heads.iter().max_by_key(|h| h.1).expect("an active WAL segment");
    let img = std::fs::read(wal_dir.join(format!("seg-{slot:04}.wal"))).unwrap();
    let chain = walr4_chain(&img, epoch);
    let (end, flen) = chain.last().map_or((rk_wal::frame::BLOCK, 0), |f| (f.0 + f.1, f.1));
    (slot, epoch, img.len().saturating_sub(end), flen)
}

/// Kill-side WAL state (after the SIGKILL, before the restart) against `before`, the `(slot, epoch)` headers at the
/// start of the attempt. Returns `(in_window, kind, description)`.
///
/// IN-WINDOW predicate (no rk-wal failpoint exists, so the state on disk is the proof):
/// * `activation-no-first-frame`: a segment header with an epoch above every epoch in `before` (a new activation)
///   whose block 1 does not hold a structurally valid frame of that epoch: the activation was under way and no first
///   frame had reached the new slot;
/// * `retired-not-activated`: no new activation, and a slot that had a header in `before` has none now (its header was
///   zeroed: retirement / preparation of that slot under way or done, the activation over it not started).
///
/// Anything else (no change, or a new segment whose first frame is already there) is out of window.
fn walr5_kill_state(wal_dir: &std::path::Path, before: &[(u32, u64)]) -> (bool, &'static str, String) {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, peek_frame_len};
    use std::os::unix::fs::FileExt as _;
    let (after, files) = walr5_heads(wal_dir);
    let top = before.iter().map(|h| h.1).max().unwrap_or(0);
    let mut new_segs = Vec::new();
    for &(slot, epoch) in after.iter().filter(|h| h.1 > top) {
        let mut hdr = vec![0u8; FRAME_HEADER_LEN];
        let read = std::fs::File::open(wal_dir.join(format!("seg-{slot:04}.wal")))
            .is_ok_and(|f| f.read_exact_at(&mut hdr, BLOCK as u64).is_ok());
        let first =
            read && peek_frame_len(&hdr).is_some() && u64::from_le_bytes(hdr[8..16].try_into().unwrap()) == epoch;
        new_segs.push((slot, epoch, first));
    }
    let zeroed: Vec<u32> = before.iter().filter(|b| !after.iter().any(|a| a.0 == b.0)).map(|b| b.0).collect();
    let (in_window, kind) = if new_segs.iter().any(|s| !s.2) {
        (true, "activation-no-first-frame")
    } else if new_segs.is_empty() && !zeroed.is_empty() {
        (true, "retired-not-activated")
    } else if new_segs.is_empty() {
        (false, "no-change")
    } else {
        (false, "activated-first-frame-written")
    };
    let desc = format!(
        "headers {before:?} -> {after:?} ({files} files); new segments (slot, epoch, first frame written) {new_segs:?}; headers zeroed since the attempt start {zeroed:?}"
    );
    (in_window, kind, desc)
}

/// Waits (blocking thread, busy polling block 0 of every slot) until the headers differ from `before` (a new epoch
/// or a zeroed header) or `limit` passes. `true` when a change was seen.
async fn walr5_watch(wal_dir: &std::path::Path, before: &[(u32, u64)], limit: Duration) -> bool {
    let (dir, before) = (wal_dir.to_path_buf(), before.to_vec());
    tokio::task::spawn_blocking(move || {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if walr5_heads(&dir).0 != before {
                return true;
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        false
    })
    .await
    .unwrap_or(false)
}

/// Power cut (SIGKILL) at a WAL slot boundary: attempts until 5 IN-WINDOW kills ([`walr5_kill_state`]), at most 50.
/// rk-wal has no failpoint for these windows, so the kill is placed by watching the slot headers: writes of 24 KiB
/// ConfigMaps fill the active segment until fewer than three frames fit, then
/// * `idle` (idle preparation): writes stop; even attempts watch the idle window (where the next slot is prepared) for
///   0..600 ms, odd attempts wait 800 ms and then watch while the writes that activate the next slot are in flight;
/// * not `idle` (sync fallback): writes continue back to back across the boundary (no idle gap) while watched.
///
/// The process is SIGKILLed the moment a header change is seen (a new epoch or a zeroed header), else when the watch
/// ends. `retire`: the ring laps first, so every activation reuses (retires) the oldest slot; otherwise every attempt
/// uses a fresh data dir, so the activation takes an unused slot. Every attempt, in window or not, must restart with
/// every acknowledged write. Result: PASS = at least 5 in-window hits and no loss; FAIL = any loss (or a failed
/// restart); NOT_COVERED = no loss but fewer than 5 in-window hits within 50 attempts (the test then passes, and the
/// workflow reports NOT_COVERED, never PASS).
async fn walr5_slot_case(retire: bool, idle: bool) {
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const HITS: u32 = 5;
    let (bin, _old) = walr3_bins();
    let max_attempts: u32 = std::env::var("RK_WAL_SLOT_ATTEMPTS").ok().and_then(|v| v.parse().ok()).unwrap_or(50);
    let mut seed: u64 = std::env::var("RK_WAL_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64 | 1
    });
    let label = format!(
        "{} {}",
        if retire { "retirement" } else { "activation" },
        if idle { "idle-prep" } else { "sync-fallback" }
    );
    println!("R5 SLOT {label}: seed {seed} max attempts {max_attempts}, need {HITS} in-window hits");
    let mut rnd = move |lo: u64, hi: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        lo + seed % (hi - lo).max(1)
    };
    let val = "QUFB".repeat(8192); // 24 KiB per ConfigMap
    let cm_frame = 7 * rk_wal::frame::BLOCK; // one 24 KiB ConfigMap create: 24 KiB + header and record overhead, aligned
    let mut dir = walk_tmp();
    let mut running: Option<SpawnedSingleNode> = None;
    let mut acked: Vec<String> = Vec::new();
    let mut n = 0u64;
    let mut kinds: std::collections::BTreeMap<&'static str, u32> = std::collections::BTreeMap::new();
    let (mut hits, mut attempts) = (0u32, 0u32);
    let mut seen: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut lapped = false;
    while attempts < max_attempts && hits < HITS {
        let a = attempts;
        attempts += 1;
        if !retire && a > 0 {
            dir = walk_tmp();
            acked.clear();
            seen.clear();
        }
        let data_dir = dir.path().to_path_buf();
        let wal_dir = data_dir.join("store").join("wal");
        let b = match running.take() {
            Some(b) => b,
            None => {
                let b = SpawnedSingleNode::start(&bin, &data_dir, "walslot-node").await;
                assert!(b.banner.contains("ready in"), "{label} attempt {a}: first boot: {}", b.banner);
                b
            }
        };
        let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let (ca, cert, key) = (kc.ca_cert_pem.clone(), kc.client_cert_pem.clone(), kc.client_key_pem.clone());
        let mut lat: Vec<u128> = Vec::new();
        let mut wrote = 0u32;
        let room = loop {
            let (heads, _) = walr5_heads(&wal_dir);
            for &(slot, epoch) in &heads {
                if seen.insert(slot, epoch).is_some_and(|prev| prev != epoch) {
                    lapped = true;
                }
            }
            let (_, _, room, _) = walr5_room(&wal_dir);
            if (!retire || lapped) && room < 3 * cm_frame && lat.len() >= 5 {
                break room;
            }
            n += 1;
            wrote += 1;
            assert!(wrote < 4000, "{label} attempt {a}: setup: no slot boundary within 4000 writes (lapped {lapped})");
            let name = format!("walslot-{n}");
            let t = Instant::now();
            let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, Some((cert.as_str(), key.as_str())), &walr3_cm(&name, &val)).await;
            assert_eq!(code, 201, "{label} attempt {a}: create {name}: {}", body.chars().take(200).collect::<String>());
            lat.push(t.elapsed().as_millis());
            acked.push(name);
        };
        let recent = &lat[lat.len().saturating_sub(20)..];
        let avg = (recent.iter().sum::<u128>() / recent.len() as u128).max(1) as u64;
        // the boundary writes need about room / frame + 1 writes; watch for twice that, at least 500 ms
        let window = Duration::from_millis((avg * ((room / cm_frame) as u64 + 2) * 2).max(500));
        let (before, _) = walr5_heads(&wal_dir);
        let fresh = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (addr, f2, ca2, cert2, key2, val2) = (b.api_addr, fresh.clone(), ca.clone(), cert.clone(), key.clone(), val.clone());
        let base = n;
        let spawn_writer = move || {
            tokio::spawn(async move {
                let mut k = base;
                loop {
                    k += 1;
                    let name = format!("walslot-{k}");
                    let (code, _) = raw_https_post_json(addr, CMS, &ca2, Some((cert2.as_str(), key2.as_str())), &walr3_cm(&name, &val2)).await;
                    if code == 201 {
                        f2.lock().unwrap().push(name);
                    }
                }
            })
        };
        let t0 = Instant::now();
        let (point, changed) = if idle && a % 2 == 0 {
            let d = rnd(0, 600);
            let changed = walr5_watch(&wal_dir, &before, Duration::from_millis(d)).await;
            drop(b); // SIGKILL in the idle (next-slot preparation) window
            ("idle window", changed)
        } else {
            if idle {
                tokio::time::sleep(Duration::from_millis(800)).await;
            }
            let writer = spawn_writer();
            let changed = walr5_watch(&wal_dir, &before, window).await;
            drop(b); // SIGKILL with the boundary writes in flight
            writer.abort();
            let _ignored = writer.await;
            ("boundary writes", changed)
        };
        let killed_after = t0.elapsed().as_millis();
        let (in_window, kind, desc) = walr5_kill_state(&wal_dir, &before);
        *kinds.entry(kind).or_insert(0) += 1;
        if in_window {
            hits += 1;
        }
        let new_names = std::mem::take(&mut *fresh.lock().unwrap());
        acked.extend(new_names.iter().cloned());
        n = base + 1_000_000; // names a cut request may have used are never reused
        println!(
            "R5 SLOT {label}: attempt {a} killed during the {point} after {killed_after} ms (header change seen: {changed}): in-window={in_window} kind={kind}; {desc}; restarting with {} acked; hits={hits} attempts={attempts}",
            acked.len()
        );
        let b2 = SpawnedSingleNode::start(&bin, &data_dir, "walslot-node").await;
        assert!(b2.banner.contains("ready in"), "{label} attempt {a} ({kind}): restart after the power cut must reach ready: {}", b2.banner);
        let mut lost = Vec::new();
        for name in &acked {
            let (code, _) = raw_https_get(b2.api_addr, &format!("{CMS}/{name}"), &ca, Some((cert.as_str(), key.as_str()))).await;
            if code != 200 {
                lost.push(format!("{name}:{code}"));
            }
        }
        if !lost.is_empty() {
            println!(
                "R5 SLOT {label}: result FAIL hits={hits} attempts={attempts}: attempt {a} ({kind}, in-window={in_window}) lost {} acked writes: {lost:?}",
                lost.len()
            );
            panic!("{label} attempt {a}: acknowledged writes lost: {lost:?}");
        }
        if retire {
            running = Some(b2);
        } else {
            b2.stop_gracefully().await;
        }
    }
    if let Some(b) = running.take() {
        b.stop_gracefully().await;
    }
    let verdict = if hits >= HITS { "PASS" } else { "NOT_COVERED" };
    println!(
        "R5 SLOT {label}: result {verdict} hits={hits} attempts={attempts}: no acked write lost in any attempt; kill-time kinds {kinds:?}; ring lapped {lapped}"
    );
    if retire {
        assert!(lapped, "the ring never lapped: no retirement exercised (setup)");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_powercut_slot_activation_idle_prep_keeps_acked_writes() {
    walr5_slot_case(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_powercut_slot_activation_sync_fallback_keeps_acked_writes() {
    walr5_slot_case(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_powercut_slot_retirement_idle_prep_keeps_acked_writes() {
    walr5_slot_case(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_powercut_slot_retirement_sync_fallback_keeps_acked_writes() {
    walr5_slot_case(true, false).await;
}

/// A sub-sector cut of the final frame: everything of that frame from a non-512-aligned byte onward is what the slot
/// held before the write (captured from the live file between the last two creates: zeros in a fresh or pre-zeroed
/// slot). `recycled`: the large writes first cycle the 4-slot ring until the active segment is a reused slot; otherwise
/// the final frame sits in a fresh slot's first life. The cut is inside the frame header (byte 20) in the fresh slot
/// and inside the first payload sector (byte 333) in the recycled one. The restart must truncate (final-2 gone,
/// final-1 kept), accept a new append (201), and a second restart must replay it.
///
/// `a1` (wal-proof r6, audit R5-A1): instead of the sub-sector cut, final-2's frame content spans exactly four
/// sectors (sizes calibrated from final-1's frame); sectors 0, 2 and 3 land in full and sector 1 lands only its first
/// 511 bytes: its last byte (frame byte 1023) is what the slot held before the write. Same expectations.
async fn walr5_subsector_case(recycled: bool, a1: bool) {
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    let (bin, _old) = walr3_bins();
    let dir = walk_tmp();
    let data_dir = dir.path();
    let wal_dir = data_dir.join("store").join("wal");
    let kind = match (recycled, a1) {
        (true, false) => "recycled",
        (false, false) => "fresh",
        (true, true) => "A1 recycled",
        (false, true) => "A1 fresh",
    };
    let b = SpawnedSingleNode::start(&bin, data_dir, "walsub-node").await;
    assert!(b.banner.contains("ready in"), "{}", b.banner);
    let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let ca = kc.ca_cert_pem.as_str();
    let mut reused = None;
    if recycled {
        let big = "QUFB".repeat(204_800); // 614400 bytes per ConfigMap
        let mut seen: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        for i in 1..=120 {
            let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm(&format!("walsub-big-{i}"), &big)).await;
            assert_eq!(code, 201, "create walsub-big-{i}: {}", body.chars().take(200).collect::<String>());
            let (heads, _) = walr5_heads(&wal_dir);
            for &(slot, epoch) in &heads {
                if seen.insert(slot, epoch).is_some_and(|prev| prev != epoch) && reused.is_none() {
                    reused = Some((slot, i));
                }
            }
            if let Some((slot, _)) = reused {
                if heads.iter().max_by_key(|h| h.1).is_some_and(|h| h.0 == slot) {
                    break;
                }
            }
        }
        assert!(reused.is_some(), "setup: a WAL slot was recycled within 120 large writes");
    }
    // A1: final-1 carries 1302 value bytes ('B'); its frame calibrates final-2's value to about 1800 content bytes
    const A1_RAW1: usize = 1302;
    let v1 = if a1 { "QkJC".repeat(A1_RAW1 / 3) } else { "ZjE=".to_string() };
    let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm("walsub-final-1", &v1)).await;
    assert_eq!(code, 201, "{body}");
    let (slot, epoch, _, _) = walr5_room(&wal_dir);
    let seg_path = wal_dir.join(format!("seg-{slot:04}.wal"));
    let pre = std::fs::read(&seg_path).unwrap(); // the slot's bytes before the cut write
    let content_len = |img: &[u8], o: usize| -> usize {
        rk_wal::frame::FRAME_HEADER_LEN + u32::from_le_bytes(img[o + 32..o + 36].try_into().unwrap()) as usize
    };
    let v2 = if a1 {
        let chain = walr4_chain(&pre, epoch);
        let &(o1, l1, ..) = chain.last().expect("final-1 frame");
        assert!(pre[o1..o1 + l1].windows(14).any(|w| w == b"walsub-final-1"), "setup: final-1 is the last frame");
        let c1 = content_len(&pre, o1);
        let raw = pre[o1..o1 + l1].windows(64).any(|w| w.iter().all(|&x| x == b'B'));
        // stored value bytes per raw value byte: 1 (raw) or 4/3 (base64 text)
        let want = 1800usize as isize - c1 as isize;
        let delta = if raw { want } else { want * 3 / 4 };
        let n = ((A1_RAW1 as isize + delta).max(3) as usize) / 3 * 3;
        println!("R6 A1 {kind}: final-1 content {c1} bytes (value stored {}); final-2 value {n} raw bytes", if raw { "raw" } else { "as base64 text" });
        "QkJC".repeat(n / 3)
    } else {
        "ZjI=".to_string()
    };
    let (code, body) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm("walsub-final-2", &v2)).await;
    assert_eq!(code, 201, "{body}");
    drop(b); // SIGKILL
    let (slot2, epoch2, _, _) = walr5_room(&wal_dir);
    assert_eq!((slot2, epoch2), (slot, epoch), "setup: both small creates in the same active segment");
    let mut img = std::fs::read(&seg_path).unwrap();
    let chain = walr4_chain(&img, epoch);
    let &(o, l, _, seq, _, _) = chain.last().expect("frames in the active segment");
    let needle = b"walsub-final-2";
    assert!(img[o..o + l].windows(needle.len()).any(|w| w == needle), "setup: final-2 is the last frame");
    let after_nonzero = img.get(o + l..).map_or(0, |t| t.iter().filter(|&&x| x != 0).count());
    let planted = if a1 {
        const SECTOR: usize = 512;
        let c2 = content_len(&img, o);
        assert!(
            c2 > 3 * SECTOR && c2 <= 4 * SECTOR && l >= 4 * SECTOR,
            "setup: final-2's frame content spans exactly four sectors (content {c2}, frame len {l})"
        );
        let x = o + 2 * SECTOR - 1; // the last byte of sector 1
        let (new_b, old_b) = (img[x], pre[x]);
        // the byte sector 1 did not land: the slot's previous byte, or zero if that equals the new one (a pre-zeroed
        // region); either way it must differ from what the write carried
        let left = if old_b != new_b { old_b } else { 0 };
        assert_ne!(left, new_b, "setup: frame byte 1023 must change (new {new_b:#04x}, old {old_b:#04x})");
        img[x] = left;
        std::fs::write(&seg_path, &img).unwrap();
        format!(
            "{kind} slot {slot} epoch {epoch} (first recycle {reused:?}); final-2 frame {o} len {l} seq {seq} content {c2} bytes; sectors 0,2,3 landed, sector 1 only its first 511 bytes (frame byte 1023 {new_b:#04x} -> {left:#04x}, old slot byte {old_b:#04x}); non-zero bytes after the frame {after_nonzero}"
        )
    } else {
        let cut = o + if recycled { 333 } else { 20 };
        assert!(cut % 512 != 0 && cut < o + l, "setup: a sub-sector cut inside the frame");
        let old_nonzero = pre[cut..o + l].iter().filter(|&&x| x != 0).count();
        img[cut..o + l].copy_from_slice(&pre[cut..o + l]);
        std::fs::write(&seg_path, &img).unwrap();
        format!(
            "{kind} slot {slot} epoch {epoch} (first recycle {reused:?}); final-2 frame {o} len {l} seq {seq} cut at byte {} (sector offset {}); restored {} old bytes ({old_nonzero} non-zero); non-zero bytes after the frame {after_nonzero}",
            cut - o,
            cut % 512,
            o + l - cut
        )
    };
    let b = SpawnedSingleNode::start(&bin, data_dir, "walsub-node").await;
    assert!(b.banner.contains("ready in"), "restart over a sub-sector cut of the final frame must truncate and start: {}", b.banner);
    let mut got = Vec::new();
    for name in ["walsub-final-1", "walsub-final-2"] {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), ca, admin).await;
        got.push(code);
    }
    let (code_new, body_new) = raw_https_post_json(b.api_addr, CMS, ca, admin, &walr3_cm("walsub-append", "YQ==")).await;
    b.stop_gracefully().await;
    let b = SpawnedSingleNode::start(&bin, data_dir, "walsub-node").await;
    assert!(b.banner.contains("ready in"), "restart after the post-truncation append: {}", b.banner);
    let mut got2 = Vec::new();
    for name in ["walsub-final-1", "walsub-append"] {
        let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), ca, admin).await;
        got2.push(code);
    }
    b.stop_gracefully().await;
    println!(
        "R5 SUBSECTOR {kind}: result final-1/final-2 after the cut {got:?}; append -> {code_new}; final-1/append after a second restart {got2:?}; {planted}"
    );
    assert_eq!(got, vec![200, 404], "truncation at the cut final frame drops only final-2");
    assert_eq!(code_new, 201, "the truncated log accepts an append: {body_new}");
    assert_eq!(got2, vec![200, 200], "the append replays after a restart");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_subsector_cut_fresh_slot_truncates_and_appends() {
    walr5_subsector_case(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r5_subsector_cut_recycled_slot_truncates_and_appends() {
    walr5_subsector_case(true, false).await;
}

/// wal-proof r6 (verification only), audit R5-A1: 4-sector final frame, sector 1 lands only its first 511 bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r6_a1_sector1_partial_fresh_slot_truncates_and_appends() {
    walr5_subsector_case(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r6_a1_sector1_partial_recycled_slot_truncates_and_appends() {
    walr5_subsector_case(true, true).await;
}

/// wal-proof r6 (verification only, never lands), audit R5-A3: two crashes over one slot.
///
/// Crash 1: large writes first fill the active slot `S` until about 150 KiB are left, then `walr6-cm-1..5` and
/// `walr6-cm-6` (12 KiB binaryData) are acknowledged and the process is SIGKILLed. cm-6's multi-block frame is then
/// planted as a torn append of which only ONE block landed: the block inside its value, holding a complete CRC-valid
/// frame image of the same epoch (seq/index one past cm-6's, the records of cm-5); every other block of the frame is
/// what the fresh slot held (zero). Recovery must truncate (cm-6 gone). The next appends are 600 KiB ConfigMaps that do
/// not fit in what is left of `S`, so they go into the next slot and the stale image stays in `S`'s data region.
///
/// Crash 2: `S` is copied once the active slot moved past it (a sealed chain segment: nothing writes it until it is
/// retired). Large writes then continue until the ring compacts and retires `S` (its header is zeroed or replaced, seen
/// by busy polling block 0); the process is SIGKILLed at once and `S` is planted as a retirement cut: the sealed copy
/// with only the first 20 bytes of its header zeroed (a byte prefix of the zeroing write landed). The reopen must
/// start with every acknowledged write and without cm-6, accept an append, and a second reopen must replay it.
///
/// The retirement is timed by watching the slot: up to 3 attempts (fresh data dirs); when none catches `S` retired
/// with its old life still recoverable (header zero, or a new header with no first frame yet), the result is
/// NOT_COVERED (the test passes; the workflow reports it, never PASS).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r6_a3_embedded_image_then_retirement_header_cut_truncates() {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, encode_frame, peek_frame_len};
    use std::os::unix::fs::FileExt as _;
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const ATTEMPTS: u32 = 3;
    const LANDED: usize = 20;
    const BIG_RAW: usize = 614_400;
    let (bin, _old) = walr3_bins();
    let big = "QUFB".repeat(BIG_RAW / 3);
    let cm_json = |i: usize, extra: &str| {
        format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"walr6-cm-{i}","namespace":"default"}},"data":{{"k":"walr6-acked-{i}"}}{extra}}}"#
        )
    };
    let le64 = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let mut covered = false;
    for a in 0..ATTEMPTS {
        let dir = walk_tmp();
        let data_dir = dir.path();
        let wal_dir = data_dir.join("store").join("wal");
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr6-node").await;
        assert!(b.banner.contains("ready in"), "{}", b.banner);
        let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let (ca, cert, key) = (kc.ca_cert_pem.clone(), kc.client_cert_pem.clone(), kc.client_key_pem.clone());
        let admin = Some((cert.as_str(), key.as_str()));
        let mut acked: Vec<String> = Vec::new();
        let mut k = 0usize;
        // ---- fill S: big writes until < BIGF + 300 KiB is left, then one filler down to about 150 KiB ----
        let mut bigf = 0usize;
        loop {
            let (s0, _, room0, _) = walr5_room(&wal_dir);
            if bigf > 0 && room0 < bigf + 300 * 1024 {
                break;
            }
            k += 1;
            let name = format!("walr6-big-{k}");
            let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm(&name, &big)).await;
            assert_eq!(code, 201, "create {name}: {}", body.chars().take(200).collect::<String>());
            acked.push(name);
            let (s1, _, room1, _) = walr5_room(&wal_dir);
            if s1 == s0 && room0 > room1 {
                bigf = room0 - room1;
            }
            assert!(k < 40, "setup: no big-frame size measured within 40 writes");
        }
        let (slot_s, ep_s, room, _) = walr5_room(&wal_dir);
        let want = room.saturating_sub(150 * 1024);
        if want > 16 * 1024 {
            // stored bytes per raw value byte = bigf / BIG_RAW; leave 8 KiB for record overhead
            let raw = (want.saturating_sub(8 * 1024) as u128 * BIG_RAW as u128 / bigf as u128) as usize / 3 * 3;
            let (code, body) =
                raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm("walr6-filler", &"QUFB".repeat(raw / 3))).await;
            assert_eq!(code, 201, "create walr6-filler: {}", body.chars().take(200).collect::<String>());
            acked.push("walr6-filler".to_string());
        }
        for i in 1..=6 {
            let extra = if i == 6 { format!(r#","binaryData":{{"b":"{}"}}"#, "QUFB".repeat(4096)) } else { String::new() };
            let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &cm_json(i, &extra)).await;
            assert_eq!(code, 201, "create walr6-cm-{i}: {body}");
        }
        drop(b); // crash 1 (SIGKILL)
        let (s_now, ep_now, room_after, _) = walr5_room(&wal_dir);
        assert_eq!((s_now, ep_now), (slot_s, ep_s), "setup: cm-1..6 landed in S (slot {slot_s}); room left {room_after}");
        let seg_s = wal_dir.join(format!("seg-{slot_s:04}.wal"));
        let mut img = std::fs::read(&seg_s).unwrap();
        let chain = walr4_chain(&img, ep_s);
        let pos_of = |img: &[u8], i: usize| -> usize {
            let needle = format!("walr6-acked-{i}");
            chain
                .iter()
                .position(|f| img[f.0..f.0 + f.1].windows(needle.len()).any(|w| w == needle.as_bytes()))
                .unwrap_or_else(|| panic!("cm-{i} frame in S"))
        };
        let (p5, p6) = (pos_of(&img, 5), pos_of(&img, 6));
        assert_eq!(p6, chain.len() - 1, "setup: cm-6 is S's last frame");
        let (o, l, epoch, seq6, idx6, _) = chain[p6];
        let raw_run = img[o..o + l].windows(BLOCK).position(|w| w.iter().all(|&x| x == b'A'));
        let b64_run = img[o..o + l].windows(BLOCK).position(|w| w.chunks(4).all(|c| c == b"QUFB" || c.len() < 4));
        let run = raw_run.or(b64_run).expect("cm-6 value run in its frame") + o;
        let q = run.div_ceil(BLOCK) * BLOCK;
        assert!(q > o && q + BLOCK <= o + l, "setup: a whole block inside cm-6's value");
        let (o5, ..) = chain[p5];
        let plen5 = u32::from_le_bytes(img[o5 + 32..o5 + 36].try_into().unwrap()) as usize;
        let rc5 = u32::from_le_bytes(img[o5 + 36..o5 + 40].try_into().unwrap());
        let payload5 = img[o5 + FRAME_HEADER_LEN..o5 + FRAME_HEADER_LEN + plen5].to_vec();
        let mut image = vec![0u8; BLOCK];
        let n = encode_frame(&mut image, epoch, seq6 + 1, idx6 + 1, rc5, &payload5).expect("frame image");
        assert_eq!(n, BLOCK, "one-block frame image");
        img[o..q].fill(0);
        img[q..q + BLOCK].copy_from_slice(&image);
        img[q + BLOCK..o + l].fill(0);
        std::fs::write(&seg_s, &img).unwrap();
        let crash1 = format!(
            "S = slot {slot_s} epoch {ep_s}; cm-6 frame {o} len {l} (blocks {}..{}) seq {seq6} index {idx6}; only block {} landed = CRC-valid image seq {} index {}; room after cm-6 {room_after}; big frame {bigf}",
            o / BLOCK,
            (o + l) / BLOCK,
            q / BLOCK,
            seq6 + 1,
            idx6 + 1
        );
        // ---- recovery 1: truncate, then appends go into the next slot ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr6-node").await;
        assert!(b.banner.contains("ready in"), "restart after crash 1 (torn append, one block landed) must truncate and start: {}; {crash1}", b.banner);
        let mut got1 = Vec::new();
        for i in 1..=6 {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr6-cm-{i}"), &ca, admin).await;
            got1.push(code);
        }
        assert_eq!(got1, vec![200, 200, 200, 200, 200, 404], "crash 1 truncates only cm-6; {crash1}");
        let mut moved = 0u32;
        loop {
            let (s, ..) = walr5_room(&wal_dir);
            if s != slot_s {
                break;
            }
            moved += 1;
            assert!(moved <= 3, "setup: the appends after crash 1 did not move to the next slot; {crash1}");
            k += 1;
            let name = format!("walr6-big-{k}");
            let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm(&name, &big)).await;
            assert_eq!(code, 201, "create {name}: {}", body.chars().take(200).collect::<String>());
            acked.push(name);
        }
        let sealed = std::fs::read(&seg_s).unwrap();
        assert!(
            decode_segment_header(&sealed[..BLOCK]).is_some_and(|h| h.epoch == ep_s),
            "setup: S still holds its epoch-{ep_s} header after the move"
        );
        let stale_left = sealed[q..q + BLOCK] == image[..];
        // ---- crash 2: keep writing until S is retired, SIGKILL at once ----
        let fresh = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (addr, f2, ca2, cert2, key2, big2) = (b.api_addr, fresh.clone(), ca.clone(), cert.clone(), key.clone(), big.clone());
        let base = k;
        let writer = tokio::spawn(async move {
            let mut j = base;
            loop {
                j += 1;
                let name = format!("walr6-big-{j}");
                let (code, _) =
                    raw_https_post_json(addr, CMS, &ca2, Some((cert2.as_str(), key2.as_str())), &walr3_cm(&name, &big2)).await;
                if code == 201 {
                    f2.lock().unwrap().push(name);
                }
            }
        });
        let seg_w = seg_s.clone();
        let changed = tokio::task::spawn_blocking(move || {
            let end = Instant::now() + Duration::from_secs(180);
            let mut hdr = vec![0u8; BLOCK];
            while Instant::now() < end {
                if let Ok(f) = std::fs::File::open(&seg_w) {
                    if f.read_exact_at(&mut hdr, 0).is_ok() && !decode_segment_header(&hdr).is_some_and(|h| h.epoch == ep_s) {
                        return true;
                    }
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            false
        })
        .await
        .unwrap_or(false);
        drop(b); // crash 2 (SIGKILL)
        writer.abort();
        let _ignored = writer.await;
        acked.extend(std::mem::take(&mut *fresh.lock().unwrap()));
        let now = std::fs::read(&seg_s).unwrap();
        let h_now = decode_segment_header(&now[..BLOCK]);
        let zero_hdr = now[..BLOCK].iter().all(|&x| x == 0);
        let new_first = h_now.as_ref().is_some_and(|h| {
            h.epoch != ep_s && peek_frame_len(&now[BLOCK..BLOCK + FRAME_HEADER_LEN]).is_some() && le64(&now, BLOCK + 8) == h.epoch
        });
        let new_hdr = h_now.as_ref().is_some_and(|h| h.epoch != ep_s);
        let (in_window, kind) = if !changed {
            (false, "not retired within 180 s")
        } else if zero_hdr {
            (true, "header zeroed (retired)")
        } else if new_hdr && !new_first {
            (true, "new header, no first frame yet")
        } else if new_first {
            (false, "reactivated with a first frame (too late)")
        } else {
            (false, "header neither zero nor a new epoch")
        };
        println!(
            "R6 A3 attempt {a}: {crash1}; after crash 1 {got1:?}; stale image left in sealed S: {stale_left}; crash 2 kill state: {kind} (in window {in_window}); {} acked",
            acked.len()
        );
        if !in_window {
            continue;
        }
        assert_eq!(now.len(), sealed.len(), "setup: S's file length unchanged");
        let mut planted = sealed.clone();
        planted[..LANDED].fill(0);
        std::fs::write(&seg_s, &planted).unwrap();
        covered = true;
        // ---- reopen, append, reopen ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr6-node").await;
        assert!(
            b.banner.contains("ready in"),
            "reopen after a retirement cut of S's header (first {LANDED} bytes zeroed over the sealed life) must start: {}",
            b.banner
        );
        let mut lost = Vec::new();
        for name in &acked {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), &ca, admin).await;
            if code != 200 {
                lost.push(format!("{name}:{code}"));
            }
        }
        let mut got2 = Vec::new();
        for i in 1..=6 {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr6-cm-{i}"), &ca, admin).await;
            got2.push(code);
        }
        let (code_new, body_new) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm("walr6-append", "YQ==")).await;
        b.stop_gracefully().await;
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr6-node").await;
        assert!(b.banner.contains("ready in"), "second reopen after the post-cut append: {}", b.banner);
        let (code_app, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr6-append"), &ca, admin).await;
        let (code_last, _) = raw_https_get(b.api_addr, &format!("{CMS}/{}", acked.last().unwrap()), &ca, admin).await;
        b.stop_gracefully().await;
        println!(
            "R6 A3: result cm-1..6 after crash 2 {got2:?}; lost {lost:?}; append -> {code_new}; append/last acked after a second reopen [{code_app}, {code_last}]"
        );
        assert!(lost.is_empty(), "acknowledged writes lost after crash 2: {lost:?}");
        assert_eq!(got2, vec![200, 200, 200, 200, 200, 404], "cm-6 stays gone (no stale image replayed), cm-1..5 kept");
        assert_eq!(code_new, 201, "the reopened log accepts an append: {body_new}");
        assert_eq!((code_app, code_last), (200, 200), "the append replays after a second reopen");
        break;
    }
    if !covered {
        println!("R6 A3: result NOT_COVERED: no attempt caught S retired with its sealed life recoverable ({ATTEMPTS} attempts)");
    }
}

// ---- Verification only (wal-proof r7, never lands): RC16FA-01 r6 audit2 blockers R6-A1 / R6-A2. ----

/// Block 0 of `path` (`None` when unreadable or short).
fn walr7_block0(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt as _;
    let mut b = vec![0u8; rk_wal::frame::BLOCK];
    let f = std::fs::File::open(path).ok()?;
    f.read_exact_at(&mut b, 0).ok()?;
    Some(b)
}

/// Short description of a block-0 image against the old life's epoch `ep_old`.
fn walr7_desc(b0: &[u8], ep_old: u64) -> String {
    match rk_wal::frame::decode_segment_header(b0) {
        Some(h) if h.epoch == ep_old => format!("OLD header (epoch {ep_old})"),
        Some(h) => format!("header epoch {} slot {}", h.epoch, h.slot),
        None if b0.iter().all(|&x| x == 0) => "zero".to_string(),
        None => format!("no header ({} non-zero bytes, first 8 {:02x?})", b0.iter().filter(|&&x| x != 0).count(), &b0[..8]),
    }
}

/// wal-proof r7 (verification only, never lands), audit R6-A1: retirement cut, then a reactivation cut after 4 bytes.
///
/// A compacted ring: `walr7-mut` (data k=walr7-v1) is acknowledged in the first slot `S`, 600 KiB writes move the
/// active slot past `S`, and `walr7-mut` is updated to walr7-v2 (that update lives in a later slot). `S` is copied
/// sealed. Writes continue until the ring retires `S` (block 0 no longer its header, seen by busy polling); SIGKILL at
/// once; `S` is planted as a RETIREMENT CUT mid-header: the sealed copy with only its first 4 bytes zeroed.
/// Restart 1 must start with every acknowledged write (walr7-mut = v2).
/// Writes then continue until `S` is REACTIVATED (block 0 decodes to a header of a new epoch), SIGKILL at once, and
/// `S` is planted as a REACTIVATION CUT after 4 bytes: block 0 = what it held just before the header write (the last
/// block 0 the poller saw) with the new header's first 4 bytes landed. When the header is written over the
/// retirement-cut block (not over a durably zeroed one), those 4 bytes restore the old header.
/// Restart 2 must start with every acknowledged write and walr7-mut = v2 (no stale life replayed), accept an append,
/// and restart 3 must replay it.
///
/// Up to 3 attempts (fresh data dirs); both kills must land in their window (retired with the sealed life recoverable;
/// reactivated with no first frame yet), else the result is NOT_COVERED (the test passes; the workflow reports it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r7_a1_retirement_cut_then_reactivation_4byte_cut_keeps_acked() {
    use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, peek_frame_len};
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const ATTEMPTS: u32 = 3;
    const LANDED1: usize = 4; // retirement cut: bytes of the zeroing write that landed
    const LANDED2: usize = 4; // reactivation cut: bytes of the new header that landed
    const BIG_RAW: usize = 614_400;
    let (bin, _old) = walr3_bins();
    let big = "QUFB".repeat(BIG_RAW / 3);
    let le64 = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let mut covered = false;
    for a in 0..ATTEMPTS {
        let dir = walk_tmp();
        let data_dir = dir.path();
        let wal_dir = data_dir.join("store").join("wal");
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(b.banner.contains("ready in"), "{}", b.banner);
        let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let (ca, cert, key) = (kc.ca_cert_pem.clone(), kc.client_cert_pem.clone(), kc.client_key_pem.clone());
        let admin = Some((cert.as_str(), key.as_str()));
        let mut acked: Vec<String> = Vec::new();
        let mut k = 0usize;
        let mut_json = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"walr7-mut","namespace":"default"},"data":{"k":"walr7-v1"}}"#;
        let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, mut_json).await;
        assert_eq!(code, 201, "create walr7-mut: {body}");
        let (slot_s, ep_s, _, _) = walr5_room(&wal_dir);
        loop {
            let (s, ..) = walr5_room(&wal_dir);
            if s != slot_s {
                break;
            }
            k += 1;
            let name = format!("walr7-big-{k}");
            let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm(&name, &big)).await;
            assert_eq!(code, 201, "create {name}: {}", body.chars().take(200).collect::<String>());
            acked.push(name);
            assert!(k < 40, "setup: the active slot never moved past slot {slot_s} within 40 writes");
        }
        let (code, body) = raw_https_method_body(
            b.api_addr,
            "PATCH",
            &format!("{CMS}/walr7-mut"),
            &ca,
            admin,
            "application/merge-patch+json",
            r#"{"data":{"k":"walr7-v2"}}"#,
        )
        .await;
        assert_eq!(code, 200, "update walr7-mut to v2: {body}");
        let seg_s = wal_dir.join(format!("seg-{slot_s:04}.wal"));
        let sealed = std::fs::read(&seg_s).unwrap();
        assert!(
            decode_segment_header(&sealed[..BLOCK]).is_some_and(|h| h.epoch == ep_s),
            "setup: S (slot {slot_s}) still holds its epoch-{ep_s} header once sealed"
        );
        // ---- kill 1: keep writing until S is retired ----
        let fresh = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (addr, f2, ca2, cert2, key2, big2) = (b.api_addr, fresh.clone(), ca.clone(), cert.clone(), key.clone(), big.clone());
        let base = k + 1000;
        let writer = tokio::spawn(async move {
            let mut j = base;
            loop {
                j += 1;
                let name = format!("walr7-big-{j}");
                let (code, _) =
                    raw_https_post_json(addr, CMS, &ca2, Some((cert2.as_str(), key2.as_str())), &walr3_cm(&name, &big2)).await;
                if code == 201 {
                    f2.lock().unwrap().push(name);
                }
            }
        });
        let seg_w = seg_s.clone();
        let changed = tokio::task::spawn_blocking(move || {
            let end = Instant::now() + Duration::from_secs(180);
            while Instant::now() < end {
                if walr7_block0(&seg_w).is_some_and(|h| !decode_segment_header(&h).is_some_and(|h| h.epoch == ep_s)) {
                    return true;
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            false
        })
        .await
        .unwrap_or(false);
        drop(b); // kill 1 (SIGKILL)
        writer.abort();
        let _ignored = writer.await;
        acked.extend(std::mem::take(&mut *fresh.lock().unwrap()));
        let now = std::fs::read(&seg_s).unwrap();
        let h_now = decode_segment_header(&now[..BLOCK]);
        let zero_hdr = now[..BLOCK].iter().all(|&x| x == 0);
        let new_first = h_now.as_ref().is_some_and(|h| {
            h.epoch != ep_s && peek_frame_len(&now[BLOCK..BLOCK + FRAME_HEADER_LEN]).is_some() && le64(&now, BLOCK + 8) == h.epoch
        });
        let new_hdr = h_now.as_ref().is_some_and(|h| h.epoch != ep_s);
        let (in1, kind1) = if !changed {
            (false, "not retired within 180 s")
        } else if zero_hdr {
            (true, "header zeroed (retired)")
        } else if new_hdr && !new_first {
            (true, "new header, no first frame yet")
        } else if new_first {
            (false, "reactivated with a first frame (too late)")
        } else {
            (false, "header neither zero nor a new epoch")
        };
        println!("R7 A1 attempt {a}: S = slot {slot_s} epoch {ep_s}; kill 1: {kind1} (in window {in1}); {} acked", acked.len());
        if !in1 || now.len() != sealed.len() {
            continue;
        }
        let mut planted1 = sealed.clone();
        planted1[..LANDED1].fill(0);
        std::fs::write(&seg_s, &planted1).unwrap();
        // ---- restart 1 ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(
            b.banner.contains("ready in"),
            "restart 1 after a retirement cut of S (first {LANDED1} header bytes zeroed over the sealed life) must start: {}",
            b.banner
        );
        let mut lost1 = Vec::new();
        for name in &acked {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), &ca, admin).await;
            if code != 200 {
                lost1.push(format!("{name}:{code}"));
            }
        }
        let (code_m1, body_m1) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-mut"), &ca, admin).await;
        assert!(lost1.is_empty(), "acknowledged writes lost after restart 1: {lost1:?}");
        assert!(code_m1 == 200 && body_m1.contains(r#""k":"walr7-v2""#), "walr7-mut after restart 1 must be v2: {code_m1} {body_m1}");
        let b0_after1 = walr7_block0(&seg_s).unwrap_or_default();
        let ep_start = decode_segment_header(&b0_after1).map(|h| h.epoch);
        // ---- kill 2: keep writing until S is reactivated (a header of a new epoch), track the block 0 before it ----
        let fresh = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (addr, f2, ca2, cert2, key2, big2) = (b.api_addr, fresh.clone(), ca.clone(), cert.clone(), key.clone(), big.clone());
        let base = k + 5000;
        let writer = tokio::spawn(async move {
            let mut j = base;
            loop {
                j += 1;
                let name = format!("walr7-big-{j}");
                let (code, _) =
                    raw_https_post_json(addr, CMS, &ca2, Some((cert2.as_str(), key2.as_str())), &walr3_cm(&name, &big2)).await;
                if code == 201 {
                    f2.lock().unwrap().push(name);
                }
            }
        });
        let (seg_w, start_b0) = (seg_s.clone(), b0_after1.clone());
        let seen = tokio::task::spawn_blocking(move || {
            let end = Instant::now() + Duration::from_secs(240);
            let mut last = start_b0;
            while Instant::now() < end {
                if let Some(cur) = walr7_block0(&seg_w) {
                    if decode_segment_header(&cur).is_some_and(|h| h.epoch != ep_s && Some(h.epoch) != ep_start) {
                        return Some((last, cur));
                    }
                    last = cur;
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            None
        })
        .await
        .unwrap_or(None);
        drop(b); // kill 2 (SIGKILL)
        writer.abort();
        let _ignored = writer.await;
        acked.extend(std::mem::take(&mut *fresh.lock().unwrap()));
        let Some((before_hdr, new_b0)) = seen else {
            println!("R7 A1 attempt {a}: S not reactivated within 240 s after restart 1 (block 0 after restart 1: {})", walr7_desc(&b0_after1, ep_s));
            continue;
        };
        let now2 = std::fs::read(&seg_s).unwrap();
        let h2 = decode_segment_header(&now2[..BLOCK]);
        let first2 = h2.as_ref().is_some_and(|h| {
            peek_frame_len(&now2[BLOCK..BLOCK + FRAME_HEADER_LEN]).is_some() && le64(&now2, BLOCK + 8) == h.epoch
        });
        let new_ep = decode_segment_header(&new_b0).map(|h| h.epoch).unwrap_or(0);
        println!(
            "R7 A1 attempt {a}: block 0 after restart 1: {}; before the reactivation write: {}; reactivated epoch {new_ep}; first frame on disk at kill 2: {first2}",
            walr7_desc(&b0_after1, ep_s),
            walr7_desc(&before_hdr, ep_s)
        );
        if first2 || before_hdr.len() != BLOCK || new_b0.len() != BLOCK {
            continue; // too late (the activation's first frame landed) or block 0 unreadable
        }
        let mut planted2 = now2.clone();
        planted2[..BLOCK].copy_from_slice(&before_hdr);
        planted2[..LANDED2].copy_from_slice(&new_b0[..LANDED2]);
        let restored = decode_segment_header(&planted2[..BLOCK]).is_some_and(|h| h.epoch == ep_s);
        std::fs::write(&seg_s, &planted2).unwrap();
        covered = true;
        // ---- restart 2, append, restart 3 ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(
            b.banner.contains("ready in"),
            "restart 2 after a reactivation cut of S ({LANDED2} header bytes landed; planted block 0: {}) must start: {}",
            walr7_desc(&planted2[..BLOCK], ep_s),
            b.banner
        );
        let mut lost = Vec::new();
        for name in &acked {
            let (code, _) = raw_https_get(b.api_addr, &format!("{CMS}/{name}"), &ca, admin).await;
            if code != 200 {
                lost.push(format!("{name}:{code}"));
            }
        }
        let (code_m2, body_m2) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-mut"), &ca, admin).await;
        let m2_v2 = code_m2 == 200 && body_m2.contains(r#""k":"walr7-v2""#);
        let (code_new, body_new) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm("walr7-append", "YQ==")).await;
        b.stop_gracefully().await;
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(b.banner.contains("ready in"), "restart 3 after the post-cut append: {}", b.banner);
        let (code_app, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-append"), &ca, admin).await;
        let (code_m3, body_m3) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-mut"), &ca, admin).await;
        b.stop_gracefully().await;
        println!(
            "R7 A1: result old header restored on disk by the 4-byte cut: {restored}; {} acked, lost {lost:?}; walr7-mut v2 after restart 2: {m2_v2}; append -> {code_new}; after restart 3 append {code_app} mut {code_m3}",
            acked.len()
        );
        assert!(lost.is_empty(), "acknowledged writes lost after the reactivation cut: {lost:?}");
        assert!(m2_v2, "walr7-mut must stay v2 (a stale life replayed?): {code_m2} {body_m2}");
        assert_eq!(code_new, 201, "the reopened log accepts an append: {body_new}");
        assert_eq!(code_app, 200, "the append replays after restart 3");
        assert!(code_m3 == 200 && body_m3.contains(r#""k":"walr7-v2""#), "walr7-mut after restart 3 must be v2: {code_m3} {body_m3}");
        break;
    }
    if !covered {
        println!("R7 A1: result NOT_COVERED: no attempt caught both the retirement and the reactivation of S in window ({ATTEMPTS} attempts)");
    }
}

/// wal-proof r7 (verification only, never lands), audit R6-A2: torn first noop, then an idle retirement cut.
///
/// A fresh single voter is started and SIGKILLed as soon as its first WAL segment holds one complete chain frame
/// (busy polling the first 64 KiB of every slot). An attempt counts only when exactly one chain frame is on disk after
/// the kill; that frame (the first entry the voter wrote) is planted torn: zeroed from its middle to its end.
/// Restart 1 must start (the torn first frame truncates: an empty segment at floor 0). One ConfigMap is written, then
/// the node stays idle up to 40 s while every slot's block 0 is polled; at the first header change (a retirement or
/// an activation) it is SIGKILLed. When a slot that had a header is now zeroed (or carries a new header without a
/// first frame), that slot is planted as a RETIREMENT CUT: its pre-idle image with only the first 20 header bytes
/// zeroed. Restart 2 must succeed with the ConfigMap, accept an append, and restart 3 must replay it.
///
/// Up to 10 first-boot attempts; when no attempt reaches a retirement in window, the result is NOT_COVERED (the test
/// passes; the workflow reports it, never PASS).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fa_01_r7_a2_torn_first_noop_then_idle_retirement_cut_restarts() {
    use rk_wal::frame::{BLOCK, decode_segment_header};
    use std::io::Read as _;
    const CMS: &str = "/api/v1/namespaces/default/configmaps";
    const ATTEMPTS: u32 = 10;
    const LANDED: usize = 20;
    let (bin, _old) = walr3_bins();
    let mut covered = false;
    let mut shapes = Vec::new();
    for a in 0..ATTEMPTS {
        let dir = walk_tmp();
        let data_dir = dir.path();
        let wal_dir = data_dir.join("store").join("wal");
        let mut child = std::process::Command::new(&bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
                "--wal-segment-mib=4",
                "--wal-slots=4",
                "--node-name=walr7-node",
            ])
            .arg(format!("--data-dir={}", data_dir.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));
        let wd = wal_dir.clone();
        let hit = tokio::task::spawn_blocking(move || {
            let end = Instant::now() + Duration::from_secs(30);
            let mut buf = vec![0u8; 64 * 1024];
            while Instant::now() < end {
                if let Ok(rd) = std::fs::read_dir(&wd) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if !p.extension().is_some_and(|x| x == "wal") {
                            continue;
                        }
                        let Ok(mut f) = std::fs::File::open(&p) else { continue };
                        let n = f.read(&mut buf).unwrap_or(0);
                        if n < 2 * BLOCK {
                            continue;
                        }
                        if let Some(h) = decode_segment_header(&buf[..BLOCK]) {
                            if !walr4_chain(&buf[..n], h.epoch).is_empty() {
                                return true;
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_micros(50));
            }
            false
        })
        .await
        .unwrap_or(false);
        let _ignored = child.kill();
        let _ignored = child.wait();
        // the segment(s) on disk after the kill
        let mut segs = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&wal_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.extension().is_some_and(|x| x == "wal") {
                    continue;
                }
                let img = std::fs::read(&p).unwrap_or_default();
                if let Some(h) = img.get(..BLOCK).and_then(decode_segment_header) {
                    let chain = walr4_chain(&img, h.epoch);
                    segs.push((p, img, h.epoch, chain));
                }
            }
        }
        let shape = format!("hit {hit}; segments with a header {}; chain frames {:?}", segs.len(), segs.iter().map(|s| s.3.len()).collect::<Vec<_>>());
        shapes.push(shape.clone());
        if !hit || segs.len() != 1 || segs[0].3.len() != 1 {
            println!("R7 A2 attempt {a}: first boot kill out of window ({shape})");
            continue;
        }
        let (seg_path, mut img, epoch, chain) = segs.pop().unwrap();
        let (o, l, _, seq, idx, rc) = chain[0];
        let cut = o + l / 2;
        img[cut..o + l].fill(0);
        std::fs::write(&seg_path, &img).unwrap();
        let torn = format!("first frame at {o} len {l} epoch {epoch} seq {seq} index {idx} records {rc}, zeroed from {cut}");
        // ---- restart 1 (torn first frame truncates), one write ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(b.banner.contains("ready in"), "restart 1 after a torn first frame ({torn}) must truncate and start: {}", b.banner);
        let kc_yaml = std::fs::read_to_string(data_dir.join("admin.kubeconfig")).unwrap();
        let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
        let (ca, cert, key) = (kc.ca_cert_pem.clone(), kc.client_cert_pem.clone(), kc.client_key_pem.clone());
        let admin = Some((cert.as_str(), key.as_str()));
        let (code, body) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm("walr7-a2-cm", "YQ==")).await;
        assert_eq!(code, 201, "create walr7-a2-cm after restart 1: {body}");
        let (before, _) = walr5_heads(&wal_dir);
        let mut pre = std::collections::BTreeMap::new();
        for &(slot, _) in &before {
            let p = wal_dir.join(format!("seg-{slot:04}.wal"));
            pre.insert(slot, std::fs::read(&p).unwrap());
        }
        // ---- idle: SIGKILL at the first header change ----
        let changed = walr5_watch(&wal_dir, &before, Duration::from_secs(40)).await;
        drop(b); // SIGKILL
        let (in_window, kind, desc) = walr5_kill_state(&wal_dir, &before);
        println!("R7 A2 attempt {a}: {torn}; heads after restart 1 + write {before:?}; idle change seen {changed}; kill state {kind} (in window {in_window}): {desc}");
        let (after, _) = walr5_heads(&wal_dir);
        // a slot that had a header before the idle window and has none now, or a new epoch over it
        let target = before.iter().find(|bh| !after.iter().any(|ah| ah == *bh)).map(|bh| bh.0);
        let Some(slot_x) = target.filter(|_| in_window) else {
            continue;
        };
        let p = wal_dir.join(format!("seg-{slot_x:04}.wal"));
        let mut planted = pre[&slot_x].clone();
        if std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0) != planted.len() {
            println!("R7 A2 attempt {a}: slot {slot_x} length changed across the idle window; out of window");
            continue;
        }
        planted[..LANDED].fill(0);
        std::fs::write(&p, &planted).unwrap();
        covered = true;
        // ---- restart 2, append, restart 3 ----
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(
            b.banner.contains("ready in"),
            "restart 2 after an idle retirement cut of slot {slot_x} (first {LANDED} header bytes zeroed; {torn}) must start: {}",
            b.banner
        );
        let (code_cm, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-a2-cm"), &ca, admin).await;
        let (code_new, body_new) = raw_https_post_json(b.api_addr, CMS, &ca, admin, &walr3_cm("walr7-a2-append", "YQ==")).await;
        b.stop_gracefully().await;
        let b = SpawnedSingleNode::start(&bin, data_dir, "walr7-node").await;
        assert!(b.banner.contains("ready in"), "restart 3 after the post-cut append: {}", b.banner);
        let (code_app, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-a2-append"), &ca, admin).await;
        let (code_cm3, _) = raw_https_get(b.api_addr, &format!("{CMS}/walr7-a2-cm"), &ca, admin).await;
        b.stop_gracefully().await;
        println!("R7 A2: result slot {slot_x} retirement cut ({kind}); cm after restart 2 {code_cm}; append -> {code_new}; after restart 3 append {code_app} cm {code_cm3}");
        assert_eq!(code_cm, 200, "the acknowledged ConfigMap survives the idle retirement cut");
        assert_eq!(code_new, 201, "the reopened log accepts an append: {body_new}");
        assert_eq!((code_app, code_cm3), (200, 200), "append and ConfigMap replay after restart 3");
        break;
    }
    if !covered {
        println!("R7 A2: result NOT_COVERED: no attempt reached an idle retirement in window after a torn first frame ({ATTEMPTS} attempts; first-boot kills {shapes:?})");
    }
}
