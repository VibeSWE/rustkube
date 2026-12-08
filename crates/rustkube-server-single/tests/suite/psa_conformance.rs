//! Pod Security admission, conformance log/controller checks, admission config
//! and APF startup failures through the shipped HTTPS entry point.

use super::*;

/// PodSecurity admission audit annotations (`enforce-policy` and
/// `audit-violations`) reach the shipped `AuditRecord` and JSON-lines audit
/// log file for BOTH allowed and denied Pod requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_audit_annotations_reach_shipped_audit_log_for_allowed_and_denied_requests() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("psa-audit.jsonl");
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.audit_log_path = Some(audit_path.clone());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let ns_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "psa-audit-e2e",
            "labels": {
                "pod-security.kubernetes.io/enforce": "baseline",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted"
            }
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces",
        &ca_pem,
        admin,
        &ns_body,
    )
    .await;
    assert_eq!(st, 201, "create namespace: {body}");

    // Ensure `default` ServiceAccount exists before Pod creation.
    let sa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "default", "namespace": "psa-audit-e2e"}
    })
    .to_string();
    let (st, _) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/serviceaccounts",
        &ca_pem,
        admin,
        &sa_body,
    )
    .await;
    assert!(st == 201 || st == 409, "ensure default SA: {st}");

    // 1. Allowed Pod (passes baseline, violates restricted audit).
    let allowed_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "allowed-pod"},
        "spec": {
            "automountServiceAccountToken": false,
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/pods",
        &ca_pem,
        admin,
        &allowed_pod,
    )
    .await;
    assert_eq!(st, 201, "allowed pod: {body}");

    // 2. Denied Pod (violates baseline enforce AND restricted audit).
    let denied_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "denied-pod"},
        "spec": {
            "hostNetwork": true,
            "automountServiceAccountToken": false,
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces/psa-audit-e2e/pods",
        &ca_pem,
        admin,
        &denied_pod,
    )
    .await;
    assert_eq!(st, 403, "denied pod: {body}");

    // Verify both records in the shipped JSON-lines audit log file.
    let raw_log = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<serde_json::Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for expected_code in [201u64, 403u64] {
        let matched = events.iter().find(|e| {
            e["namespace"] == "psa-audit-e2e"
                && e["resource"] == "pods"
                && e["verb"] == "create"
                // The scheduler's `pods/binding` create is also a 201 on the
                // allowed Pod; only the Pod create itself carries PSA annotations.
                && e["subresource"].as_str().unwrap_or_default().is_empty()
                && e["statusCode"] == expected_code
        });
        let ev = matched.unwrap_or_else(|| {
            panic!("missing audit event for statusCode={expected_code} in {events:?}")
        });
        assert_eq!(
            ev["annotations"]["pod-security.kubernetes.io/enforce-policy"], "baseline:latest",
            "statusCode={expected_code}: {ev}"
        );
        let viol = ev["annotations"]["pod-security.kubernetes.io/audit-violations"]
            .as_str()
            .unwrap_or_default();
        assert!(
            viol.contains("would violate PodSecurity \"restricted:latest\""),
            "statusCode={expected_code}: {ev}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// C.1 end-to-end through the real shipped HTTPS server: completed (`Succeeded`
/// and `Failed`) pods retain exited container records & logs so `pods/log`
/// returns `200 OK` (both via retained records and via confined disk fallback
/// after runtime eviction), and deleting the pod cleans up both runtime records
/// and `<data>/logs/<ns>_<pod>_<uid>` on disk (returning `404` thereafter).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn conformance_c1_completed_pods_log_retention_fallback_and_delete_cleanup() {
    use rustkube_rt::crilog::{CriLog, RotationPolicy};
    use std::time::SystemTime;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-retain-node".to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let log_root = dir.path().join("logs");
    let policy = RotationPolicy {
        max_size: 4096,
        max_files: 4,
    };

    for (pod_name, exit_code, expected_phase, expected_line) in [
        ("done-ok", 0, "Succeeded", "completed-ok-output"),
        ("done-fail", 1, "Failed", "completed-fail-output"),
    ] {
        let mut p = sample_pod("default", pod_name);
        p.0.spec.restart_policy = "Never".to_owned();
        remote
            .create_typed(&ctx, &p, &CreateOptions::default())
            .await
            .unwrap();
        let running =
            wait_for_pod_running(&remote, &ctx, "default", pod_name, Duration::from_secs(10)).await;
        let uid = running.metadata.uid.clone();
        let (cid, log_path) = running_app_attempt(&handle, &uid, 0).await;
        let mut log0 = CriLog::open(&log_root, &log_path, policy).unwrap();
        write_cri_lines(&mut log0, SystemTime::now(), &[expected_line.to_owned()]);
        drop(log0);

        // Terminate the container and wait for the pod to reach Succeeded / Failed.
        handle
            .fake_kubelet()
            .unwrap()
            .runtime
            .crash(&cid, exit_code);
        wait_until(
            &format!("pod {pod_name} reaches {expected_phase}"),
            || async {
                remote
                    .get_typed::<PodObj>(
                        &ctx,
                        NamespaceScope::namespaced("default"),
                        pod_name,
                        &GetOptions::default(),
                    )
                    .await
                    .ok()
                    .is_some_and(|p| p.0.status.phase == expected_phase)
            },
        )
        .await;

        let url = format!("/api/v1/namespaces/default/pods/{pod_name}/log");

        // 1. Served from retained exited container record while pod exists.
        let (code, body) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(
            code, 200,
            "{pod_name} ({expected_phase}) log via retained record failed: {code} {body:?}"
        );
        assert_eq!(body, format!("{expected_line}\n"));

        // 2. Evict runtime sandbox/container record: confined disk fallback STILL serves 200.
        rk_kubelet::runtime::PodRuntime::remove_sandbox(
            handle.fake_kubelet().unwrap().runtime.as_ref(),
            &uid,
        )
        .await
        .unwrap();
        let (code2, body2) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(
            code2, 200,
            "{pod_name} ({expected_phase}) log via disk fallback failed: {code2} {body2:?}"
        );
        assert_eq!(body2, format!("{expected_line}\n"));

        // 3. Delete pod -> API gone, disk log directory cleaned up, `pods/log` returns 404.
        remote
            .delete_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                pod_name,
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        wait_until(&format!("pod {pod_name} deleted"), || async {
            remote
                .get_typed::<PodObj>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    pod_name,
                    &GetOptions::default(),
                )
                .await
                .is_err()
        })
        .await;
        let pod_log_dir = log_root.join(format!("default_{pod_name}_{uid}"));
        wait_until(&format!("{pod_name} log dir cleaned"), || async {
            !pod_log_dir.exists()
        })
        .await;
        let (code3, _) = raw_https_get(addr, &url, &ca, Some(admin)).await;
        assert_eq!(code3, 404, "deleted pod {pod_name} must return 404");
    }

    handle.shutdown().await.unwrap();
}

/// Astra R2 P1-2: `--psa-exempt-namespaces` (here set via
/// `ServerConfig::psa_exemptions`) reaches the shipped HTTPS admission chain:
/// a privileged Pod is admitted in an exempt `enforce=restricted` namespace and
/// denied (403) in an identical non-exempt namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_namespace_exemption_applies_through_shipped_https_entry_point() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.psa_exemptions
        .namespaces
        .insert("psa-exempt-e2e".to_owned());

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let privileged_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "privileged"},
        "spec": {
            "hostNetwork": true,
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "c",
                "image": "busybox",
                "securityContext": {"privileged": true}
            }]
        }
    })
    .to_string();

    for (ns, want) in [("psa-exempt-e2e", 201_u16), ("psa-enforced-e2e", 403)] {
        let ns_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"}
            }
        })
        .to_string();
        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            "/api/v1/namespaces",
            &ca_pem,
            admin,
            &ns_body,
        )
        .await;
        assert_eq!(st, 201, "create namespace {ns}: {body}");
        let sa_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "default", "namespace": ns}
        })
        .to_string();
        let (st, _) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
            &ca_pem,
            admin,
            &sa_body,
        )
        .await;
        assert!(st == 201 || st == 409, "ensure default SA in {ns}: {st}");

        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods"),
            &ca_pem,
            admin,
            &privileged_pod,
        )
        .await;
        assert_eq!(st, want, "privileged pod in {ns}: {body}");
        if want == 403 {
            assert!(
                body.contains("violates PodSecurity") && body.contains("restricted:latest"),
                "non-exempt denial must come from PodSecurity: {body}"
            );
        }
    }
    handle.shutdown().await.unwrap();
}

/// E2 smoke test: `SingleNodeServer` emits concise structured startup,
/// shutdown, and controller failure log entries (without flooding stdout/stderr).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn conformance_e2_controller_startup_shutdown_and_failure_logs() {
    use rustkube_server_single::log::{self, LogLevel};

    let mark = log::cursor();
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = "log-smoke-node".to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let startup_entries = log::entries_since(mark);
    for component in [
        "apiserver",
        "rbac-syncer",
        "node-controller",
        "default-sa-controller",
        "scheduler",
        "controller-manager",
        "kubelet",
    ] {
        assert!(
            startup_entries.iter().any(|e| {
                e.level == LogLevel::Info && e.component == component && e.event == "started"
            }),
            "expected started log for {component}, got: {startup_entries:?}"
        );
    }
    assert!(
        startup_entries.iter().any(|e| {
            e.component == "controller-manager"
                && e.event == "started"
                && e.detail.contains("deployment-controller")
        }),
        "controller-manager start log should list enabled controllers: {startup_entries:?}"
    );
    assert!(
        startup_entries
            .iter()
            .any(|e| e.component == "kubelet" && e.event == "ready"),
        "expected kubelet ready log: {startup_entries:?}"
    );

    let stop_mark = log::cursor();
    handle.shutdown().await.unwrap();
    let stop_entries = log::entries_since(stop_mark);
    for component in ["kubelet", "controller-manager", "scheduler", "rbac-syncer"] {
        assert!(
            stop_entries.iter().any(|e| {
                e.level == LogLevel::Info && e.component == component && e.event == "stopped"
            }),
            "expected stopped log for {component}, got: {stop_entries:?}"
        );
    }

    // Failure log check: an RBAC syncer initial load error emits a WARN `init_failed` log.
    struct FailOnceRbacSource {
        store: rk_raft_store::RaftStore,
        failed: std::sync::atomic::AtomicBool,
    }
    impl rustkube_server_single::controllers::RbacSnapshotSource for FailOnceRbacSource {
        async fn load_snapshot(
            &self,
        ) -> Result<
            (rk_authz::RbacObjectCache, rk_store_api::Revision),
            rustkube_server_single::ServerError,
        > {
            if !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(rustkube_server_single::ServerError::new(
                    rustkube_server_single::ErrorKind::Storage,
                    "injected transient rbac load error",
                ));
            }
            rustkube_server_single::authz::load_rbac_snapshot_from_store(&self.store).await
        }
    }

    let fail_mark = log::cursor();
    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = ServerConfig::for_tests(dir2.path());
    cfg2.node_name = "log-fail-node".to_owned();
    let ctl = rk_informer::ShutdownController::new();
    let handle2 =
        SingleNodeServer::start_with_rbac_source(cfg2, ctl.signal(), |store| FailOnceRbacSource {
            store: store.clone(),
            failed: std::sync::atomic::AtomicBool::new(false),
        })
        .await
        .unwrap();
    let fail_entries = log::entries_since(fail_mark);
    assert!(
        fail_entries.iter().any(|e| {
            e.level == LogLevel::Warn
                && e.component == "rbac-syncer"
                && e.event == "init_failed"
                && e.detail.contains("injected transient rbac load error")
        }),
        "expected rbac-syncer init_failed warn log, got: {fail_entries:?}"
    );
    handle2.shutdown().await.unwrap();
}

/// F-045 fixture: the `ValidatingAdmissionPolicy` (+ binding) that denies
/// creating or updating a `ConfigMap` labeled [`F045_LABEL`].
pub(super) const F045_LABEL: &str = "f045-deny";
const F045_DENY_MESSAGE: &str = "f045: labeled ConfigMap denied";
const F045_CMS: &str = "/api/v1/namespaces/default/configmaps";

/// Creates the F-045 deny policy + binding through HTTPS as `creds`.
pub(super) async fn f045_create_deny_policy(
    addr: SocketAddr,
    ca: &str,
    creds: Option<(&str, &str)>,
) {
    let policy = serde_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "f045-deny-labeled"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [""], "apiVersions": ["v1"],
                "operations": ["CREATE", "UPDATE"], "resources": ["configmaps"]
            }]},
            "validations": [{
                "expression": format!(
                    "!has(object.metadata.labels) || !('{F045_LABEL}' in object.metadata.labels)"
                ),
                "message": F045_DENY_MESSAGE
            }]
        }
    });
    let binding = serde_json::json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "f045-deny-labeled"},
        "spec": {"policyName": "f045-deny-labeled", "validationActions": ["Deny"]}
    });
    for (path, body) in [
        ("validatingadmissionpolicies", policy),
        ("validatingadmissionpolicybindings", binding),
    ] {
        let path = format!("/apis/admissionregistration.k8s.io/v1/{path}");
        let (code, text) = raw_https_post_json(addr, &path, ca, creds, &body.to_string()).await;
        assert_eq!(code, 201, "create {path}: {text}");
    }
}

/// POSTs ConfigMap `name` (labeled [`F045_LABEL`] when `labeled`).
pub(super) async fn f045_post_cm(
    addr: SocketAddr,
    ca: &str,
    creds: Option<(&str, &str)>,
    name: &str,
    labeled: bool,
) -> (u16, String) {
    let mut cm =
        serde_json::json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}});
    if labeled {
        cm["metadata"]["labels"][F045_LABEL] = serde_json::Value::from("true");
    }
    raw_https_post_json(addr, F045_CMS, ca, creds, &cm.to_string()).await
}

/// Asserts ConfigMap `name` does not exist (`GET` `404`).
pub(super) async fn f045_assert_absent(
    addr: SocketAddr,
    ca: &str,
    creds: Option<(&str, &str)>,
    name: &str,
) {
    let (code, text) = raw_https_get(addr, &format!("{F045_CMS}/{name}"), ca, creds).await;
    assert_eq!(code, 404, "ConfigMap {name} must be absent: {text}");
}

/// While admission is degraded, an authorized writer's labeled AND unlabeled
/// ConfigMap creates are refused with `503` on every attempt (spread over the
/// degraded window), and neither object exists afterwards.
pub(super) async fn f045_assert_writes_refused(
    addr: SocketAddr,
    ca: &str,
    creds: Option<(&str, &str)>,
) {
    for attempt in 0..3 {
        for (name, labeled) in [("f045-labeled", true), ("f045-plain", false)] {
            let (code, text) = f045_post_cm(addr, ca, creds, name, labeled).await;
            assert_eq!(
                code, 503,
                "attempt {attempt}: degraded {name} create must fail closed: {text}"
            );
            assert!(
                text.contains("admission configuration"),
                "attempt {attempt}: {text}"
            );
            f045_assert_absent(addr, ca, creds, name).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Once `/readyz` is `200`, the deny policy rejects the labeled ConfigMap (object
/// absent) while the unlabeled one is created.
pub(super) async fn f045_assert_policy_enforced(
    addr: SocketAddr,
    ca: &str,
    creds: Option<(&str, &str)>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let (code, _) = raw_https_get(addr, "/readyz", ca, creds).await;
        if code == 200 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "/readyz never 200 after repair ({code})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (code, text) = f045_post_cm(addr, ca, creds, "f045-labeled", true).await;
    assert!(
        matches!(code, 403 | 422),
        "labeled ConfigMap must be denied by policy ({code}): {text}"
    );
    assert!(text.contains(F045_DENY_MESSAGE), "{text}");
    f045_assert_absent(addr, ca, creds, "f045-labeled").await;
    let (code, text) = f045_post_cm(addr, ca, creds, "f045-plain", false).await;
    assert_eq!(code, 201, "unlabeled ConfigMap after repair: {text}");
}

/// P1-6 / F-045 integration regression: a corrupt stored admissionregistration
/// object at startup keeps `SingleNodeServer` unready (`/readyz` 503) without
/// publishing a partial snapshot AND refuses every ordinary write (the valid
/// deny policy is not installed, so nothing may be admitted without it) until
/// the corrupt entry is removed; afterwards the deny policy is enforced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_admission_config_keeps_server_unready_until_repaired() {
    use rk_apiserver::registry::VALIDATINGADMISSIONPOLICIES;
    use rk_store_api::{BatchOp, BatchTxnRequest, KvStore as _};

    let dir = tempfile::tempdir().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());

    // 1. Clean first boot: create the valid deny VAP + binding, then store 1
    //    corrupt VAP next to them.
    let handle = SingleNodeServer::start(cfg.clone()).await.unwrap();
    assert!(handle.is_ready());
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin_creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    f045_create_deny_policy(handle.local_addr(), &ca_pem, admin_creds).await;
    let corrupt_key = VALIDATINGADMISSIONPOLICIES.key("", "corrupt-pol");
    handle
        .store()
        .batch_txn(BatchTxnRequest::new(vec![BatchOp::put(
            corrupt_key.clone(),
            b"\xff\xff not protobuf".to_vec(),
        )]))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    // 2. Restart with corrupt admission entry: server MUST boot unready with
    //    no partial admission snapshot installed, and refuse ordinary writes.
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert!(
        !handle.is_ready(),
        "corrupt admission config at startup must keep server unready"
    );
    assert!(!handle.admission_syncer_healthy().load(Ordering::Acquire));
    assert!(
        !handle.pipeline().admission_hooks().active(),
        "corrupt startup must not install a partial admission snapshot"
    );
    let addr = handle.local_addr();
    let (code, body) = raw_https_get(addr, "/readyz", &ca_pem, admin_creds).await;
    assert_eq!(code, 503, "expected /readyz 503 while corrupt: {body}");
    f045_assert_writes_refused(addr, &ca_pem, admin_creds).await;

    // 3. Delete the corrupt entry: syncer decodes the complete clean snapshot,
    //    installs the valid policy, bringup flips `/readyz` to 200 and the
    //    policy (not the degraded gate) now decides.
    handle
        .store()
        .batch_txn(BatchTxnRequest::new(vec![BatchOp::delete(corrupt_key)]))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !handle.is_ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server never became ready after corrupt admission entry was deleted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(handle.admission_syncer_healthy().load(Ordering::Acquire));
    assert!(handle.pipeline().admission_hooks().active());
    f045_assert_policy_enforced(addr, &ca_pem, admin_creds).await;
    handle.shutdown().await.unwrap();
}

/// D-1: Shipped-server proof that a Windows-OS Pod admitted by PSA in a
/// `restricted` namespace is scheduled to the Linux node and rejected by the
/// in-process kubelet with `phase=Failed`, `reason=PodOSNotSupported`, exact
/// upstream message, Warning event, and zero sandboxes/containers created
/// (upstream `pkg/kubelet/lifecycle/predicate.go:140-146,299-305`,
/// `pkg/kubelet/kubelet.go:2640-2648,2919-2931`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pod_os_windows_rejected_by_in_process_kubelet_through_shipped_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery check through the shipped HTTPS server.
    let (st, disc) = raw_https_get(handle.local_addr(), "/api/v1", &ca_pem, admin).await;
    assert_eq!(st, 200, "discovery /api/v1: {disc}");
    assert!(
        disc.contains("\"name\":\"pods\""),
        "discovery must list pods: {disc}"
    );

    let ns = "pod-os-restricted-e2e";
    let ns_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": ns,
            "labels": {"pod-security.kubernetes.io/enforce": "restricted"}
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        "/api/v1/namespaces",
        &ca_pem,
        admin,
        &ns_body,
    )
    .await;
    assert_eq!(st, 201, "create restricted namespace: {body}");

    let sa_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "default", "namespace": ns}
    })
    .to_string();
    let (st, _) = raw_https_post_json(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
        &ca_pem,
        admin,
        &sa_body,
    )
    .await;
    assert!(st == 201 || st == 409, "ensure default SA: {st}");

    // Windows-OS Pod skips Linux-only restricted PSA checks (matching upstream)
    // and is admitted by the API server, then rejected by the Linux kubelet.
    let win_pod = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "win-pod"},
        "spec": {
            "os": {"name": "windows"},
            "automountServiceAccountToken": false,
            "securityContext": {"runAsNonRoot": true},
            "containers": [{"name": "c", "image": "busybox"}]
        }
    })
    .to_string();
    let (st, body) = raw_https_post_json(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/pods"),
        &ca_pem,
        admin,
        &win_pod,
    )
    .await;
    assert_eq!(st, 201, "windows pod admitted by PSA: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let pod_uid = created["metadata"]["uid"].as_str().unwrap().to_owned();

    // Wait for the scheduler + in-process Linux kubelet to reject the pod.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let pod_json = loop {
        let (st, body) = raw_https_get(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods/win-pod"),
            &ca_pem,
            admin,
        )
        .await;
        assert_eq!(st, 200, "get win-pod: {body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        if v["status"]["phase"] == "Failed" {
            break v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for kubelet PodOSNotSupported rejection; last pod: {v}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    assert!(
        !pod_json["spec"]["nodeName"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "pod must have been scheduled to the node: {pod_json}"
    );
    assert_eq!(pod_json["status"]["phase"], "Failed");
    assert_eq!(pod_json["status"]["reason"], "PodOSNotSupported");
    assert_eq!(
        pod_json["status"]["message"],
        "Pod was rejected: Failed to admit pod as the OS field doesn't match node OS"
    );
    assert!(
        pod_json["status"]["containerStatuses"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "rejected pod must have no containerStatuses: {pod_json}"
    );

    // Confirm the runtime never created a sandbox or container for the rejected pod.
    let fake = handle.fake_kubelet().expect("fake kubelet handles");
    let ops = fake.runtime.ops();
    assert!(
        ops.iter().all(|o| !o.op.contains(&pod_uid)),
        "rejected pod must never reach runtime: {ops:?}"
    );
    assert!(
        fake.runtime
            .containers()
            .iter()
            .all(|c| c.pod_uid != pod_uid),
        "rejected pod must create zero containers"
    );

    // Confirm Warning Event with reason PodOSNotSupported was emitted.
    let (st, ev_body) = raw_https_get(
        handle.local_addr(),
        &format!("/api/v1/namespaces/{ns}/events"),
        &ca_pem,
        admin,
    )
    .await;
    assert_eq!(st, 200, "list events: {ev_body}");
    let ev_list: serde_json::Value = serde_json::from_str(&ev_body).unwrap();
    let items = ev_list["items"].as_array().unwrap();
    assert!(
        items.iter().any(|e| {
            e["involvedObject"]["uid"] == pod_uid
                && e["type"] == "Warning"
                && e["reason"] == "PodOSNotSupported"
                && e["message"] == "Failed to admit pod as the OS field doesn't match node OS"
        }),
        "expected Warning PodOSNotSupported event, got: {items:?}"
    );

    handle.shutdown().await.unwrap();
}

/// D-2: Shipped-server proof that `procMount: Unmasked` with `hostUsers: false`
/// is denied (403) under `restricted` PSA while allowed (201) under `baseline`
/// (upstream `k8s.io/pod-security-admission@v0.37.3/policy/check_procMount_restricted.go:40-56`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn psa_proc_mount_unmasked_with_host_users_false_through_shipped_https() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let ca_pem = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    let (st, disc) = raw_https_get(handle.local_addr(), "/api/v1", &ca_pem, admin).await;
    assert_eq!(st, 200, "discovery /api/v1: {disc}");
    assert!(disc.contains("\"name\":\"pods\""));

    let pod_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "userns-unmasked"},
        "spec": {
            "hostUsers": false,
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "seccompProfile": {"type": "RuntimeDefault"}
            },
            "containers": [{
                "name": "c",
                "image": "busybox",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]},
                    "procMount": "Unmasked"
                }
            }]
        }
    })
    .to_string();

    for (ns, level, want) in [
        ("psa-procmount-restricted", "restricted", 403_u16),
        ("psa-procmount-baseline", "baseline", 201_u16),
    ] {
        let ns_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {"pod-security.kubernetes.io/enforce": level}
            }
        })
        .to_string();
        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            "/api/v1/namespaces",
            &ca_pem,
            admin,
            &ns_body,
        )
        .await;
        assert_eq!(st, 201, "create namespace {ns}: {body}");

        let sa_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "default", "namespace": ns}
        })
        .to_string();
        let (st, _) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
            &ca_pem,
            admin,
            &sa_body,
        )
        .await;
        assert!(st == 201 || st == 409, "ensure default SA in {ns}: {st}");

        let (st, body) = raw_https_post_json(
            handle.local_addr(),
            &format!("/api/v1/namespaces/{ns}/pods"),
            &ca_pem,
            admin,
            &pod_body,
        )
        .await;
        assert_eq!(st, want, "userns procMount=Unmasked in {ns}: {body}");
        if want == 403 {
            let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            let msg = err_json["message"].as_str().unwrap_or_default();
            let expected = "procMount (container \"c\" must not set securityContext.procMount to \"Unmasked\")";
            assert!(
                msg.contains("violates PodSecurity \"restricted:latest\"")
                    && msg.contains(expected),
                "unexpected 403 body: {body}"
            );
        }
    }

    handle.shutdown().await.unwrap();
}

/// Astra R1 P1-3: startup MUST fail before opening HTTPS if the initial
/// persisted APF policy load fails (e.g. a corrupt persisted `FlowSchema`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apf_startup_fails_when_initial_persisted_policy_load_fails() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let corrupt_key = b"/registry/flowschemas/corrupt-apf-entry";
    handle
        .store()
        .txn(TxnRequest::put(
            corrupt_key.as_slice(),
            b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
        ))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let mut restart_cfg = ServerConfig::for_tests(dir.path());
    restart_cfg.storage = StorageMode::Durable;
    let err = SingleNodeServer::start(restart_cfg)
        .await
        .expect_err("startup must fail when initial persisted APF policy load fails");
    assert_eq!(err.kind(), ErrorKind::Server);
    assert!(
        err.message().contains("initial APF policy load"),
        "unexpected startup error: {err}"
    );
}
