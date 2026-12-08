//! `storagemigration.k8s.io/v1` `StorageVersionMigrations` (KEP-4192, GA and
//! default-on upstream in v1.37) through the shipped `SingleNodeServer`
//! entry point, over HTTPS with the admin kubeconfig:
//!
//! * discovery lists `storagemigration.k8s.io/v1` with
//!   `storageversionmigrations` and `storageversionmigrations/status`;
//! * the in-process storage version migrator (running as upstream's
//!   `system:controller:storage-version-migrator-controller`, granted by the
//!   V13 RBAC row) stamps `status.resourceVersion` and drives a migration of
//!   a served resource to `Succeeded=True` (`Running=False`) only after
//!   rewriting every existing object of it (a pre-existing ConfigMap's
//!   `resourceVersion` moves past the stamped one), then leaves it alone;
//! * a migration of a resource the server does not serve is NOT failed
//!   within upstream's one-minute discovery grace (`SVMController.sync`
//!   requeues while `CreationTimestamp.Add(time.Minute).After(now)`), so the
//!   v1.37 `StorageVersionMigration` CRUD conformance test -- a migration of
//!   the unserved core `foo` resource whose `status.conditions` it replaces
//!   by `PUT` / merge / strategic / JSON / apply patches of `/status` --
//!   never hits `Failed condition cannot be set to false once it is true`.
//!   (Failing it after the grace is covered by the controller-manager suite.)

use super::*;

const SVMS: &str = "/apis/storagemigration.k8s.io/v1/storageversionmigrations";

fn condition<'a>(obj: &'a serde_json::Value, ty: &str) -> Option<&'a serde_json::Value> {
    obj["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == ty)
}

fn condition_is(obj: &serde_json::Value, ty: &str, status: &str) -> bool {
    condition(obj, ty).is_some_and(|c| c["status"] == status)
}

fn svm_json(name: &str, group: &str, resource: &str) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "storagemigration.k8s.io/v1", "kind": "StorageVersionMigration",
        "metadata": {"name": name},
        "spec": {"resource": {"group": group, "resource": resource}}
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn storage_version_migrations_are_served_and_migrated() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();
    let ca = kc.ca_cert_pem.clone();
    let get = |path: String| {
        let ca = ca.clone();
        async move {
            let (code, body) = raw_https_get(addr, &path, &ca, creds).await;
            let json = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
            (code, json)
        }
    };
    let post = |body: serde_json::Value| {
        let ca = ca.clone();
        async move {
            let (code, text) = raw_https_post_json(addr, SVMS, &ca, creds, &body.to_string()).await;
            assert_eq!(code, 201, "POST {SVMS} {body}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        }
    };
    let svm_path = |name: &str| format!("{SVMS}/{name}");

    // --- discovery ----------------------------------------------------------
    let (code, apis) = get("/apis".to_owned()).await;
    assert_eq!(code, 200, "{apis}");
    let group = apis["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "storagemigration.k8s.io")
        .unwrap_or_else(|| panic!("storagemigration.k8s.io missing from /apis: {apis}"));
    assert_eq!(
        group["preferredVersion"]["groupVersion"],
        "storagemigration.k8s.io/v1"
    );
    let (code, gv) = get("/apis/storagemigration.k8s.io/v1".to_owned()).await;
    assert_eq!(code, 200, "{gv}");
    let mut names: Vec<(&str, bool)> = gv["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["name"].as_str().unwrap(), r["namespaced"] == true))
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            ("storageversionmigrations", false),
            ("storageversionmigrations/status", false)
        ]
    );

    // --- a served resource: Succeeded=True with a resource version ---------
    // A ConfigMap that predates the migration must be rewritten by it (the
    // API server never elides the migrator's writes as no-ops).
    let (code, text) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/configmaps",
        &ca,
        creds,
        &serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "svm-target"}, "data": {"k": "v"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(code, 201, "{text}");
    let rv_of = |o: &serde_json::Value| -> u64 {
        o["metadata"]["resourceVersion"]
            .as_str()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("no resourceVersion: {o}"))
    };
    let target_rv = rv_of(&serde_json::from_str(&text).unwrap());
    let created = post(svm_json("svm-configmaps", "", "configmaps")).await;
    assert!(
        created["metadata"]["namespace"].is_null(),
        "cluster-scoped: {created}"
    );
    wait_until("svm-configmaps to succeed", || async {
        let (code, o) = get(svm_path("svm-configmaps")).await;
        code == 200 && condition_is(&o, "Succeeded", "True")
    })
    .await;
    let (_, done) = get(svm_path("svm-configmaps")).await;
    let rv = done["status"]["resourceVersion"]
        .as_str()
        .unwrap_or_else(|| panic!("status.resourceVersion missing: {done}"));
    assert!(
        rv.parse::<u64>().is_ok_and(|n| n > 0),
        "status.resourceVersion must be a positive revision: {done}"
    );
    assert!(condition_is(&done, "Running", "False"), "{done}");
    assert!(condition(&done, "Failed").is_none(), "{done}");
    assert_eq!(
        condition(&done, "Succeeded").unwrap()["reason"],
        "StorageVersionMigrationSucceeded"
    );
    let (code, target) = get("/api/v1/namespaces/default/configmaps/svm-target".to_owned()).await;
    assert_eq!(code, 200, "{target}");
    let stamped: u64 = rv.parse().unwrap();
    assert!(
        rv_of(&target) > target_rv && rv_of(&target) > stamped,
        "the migration (stamped at {stamped}) did not rewrite svm-target (created at {target_rv}): {target}"
    );
    assert_eq!(target["data"]["k"], "v", "{target}");

    // Finished: the controller does not write it again.
    let before = done["metadata"]["resourceVersion"].clone();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, again) = get(svm_path("svm-configmaps")).await;
    assert_eq!(again["metadata"]["resourceVersion"], before, "{again}");

    // --- a resource the server does not serve: the conformance scenario --
    // `e2econformance.TestResource` for storagemigration.k8s.io/v1 (core
    // group, resource `foo`): within a minute of creation the migrator only
    // requeues, so every status write replacing `status.conditions` with a
    // lone `TestCondition` is accepted.
    post(svm_json("svm-unknown", "", "foo")).await;
    // Several controller passes (initial sync + discovery refresh).
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (code, pending) = get(svm_path("svm-unknown")).await;
    assert_eq!(code, 200, "{pending}");
    assert!(condition(&pending, "Failed").is_none(), "{pending}");
    assert!(condition(&pending, "Succeeded").is_none(), "{pending}");
    let status_path = format!("{}/status", svm_path("svm-unknown"));
    let cond = serde_json::json!({
        "type": "TestCondition", "status": "True", "reason": "TestReason",
        "message": "TestMessage", "lastTransitionTime": "2026-01-01T00:00:00Z"
    });
    let merge_body = serde_json::json!({"status": {"conditions": [cond]}}).to_string();
    let json_patch =
        serde_json::json!([{"op": "add", "path": "/status/conditions", "value": [cond]}])
            .to_string();
    // `createPatchObject`: apiVersion / kind / name copied from the object.
    let apply_body = serde_json::json!({
        "apiVersion": "storagemigration.k8s.io/v1", "kind": "StorageVersionMigration",
        "metadata": {"name": "svm-unknown"},
        "status": {"conditions": [cond]}
    })
    .to_string();
    let apply_path = format!("{status_path}?fieldManager=test-apply&force=true");
    for (path, content_type, body) in [
        (&status_path, "application/merge-patch+json", &merge_body),
        (
            &status_path,
            "application/strategic-merge-patch+json",
            &merge_body,
        ),
        (&status_path, "application/json-patch+json", &json_patch),
        (&apply_path, "application/apply-patch+yaml", &apply_body),
    ] {
        let (code, text) = raw_https_request_body(
            addr,
            "PATCH",
            path,
            &ca,
            creds,
            &[
                ("accept", "application/json"),
                ("content-type", content_type),
            ],
            Bytes::from(body.clone()),
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "PATCH {path} ({content_type}) {body}: {text}");
        let patched: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            condition_is(&patched, "TestCondition", "True"),
            "{content_type}: {patched}"
        );
        assert!(condition(&patched, "Failed").is_none(), "{patched}");
    }
    // `UpdateStatus` appending to the stored conditions.
    let (_, mut latest) = get(svm_path("svm-unknown")).await;
    latest["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "type": "TestCondition2", "status": "True", "reason": "TestReason",
            "message": "TestMessage", "lastTransitionTime": "2026-01-01T00:00:00Z"
        }));
    let (code, text) = raw_https_request_body(
        addr,
        "PUT",
        &status_path,
        &ca,
        creds,
        &[
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ],
        Bytes::from(latest.to_string()),
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "PUT {status_path}: {text}");

    // --- delete -------------------------------------------------------------
    for name in ["svm-configmaps", "svm-unknown"] {
        let (code, _) = raw_https_request(addr, "DELETE", &svm_path(name), &ca, creds, &[])
            .await
            .unwrap();
        assert_eq!(code, 200, "DELETE {name}");
    }
    wait_until("every migration to be gone", || async {
        get(SVMS.to_owned()).await.1["items"]
            .as_array()
            .is_some_and(Vec::is_empty)
    })
    .await;

    handle.shutdown().await.unwrap();
}

/// V13 uses upstream additive `Step::Reconcile` (`RemoveExtraSubjects=false`):
/// on upgrade from a v12 store, a pre-existing
/// `ClusterRoleBinding/system:controller:storage-version-migrator-controller`
/// naming another subject boots cleanly, keeps the extra subject, appends the
/// upstream `kube-system` ServiceAccount subject, and advances the marker to
/// latest (`v14`); when the operator sets `autoupdate: "false"`, both the
/// binding and role stay untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v13_reconciles_preexisting_binding_and_respects_autoupdate_false() {
    use std::collections::BTreeMap;

    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, KUBE_SYSTEM_SA_NAMESPACE, MIGRATION_V12_CSR_AUTOAPPROVE,
        ROLE_STORAGE_VERSION_MIGRATOR_CONTROLLER as ROLE,
        SA_STORAGE_VERSION_MIGRATOR_CONTROLLER as SA,
    };
    use rustkube_server_single::rbac_migration::latest_marker;

    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    // 1. Pre-existing binding with a custom subject + `autoupdate: "false"`:
    //    V13/V14 reconcile must leave it completely untouched.
    remote
        .delete_typed::<CrbObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let mut opt_out_ann = BTreeMap::new();
    opt_out_ann.insert(
        rk_authz::bootstrap::AUTOUPDATE_ANNOTATION.to_owned(),
        "false".to_owned(),
    );
    let opted_out = CrbObj(ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: ROLE.to_owned(),
            annotations: Some(opt_out_ann),
            ..ObjectMeta::default()
        },
        subjects: vec![rk_api_rbac::Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "custom-operator".to_owned(),
            namespace: String::new(),
        }],
        role_ref: rk_api_rbac::RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: ROLE.to_owned(),
        },
    });
    remote
        .create_typed(&ctx, &opted_out, &CreateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V12_CSR_AUTOAPPROVE.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    let h2 = SingleNodeServer::start(durable()).await.unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(h2.kubeconfig_path()).unwrap();
    let got_opted_out = remote2
        .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, ROLE, &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(
        got_opted_out.0.subjects, opted_out.0.subjects,
        "autoupdate=false binding must remain untouched"
    );
    assert_eq!(
        stored_value(h2.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(latest_marker().to_vec()),
    );

    // 2. Pre-existing binding WITHOUT autoupdate=false naming an extra subject:
    //    V13/V14 appends the upstream SA subject and keeps the extra subject.
    let mut normal = got_opted_out;
    normal.0.metadata.annotations = None;
    remote2
        .update_typed(&ctx, &normal, &UpdateOptions::default())
        .await
        .unwrap();
    h2.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V12_CSR_AUTOAPPROVE.to_vec(),
        ))
        .await
        .unwrap();
    h2.shutdown().await.unwrap();

    let h3 = SingleNodeServer::start(durable()).await.unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(h3.kubeconfig_path()).unwrap();
    let merged = remote3
        .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, ROLE, &GetOptions::default())
        .await
        .unwrap();
    assert!(
        merged
            .0
            .subjects
            .iter()
            .any(|s| s.kind == "User" && s.name == "custom-operator"),
        "reconcile must preserve existing custom subjects: {:?}",
        merged.0.subjects
    );
    assert!(
        merged.0.subjects.iter().any(|s| {
            s.kind == "ServiceAccount" && s.namespace == KUBE_SYSTEM_SA_NAMESPACE && s.name == SA
        }),
        "reconcile must append the upstream SA subject: {:?}",
        merged.0.subjects
    );
    assert_eq!(
        stored_value(h3.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(latest_marker().to_vec()),
    );
    h3.shutdown().await.unwrap();
}
