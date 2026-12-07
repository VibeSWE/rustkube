//! `storagemigration.k8s.io/v1` `StorageVersionMigrations` (KEP-4192, GA and
//! default-on upstream in v1.37) through the shipped `SingleNodeServer`
//! entry point, over HTTPS with the admin kubeconfig:
//!
//! * discovery lists `storagemigration.k8s.io/v1` with
//!   `storageversionmigrations` and `storageversionmigrations/status`;
//! * the in-process storage version migrator (running as upstream's
//!   `system:controller:storage-version-migrator-controller`, granted by the
//!   V13 RBAC row) stamps `status.resourceVersion` and drives a migration of
//!   a served resource to `Succeeded=True` (`Running=False`), then leaves it
//!   alone;
//! * a migration of a resource the server does not serve ends `Failed=True`
//!   without a resource version.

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
    let handle = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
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

    // Finished: the controller does not write it again.
    let before = done["metadata"]["resourceVersion"].clone();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_, again) = get(svm_path("svm-configmaps")).await;
    assert_eq!(again["metadata"]["resourceVersion"], before, "{again}");

    // --- a resource the server does not serve: Failed=True ---------------
    post(svm_json("svm-unknown", "surface.invalid", "widgets")).await;
    wait_until("svm-unknown to fail", || async {
        let (code, o) = get(svm_path("svm-unknown")).await;
        code == 200 && condition_is(&o, "Failed", "True")
    })
    .await;
    let (_, failed) = get(svm_path("svm-unknown")).await;
    assert!(condition(&failed, "Succeeded").is_none(), "{failed}");
    assert!(
        failed["status"]["resourceVersion"]
            .as_str()
            .is_none_or(str::is_empty),
        "{failed}"
    );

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
