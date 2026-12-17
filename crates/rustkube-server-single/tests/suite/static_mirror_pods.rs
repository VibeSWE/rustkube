//! End-to-end static pod + MirrorPod integration test against the real
//! single-node API server (`NodeRestriction` admission, `Node` authorizer,
//! `ServiceAccount` admission, `/configz`, and HTTPS `pods/log` streaming).

use super::*;

#[tokio::test]
async fn static_pod_passes_real_node_restriction_publishes_configz_and_streams_logs() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    std::fs::create_dir_all(&manifest_dir).unwrap();

    let mut cfg = ServerConfig::for_tests(dir.path().join("data"));
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "localhost".to_owned();
    cfg.pod_manifest_path = Some(manifest_dir.clone());
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let addr = handle.local_addr();
    let kubelet_addr = handle.kubelet_addr().expect("kubelet endpoint");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    // 1. `/configz` publishes `staticPodPath` matching `--pod-manifest-path`.
    let (cz_code, cz_body) = raw_https_get(kubelet_addr, "/configz", &ca, Some(admin)).await;
    assert_eq!(cz_code, 200, "configz: {cz_body}");
    let cz: serde_json::Value = serde_json::from_str(&cz_body).unwrap();
    assert_eq!(
        cz["kubeletconfig"]["staticPodPath"].as_str(),
        Some(manifest_dir.to_string_lossy().as_ref())
    );

    // 2. Write a static pod manifest on disk and wait for mirror pod admitted by
    //    real `NodeRestriction` + `Node` authorizer to reach Running!
    let mirror_name = "static-e2e-localhost";
    let yaml = "\
apiVersion: v1
kind: Pod
metadata:
  name: static-e2e
  namespace: default
spec:
  containers:
  - name: test
    image: registry.local/nginx:1
  restartPolicy: Always
";
    let manifest_file = manifest_dir.join("default-static-e2e.yaml");
    std::fs::write(&manifest_file, yaml).unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    let mirror = loop {
        if let Ok(p) = remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                mirror_name,
                &GetOptions::default(),
            )
            .await
        {
            if p.0.status.phase == "Running" {
                break p.0;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for mirror pod {mirror_name} to be Running"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // 3. Verify real API server admission invariants + upstream `validateMirrorPod` fields.
    let node = remote
        .get_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "localhost",
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0;
    let ann = mirror.metadata.annotations.as_ref().expect("annotations");
    let hash = ann.get("kubernetes.io/config.hash").expect("config.hash");
    assert_eq!(
        ann.get("kubernetes.io/config.mirror"),
        Some(hash),
        "config.mirror must match config.hash"
    );
    assert_eq!(
        ann.get("kubernetes.io/config.source").map(String::as_str),
        Some("file")
    );
    assert_eq!(mirror.metadata.owner_references.len(), 1);
    let owner = &mirror.metadata.owner_references[0];
    assert_eq!(owner.api_version, "v1");
    assert_eq!(owner.kind, "Node");
    assert_eq!(owner.name, "localhost");
    assert_eq!(owner.uid, node.metadata.uid);
    assert_eq!(owner.controller, Some(true));
    assert_eq!(mirror.metadata.generation, 1);
    assert_eq!(mirror.status.observed_generation, 0);
    assert!(
        mirror.spec.service_account_name.is_empty(),
        "ServiceAccount admission must not mutate mirror pod serviceAccountName"
    );

    // 4. `GET /api/v1/namespaces/default/pods/<mirror>/log?container=test` translates
    //    `mirror_uid -> static_uid` and streams container logs over HTTPS.
    let log_path = format!("/api/v1/namespaces/default/pods/{mirror_name}/log?container=test");
    let (log_code, log_body) = raw_https_get(addr, &log_path, &ca, Some(admin)).await;
    assert_eq!(
        log_code, 200,
        "GET {log_path} must succeed via mirror_uid -> static_uid translation: {log_body}"
    );
    assert!(!log_body.is_empty(), "expected non-empty log output");

    // 5. Removing the manifest deletes the mirror pod cleanly.
    std::fs::remove_file(&manifest_file).unwrap();
    let del_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                mirror_name,
                &GetOptions::default(),
            )
            .await
        {
            Err(e) if e.is_not_found() => break,
            _ => {}
        }
        assert!(
            Instant::now() < del_deadline,
            "timed out waiting for mirror pod {mirror_name} to disappear"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    handle.shutdown().await.unwrap();
}

/// Regression test for upstream `[sig-node] MirrorPod with EnvFiles`:
/// mirror pod names like `static-pod-envfiles-<uuid>-<node>` exceed 63 bytes
/// without dots (valid DNS-1123 subdomain <= 253 bytes) and must resolve
/// `GET /api/v1/namespaces/<ns>/pods/<mirror>/log?container=<c>` cleanly.
#[tokio::test]
async fn long_mirror_pod_name_over_63_bytes_streams_logs_over_https() {
    let dir = TempDir::new().unwrap();
    let manifest_dir = dir.path().join("manifests");
    std::fs::create_dir_all(&manifest_dir).unwrap();

    let node_name = "ip-10-0-139-48";
    let mut cfg = ServerConfig::for_tests(dir.path().join("data"));
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = node_name.to_owned();
    cfg.pod_manifest_path = Some(manifest_dir.clone());
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let addr = handle.local_addr();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());

    let static_name = "static-pod-envfiles-135500b2-0c05-42ba-80b1-5ba9310b6d4b";
    let mirror_name = format!("{static_name}-{node_name}");
    assert!(
        mirror_name.len() > 63 && !mirror_name.contains('.'),
        "mirror pod name must exceed 63 bytes without dots: {mirror_name}"
    );
    let yaml = format!(
        "\
apiVersion: v1
kind: Pod
metadata:
  name: {static_name}
  namespace: default
spec:
  containers:
  - name: use-envfile
    image: registry.local/busybox:1
  restartPolicy: Always
"
    );
    let manifest_file = manifest_dir.join("default-long-mirror.yaml");
    std::fs::write(&manifest_file, yaml).unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(p) = remote
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                &mirror_name,
                &GetOptions::default(),
            )
            .await
        {
            if p.0.status.phase == "Running" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for long mirror pod {mirror_name} to be Running"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let log_path =
        format!("/api/v1/namespaces/default/pods/{mirror_name}/log?container=use-envfile");
    let (log_code, log_body) = raw_https_get(addr, &log_path, &ca, Some(admin)).await;
    assert_eq!(
        log_code, 200,
        "GET {log_path} must succeed for 70-char mirror pod name: {log_body}"
    );
    assert!(!log_body.is_empty(), "expected non-empty log output");

    std::fs::remove_file(&manifest_file).unwrap();
    handle.shutdown().await.unwrap();
}
