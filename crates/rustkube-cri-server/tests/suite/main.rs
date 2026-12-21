//! End-to-end CRI v1 interop and security tests for `rustkube-cri-server`.
//!
//! Connects a real `tonic`/`prost` `rustkube_cri_client::CriClient` over a live
//! Unix domain socket to our zero-`tonic`, bare-`hyper` `rustkube-cri-server`
//! and verifies:
//! - Socket permissions (`0600`) and fail-closed config validation
//! - Wire-compatible read-only `Version`, `Status`, `ListPodSandbox`,
//!   `PodSandboxStatus`, `ListContainers`, `ContainerStatus`, `ImageStatus`,
//!   `ListImages`
//! - Strict `PermissionDenied` on every mutating / exec / attach / pull RPC
//! - Per-connection `SO_PEERCRED` peer UID rejection before HTTP/2 framing

use std::fmt::Debug;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use rk_kubelet::fake::{FakeImages, FakeRuntime};
use rk_kubelet::runtime::{ContainerConfig, PodRuntime as _, SandboxConfig};
use rustkube_cri_client::{CriClient, CriEndpoint, CriError, CriTimeouts, proto as cri};
use rustkube_cri_server::{CriReadOnlyHandler, CriServerConfig, serve_readonly};

fn assert_permission_denied<T: Debug>(label: &str, res: Result<T, CriError>) {
    match res {
        Err(e) => {
            assert_eq!(
                e.code() as i32,
                7,
                "{label} must return PermissionDenied (7), got {:?} ({e})",
                e.code()
            );
        }
        Ok(val) => panic!("{label} must fail with PermissionDenied, got Ok({val:?})"),
    }
}

#[tokio::test]
async fn cri_readonly_server_interop_and_security_invariants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("cri.sock");

    // 1. Fail-closed config checks: world bits and relative paths rejected.
    let mut bad_mode = CriServerConfig::new(sock_path.clone());
    bad_mode.socket_mode = 0o666;
    let rt = Arc::new(FakeRuntime::default());
    let imgs = Arc::new(FakeImages::default());
    assert!(serve_readonly(&bad_mode, Arc::clone(&rt), Arc::clone(&imgs)).is_err());

    let bad_path = CriServerConfig::new("relative-cri.sock".into());
    assert!(serve_readonly(&bad_path, Arc::clone(&rt), Arc::clone(&imgs)).is_err());

    // 2. Seed FakeRuntime + FakeImages with a live sandbox, running container, and image.
    let sb_cfg = SandboxConfig {
        pod_uid: "pod-uid-123".to_owned(),
        name: "web-0".to_owned(),
        namespace: "default".to_owned(),
        ..SandboxConfig::default()
    };
    rt.create_sandbox(&sb_cfg).await.expect("create sandbox");
    let mut ctr_cfg = ContainerConfig::default();
    ctr_cfg.id = "pod-uid-123:app:0".to_owned();
    ctr_cfg.pod_uid = "pod-uid-123".to_owned();
    ctr_cfg.name = "app".to_owned();
    ctr_cfg.attempt = 0;
    ctr_cfg.env = vec![("SECRET_API_KEY".to_owned(), "super-secret-value".to_owned())];
    rt.create_container(&ctr_cfg)
        .await
        .expect("create container");
    rt.start_container(&ctr_cfg.id)
        .await
        .expect("start container");
    imgs.preload("docker.io/library/nginx:1.27");

    // 3. Start read-only CRI server with hardened 0600 permissions.
    let mut cfg = CriServerConfig::new(sock_path.clone());
    cfg.image_fs_root = Some(dir.path().to_path_buf());
    let handle = serve_readonly(&cfg, Arc::clone(&rt), Arc::clone(&imgs)).expect("serve_readonly");

    let mode = std::fs::metadata(&sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600, "socket must be strictly 0600 (got {mode:#o})");

    // 4. Connect a real tonic/prost CRI v1 client to the UDS.
    let endpoint = CriEndpoint::parse(&format!("cri:{}", sock_path.display())).expect("endpoint");
    let client = CriClient::connect(endpoint, CriTimeouts::default()).expect("connect");

    let ver = client.version().await.expect("Version RPC");
    assert_eq!(ver.runtime_name, "rustkube-rt");
    assert_eq!(ver.runtime_api_version, "v1");

    let status = client.status(false).await.expect("Status RPC");
    let conds = status.status.expect("RuntimeStatus").conditions;
    assert!(conds.iter().any(|c| c.r#type == "RuntimeReady" && c.status));

    let pods = client
        .list_pod_sandbox(None)
        .await
        .expect("ListPodSandbox RPC");
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].id, "pod-uid-123");
    assert_eq!(pods[0].metadata.as_ref().expect("meta").name, "web-0");

    let sb_status = client
        .pod_sandbox_status("pod-uid-123")
        .await
        .expect("PodSandboxStatus RPC");
    assert_eq!(sb_status.status.expect("status").id, "pod-uid-123");

    let ctrs = client
        .list_containers(None)
        .await
        .expect("ListContainers RPC");
    assert_eq!(ctrs.len(), 1);
    assert_eq!(ctrs[0].id, "pod-uid-123:app:0");
    assert_eq!(
        ctrs[0].state,
        cri::ContainerState::ContainerRunning as i32
    );

    let ctr_status = client
        .container_status("pod-uid-123:app:0")
        .await
        .expect("ContainerStatus RPC");
    assert_eq!(ctr_status.id, "pod-uid-123:app:0");
    assert_eq!(
        ctr_status.state,
        cri::ContainerState::ContainerRunning as i32
    );

    let img_status = client
        .image_status("docker.io/library/nginx:1.27")
        .await
        .expect("ImageStatus RPC");
    let img = img_status.expect("preloaded image");
    assert!(img.id.contains("nginx@sha256:"), "got {}", img.id);

    let listed_imgs = client
        .list_images(Some("docker.io/library/nginx:1.27"))
        .await
        .expect("ListImages RPC");
    assert_eq!(listed_imgs.len(), 1);

    // 5. Security invariant: EVERY mutating / exec / attach / portForward / pull RPC returns PermissionDenied.
    assert_permission_denied(
        "RunPodSandbox",
        client
            .run_pod_sandbox(cri::PodSandboxConfig::default(), "")
            .await,
    );
    assert_permission_denied(
        "StopPodSandbox",
        client.stop_pod_sandbox("pod-uid-123").await,
    );
    assert_permission_denied(
        "RemovePodSandbox",
        client.remove_pod_sandbox("pod-uid-123").await,
    );
    assert_permission_denied(
        "CreateContainer",
        client
            .create_container(cri::CreateContainerRequest::default())
            .await,
    );
    assert_permission_denied(
        "StartContainer",
        client.start_container("pod-uid-123:app:0").await,
    );
    assert_permission_denied(
        "StopContainer",
        client
            .stop_container("pod-uid-123:app:0", Duration::ZERO)
            .await,
    );
    assert_permission_denied(
        "RemoveContainer",
        client.remove_container("pod-uid-123:app:0").await,
    );
    assert_permission_denied(
        "ExecSync",
        client
            .exec_sync(
                "pod-uid-123:app:0",
                &["id".to_owned()],
                Duration::from_secs(5),
            )
            .await,
    );
    assert_permission_denied(
        "Exec",
        client.exec(cri::ExecRequest::default()).await,
    );
    assert_permission_denied(
        "Attach",
        client.attach(cri::AttachRequest::default()).await,
    );
    assert_permission_denied(
        "PortForward",
        client.port_forward("pod-uid-123", &[80]).await,
    );
    assert_permission_denied(
        "PullImage",
        client.pull_image("alpine:latest", None, None).await,
    );
    assert_permission_denied("RemoveImage", client.remove_image("alpine:latest").await);

    handle.shutdown(Duration::from_secs(2)).await;
    assert!(!sock_path.exists(), "socket must be unlinked on shutdown");

    // 6. Security invariant: SO_PEERCRED rejects unauthorized UIDs before HTTP/2.
    let denied_sock = dir.path().join("denied.sock");
    let handler = Arc::new(CriReadOnlyHandler::new(
        Arc::clone(&rt),
        Arc::clone(&imgs),
        "rustkube-rt".to_owned(),
        "0.1.0".to_owned(),
        None,
    ));
    let mut opts = rustkube_cri_server::ServeOptions::default();
    opts.socket_mode = Some(0o600);
    let denied_uid = rustix::process::geteuid().as_raw().wrapping_add(1);
    opts.peer_uid_allowlist = Some(Arc::from([denied_uid]));
    let denied_handle =
        rk_csi_node::server::serve_uds_with(&denied_sock, handler, opts).expect("serve denied");
    let denied_ep = CriEndpoint::parse(&format!("cri:{}", denied_sock.display())).expect("ep");
    let denied_client = CriClient::connect(denied_ep, CriTimeouts::default()).expect("connect");
    assert!(
        denied_client.version().await.is_err(),
        "peer whose UID is not in SO_PEERCRED allowlist must be dropped immediately"
    );
    denied_handle.shutdown(Duration::from_secs(2)).await;
}
