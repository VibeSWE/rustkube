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

#![allow(clippy::too_many_lines)]

mod isolated;
mod list_streaming;
mod uds_dst;

use std::fmt::Debug;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use rk_kubelet::fake::{ContainerScript, FakeImages, FakeRuntime};
use rk_kubelet::runtime::{ContainerConfig, PodRuntime as _, SandboxConfig};
use rustkube_cri_client::{CriClient, CriEndpoint, CriError, CriTimeouts, proto as cri};
use rustkube_cri_server::{
    AccessMode, CriReadOnlyHandler, CriServerConfig, serve_cri, serve_readonly,
};

fn assert_grpc_code<T: Debug>(label: &str, res: &Result<T, CriError>, expected_code: i32) {
    assert_eq!(
        res.as_ref().err().map(|e| e.code() as i32),
        Some(expected_code),
        "{label} must return gRPC code {expected_code}, got {res:?}"
    );
}

#[allow(clippy::needless_pass_by_value)]
fn assert_permission_denied<T: Debug>(label: &str, res: Result<T, CriError>) {
    assert_grpc_code(label, &res, 7);
}

#[allow(clippy::needless_pass_by_value)]
fn assert_unimplemented<T: Debug>(label: &str, res: Result<T, CriError>) {
    assert_grpc_code(label, &res, 12);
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
        labels: [
            ("test".to_owned(), "lifecycle".to_owned()),
            ("io.kubernetes.pod.uid".to_owned(), "wrong".to_owned()),
        ]
        .into(),
        ..SandboxConfig::default()
    };
    rt.create_sandbox(&sb_cfg).await.expect("create sandbox");
    let ctr_cfg = ContainerConfig {
        id: "pod-uid-123:app:0".to_owned(),
        pod_uid: "pod-uid-123".to_owned(),
        name: "app".to_owned(),
        attempt: 0,
        env: vec![("SECRET_API_KEY".to_owned(), "super-secret-value".to_owned())],
        ..ContainerConfig::default()
    };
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

    // The socket stays up while the runtime is down: a new client must see
    // that in `Version`, `Status` reports it.
    rt.set_healthy(false);
    let down = client.version().await.expect_err("runtime down");
    assert!(down.to_string().contains("not running"), "{down}");
    let status = client.status(false).await.expect("Status RPC");
    let conds = status.status.expect("RuntimeStatus").conditions;
    assert!(
        conds
            .iter()
            .any(|c| c.r#type == "RuntimeReady" && !c.status)
    );
    rt.set_healthy(true);
    client.version().await.expect("runtime back");

    let pods = client
        .list_pod_sandbox(None)
        .await
        .expect("ListPodSandbox RPC");
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].id, "pod-uid-123");
    assert_eq!(pods[0].labels["io.kubernetes.pod.uid"], "pod-uid-123");
    let selected = client
        .list_pod_sandbox(Some(cri::PodSandboxFilter {
            label_selector: [("test".to_owned(), "lifecycle".to_owned())].into(),
            ..Default::default()
        }))
        .await
        .expect("sandbox label selector");
    assert_eq!(selected, pods);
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
    assert_eq!(ctrs[0].state, cri::ContainerState::ContainerRunning as i32);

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
        Box::pin(client.create_container(cri::CreateContainerRequest::default())).await,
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
    assert_permission_denied("Exec", client.exec(cri::ExecRequest::default()).await);
    assert_permission_denied("Attach", client.attach(cri::AttachRequest::default()).await);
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
    let denied_uid = rustix::process::geteuid().as_raw().wrapping_add(1);
    let opts = rustkube_cri_server::ServeOptions {
        socket_mode: Some(0o600),
        peer_uid_allowlist: Some(Arc::from([denied_uid])),
        ..rustkube_cri_server::ServeOptions::default()
    };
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

#[tokio::test]
async fn cri_rw_lifecycle_hardening_and_exec_sync_gates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("cri-rw.sock");

    let rt = Arc::new(FakeRuntime::default());
    rt.script(
        "app",
        ContainerScript::default()
            .with_exec(|cmd| (Duration::ZERO, 0, format!("exec-ok:{}", cmd.join(" ")))),
    );
    let imgs = Arc::new(FakeImages::default());

    // 1. RW mode strictly forbids 0660 socket permissions and serve_readonly rejects RW config.
    let mut bad_rw_mode = CriServerConfig::new(sock_path.clone());
    bad_rw_mode.socket_mode = 0o660;
    bad_rw_mode.access_mode = AccessMode::ReadWrite { allow_exec: false };
    assert!(serve_cri(&bad_rw_mode, Arc::clone(&rt), Arc::clone(&imgs)).is_err());

    let mut rw_cfg = CriServerConfig::new(sock_path.clone());
    rw_cfg.access_mode = AccessMode::ReadWrite { allow_exec: false };
    assert!(serve_readonly(&rw_cfg, Arc::clone(&rt), Arc::clone(&imgs)).is_err());

    // 2. Start RW server WITHOUT allow_exec.
    let handle = serve_cri(&rw_cfg, Arc::clone(&rt), Arc::clone(&imgs)).expect("serve_cri RW");
    let endpoint = CriEndpoint::parse(&format!("cri:{}", sock_path.display())).expect("endpoint");
    let client = CriClient::connect(endpoint, CriTimeouts::default()).expect("connect");

    // 3. PullImage -> RunPodSandbox -> CreateContainer -> StartContainer lifecycle.
    let image_ref = client
        .pull_image("docker.io/library/busybox:1.36", None, None)
        .await
        .expect("PullImage RPC");
    assert!(image_ref.contains("busybox@sha256:"), "got {image_ref}");

    let sb_cfg = cri::PodSandboxConfig {
        metadata: Some(cri::PodSandboxMetadata {
            name: "demo-pod".to_owned(),
            uid: "rw-pod-uid-1".to_owned(),
            namespace: "default".to_owned(),
            attempt: 0,
        }),
        hostname: "demo-pod".to_owned(),
        labels: [
            ("app".to_owned(), "demo".to_owned()),
            // Never in place of the sandbox's own identity.
            ("io.kubernetes.pod.uid".to_owned(), "forged".to_owned()),
        ]
        .into(),
        ..cri::PodSandboxConfig::default()
    };
    let sb_id = client
        .run_pod_sandbox(sb_cfg.clone(), "")
        .await
        .expect("RunPodSandbox RPC");
    assert_eq!(sb_id, "rw-pod-uid-1");
    for (key, value, hits) in [
        ("app", "demo", 1),
        ("app", "other", 0),
        ("io.kubernetes.pod.uid", "rw-pod-uid-1", 1),
        ("io.kubernetes.pod.uid", "forged", 0),
    ] {
        let filter = cri::PodSandboxFilter {
            label_selector: [(key.to_owned(), value.to_owned())].into(),
            ..cri::PodSandboxFilter::default()
        };
        let found = client.list_pod_sandbox(Some(filter)).await.expect("list");
        assert_eq!(found.len(), hits, "{key}={value}");
    }

    // 4. Hardening: refuse privileged sandbox, hostNetwork, hostPID, hostIPC.
    let mut priv_sb = sb_cfg.clone();
    priv_sb.metadata.as_mut().expect("meta").uid = "priv-sb".to_owned();
    priv_sb.linux = Some(cri::LinuxPodSandboxConfig {
        security_context: Some(cri::LinuxSandboxSecurityContext {
            privileged: true,
            ..cri::LinuxSandboxSecurityContext::default()
        }),
        ..cri::LinuxPodSandboxConfig::default()
    });
    assert_permission_denied(
        "privileged RunPodSandbox",
        client.run_pod_sandbox(priv_sb, "").await,
    );

    for (label, ns) in [
        (
            "hostNetwork",
            cri::NamespaceOption {
                network: cri::NamespaceMode::Node as i32,
                ..cri::NamespaceOption::default()
            },
        ),
        (
            "hostPID",
            cri::NamespaceOption {
                pid: cri::NamespaceMode::Node as i32,
                ..cri::NamespaceOption::default()
            },
        ),
        (
            "hostIPC",
            cri::NamespaceOption {
                ipc: cri::NamespaceMode::Node as i32,
                ..cri::NamespaceOption::default()
            },
        ),
    ] {
        let mut host_sb = sb_cfg.clone();
        host_sb.metadata.as_mut().expect("meta").uid = format!("host-{label}");
        host_sb.linux = Some(cri::LinuxPodSandboxConfig {
            security_context: Some(cri::LinuxSandboxSecurityContext {
                namespace_options: Some(ns),
                privileged: false,
            }),
            ..cri::LinuxPodSandboxConfig::default()
        });
        assert_permission_denied(label, client.run_pod_sandbox(host_sb, "").await);
    }

    // 5. Hardening: refuse privileged container, host mounts, and host devices.
    let base_ctr = cri::ContainerConfig {
        metadata: Some(cri::ContainerMetadata {
            name: "app".to_owned(),
            attempt: 0,
        }),
        image: Some(cri::ImageSpec {
            image: "docker.io/library/busybox:1.36".to_owned(),
            ..cri::ImageSpec::default()
        }),
        command: vec!["/bin/sh".to_owned()],
        args: vec!["-c".to_owned(), "sleep 60".to_owned()],
        ..cri::ContainerConfig::default()
    };

    let mut priv_ctr = base_ctr.clone();
    priv_ctr.linux = Some(cri::LinuxContainerConfig {
        security_context: Some(cri::LinuxContainerSecurityContext {
            privileged: true,
            ..cri::LinuxContainerSecurityContext::default()
        }),
        ..cri::LinuxContainerConfig::default()
    });
    assert_permission_denied(
        "privileged CreateContainer",
        Box::pin(client.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb_id.clone(),
            config: Some(priv_ctr),
            sandbox_config: None,
        }))
        .await,
    );

    let mut mount_ctr = base_ctr.clone();
    mount_ctr.mounts.push(cri::Mount {
        container_path: "/host".to_owned(),
        host_path: "/etc".to_owned(),
        readonly: true,
        selinux_relabel: false,
        propagation: cri::MountPropagation::PropagationPrivate as i32,
    });
    assert_permission_denied(
        "host mount CreateContainer",
        Box::pin(client.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb_id.clone(),
            config: Some(mount_ctr),
            sandbox_config: None,
        }))
        .await,
    );

    let mut dev_ctr = base_ctr.clone();
    dev_ctr.devices.push(cri::Device {
        container_path: "/dev/kmsg".to_owned(),
        host_path: "/dev/kmsg".to_owned(),
        permissions: "r".to_owned(),
    });
    assert_permission_denied(
        "host device CreateContainer",
        Box::pin(client.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb_id.clone(),
            config: Some(dev_ctr),
            sandbox_config: None,
        }))
        .await,
    );

    // 6. Admit hardened container and start it.
    let cid = Box::pin(client.create_container(cri::CreateContainerRequest {
        pod_sandbox_id: sb_id.clone(),
        config: Some(base_ctr),
        sandbox_config: None,
    }))
    .await
    .expect("CreateContainer RPC");
    client
        .start_container(&cid)
        .await
        .expect("StartContainer RPC");

    let st = client
        .container_status(&cid)
        .await
        .expect("ContainerStatus");
    assert_eq!(st.state, cri::ContainerState::ContainerRunning as i32);

    // 7. Without --cri-socket-allow-exec, ExecSync & streaming RPCs return PermissionDenied.
    assert_permission_denied(
        "ExecSync without allow_exec",
        client
            .exec_sync(
                &cid,
                &["echo".to_owned(), "hi".to_owned()],
                Duration::from_secs(5),
            )
            .await,
    );
    assert_permission_denied(
        "Exec without allow_exec",
        client.exec(cri::ExecRequest::default()).await,
    );
    assert_permission_denied(
        "Attach without allow_exec",
        client.attach(cri::AttachRequest::default()).await,
    );
    assert_permission_denied(
        "PortForward without allow_exec",
        client.port_forward(&sb_id, &[80]).await,
    );

    // 8. Restart server with ReadWrite { allow_exec: true } sharing the same runtime.
    handle.shutdown(Duration::from_secs(2)).await;
    let exec_sock = dir.path().join("cri-rw-exec.sock");
    let mut exec_cfg = CriServerConfig::new(exec_sock.clone());
    exec_cfg.access_mode = AccessMode::ReadWrite { allow_exec: true };
    let exec_handle =
        serve_cri(&exec_cfg, Arc::clone(&rt), Arc::clone(&imgs)).expect("serve_cri RW+exec");
    let exec_ep = CriEndpoint::parse(&format!("cri:{}", exec_sock.display())).expect("ep");
    let exec_client = CriClient::connect(exec_ep, CriTimeouts::default()).expect("connect");

    let exec_res = exec_client
        .exec_sync(
            &cid,
            &["echo".to_owned(), "hello-n3".to_owned()],
            Duration::from_secs(10),
        )
        .await
        .expect("ExecSync RPC");
    assert_eq!(exec_res.exit_code, 0);
    assert_eq!(exec_res.stdout, b"exec-ok:echo hello-n3");
    assert!(exec_res.stderr.is_empty());

    // Streaming RPCs never open an unauthenticated HTTP streaming port (Unimplemented).
    assert_unimplemented(
        "Exec streaming",
        exec_client.exec(cri::ExecRequest::default()).await,
    );
    assert_unimplemented(
        "Attach streaming",
        exec_client.attach(cri::AttachRequest::default()).await,
    );
    assert_unimplemented(
        "PortForward streaming",
        exec_client.port_forward(&sb_id, &[80]).await,
    );

    // 9. Tear down container and sandbox cleanly over CRI RW.
    exec_client
        .stop_container(&cid, Duration::from_secs(5))
        .await
        .expect("StopContainer RPC");
    exec_client
        .remove_container(&cid)
        .await
        .expect("RemoveContainer RPC");
    exec_client
        .stop_pod_sandbox(&sb_id)
        .await
        .expect("StopPodSandbox RPC");
    exec_client
        .remove_pod_sandbox(&sb_id)
        .await
        .expect("RemovePodSandbox RPC");

    assert!(
        exec_client
            .list_containers(None)
            .await
            .expect("ListContainers")
            .is_empty()
    );
    assert!(
        exec_client
            .list_pod_sandbox(None)
            .await
            .expect("ListPodSandbox")
            .is_empty()
    );

    exec_handle.shutdown(Duration::from_secs(2)).await;
}
