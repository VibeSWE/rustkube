//! Mirror Pod log-streaming tests (`mirror_uid -> static_uid` translation).

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::FakeRuntime;
use rk_kubelet::runtime::{ContainerConfig, PodRuntime as _, SandboxConfig};
use rk_kubelet_streaming::{ContainerRef, PodRef, StreamingBackend};

use crate::{CONTAINER_ID_PREFIX, NodeRuntime, NodeStreamingBackend};

fn completed_mirror_pod(
    namespace: &str,
    name: &str,
    mirror_uid: &str,
    container: &str,
    raw_cid: &str,
) -> v1::Pod {
    v1::Pod {
        metadata: rk_api_meta::ObjectMeta {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            uid: mirror_uid.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        status: v1::PodStatus {
            phase: "Succeeded".to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: container.to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{raw_cid}"),
                state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        exit_code: 0,
                        reason: "Completed".to_owned(),
                        container_id: format!("{CONTAINER_ID_PREFIX}{raw_cid}"),
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        },
        ..v1::Pod::default()
    }
}

async fn read_all_logs(
    backend: Arc<dyn StreamingBackend>,
    target: ContainerRef,
) -> Result<String, rk_kubelet_streaming::BackendError> {
    let (_tx, shutdown) = tokio::sync::watch::channel(false);
    let mut rx = rk_kubelet_streaming::logs::stream_logs(
        backend,
        target,
        rk_kubelet_streaming::logs::LogOptions::default(),
        Duration::from_millis(20),
        shutdown,
        None,
    )
    .await?;
    let mut body = Vec::new();
    while let Some(chunk) = rx.recv().await {
        body.extend_from_slice(&chunk?);
    }
    Ok(String::from_utf8(body).unwrap())
}

#[tokio::test]
async fn mirror_pod_log_streaming_translates_mirror_uid_to_static_uid_and_rejects_wrong_uid() {
    let dir = tempfile::tempdir().unwrap();
    let log_root = dir.path().join("logs");
    let ns = "mirror-pod-envfiles";
    let mirror_name = "static-pod-envfiles-node-1";
    let mirror_uid = "aaaaaaaa-1111-2222-3333-444444444444";
    let static_uid = "0123456789abcdef0123456789abcdef-g1";
    let container = "use-envfile";
    let cid = rk_kubelet::runtime::container_id(static_uid, container, 0);

    // Logs live on disk under `static_uid`, NOT `mirror_uid`.
    let cdir = log_root
        .join(format!("{ns}_{mirror_name}_{static_uid}"))
        .join(container);
    std::fs::create_dir_all(&cdir).unwrap();
    let log0 = cdir.join("0.log");
    std::fs::write(
        &log0,
        b"2026-01-01T00:00:00Z stdout F CONFIG_1=value1\n2026-01-01T00:00:01Z stdout F CONFIG_2=value2\n",
    )
    .unwrap();

    // Case 1: Completed static pod still retained in runtime under `static_uid`.
    let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
    fake.create_sandbox(&SandboxConfig {
        pod_uid: static_uid.to_owned(),
        name: mirror_name.to_owned(),
        namespace: ns.to_owned(),
        hostname: mirror_name.to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    fake.create_container(&ContainerConfig {
        pod_uid: static_uid.to_owned(),
        pod_name: mirror_name.to_owned(),
        pod_namespace: ns.to_owned(),
        name: container.to_owned(),
        attempt: 0,
        id: cid.clone(),
        log_path: log0.display().to_string(),
        ..ContainerConfig::default()
    })
    .await
    .unwrap();
    fake.start_container(&cid).await.unwrap();
    fake.stop_container(&cid, Duration::ZERO).await.unwrap();

    let pods = KubeletPodLookup::from_pods(vec![completed_mirror_pod(
        ns,
        mirror_name,
        mirror_uid,
        container,
        &cid,
    )])
    .with_mirror_uid(mirror_uid, static_uid);
    let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
        NodeRuntime::Fake(Arc::clone(&fake)),
        pods.clone(),
        log_root.clone(),
    ));

    let ok_target = ContainerRef {
        pod: PodRef {
            namespace: ns.to_owned(),
            name: mirror_name.to_owned(),
            uid: Some(mirror_uid.to_owned()),
        },
        container: container.to_owned(),
    };
    let text = read_all_logs(Arc::clone(&backend), ok_target.clone())
        .await
        .expect("mirror pod logs must resolve via static_uid");
    assert!(text.contains("CONFIG_1=value1"), "got {text:?}");
    assert!(text.contains("CONFIG_2=value2"), "got {text:?}");

    // Case 2: Wrong / stale mirror UID must be rejected even if static_uid exists!
    let bad_target = ContainerRef {
        pod: PodRef {
            namespace: ns.to_owned(),
            name: mirror_name.to_owned(),
            uid: Some("stale-old-mirror-uid".to_owned()),
        },
        container: container.to_owned(),
    };
    assert!(
        read_all_logs(backend, bad_target).await.is_err(),
        "mismatched mirror UID must be rejected"
    );

    // Case 3: Disk fallback when runtime sandbox record is gone (completed pod).
    let empty_fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
    let fallback_backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
        NodeRuntime::Fake(empty_fake),
        pods,
        log_root,
    ));
    let fb_text = read_all_logs(fallback_backend, ok_target)
        .await
        .expect("disk fallback for completed mirror pod must translate mirror_uid -> static_uid");
    assert!(fb_text.contains("CONFIG_1=value1"), "got {fb_text:?}");
    assert!(fb_text.contains("CONFIG_2=value2"), "got {fb_text:?}");
}

fn synthetic_control_plane_pod(name: &str, component: &str) -> v1::Pod {
    let mut labels = std::collections::BTreeMap::new();
    labels.insert("component".to_owned(), component.to_owned());
    let annotations = std::collections::BTreeMap::from([(
        rk_kubelet::mirror_pod::CONTROL_PLANE_METRICS_ANNOTATION_KEY.to_owned(),
        "true".to_owned(),
    )]);
    v1::Pod {
        metadata: rk_api_meta::ObjectMeta {
            namespace: "kube-system".to_owned(),
            name: name.to_owned(),
            uid: "cp-uid-1".to_owned(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: v1::PodSpec {
            host_network: true,
            node_name: "node-a".to_owned(),
            containers: Some(vec![v1::Container {
                name: component.to_owned(),
                image: "control-plane".to_owned(),
                ..v1::Container::default()
            }]),
            ..v1::PodSpec::default()
        },
        status: v1::PodStatus {
            phase: "Running".to_owned(),
            conditions: vec![v1::PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                ..v1::PodCondition::default()
            }],
            ..v1::PodStatus::default()
        },
        ..v1::Pod::default()
    }
}

#[tokio::test]
async fn synthetic_control_plane_pod_serves_empty_logs_and_dials_loopback_metrics() {
    let td = tempfile::tempdir().unwrap();
    let pod =
        synthetic_control_plane_pod("kube-controller-manager-node-a", "kube-controller-manager");
    let pods = KubeletPodLookup::from_pods(vec![pod]);
    let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
    let backend = Arc::new(NodeStreamingBackend::with_pods(
        NodeRuntime::Fake(fake),
        pods,
        td.path().join("logs"),
    ));
    let target_pod = PodRef {
        namespace: "kube-system".to_owned(),
        name: "kube-controller-manager-node-a".to_owned(),
        uid: Some("cp-uid-1".to_owned()),
    };
    let text = read_all_logs(
        Arc::clone(&backend) as Arc<dyn StreamingBackend>,
        ContainerRef {
            pod: target_pod.clone(),
            container: "kube-controller-manager".to_owned(),
        },
    )
    .await
    .expect("synthetic pod logs");
    assert_eq!(text, "");

    // Port-forward dials 127.0.0.1:<port> rather than looking for a sandbox.
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut conn, b"metrics-ok")
            .await
            .unwrap();
    });
    let target = backend
        .resolve_port_forward_target(&target_pod)
        .await
        .expect("synthetic portforward target resolves without a sandbox");
    let fd = rk_kubelet_streaming::StreamingBackend::dial_target(&*backend, &target, port)
        .await
        .expect("synthetic loopback dial");
    use tokio::io::AsyncReadExt as _;
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true).unwrap();
    let mut f = tokio::net::TcpStream::from_std(std).unwrap();
    let mut got = Vec::new();
    f.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"metrics-ok");
    server.await.unwrap();
}
