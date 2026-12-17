//! Wave 7C: control-plane `/metrics` discovery for upstream's `MetricsGrabber`
//! (synthetic `kube-controller-manager-<node>` / `kube-scheduler-<node>` pods,
//! `/containerLogs`, loopback metrics listeners) and storage controller gauges.

use super::*;

use rk_api_core::{
    HostPathVolumeSource, PersistentVolume, PersistentVolumeSource, PersistentVolumeSpec,
};
use rk_api_storage::StorageClass;

test_obj!(
    MetricScObj,
    StorageClass,
    "storage.k8s.io",
    "v1",
    "storageclasses",
    "StorageClass",
    false
);

test_obj!(
    MetricPvObj,
    PersistentVolume,
    "",
    "v1",
    "persistentvolumes",
    "PersistentVolume",
    false
);

fn free_loopback_port() -> u16 {
    let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_plane_metrics_listeners_synthetic_pods_and_storage_gauges() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "metrics-cp".to_owned();
    cfg.enable_controllers = true;
    let cm_port = free_loopback_port();
    let sched_port = free_loopback_port();
    cfg.controller_manager_port = cm_port;
    cfg.scheduler_port = sched_port;
    let handle = SingleNodeServer::start(cfg).await.unwrap();

    let ca = handle.pki().ca_cert_pem().to_owned();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // Synthetic control-plane pods appear in kube-system with running status.
    let cm_pod_name = format!("kube-controller-manager-{}", handle.node_name());
    let sched_pod_name = format!("kube-scheduler-{}", handle.node_name());
    wait_until("synthetic control-plane pods", || async {
        let Ok(pods) = remote
            .list_typed::<PodObj>(
                &ctx,
                NamespaceScope::Namespaced("kube-system".to_owned()),
                &ListOptions::default(),
            )
            .await
        else {
            return false;
        };
        let pod_ok =
            |name: &str, component: &str| {
                pods.items.iter().any(|p| {
                    let pod = &p.0;
                    pod.metadata.name == name
                        && pod.spec.node_name == handle.node_name()
                        && pod.spec.host_network
                        && pod.status.phase == "Running"
                        && pod
                            .status
                            .conditions
                            .iter()
                            .any(|c| c.type_ == "Ready" && c.status == "True")
                        && pod
                            .status
                            .container_statuses
                            .iter()
                            .any(|c| c.name == component && c.ready && c.state.running.is_some())
                        && pod.metadata.labels.as_ref().is_some_and(|l| {
                            l.get("component").map(String::as_str) == Some(component)
                        })
                })
            };
        pod_ok(&cm_pod_name, "kube-controller-manager") && pod_ok(&sched_pod_name, "kube-scheduler")
    })
    .await;

    // `GetLogs(LimitBytes=1)` (no container specified) succeeds through
    // pods/log -> node proxy -> embedded kubelet `/containerLogs`.
    let log_path = format!("/api/v1/namespaces/kube-system/pods/{cm_pod_name}/log?limitBytes=1");
    let (code, body) = raw_https_get(handle.local_addr(), &log_path, &ca, creds).await;
    assert_eq!(code, 200, "synthetic pod log request: {body}");

    // Create a static hostPath PV + PVC; the PV collector gauges appear on the
    // controller-manager listener.
    remote
        .create_typed::<MetricScObj>(
            &ctx,
            &MetricScObj(StorageClass {
                type_meta: StorageClass::type_meta(),
                metadata: ObjectMeta {
                    name: "metric-class".to_owned(),
                    ..ObjectMeta::default()
                },
                provisioner: "kubernetes.io/no-provisioner".to_owned(),
                volume_binding_mode: Some("Immediate".to_owned()),
                ..StorageClass::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed::<MetricPvObj>(
            &ctx,
            &MetricPvObj(PersistentVolume {
                type_meta: PersistentVolume::type_meta(),
                metadata: ObjectMeta {
                    name: "metric-pv".to_owned(),
                    ..ObjectMeta::default()
                },
                spec: PersistentVolumeSpec {
                    capacity: Some(BTreeMap::from([(
                        "storage".to_owned(),
                        Quantity::new(1 << 30, Format::BinarySI),
                    )])),
                    persistent_volume_source: PersistentVolumeSource {
                        host_path: Some(Box::new(HostPathVolumeSource {
                            path: "/tmp/metrics-pv".to_owned(),
                            type_: None,
                        })),
                        ..PersistentVolumeSource::default()
                    },
                    access_modes: vec!["ReadWriteOnce".to_owned()],
                    persistent_volume_reclaim_policy: "Retain".to_owned(),
                    storage_class_name: "metric-class".to_owned(),
                    ..PersistentVolumeSpec::default()
                },
                ..PersistentVolume::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .create_typed::<PvcObj>(
            &ctx,
            &PvcObj(PersistentVolumeClaim {
                type_meta: PersistentVolumeClaim::type_meta(),
                metadata: ObjectMeta {
                    name: "metric-pvc".to_owned(),
                    namespace: "default".to_owned(),
                    ..ObjectMeta::default()
                },
                spec: PersistentVolumeClaimSpec {
                    access_modes: vec!["ReadWriteOnce".to_owned()],
                    storage_class_name: Some("metric-class".to_owned()),
                    resources: VolumeResourceRequirements {
                        requests: Some(BTreeMap::from([(
                            "storage".to_owned(),
                            Quantity::new(1 << 30, Format::BinarySI),
                        )])),
                        ..VolumeResourceRequirements::default()
                    },
                    ..PersistentVolumeClaimSpec::default()
                },
                ..PersistentVolumeClaim::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    wait_until("PV/PVC bound", || async {
        remote
            .get_typed::<PvcObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "metric-pvc",
                &GetOptions::default(),
            )
            .await
            .is_ok_and(|p| p.0.status.phase == "Bound")
    })
    .await;

    let cm_addr = handle
        .controller_manager_addr()
        .expect("controller-manager metrics listener");
    assert_eq!(cm_addr, SocketAddr::from(([127, 0, 0, 1], cm_port)));
    let (code, body) = raw_https_get(cm_addr, "/metrics", &ca, creds).await;
    assert_eq!(code, 200, "controller-manager /metrics: {body}");
    for needle in [
        r#"pv_collector_bound_pv_count{storage_class="metric-class"} 1"#,
        r#"pv_collector_total_pv_count{plugin_name="kubernetes.io/host-path",volume_mode="Filesystem"} 1"#,
        r#"pv_collector_bound_pvc_count{namespace="default",storage_class="metric-class",volume_attributes_class=""} 1"#,
    ] {
        assert!(body.contains(needle), "missing {needle}\n{body}");
    }
    assert!(
        body.contains("workqueue_"),
        "controller-manager metrics include workqueue series\n{body}"
    );

    let sched_addr = handle.scheduler_addr().expect("scheduler metrics listener");
    assert_eq!(sched_addr, SocketAddr::from(([127, 0, 0, 1], sched_port)));
    let (code, body) = raw_https_get(sched_addr, "/metrics", &ca, creds).await;
    assert_eq!(code, 200, "scheduler /metrics: {body}");
    assert!(
        body.contains("scheduler_pending_pods"),
        "scheduler metrics expected\n{body}"
    );

    // The same endpoints require cluster authn/authz (no anonymous scrape).
    let (anon_code, anon_body) = raw_https_get(cm_addr, "/metrics", &ca, None).await;
    assert_eq!(
        anon_code, 403,
        "anonymous controller-manager metrics: {anon_body}"
    );
    assert!(
        anon_body.contains("system:anonymous"),
        "anonymous denial must name system:anonymous: {anon_body}"
    );

    handle.shutdown().await.unwrap();
}
