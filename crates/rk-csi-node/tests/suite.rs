//! `rk-csi-node` integration suite: real UDS HTTP/2 gRPC between the
//! production watcher/clients and in-process mock `node-driver-registrar` /
//! CSI driver servers.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, GetPluginInfoRequest, GetPluginInfoResponse, NODE_GET_INFO,
    NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME, NODE_UNPUBLISH_VOLUME, NodeExpandVolumeRequest,
    NodeGetVolumeStatsRequest, NodePublishVolumeRequest, NodeRpcType, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest, PluginServiceType, UsageUnit,
    VolumeCapability,
};
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::mock::{Fault, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent};
use rk_csi_node::registration::{DEVICE_PLUGIN_TYPE, PluginInfo};
use rk_csi_node::{
    Code, CsiNodeClient, CsiPluginRegistry, NodeCapabilities, PluginWatcher, PluginWatcherConfig,
    WatcherEvent,
};
use tokio::sync::broadcast;

const T: Duration = Duration::from_secs(10);

struct Env {
    _tmp: tempfile::TempDir,
    reg_dir: PathBuf,
    plugin_dir: PathBuf,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let reg_dir = tmp.path().join("plugins_registry");
    let plugin_dir = tmp.path().join("plugins");
    std::fs::create_dir_all(&reg_dir).unwrap();
    std::fs::create_dir_all(&plugin_dir).unwrap();
    Env {
        _tmp: tmp,
        reg_dir,
        plugin_dir,
    }
}

fn watcher_config(dir: &Path) -> PluginWatcherConfig {
    let mut c = PluginWatcherConfig::new(dir);
    c.rpc_timeout = Duration::from_secs(2);
    c.fallback_poll_interval = Duration::from_millis(50);
    c
}

fn mock_driver(name: &str) -> MockCsiDriver {
    let mut cfg = MockCsiConfig::new(name);
    cfg.node_id = "node-a".into();
    cfg.max_volumes_per_node = 39;
    cfg.topology = BTreeMap::from([("topology.kubernetes.io/zone".into(), "zone-1".into())]);
    cfg.capabilities = vec![
        NodeRpcType::StageUnstageVolume,
        NodeRpcType::GetVolumeStats,
        NodeRpcType::ExpandVolume,
        NodeRpcType::VolumeMountGroup,
    ];
    MockCsiDriver::new(cfg)
}

async fn wait_event(
    rx: &mut broadcast::Receiver<WatcherEvent>,
    pred: impl Fn(&WatcherEvent) -> bool,
) -> WatcherEvent {
    tokio::time::timeout(T, async {
        loop {
            let ev = rx.recv().await.expect("watcher event channel closed");
            if pred(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("timed out waiting for watcher event")
}

fn mount_cap() -> Option<VolumeCapability> {
    Some(VolumeCapability::mount(
        "ext4",
        vec!["noatime".into()],
        AccessModeKind::SingleNodeWriter,
    ))
}

// ---------------------------------------------------------------- registration

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_registrar_registers_via_inotify_and_deregisters_on_unlink() {
    let e = env();
    let csi_sock = e.plugin_dir.join("csi.sock");
    let driver = mock_driver("hostpath.csi.k8s.io");
    let _csi = driver.serve(&csi_sock).unwrap();

    let registry = CsiPluginRegistry::new();
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone());
    let mut rx = watcher.subscribe();
    let handle = watcher.spawn();
    // Give the watcher a moment to arm inotify after its initial (empty) scan.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let reg_sock = e.reg_dir.join("hostpath.csi.k8s.io-reg.sock");
    let registrar = MockRegistrar::csi("hostpath.csi.k8s.io", &csi_sock);
    let reg_server = registrar.serve(&reg_sock).unwrap();

    let ev = wait_event(&mut rx, |e| matches!(e, WatcherEvent::Registered { .. })).await;
    assert_eq!(
        ev,
        WatcherEvent::Registered {
            driver: "hostpath.csi.k8s.io".into(),
            socket: reg_sock.clone(),
        }
    );
    let status = registrar
        .wait_for_status(T)
        .await
        .expect("NotifyRegistrationStatus");
    assert!(status.plugin_registered, "{status:?}");
    assert!(status.error.is_empty());
    assert!(registrar.get_info_calls() >= 1);

    let d = registry.get("hostpath.csi.k8s.io").expect("registered");
    assert_eq!(d.node_id, "node-a");
    assert_eq!(d.max_volumes_per_node, Some(39));
    assert_eq!(d.endpoint, csi_sock);
    assert_eq!(d.registration_socket, reg_sock);
    assert_eq!(d.vendor_version, "1.2.3");
    assert_eq!(
        d.topology
            .get("topology.kubernetes.io/zone")
            .map(String::as_str),
        Some("zone-1")
    );
    assert!(d.requires_stage());
    assert!(
        d.capabilities
            .contains(NodeCapabilities::VOLUME_MOUNT_GROUP)
    );
    assert!(!d.capabilities.contains(NodeCapabilities::VOLUME_CONDITION));
    assert!(driver.call_count(NODE_GET_INFO) >= 1);

    // CSINode driver info.
    let node = registry.build_csi_node("node-a");
    assert_eq!(node.type_meta.kind, "CSINode");
    let drivers = node.spec.drivers.expect("drivers");
    assert_eq!(drivers.len(), 1);
    assert_eq!(drivers[0].name, "hostpath.csi.k8s.io");
    assert_eq!(drivers[0].node_id, "node-a");
    assert_eq!(
        drivers[0].allocatable.as_ref().and_then(|a| a.count),
        Some(39)
    );
    assert_eq!(
        drivers[0].topology_keys.as_deref(),
        Some(&["topology.kubernetes.io/zone".to_owned()][..])
    );

    // The registered client works end to end.
    assert!(d.client.probe().await.unwrap().is_ready());

    // Unlinking the registration socket deregisters the driver.
    drop(reg_server);
    let ev = wait_event(&mut rx, |e| matches!(e, WatcherEvent::Deregistered { .. })).await;
    assert_eq!(
        ev,
        WatcherEvent::Deregistered {
            driver: "hostpath.csi.k8s.io".into(),
            socket: reg_sock,
        }
    );
    assert!(registry.is_empty());
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_scan_registers_preexisting_sockets_and_ignores_non_sockets() {
    let e = env();
    let csi_sock = e.plugin_dir.join("a.sock");
    let _csi = mock_driver("a.csi").serve(&csi_sock).unwrap();
    let registrar = MockRegistrar::csi("a.csi", &csi_sock);
    let _reg = registrar.serve(&e.reg_dir.join("a-reg.sock")).unwrap();
    // Noise the watcher must ignore.
    std::fs::write(e.reg_dir.join("not-a-socket.sock"), b"x").unwrap();
    std::fs::write(e.reg_dir.join("README"), b"x").unwrap();

    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    assert!(registry.wait_for_driver("a.csi", T).await.is_some());
    assert!(
        registrar
            .wait_for_status(T)
            .await
            .unwrap()
            .plugin_registered
    );
    assert_eq!(registry.names(), ["a.csi"]);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polling_fallback_registers_and_deregisters() {
    let e = env();
    let csi_sock = e.plugin_dir.join("p.sock");
    let _csi = mock_driver("p.csi").serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut cfg = watcher_config(&e.reg_dir);
    cfg.force_polling = true;
    let handle = PluginWatcher::new(cfg, registry.clone()).spawn();
    let registrar = MockRegistrar::csi("p.csi", &csi_sock);
    let reg = registrar.serve(&e.reg_dir.join("p-reg.sock")).unwrap();
    assert!(registry.wait_for_driver("p.csi", T).await.is_some());
    drop(reg);
    assert!(registry.wait_for_driver_removed("p.csi", T).await);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registration_errors_are_reported_to_the_plugin() {
    let e = env();
    let csi_sock = e.plugin_dir.join("e.sock");
    let driver = mock_driver("err.csi");
    let _csi = driver.serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone());
    let mut rx = watcher.subscribe();
    let handle = watcher.spawn();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. Unsupported plugin type.
    let dev = MockRegistrar::new(PluginInfo {
        r#type: DEVICE_PLUGIN_TYPE.into(),
        name: "gpu".into(),
        endpoint: String::new(),
        supported_versions: vec!["v1beta1".into()],
    });
    let dev_sock = e.reg_dir.join("gpu.sock");
    let _dev = dev.serve(&dev_sock).unwrap();
    let st = dev.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered);
    assert!(
        st.error.contains("no handler registered for plugin type"),
        "{}",
        st.error
    );
    wait_event(
        &mut rx,
        |e| matches!(e, WatcherEvent::Rejected { socket, .. } if *socket == dev_sock),
    )
    .await;

    // 2. No CSI 1.x version.
    let old = MockRegistrar::new(PluginInfo {
        r#type: "CSIPlugin".into(),
        name: "old.csi".into(),
        endpoint: csi_sock.to_string_lossy().into_owned(),
        supported_versions: vec!["0.3.0".into()],
    });
    let _old = old.serve(&e.reg_dir.join("old.sock")).unwrap();
    let st = old.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered);
    assert!(st.error.contains("supported"), "{}", st.error);

    // 3. Permanent NodeGetInfo failure from the driver.
    driver.fail_next(NODE_GET_INFO, Code::Internal, "disk on fire", 1);
    let bad = MockRegistrar::csi("err.csi", &csi_sock);
    let _bad = bad.serve(&e.reg_dir.join("bad.sock")).unwrap();
    let st = bad.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered);
    assert!(st.error.contains("disk on fire"), "{}", st.error);
    assert!(registry.get("err.csi").is_none());
    assert!(registry.is_empty());
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_handshake_failure_is_retried() {
    let e = env();
    let csi_sock = e.plugin_dir.join("t.sock");
    let driver = mock_driver("t.csi");
    let _csi = driver.serve(&csi_sock).unwrap();
    driver.fail_next(NODE_GET_INFO, Code::Unavailable, "driver warming up", 2);
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let registrar = MockRegistrar::csi("t.csi", &csi_sock);
    let _reg = registrar.serve(&e.reg_dir.join("t-reg.sock")).unwrap();
    assert!(registry.wait_for_driver("t.csi", T).await.is_some());
    assert!(driver.call_count(NODE_GET_INFO) >= 3);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_replacement_reregisters() {
    let e = env();
    let csi_sock = e.plugin_dir.join("r.sock");
    let _csi = mock_driver("r.csi").serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone());
    let mut rx = watcher.subscribe();
    let handle = watcher.spawn();
    let reg_sock = e.reg_dir.join("r-reg.sock");
    let first = MockRegistrar::csi("r.csi", &csi_sock);
    let s1 = first.serve(&reg_sock).unwrap();
    wait_event(&mut rx, |e| matches!(e, WatcherEvent::Registered { .. })).await;
    // Registrar restarts: unlink + re-bind (new inode).
    drop(s1);
    let second = MockRegistrar::csi("r.csi", &csi_sock);
    let _s2 = second.serve(&reg_sock).unwrap();
    wait_event(&mut rx, |e| matches!(e, WatcherEvent::Deregistered { .. })).await;
    wait_event(&mut rx, |e| matches!(e, WatcherEvent::Registered { .. })).await;
    assert!(second.wait_for_status(T).await.unwrap().plugin_registered);
    assert!(registry.get("r.csi").is_some());
    handle.shutdown().await;
}

// ---------------------------------------------------------------- CSI RPCs

async fn check_identity(c: &CsiNodeClient) {
    let info = c.get_plugin_info().await.unwrap();
    assert_eq!(info.name, "rt.csi");
    assert_eq!(info.vendor_version, "1.2.3");
    let caps = c.get_plugin_capabilities().await.unwrap();
    assert_eq!(
        caps.capabilities[0]
            .service
            .as_ref()
            .map(|s| PluginServiceType::from_i32(s.r#type)),
        Some(PluginServiceType::VolumeAccessibilityConstraints)
    );
    assert!(c.probe().await.unwrap().is_ready());
    let node_caps = NodeCapabilities::from_response(&c.node_get_capabilities().await.unwrap());
    assert!(node_caps.contains(NodeCapabilities::STAGE_UNSTAGE_VOLUME));
    let ni = c.node_get_info().await.unwrap();
    assert_eq!(ni.node_id, "node-a");
    assert_eq!(ni.max_volumes_per_node, 39);
    assert_eq!(
        ni.accessible_topology
            .unwrap()
            .segments
            .get("topology.kubernetes.io/zone")
            .map(String::as_str),
        Some("zone-1")
    );
}

async fn check_stats_and_expand(c: &CsiNodeClient, staging: &str, target: &str) {
    let stats = c
        .node_get_volume_stats(&NodeGetVolumeStatsRequest {
            volume_id: "vol-1".into(),
            volume_path: target.into(),
            staging_target_path: staging.into(),
        })
        .await
        .unwrap();
    assert_eq!(stats.usage.len(), 2);
    assert_eq!(UsageUnit::from_i32(stats.usage[0].unit), UsageUnit::Bytes);
    assert_eq!(stats.usage[0].total, 4 << 30);
    assert_eq!(UsageUnit::from_i32(stats.usage[1].unit), UsageUnit::Inodes);
    assert!(!stats.volume_condition.unwrap().abnormal);
    let missing = c
        .node_get_volume_stats(&NodeGetVolumeStatsRequest {
            volume_id: "vol-1".into(),
            volume_path: "/nope".into(),
            staging_target_path: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);

    let expanded = c
        .node_expand_volume(&NodeExpandVolumeRequest {
            volume_id: "vol-1".into(),
            volume_path: target.into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 10 << 30,
                limit_bytes: 0,
            }),
            staging_target_path: staging.into(),
            volume_capability: mount_cap(),
            secrets: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_eq!(expanded.capacity_bytes, 10 << 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csi_identity_and_node_rpc_roundtrip() {
    let e = env();
    let sock = e.plugin_dir.join("rt.sock");
    let driver = mock_driver("rt.csi");
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let events = std::sync::Arc::clone(&events);
        driver.set_mount_hook(move |ev| events.lock().unwrap().push(ev.clone()));
    }
    let _srv = driver.serve(&sock).unwrap();
    let c = CsiNodeClient::new(&sock, Duration::from_secs(5));

    check_identity(&c).await;

    let staging = "/var/lib/kubelet/plugins/kubernetes.io/csi/rt.csi/h/globalmount";
    let target = "/var/lib/kubelet/pods/u/volumes/kubernetes.io~csi/v/mount";
    let publish = NodePublishVolumeRequest {
        volume_id: "vol-1".into(),
        staging_target_path: staging.into(),
        target_path: target.into(),
        volume_capability: mount_cap(),
        volume_context: BTreeMap::from([("k".into(), "v".into())]),
        ..NodePublishVolumeRequest::default()
    };
    // Publish before stage violates the CSI contract.
    let err = c.node_publish_volume(&publish).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err}");

    let stage = NodeStageVolumeRequest {
        volume_id: "vol-1".into(),
        staging_target_path: staging.into(),
        volume_capability: mount_cap(),
        secrets: BTreeMap::from([("password".into(), "hunter2".into())]),
        ..NodeStageVolumeRequest::default()
    };
    c.node_stage_volume(&stage).await.unwrap();
    c.node_stage_volume(&stage).await.unwrap(); // idempotent
    c.node_publish_volume(&publish).await.unwrap();
    c.node_publish_volume(&publish).await.unwrap(); // idempotent
    assert_eq!(
        driver.published().get(target).map(String::as_str),
        Some("vol-1")
    );

    check_stats_and_expand(&c, staging, target).await;

    // Unstage while still published is refused by the driver.
    let unstage = NodeUnstageVolumeRequest {
        volume_id: "vol-1".into(),
        staging_target_path: staging.into(),
    };
    assert_eq!(
        c.node_unstage_volume(&unstage).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    let unpublish = NodeUnpublishVolumeRequest {
        volume_id: "vol-1".into(),
        target_path: target.into(),
    };
    c.node_unpublish_volume(&unpublish).await.unwrap();
    c.node_unpublish_volume(&unpublish).await.unwrap(); // idempotent
    c.node_unstage_volume(&unstage).await.unwrap();
    c.node_unstage_volume(&unstage).await.unwrap(); // idempotent
    assert!(driver.staged().is_empty() && driver.published().is_empty());

    assert_eq!(
        *events.lock().unwrap(),
        vec![
            MountEvent::Staged {
                volume_id: "vol-1".into(),
                path: staging.into()
            },
            MountEvent::Published {
                volume_id: "vol-1".into(),
                path: target.into()
            },
            MountEvent::Unpublished {
                volume_id: "vol-1".into(),
                path: target.into()
            },
            MountEvent::Unstaged {
                volume_id: "vol-1".into(),
                path: staging.into()
            },
        ]
    );

    // Validation errors.
    let err = c
        .node_stage_volume(&NodeStageVolumeRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_status_decoding_and_unknown_methods() {
    let e = env();
    let sock = e.plugin_dir.join("s.sock");
    let driver = mock_driver("s.csi");
    let _srv = driver.serve(&sock).unwrap();
    let c = CsiNodeClient::new(&sock, Duration::from_secs(5));
    let stage = NodeStageVolumeRequest {
        volume_id: "v".into(),
        staging_target_path: "/s".into(),
        volume_capability: mount_cap(),
        ..NodeStageVolumeRequest::default()
    };
    for code in [
        Code::NotFound,
        Code::FailedPrecondition,
        Code::Aborted,
        Code::ResourceExhausted,
        Code::Unimplemented,
        Code::Internal,
    ] {
        driver.fail_next(NODE_STAGE_VOLUME, code, "operation 100% failed: ✗", 1);
        let err = c.node_stage_volume(&stage).await.unwrap_err();
        assert_eq!(err.code(), code);
        assert_eq!(err.message(), "operation 100% failed: ✗");
    }
    // A method the server does not implement.
    let raw = UdsChannel::new(&sock);
    let err = raw
        .unary::<_, GetPluginInfoResponse>(
            "/csi.v1.Controller/CreateVolume",
            &GetPluginInfoRequest {},
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unimplemented);
    // The connection is still healthy afterwards.
    c.node_stage_volume(&stage).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_cancellation_and_reconnect() {
    let e = env();
    let sock = e.plugin_dir.join("d.sock");
    let driver = mock_driver("d.csi");
    let srv = driver.serve(&sock).unwrap();
    let c = CsiNodeClient::new(&sock, Duration::from_millis(300));
    let publish = NodePublishVolumeRequest {
        volume_id: "v".into(),
        target_path: "/t".into(),
        staging_target_path: "/s".into(),
        volume_capability: mount_cap(),
        ..NodePublishVolumeRequest::default()
    };
    let stage = NodeStageVolumeRequest {
        volume_id: "v".into(),
        staging_target_path: "/s".into(),
        volume_capability: mount_cap(),
        ..NodeStageVolumeRequest::default()
    };

    // Deadline: a hung driver surfaces DEADLINE_EXCEEDED, not a hang.
    driver.inject(NODE_STAGE_VOLUME, Fault::Hang);
    let started = std::time::Instant::now();
    let err = c.node_stage_volume(&stage).await.unwrap_err();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert!(err.is_transient());
    assert!(started.elapsed() < Duration::from_secs(3));

    // Cancellation: dropping an in-flight call leaves the shared connection usable.
    driver.inject(NODE_PUBLISH_VOLUME, Fault::Hang);
    let slow = c.with_timeout(Duration::from_secs(30));
    let cancelled = tokio::time::timeout(
        Duration::from_millis(100),
        slow.node_publish_volume(&publish),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "call should have been cancelled by the outer timeout"
    );
    c.node_stage_volume(&stage).await.unwrap();
    c.node_publish_volume(&publish).await.unwrap();

    // Delays shorter than the deadline succeed.
    driver.inject(
        NODE_UNPUBLISH_VOLUME,
        Fault::Delay(Duration::from_millis(50)),
    );
    c.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: "/t".into(),
    })
    .await
    .unwrap();

    // Server goes away: UNAVAILABLE; comes back on the same path: the same
    // client transparently re-dials.
    drop(srv);
    let err = c.probe().await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "{err}");
    let _srv2 = driver.serve(&sock).unwrap();
    assert!(c.probe().await.unwrap().is_ready());

    // Nothing listening at all.
    let none = CsiNodeClient::new(e.plugin_dir.join("missing.sock"), Duration::from_secs(1));
    assert_eq!(none.probe().await.unwrap_err().code(), Code::Unavailable);
}
