//! `rk-csi-node` integration suite: real UDS HTTP/2 gRPC between the
//! production watcher/clients and in-process mock `node-driver-registrar` /
//! CSI driver servers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;

use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, GetPluginInfoRequest, GetPluginInfoResponse, NODE_GET_INFO,
    NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME, NODE_UNPUBLISH_VOLUME, NodeExpandVolumeRequest,
    NodeGetVolumeStatsRequest, NodePublishVolumeRequest, NodeRpcType, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest, PluginServiceType, UsageUnit,
    VolumeCapability,
};
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::mock::{
    Fault, GrpcHandler, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent, serve_uds,
};
use rk_csi_node::registration::{CSI_PLUGIN_TYPE, DEVICE_PLUGIN_TYPE, PluginInfo};
use rk_csi_node::{
    Code, CsiNodeClient, CsiPluginRegistry, HookFuture, NodeCapabilities, PluginWatcher,
    PluginWatcherConfig, RegisteredCsiDriver, RegistrationHook, Status, WatcherEvent,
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
    c.retry_initial_backoff = Duration::from_millis(20);
    c.retry_max_backoff = Duration::from_millis(200);
    c
}

/// A registrar announcing `name` at `endpoint` with CSI `version` alone
/// (F-321 r10, R9-3: a second socket of a registered name passes upstream
/// `ValidatePlugin` only with a strictly newer highest version).
fn registrar_v(name: &str, endpoint: &Path, version: &str) -> MockRegistrar {
    MockRegistrar::new(PluginInfo {
        r#type: CSI_PLUGIN_TYPE.to_owned(),
        name: name.to_owned(),
        endpoint: endpoint.to_string_lossy().into_owned(),
        supported_versions: vec![version.to_owned()],
    })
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
    assert!(!registry.initial_scan_complete());
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    // The initial-scan fence opens only once every pre-existing socket had
    // its handshake: the registry lists the live driver by then.
    tokio::time::timeout(T, registry.wait_initial_scan())
        .await
        .expect("initial scan completes");
    assert_eq!(registry.names(), ["a.csi"]);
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
    let first_entry = registry.get("r.csi").unwrap();
    // Registrar restarts: unlink + re-bind (new inode).
    drop(s1);
    let second = MockRegistrar::csi("r.csi", &csi_sock);
    let _s2 = second.serve(&reg_sock).unwrap();
    wait_event(&mut rx, |e| matches!(e, WatcherEvent::Registered { .. })).await;
    assert!(second.wait_for_status(T).await.unwrap().plugin_registered);
    let now = registry.get("r.csi").unwrap();
    assert!(!Arc::ptr_eq(&now, &first_entry), "re-registered");
    assert_eq!(now.registration_socket, reg_sock);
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
            .as_service()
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

// ---------------------------------------------------------------- wire interop

/// A `pluginregistration.Registration` server answering with hand-crafted
/// protobuf bytes (independent of the production encoder) and recording the
/// raw request bytes it receives.
struct RawRegistrar {
    get_info: Vec<u8>,
    get_info_requests: Mutex<Vec<Vec<u8>>>,
    notify_requests: Mutex<Vec<Vec<u8>>>,
    /// `NotifyRegistrationStatus` calls to fail with `UNAVAILABLE` first.
    notify_failures: AtomicUsize,
}

impl GrpcHandler for RawRegistrar {
    async fn call(&self, method: &str, request: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            "/pluginregistration.Registration/GetInfo" => {
                self.get_info_requests
                    .lock()
                    .unwrap()
                    .push(request.to_vec());
                Ok(self.get_info.clone())
            }
            "/pluginregistration.Registration/NotifyRegistrationStatus" => {
                self.notify_requests.lock().unwrap().push(request.to_vec());
                let left = self.notify_failures.load(Ordering::SeqCst);
                if left > 0 {
                    self.notify_failures.store(left - 1, Ordering::SeqCst);
                    return Err(Status::new(Code::Unavailable, "registrar restarting"));
                }
                Ok(Vec::new())
            }
            _ => Err(Status::new(Code::Unimplemented, "unknown method")),
        }
    }
}

/// Never answers (a wedged plugin).
struct Hanging;

impl GrpcHandler for Hanging {
    async fn call(&self, _method: &str, _request: Bytes) -> Result<Vec<u8>, Status> {
        std::future::pending().await
    }
}

/// Answers every call with an over-limit message.
struct Oversize;

impl GrpcHandler for Oversize {
    async fn call(&self, _method: &str, _request: Bytes) -> Result<Vec<u8>, Status> {
        Ok(vec![0; rk_csi_node::grpc::MAX_RESPONSE_BYTES + 1])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_wire_registration_interop_and_rollback_retry() {
    let e = env();
    let csi_sock = e.plugin_dir.join("raw.sock");
    let driver = mock_driver("raw.csi");
    let _csi = driver.serve(&csi_sock).unwrap();
    let endpoint = csi_sock.to_string_lossy().into_owned();
    let ep_len = u8::try_from(endpoint.len()).unwrap();
    assert!(ep_len < 0x80, "single-byte length prefix");
    // PluginInfo { type = 1; name = 2; endpoint = 3; supported_versions = 4 }
    // exactly as protoc-generated Go code (stock node-driver-registrar) emits it.
    let mut get_info = vec![0x0a, 9];
    get_info.extend_from_slice(b"CSIPlugin");
    get_info.extend_from_slice(&[0x12, 7]);
    get_info.extend_from_slice(b"raw.csi");
    get_info.extend_from_slice(&[0x1a, ep_len]);
    get_info.extend_from_slice(endpoint.as_bytes());
    get_info.extend_from_slice(&[0x22, 5]);
    get_info.extend_from_slice(b"1.0.0");
    let reg = Arc::new(RawRegistrar {
        get_info,
        get_info_requests: Mutex::new(Vec::new()),
        notify_requests: Mutex::new(Vec::new()),
        notify_failures: AtomicUsize::new(2),
    });
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let _srv = serve_uds(&e.reg_dir.join("raw-reg.sock"), Arc::clone(&reg)).unwrap();
    // NotifyRegistrationStatus(true) fails twice: the name is unregistered
    // and the registration retried with backoff until the plugin
    // acknowledges it.
    tokio::time::timeout(T, async {
        while reg.notify_requests.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("registration retried after rollback");
    let d = registry.wait_for_driver("raw.csi", T).await.unwrap();
    assert_eq!(d.endpoint, csi_sock);
    assert_eq!(d.supported_versions, ["1.0.0"]);
    let notifies = reg.notify_requests.lock().unwrap().clone();
    assert_eq!(notifies.len(), 3, "two rolled-back attempts, then success");
    for raw in &notifies {
        // RegistrationStatus { plugin_registered = 1: true } — and nothing else.
        assert_eq!(raw.as_slice(), [0x08, 0x01]);
    }
    let infos = reg.get_info_requests.lock().unwrap().clone();
    assert_eq!(infos.len(), 3);
    assert!(
        infos.iter().all(Vec::is_empty),
        "InfoRequest {{}} is empty on the wire"
    );
    handle.shutdown().await;
}

/// [P2-3] A directory-enumeration I/O error never drops existing
/// registrations; enumeration is retried and resumes once readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rescan_io_error_preserves_registrations_and_retries() {
    let e = env();
    let csi_sock = e.plugin_dir.join("io.sock");
    let _csi = mock_driver("io.csi").serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut cfg = watcher_config(&e.reg_dir);
    cfg.force_polling = true;
    let handle = PluginWatcher::new(cfg, registry.clone()).spawn();
    let reg = MockRegistrar::csi("io.csi", &csi_sock)
        .serve(&e.reg_dir.join("io-reg.sock"))
        .unwrap();
    assert!(registry.wait_for_driver("io.csi", T).await.is_some());
    // The registry dir becomes un-enumerable (ENOTDIR on every rescan).
    let moved = e.reg_dir.with_extension("moved");
    std::fs::rename(&e.reg_dir, &moved).unwrap();
    std::fs::write(&e.reg_dir, b"").unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        registry.get("io.csi").is_some(),
        "enumeration error never deregisters"
    );
    // Readable again: rescans resume and still converge (unlink deregisters).
    std::fs::remove_file(&e.reg_dir).unwrap();
    std::fs::rename(&moved, &e.reg_dir).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(registry.get("io.csi").is_some());
    drop(reg);
    assert!(registry.wait_for_driver_removed("io.csi", T).await);
    handle.shutdown().await;
}

/// F-321 r8 (D4): an initial enumeration that fails is retried with
/// backoff until it succeeds; only then is the initial scan complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_initial_scan_is_retried_until_it_completes() {
    let e = env();
    // The registry dir is a regular file: every enumeration fails (ENOTDIR).
    std::fs::remove_dir(&e.reg_dir).unwrap();
    std::fs::write(&e.reg_dir, b"").unwrap();
    let registry = CsiPluginRegistry::new();
    let mut cfg = watcher_config(&e.reg_dir);
    cfg.force_polling = true;
    let handle = PluginWatcher::new(cfg, registry.clone()).spawn();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !registry.initial_scan_complete(),
        "a failed enumeration completes no scan"
    );
    std::fs::remove_file(&e.reg_dir).unwrap();
    std::fs::create_dir_all(&e.reg_dir).unwrap();
    tokio::time::timeout(T, registry.wait_initial_scan())
        .await
        .expect("the scan is retried and completes");
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_registry_entries_are_deregistered_on_startup() {
    let e = env();
    let registry = CsiPluginRegistry::new();
    let stale = |name: &str, socket: PathBuf| RegisteredCsiDriver {
        name: name.to_owned(),
        endpoint: e.plugin_dir.join(format!("{name}.sock")),
        registration_socket: socket,
        supported_versions: vec!["1.0.0".into()],
        vendor_version: String::new(),
        node_id: "n".into(),
        max_volumes_per_node: None,
        topology: BTreeMap::new(),
        capabilities: NodeCapabilities::NONE,
        legacy_kubelet_paths: false,
        client: CsiNodeClient::new(e.plugin_dir.join(format!("{name}.sock")), T),
    };
    // Announced through a socket of the watched dir that no longer exists.
    registry.register(stale("gone.csi", e.reg_dir.join("gone.sock")));
    // Registered through some other directory: not ours to reconcile.
    registry.register(stale("other.csi", e.plugin_dir.join("other-reg.sock")));
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    assert!(registry.wait_for_driver_removed("gone.csi", T).await);
    assert!(registry.get("other.csi").is_some());
    handle.shutdown().await;
}

/// Scripted [`RegistrationHook`]: fails the first `fail` calls with
/// `code` (or every call for a candidate whose node id is `reject_node_id`,
/// or hangs forever for `hang_node_id`), and records every candidate it saw
/// (and whether its name was already in the registry at that point).
struct ScriptedHook {
    registry: CsiPluginRegistry,
    fail: AtomicUsize,
    code: Code,
    reject_node_id: Option<String>,
    hang_node_id: Option<String>,
    seen: Mutex<Vec<(String, String, bool)>>,
}

impl ScriptedHook {
    fn new(registry: &CsiPluginRegistry, fail: usize, code: Code) -> Self {
        Self {
            registry: registry.clone(),
            fail: AtomicUsize::new(fail),
            code,
            reject_node_id: None,
            hang_node_id: None,
            seen: Mutex::new(Vec::new()),
        }
    }
}

impl RegistrationHook for ScriptedHook {
    fn before_commit(&self, candidate: Arc<RegisteredCsiDriver>) -> HookFuture {
        let committed = self.registry.get(&candidate.name);
        self.seen.lock().unwrap().push((
            candidate.name.clone(),
            candidate.node_id.clone(),
            committed.is_some_and(|d| Arc::ptr_eq(&d, &candidate)),
        ));
        let hang = self.hang_node_id.as_deref() == Some(candidate.node_id.as_str());
        #[allow(deprecated)]
        let dec_fail = self
            .fail
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        let failing =
            self.reject_node_id.as_deref() == Some(candidate.node_id.as_str()) || dec_fail;
        let code = self.code;
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            if failing {
                Err(Status::new(
                    code,
                    "CSINode update failed: apiserver says no",
                ))
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registration_hook_gates_the_acknowledgement_and_the_commit() {
    let e = env();
    let csi_sock = e.plugin_dir.join("h.sock");
    let _csi = mock_driver("h.csi").serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let hook = Arc::new(ScriptedHook::new(&registry, 2, Code::Unavailable));
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone())
        .with_registration_hook(hook.clone());
    let mut rx = watcher.subscribe();
    let handle = watcher.spawn();

    let registrar = MockRegistrar::csi("h.csi", &csi_sock);
    let _reg = registrar.serve(&e.reg_dir.join("h-reg.sock")).unwrap();
    // A failing hook is reported to the plugin and never committed, then
    // retried (transient) until it succeeds.
    let error = match wait_event(&mut rx, |e| matches!(e, WatcherEvent::Rejected { .. })).await {
        WatcherEvent::Rejected { error, .. } => error,
        other => panic!("not a rejection: {other:?}"),
    };
    assert!(error.contains("apiserver says no"), "{error}");
    assert!(error.contains("h.csi"), "{error}");
    assert!(
        registry.get("h.csi").is_none(),
        "rejected candidate not committed"
    );
    wait_event(
        &mut rx,
        |e| matches!(e, WatcherEvent::Registered { driver, .. } if driver == "h.csi"),
    )
    .await;
    assert!(registry.get("h.csi").is_some());
    let st = registrar.last_status().expect("status");
    assert!(st.plugin_registered, "{st:?}");
    let seen = hook.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert!(
        seen.iter()
            .all(|(n, id, committed)| n == "h.csi" && id == "node-a" && !*committed),
        "the hook sees an uncommitted candidate: {seen:?}"
    );
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permanent_hook_failure_is_not_acknowledged_nor_retried() {
    let e = env();
    let csi_sock = e.plugin_dir.join("p.sock");
    let _csi = mock_driver("perm.csi").serve(&csi_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let hook = Arc::new(ScriptedHook::new(
        &registry,
        usize::MAX,
        Code::FailedPrecondition,
    ));
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone())
        .with_registration_hook(hook.clone())
        .spawn();
    let registrar = MockRegistrar::csi("perm.csi", &csi_sock);
    let _reg = registrar.serve(&e.reg_dir.join("perm-reg.sock")).unwrap();
    let st = registrar.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered);
    assert!(st.error.contains("apiserver says no"), "{}", st.error);
    // Never committed and (non-transient) not retried on this socket inode.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(registry.is_empty());
    assert_eq!(hook.seen.lock().unwrap().len(), 1);
    handle.shutdown().await;
}

/// Astra R1 P1-1, reversed by the F-321 r9 ruling (upstream v1.37.3
/// `csi_plugin.go` `RegisterPlugin` calls `unregisterDriver(name)` on any
/// `InstallCSIDriver` error): a re-registration of a working driver (new
/// socket, new node id, a newer CSI version: it passes validation, R9-3)
/// whose hook rejects it unregisters the name, the working entry included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_replacement_unregisters_the_driver() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("w.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let mut bad_cfg = MockCsiConfig::new("w.csi");
    bad_cfg.node_id = "replacement".into();
    let _bad = MockCsiDriver::new(bad_cfg).serve(&bad_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut hook = ScriptedHook::new(&registry, 0, Code::FailedPrecondition);
    hook.reject_node_id = Some("replacement".into());
    let hook = Arc::new(hook);
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone())
        .with_registration_hook(hook.clone())
        .spawn();
    let good = MockRegistrar::csi("w.csi", &good_sock);
    let _good_reg = good.serve(&e.reg_dir.join("w-good.sock")).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    let working = registry.get("w.csi").expect("working driver");
    assert_eq!(working.node_id, "node-a");

    let bad = registrar_v("w.csi", &bad_sock, "1.1.0");
    let _bad_reg = bad.serve(&e.reg_dir.join("w-bad.sock")).unwrap();
    let st = bad.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(registry.get("w.csi").is_none(), "unregistered, as upstream");
    handle.shutdown().await;
}

/// F-321 r9 (R8-5): a `NodeGetInfo` failure once registration started (the
/// second socket announces a newer CSI version, so it passes validation,
/// R9-3) unregisters its name, a working registration included (upstream
/// `RegisterPlugin` → `unregisterDriver(name)`), and is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_get_info_failure_unregisters_the_driver() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("g.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let bad_driver = mock_driver("g.csi");
    bad_driver.fail_next(NODE_GET_INFO, Code::FailedPrecondition, "no node info", 8);
    let _bad = bad_driver.serve(&bad_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let good = MockRegistrar::csi("g.csi", &good_sock);
    let _good_reg = good.serve(&e.reg_dir.join("g-good.sock")).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    assert!(registry.get("g.csi").is_some());
    let bad = registrar_v("g.csi", &bad_sock, "1.1.0");
    let _bad_reg = bad.serve(&e.reg_dir.join("g-bad.sock")).unwrap();
    let st = bad.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(st.error.contains("no node info"), "{}", st.error);
    assert!(registry.get("g.csi").is_none(), "unregistered, as upstream");
    handle.shutdown().await;
}

/// F-321-A2-4-R9-3 (upstream `ValidatePlugin`, before `RegisterPlugin`): a
/// second registrar of a working driver through another socket that
/// announces a lower or equal highest CSI version is refused at validation,
/// before any CSI call, and nothing is cleaned up: the incumbent stays
/// registered. One announcing a strictly newer version passes validation;
/// its `NodeGetInfo` failure then unregisters the name (R9-A).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_without_a_newer_version_is_refused_before_registration() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("v.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let bad_driver = mock_driver("v.csi");
    bad_driver.fail_next(NODE_GET_INFO, Code::FailedPrecondition, "no node info", 64);
    let _bad = bad_driver.serve(&bad_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let good = registrar_v("v.csi", &good_sock, "1.1.0");
    let good_reg = e.reg_dir.join("v-good.sock");
    let _good_srv = good.serve(&good_reg).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    let mut servers = Vec::new();
    for version in ["1.0.0", "1.1.0"] {
        let dup = registrar_v("v.csi", &bad_sock, version);
        servers.push(
            dup.serve(&e.reg_dir.join(format!("v-dup-{version}.sock")))
                .unwrap(),
        );
        let st = dup.wait_for_status(T).await.unwrap();
        assert!(!st.plugin_registered, "{st:?}");
        assert!(
            st.error.contains("validation failed"),
            "{version}: {}",
            st.error
        );
        assert_eq!(
            bad_driver.call_count(NODE_GET_INFO),
            0,
            "refused before any CSI call ({version})"
        );
        let kept = registry.get("v.csi").expect("the incumbent stays");
        assert_eq!(kept.registration_socket, good_reg, "{version}");
    }
    let newer = registrar_v("v.csi", &bad_sock, "1.2.0");
    servers.push(newer.serve(&e.reg_dir.join("v-newer.sock")).unwrap());
    let st = newer.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(st.error.contains("no node info"), "{}", st.error);
    assert!(bad_driver.call_count(NODE_GET_INFO) > 0);
    assert!(
        registry.get("v.csi").is_none(),
        "unregistered once registration started (R9-A)"
    );
    drop(servers);
    handle.shutdown().await;
}

/// F-321-A2-4-R9-3-R10: duplicate ordering uses Kubernetes
/// `HighestSupportedVersion` over `ParseGeneric` (apimachinery v0.37.3). An
/// incumbent advertising `["1.0.0", "1.2.0+vendor.1"]` is at `1.2.0` (the
/// build metadata is uninterpreted), so a second socket announcing `1.1.0`
/// is refused at validation before any CSI call, even with a permanently
/// failing `NodeGetInfo`, and the incumbent stays registered. Before, the
/// three-integer parser dropped `1.2.0+vendor.1`, compared against `1.0.0`,
/// admitted the duplicate and its `NodeGetInfo` failure unregistered the
/// healthy driver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_version_list_orders_a_duplicate_by_its_generic_highest_version() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("m.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let bad_driver = mock_driver("m.csi");
    bad_driver.fail_next(NODE_GET_INFO, Code::FailedPrecondition, "no node info", 64);
    let _bad = bad_driver.serve(&bad_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let good = MockRegistrar::new(PluginInfo {
        r#type: CSI_PLUGIN_TYPE.to_owned(),
        name: "m.csi".to_owned(),
        endpoint: good_sock.to_string_lossy().into_owned(),
        supported_versions: vec!["1.0.0".to_owned(), "1.2.0+vendor.1".to_owned()],
    });
    let good_reg = e.reg_dir.join("m-good.sock");
    let _good_srv = good.serve(&good_reg).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    let dup = registrar_v("m.csi", &bad_sock, "1.1.0");
    let _dup_srv = dup.serve(&e.reg_dir.join("m-dup.sock")).unwrap();
    let st = dup.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(
        st.error.contains("validation failed"),
        "[F-321-A2-4-R9-3-R10] 1.1.0 is refused below 1.2.0+vendor.1: {}",
        st.error
    );
    assert_eq!(
        bad_driver.call_count(NODE_GET_INFO),
        0,
        "[F-321-A2-4-R9-3-R10] refused before any call to the second endpoint"
    );
    let kept = registry.get("m.csi").expect("the incumbent stays");
    assert_eq!(kept.registration_socket, good_reg);
    handle.shutdown().await;
}

fn mixed_registrar(name: &str, endpoint: &Path, versions: [&str; 2]) -> MockRegistrar {
    MockRegistrar::new(PluginInfo {
        r#type: CSI_PLUGIN_TYPE.to_owned(),
        name: name.to_owned(),
        endpoint: endpoint.to_string_lossy().into_owned(),
        supported_versions: versions.into_iter().map(str::to_owned).collect(),
    })
}

/// Different build metadata is not a version increase. Removing a refused
/// socket leaves the incumbent in place. A refused socket that stays can
/// register without a new inode once the incumbent goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_equal_versions_retry_only_after_the_incumbent_leaves() {
    let e = env();
    let name = "equal.csi";
    let old_sock = e.plugin_dir.join("old.sock");
    let new_sock = e.plugin_dir.join("new.sock");
    let _old_driver = mock_driver(name).serve(&old_sock).unwrap();
    let next = mock_driver(name);
    let _new_driver = next.serve(&new_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut cfg = watcher_config(&e.reg_dir);
    // In polling mode each scan processes departures before new sockets.
    cfg.force_polling = true;
    let watcher = PluginWatcher::new(cfg, registry.clone());
    let mut events = watcher.subscribe();
    let handle = watcher.spawn();
    let incumbent = mixed_registrar(name, &old_sock, ["1.0.0", "1.2.0+vendor.1"]);
    let original = e.reg_dir.join("original.sock");
    let active = incumbent.serve(&original).unwrap();
    assert!(
        incumbent
            .wait_for_status(T)
            .await
            .unwrap()
            .plugin_registered
    );

    let candidate = || mixed_registrar(name, &new_sock, ["1.2.0+vendor.2", "1.1.0"]);
    let short_lived = candidate();
    let short = e.reg_dir.join("short.sock");
    let transient = short_lived.serve(&short).unwrap();
    assert!(short.try_exists().unwrap());
    let refused = short_lived.wait_for_status(T).await.unwrap();
    assert!(!refused.plugin_registered && refused.error.contains("validation failed"));
    drop(transient);
    assert!(
        !short.try_exists().unwrap(),
        "the refused socket must be gone"
    );
    let remaining = candidate();
    let replacement = e.reg_dir.join("remaining.sock");
    let _waiting = remaining.serve(&replacement).unwrap();
    let refused = remaining.wait_for_status(T).await.unwrap();
    assert!(!refused.plugin_registered && refused.error.contains("validation failed"));
    assert_eq!(next.call_count(NODE_GET_INFO), 0);
    assert_eq!(registry.get(name).unwrap().registration_socket, original);

    // Inspect every departure from watcher startup through acceptance.
    // The only socket whose removal can affect the registry is original.
    wait_event(&mut events, |event| {
        assert!(
            !matches!(event, WatcherEvent::Deregistered { .. }),
            "{event:?}"
        );
        matches!(event, WatcherEvent::Rejected { socket, .. } if socket == &replacement)
    })
    .await;
    drop(active);
    wait_event(&mut events, |event| {
        if let WatcherEvent::Deregistered { socket, driver } = event {
            assert_eq!(socket, &original);
            assert_eq!(driver, name);
            return true;
        }
        false
    })
    .await;
    wait_event(&mut events, |event| {
        assert!(
            !matches!(event, WatcherEvent::Deregistered { .. }),
            "{event:?}"
        );
        matches!(event,
            WatcherEvent::Registered { socket, .. } if socket == &replacement
        )
    })
    .await;
    let current = registry.get(name).unwrap();
    assert_eq!(current.registration_socket, replacement);
    assert_eq!(current.endpoint, new_sock);
    assert!(remaining.last_status().unwrap().plugin_registered);
    assert!(next.call_count(NODE_GET_INFO) > 0);
    handle.shutdown().await;
}

/// Once the highest version really increases, validation admits the
/// candidate. Its failed registration then removes the stored driver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_newer_version_failure_unregisters_the_incumbent() {
    let e = env();
    let name = "increase.csi";
    let old_sock = e.plugin_dir.join("old.sock");
    let new_sock = e.plugin_dir.join("new.sock");
    let _old_driver = mock_driver(name).serve(&old_sock).unwrap();
    let next = mock_driver(name);
    next.fail_next(
        NODE_GET_INFO,
        Code::FailedPrecondition,
        "new driver unavailable",
        64,
    );
    let _new_driver = next.serve(&new_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone()).spawn();
    let incumbent = registrar_v(name, &old_sock, "1.2.0");
    let _active = incumbent.serve(&e.reg_dir.join("old.sock")).unwrap();
    assert!(
        incumbent
            .wait_for_status(T)
            .await
            .unwrap()
            .plugin_registered
    );
    let higher = mixed_registrar(name, &new_sock, ["1.0.0", "1.3.0+vendor.1"]);
    let _higher = higher.serve(&e.reg_dir.join("higher.sock")).unwrap();
    let failed = higher.wait_for_status(T).await.unwrap();
    assert!(!failed.plugin_registered);
    assert!(
        failed.error.contains("new driver unavailable"),
        "{failed:?}"
    );
    assert!(next.call_count(NODE_GET_INFO) > 0);
    assert!(registry.get(name).is_none());
    handle.shutdown().await;
}

/// Astra R1 P2-4: a stalled hook is cut off by `hook_timeout` (transient,
/// retried) and other plugins still register meanwhile (the slow second
/// socket announces a newer CSI version: it passes validation, R9-3). The
/// committed driver is unregistered (the F-321 r9 ruling reverses the earlier
/// "preserved": upstream unregisters the name on any registration error).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hook_timeout_unregisters_the_driver() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("t.csi").serve(&good_sock).unwrap();
    let slow_sock = e.plugin_dir.join("slow.sock");
    let mut slow_cfg = MockCsiConfig::new("t.csi");
    slow_cfg.node_id = "slow".into();
    let _slow = MockCsiDriver::new(slow_cfg).serve(&slow_sock).unwrap();
    let other_sock = e.plugin_dir.join("other.sock");
    let _other = mock_driver("o.csi").serve(&other_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut hook = ScriptedHook::new(&registry, 0, Code::Unavailable);
    hook.hang_node_id = Some("slow".into());
    let mut cfg = watcher_config(&e.reg_dir);
    cfg.hook_timeout = Duration::from_millis(300);
    let watcher = PluginWatcher::new(cfg, registry.clone()).with_registration_hook(Arc::new(hook));
    let mut rx = watcher.subscribe();
    let handle = watcher.spawn();
    let good = MockRegistrar::csi("t.csi", &good_sock);
    let _good_reg = good.serve(&e.reg_dir.join("t-good.sock")).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    assert!(registry.get("t.csi").is_some());

    let slow = registrar_v("t.csi", &slow_sock, "1.1.0");
    let _slow_reg = slow.serve(&e.reg_dir.join("t-slow.sock")).unwrap();
    let error = match wait_event(
        &mut rx,
        |e| matches!(e, WatcherEvent::Rejected { socket, .. } if socket.ends_with("t-slow.sock")),
    )
    .await
    {
        WatcherEvent::Rejected { error, .. } => error,
        other => panic!("not a rejection: {other:?}"),
    };
    assert!(error.contains("timed out"), "{error}");
    assert!(registry.get("t.csi").is_none(), "unregistered, as upstream");
    // The watcher is not wedged: another plugin registers meanwhile.
    let other = MockRegistrar::csi("o.csi", &other_sock);
    let _other_reg = other.serve(&e.reg_dir.join("o-reg.sock")).unwrap();
    assert!(other.wait_for_status(T).await.unwrap().plugin_registered);
    assert!(registry.get("t.csi").is_none());
    handle.shutdown().await;
}

/// Astra R2 P1-1, reversed by the F-321 r9 ruling: a plugin re-binding its
/// registration socket at the same path (new inode) whose replacement is
/// rejected unregisters the name, the working registration included
/// (upstream deregisters a replaced socket's plugin and unregisters a
/// failed registration's name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_same_path_replacement_unregisters_the_driver() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("s.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let mut bad_cfg = MockCsiConfig::new("s.csi");
    bad_cfg.node_id = "replacement".into();
    let _bad = MockCsiDriver::new(bad_cfg).serve(&bad_sock).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut hook = ScriptedHook::new(&registry, 0, Code::FailedPrecondition);
    hook.reject_node_id = Some("replacement".into());
    let hook = Arc::new(hook);
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone())
        .with_registration_hook(hook.clone());
    let rx = watcher.subscribe();
    let handle = watcher.spawn();
    let reg_sock = e.reg_dir.join("s-reg.sock");
    let good = MockRegistrar::csi("s.csi", &good_sock);
    let s1 = good.serve(&reg_sock).unwrap();
    assert!(good.wait_for_status(T).await.unwrap().plugin_registered);
    let working = registry.get("s.csi").expect("working driver");
    assert_eq!(working.node_id, "node-a");

    // Same path, new inode (bound aside, renamed over the old socket: no
    // instant without a socket at the path), a replacement the hook
    // rejects.
    let bad = MockRegistrar::csi("s.csi", &bad_sock);
    let tmp = e.reg_dir.join("s-reg.tmp");
    let _s2 = bad.serve(&tmp).unwrap();
    std::fs::rename(&tmp, &reg_sock).unwrap();
    let st = bad.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(registry.get("s.csi").is_none(), "unregistered, as upstream");
    assert!(
        hook.seen
            .lock()
            .unwrap()
            .iter()
            .any(|(_, id, _)| id == "replacement")
    );
    drop((s1, rx));
    handle.shutdown().await;
}

/// Astra R3 P2-2, reversed by the F-321 r9 ruling: a watcher (re)started
/// over a registry that already holds a working driver for a socket path
/// unregisters it when the socket found there on the initial scan is
/// rejected (upstream unregisters a failed registration's name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_initial_scan_replacement_unregisters_the_driver() {
    let e = env();
    let good_sock = e.plugin_dir.join("good.sock");
    let _good = mock_driver("i.csi").serve(&good_sock).unwrap();
    let bad_sock = e.plugin_dir.join("bad.sock");
    let mut bad_cfg = MockCsiConfig::new("i.csi");
    bad_cfg.node_id = "replacement".into();
    let _bad = MockCsiDriver::new(bad_cfg).serve(&bad_sock).unwrap();
    let reg_sock = e.reg_dir.join("i-reg.sock");
    // Registered through `reg_sock` by a previous watcher instance.
    let registry = CsiPluginRegistry::new();
    registry.register(RegisteredCsiDriver {
        name: "i.csi".to_owned(),
        endpoint: good_sock.clone(),
        registration_socket: reg_sock.clone(),
        supported_versions: vec!["1.0.0".into()],
        vendor_version: String::new(),
        node_id: "node-a".into(),
        max_volumes_per_node: None,
        topology: BTreeMap::new(),
        capabilities: NodeCapabilities::NONE,
        legacy_kubelet_paths: false,
        client: CsiNodeClient::new(&good_sock, T),
    });
    assert!(registry.get("i.csi").is_some());
    // Meanwhile the plugin re-bound its socket, now serving a replacement
    // the hook rejects.
    let bad = MockRegistrar::csi("i.csi", &bad_sock);
    let _bad_reg = bad.serve(&reg_sock).unwrap();
    let mut hook = ScriptedHook::new(&registry, 0, Code::FailedPrecondition);
    hook.reject_node_id = Some("replacement".into());
    let watcher = PluginWatcher::new(watcher_config(&e.reg_dir), registry.clone())
        .with_registration_hook(Arc::new(hook));
    let handle = watcher.spawn();
    let st = bad.wait_for_status(T).await.unwrap();
    assert!(!st.plugin_registered, "{st:?}");
    assert!(registry.get("i.csi").is_none(), "unregistered, as upstream");
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_is_prompt_while_handshakes_hang() {
    let e = env();
    let mut servers = Vec::new();
    for i in 0..3 {
        servers
            .push(serve_uds(&e.reg_dir.join(format!("hang{i}.sock")), Arc::new(Hanging)).unwrap());
    }
    let mut cfg = watcher_config(&e.reg_dir);
    cfg.rpc_timeout = Duration::from_secs(60);
    let handle = PluginWatcher::new(cfg, CsiPluginRegistry::new()).spawn();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(3), handle.shutdown())
            .await
            .is_ok(),
        "shutdown must not wait for 3 x 60 s handshakes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversize_response_is_resource_exhausted() {
    let e = env();
    let sock = e.plugin_dir.join("big.sock");
    let _srv = serve_uds(&sock, Arc::new(Oversize)).unwrap();
    let ch = UdsChannel::new(&sock);
    let err = ch
        .unary::<rk_csi_node::csi::ProbeRequest, rk_csi_node::csi::ProbeResponse>(
            "/csi.v1.Identity/Probe",
            &rk_csi_node::csi::ProbeRequest {},
            T,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted, "{err}");
}

// ------------------------------------------------------------------ DRA plugin

struct MockDraPlugin {
    driver: String,
    prepare_method: &'static str,
    unprepare_method: &'static str,
    prepared: Arc<Mutex<Vec<String>>>,
    unprepared: Arc<Mutex<Vec<String>>>,
}

impl GrpcHandler for MockDraPlugin {
    async fn call(&self, path: &str, body: Bytes) -> Result<Vec<u8>, Status> {
        use rk_csi_node::proto::Message;
        if path == self.prepare_method {
            let req = rk_csi_node::NodePrepareResourcesRequest::decode(body.as_ref())
                .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
            let mut resp = rk_csi_node::NodePrepareResourcesResponse::default();
            for c in req.claims {
                self.prepared.lock().unwrap().push(c.uid.clone());
                resp.claims.insert(
                    c.uid,
                    rk_csi_node::NodePrepareResourceResponse {
                        devices: vec![rk_csi_node::DraDevice {
                            request_names: vec!["req-0".to_owned()],
                            pool_name: "node-a".to_owned(),
                            device_name: "gpu-0".to_owned(),
                            cdi_device_ids: vec![format!("{}/gpu=gpu-0", self.driver)],
                            share_id: "share-1".to_owned(),
                        }],
                        error: String::new(),
                    },
                );
            }
            return Ok(resp.encode_to_vec());
        }
        if path == self.unprepare_method {
            let req = rk_csi_node::NodeUnprepareResourcesRequest::decode(body.as_ref())
                .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
            let mut resp = rk_csi_node::NodeUnprepareResourcesResponse::default();
            for c in req.claims {
                self.unprepared.lock().unwrap().push(c.uid.clone());
                resp.claims.insert(
                    c.uid,
                    rk_csi_node::NodeUnprepareResourceResponse {
                        error: String::new(),
                    },
                );
            }
            return Ok(resp.encode_to_vec());
        }
        Err(Status::new(
            Code::Unimplemented,
            format!("unexpected {path}"),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_plugin_registers_prepares_unprepares_and_deregisters_on_unlink() {
    let e = env();
    let dra_sock = e.plugin_dir.join("dra.sock");
    let prepared = Arc::new(Mutex::new(Vec::new()));
    let unprepared = Arc::new(Mutex::new(Vec::new()));
    let _dra_srv = serve_uds(
        &dra_sock,
        Arc::new(MockDraPlugin {
            driver: "gpu.example.com".into(),
            prepare_method: rk_csi_node::dra::DRA_V1_PREPARE,
            unprepare_method: rk_csi_node::dra::DRA_V1_UNPREPARE,
            prepared: Arc::clone(&prepared),
            unprepared: Arc::clone(&unprepared),
        }),
    )
    .unwrap();

    let reg = MockRegistrar::new(PluginInfo {
        r#type: rk_csi_node::registration::DRA_PLUGIN_TYPE.to_owned(),
        name: "gpu.example.com".to_owned(),
        endpoint: dra_sock.to_string_lossy().into_owned(),
        // Upstream kubeletplugin advertises its most preferred service first
        // and the kubelet follows that order (L1).
        supported_versions: vec![
            rk_csi_node::dra::DRA_V1_SERVICE.to_owned(),
            rk_csi_node::dra::DRA_V1BETA1_SERVICE.to_owned(),
        ],
    });
    let reg_sock = e.reg_dir.join("gpu.example.com-reg.sock");
    let _reg_srv = reg.serve(&reg_sock).unwrap();

    let csi_registry = CsiPluginRegistry::new();
    let dra_registry = rk_csi_node::DraPluginRegistry::new();
    let mut dra_events = dra_registry.subscribe();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), csi_registry)
        .with_dra_registry(dra_registry.clone())
        .spawn();

    let status = reg.wait_for_status(T).await.unwrap();
    assert!(status.plugin_registered, "{status:?}");

    let plugin = dra_registry
        .get("gpu.example.com")
        .expect("DRA plugin registered");
    assert_eq!(plugin.api_version, rk_csi_node::DraApiVersion::V1);

    let claim = rk_csi_node::DraClaim {
        namespace: "default".into(),
        uid: "claim-uid-1".into(),
        name: "my-claim".into(),
    };
    let prep = plugin
        .client
        .node_prepare_resources(vec![claim.clone()])
        .await
        .unwrap();
    let entry = prep.claims.get("claim-uid-1").expect("claim entry");
    assert!(entry.error.is_empty());
    assert_eq!(entry.devices.len(), 1);
    assert_eq!(
        entry.devices[0].cdi_device_ids,
        vec!["gpu.example.com/gpu=gpu-0"]
    );
    assert_eq!(entry.devices[0].share_id, "share-1");

    let unprep = plugin
        .client
        .node_unprepare_resources(vec![claim])
        .await
        .unwrap();
    assert!(unprep.claims.get("claim-uid-1").unwrap().error.is_empty());
    assert_eq!(*prepared.lock().unwrap(), vec!["claim-uid-1"]);
    assert_eq!(*unprepared.lock().unwrap(), vec!["claim-uid-1"]);

    // Unlinking the registration socket deregisters the DRA plugin and emits Deregistered.
    std::fs::remove_file(&reg_sock).unwrap();
    tokio::time::timeout(T, async {
        loop {
            match dra_events.recv().await.unwrap() {
                rk_csi_node::DraRegistryEvent::Deregistered {
                    driver, remaining, ..
                } if driver == "gpu.example.com" && remaining == 0 => {
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for DRA deregistration event");
    assert!(dra_registry.get("gpu.example.com").is_none());
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_plugin_v1beta1_fallback_works() {
    let e = env();
    let dra_sock = e.plugin_dir.join("dra-beta.sock");
    let _dra_srv = serve_uds(
        &dra_sock,
        Arc::new(MockDraPlugin {
            driver: "beta.example.com".into(),
            prepare_method: rk_csi_node::dra::DRA_V1BETA1_PREPARE,
            unprepare_method: rk_csi_node::dra::DRA_V1BETA1_UNPREPARE,
            prepared: Arc::new(Mutex::new(Vec::new())),
            unprepared: Arc::new(Mutex::new(Vec::new())),
        }),
    )
    .unwrap();

    let reg = MockRegistrar::new(PluginInfo {
        r#type: rk_csi_node::registration::DRA_PLUGIN_TYPE.to_owned(),
        name: "beta.example.com".to_owned(),
        endpoint: dra_sock.to_string_lossy().into_owned(),
        supported_versions: vec![rk_csi_node::dra::DRA_V1BETA1_SERVICE.to_owned()],
    });
    let reg_sock = e.reg_dir.join("beta.example.com-reg.sock");
    let _reg_srv = reg.serve(&reg_sock).unwrap();

    let dra_registry = rk_csi_node::DraPluginRegistry::new();
    let handle = PluginWatcher::new(watcher_config(&e.reg_dir), CsiPluginRegistry::new())
        .with_dra_registry(dra_registry.clone())
        .spawn();

    let status = reg.wait_for_status(T).await.unwrap();
    assert!(status.plugin_registered, "{status:?}");

    let plugin = dra_registry
        .get("beta.example.com")
        .expect("v1beta1 DRA plugin registered");
    assert_eq!(plugin.api_version, rk_csi_node::DraApiVersion::V1Beta1);
    let resp = plugin
        .client
        .node_prepare_resources(vec![rk_csi_node::DraClaim {
            namespace: "default".into(),
            uid: "beta-uid".into(),
            name: "beta-claim".into(),
        }])
        .await
        .unwrap();
    assert_eq!(resp.claims["beta-uid"].devices.len(), 1);
    handle.shutdown().await;
}

/// Upstream `TestAddDRAPlugin` name and endpoint cases (v1.38): the plugin
/// learns why it was refused, and nothing is registered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_plugins_with_a_bad_name_or_endpoint_are_refused() {
    let long = "d".repeat(64);
    for (case, name, endpoint, why) in [
        (
            "path",
            "../evil",
            Some("dra.sock"),
            "invalid DRA driver name: driverName: Invalid value: \"../evil\"",
        ),
        (
            "long",
            long.as_str(),
            Some("dra.sock"),
            "invalid DRA driver name: driverName: Too long: may not be more than 63 bytes",
        ),
        (
            "empty",
            "",
            Some("dra.sock"),
            "invalid DRA driver name: driverName: Required value",
        ),
        (
            "no-endpoint",
            "gpu.example.com",
            None,
            "empty DRA plugin endpoint",
        ),
    ] {
        let e = env();
        let reg = MockRegistrar::new(PluginInfo {
            r#type: rk_csi_node::registration::DRA_PLUGIN_TYPE.to_owned(),
            name: name.to_owned(),
            endpoint: endpoint
                .map(|f| e.plugin_dir.join(f).to_string_lossy().into_owned())
                .unwrap_or_default(),
            supported_versions: vec![rk_csi_node::dra::DRA_V1_SERVICE.to_owned()],
        });
        let _reg_srv = reg.serve(&e.reg_dir.join("dra-reg.sock")).unwrap();
        let dra_registry = rk_csi_node::DraPluginRegistry::new();
        let handle = PluginWatcher::new(watcher_config(&e.reg_dir), CsiPluginRegistry::new())
            .with_dra_registry(dra_registry.clone())
            .spawn();

        let status = reg.wait_for_status(T).await.unwrap();
        assert!(!status.plugin_registered, "{case}: {status:?}");
        assert!(status.error.starts_with(why), "{case}: {status:?}");
        assert!(dra_registry.get(name).is_none(), "{case}");
        handle.shutdown().await;
    }
}
