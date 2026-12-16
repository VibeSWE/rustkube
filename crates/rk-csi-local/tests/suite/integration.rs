//! End-to-end with the real node stack: `rk-csi-node` (UDS gRPC,
//! `PluginWatcher` registration, `CsiNodeClient`) and `rk-volume-manager`
//! (`CsiRegistryBackend` over UDS, and the in-process `HybridBackend`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_csi_local::local_path::migrate_pv;
use rk_csi_local::proto::{
    ControllerRpcType, CreateSnapshotRequest, DeleteVolumeRequest, ListVolumesRequest, Volume,
};
use rk_csi_local::{
    ControllerClient, DRIVER_NAME, HybridBackend, LocalDriver, ServedDriver, serve,
};
use rk_csi_node::csi::{
    AccessModeKind, NodeExpandVolumeRequest, NodeGetVolumeStatsRequest, NodePublishVolumeRequest,
    NodeStageVolumeRequest, NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{
    Code, CsiNodeClient, CsiPluginRegistry, NodeCapabilities, PluginWatcher, PluginWatcherConfig,
    Status,
};
use rk_volume_manager::{
    CsiRegistryBackend, CsiVolumeSpec, MountInfoSource, MountState, MountTable, PodUid, PodVolumes,
    VolumeBackend, VolumeManager, VolumeManagerConfig, VolumeSpec,
};

use crate::common::{MIB, create_req, fingerprint, ino, local_path_dir, portable};
use crate::local_path::local_path_pv;

const T: Duration = Duration::from_secs(20);

/// Mount table fed by the driver's own publications (symlink mode has no
/// kernel mounts; bind mode would use `ProcSelfMountInfo`).
struct DriverMounts(LocalDriver);

impl MountInfoSource for DriverMounts {
    fn snapshot(&self) -> io::Result<MountTable> {
        Ok(MountTable::from_mount_points(self.0.publications()))
    }
}

/// The driver served over UDS and reached through the registry backend:
/// every RPC goes over the socket, and its symlink publications are vouched
/// for by the driver's own record, as [`HybridBackend`] does for the
/// in-process driver (rc17 audit2 RC16FC-05-J-capture: a symlink target is
/// captured only as a link the driver declares).
struct OverUds(CsiRegistryBackend, LocalDriver);

impl VolumeBackend for OverUds {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.0.node_capabilities(driver).await
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.0.node_stage_volume(driver, req).await
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.0.node_unstage_volume(driver, req).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.0.node_publish_volume(driver, req).await
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.0.node_unpublish_volume(driver, req).await
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        if driver == DRIVER_NAME {
            self.1.symlink_publication_source(volume_id, target)
        } else {
            None
        }
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.0.node_expand_volume(driver, req).await
    }
}

/// Pod teardown waits for unpublish. The driver forgets the stage before
/// persisting the removal and releasing the volume operation. Wait for the
/// manager to observe completion before checking the source or deleting it.
async fn stage_released(d: &LocalDriver, mgr: &VolumeManager<impl VolumeBackend>) {
    let deadline = std::time::Instant::now() + T;
    while !d.publications().is_empty() || !mgr.csi_volumes_in_use().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "stage teardown timed out, driver publications {:?}, manager volumes in use {:?}",
            d.publications(),
            mgr.csi_volumes_in_use()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn vm_config(root: &Path) -> VolumeManagerConfig {
    let mut c = VolumeManagerConfig::new(root, "node-a");
    c.initial_backoff = Duration::from_millis(20);
    c.max_backoff = Duration::from_millis(200);
    c
}

fn pv_spec(pv_name: &str, src: &rk_api_core::CSIPersistentVolumeSource) -> VolumeSpec {
    VolumeSpec::Csi(Box::new(CsiVolumeSpec::from_persistent_volume(
        pv_name,
        src,
        AccessModeKind::SingleNodeWriter,
        &[],
        false,
    )))
}

/// The kubelet acknowledges with `NotifyRegistrationStatus` right after the
/// registry update; wait for it to land on the registration server.
async fn await_registration_ack(served: &ServedDriver) {
    let deadline = std::time::Instant::now() + T;
    let status = loop {
        if let Some(s) = served.registration().unwrap().last_status() {
            break s;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no NotifyRegistrationStatus"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(status.plugin_registered, "{status:?}");
}

/// Controller capabilities, idempotent `CreateVolume` and `ListVolumes` over
/// the UDS gRPC endpoint.
async fn controller_over_uds(csi_sock: &Path) -> (ControllerClient, Volume) {
    let ctl = ControllerClient::new(csi_sock, T);
    let caps = ctl.get_capabilities(&Default::default()).await.unwrap();
    assert!(
        caps.capabilities
            .iter()
            .any(
                |c| ControllerRpcType::from_i32(c.rpc.as_ref().unwrap().r#type)
                    == ControllerRpcType::CreateDeleteSnapshot
            )
    );
    let vol = ctl
        .create_volume(&create_req("pvc-uds", MIB))
        .await
        .unwrap()
        .volume
        .unwrap();
    let e = ctl
        .create_volume(&create_req("pvc-uds", 4 * MIB))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists);
    assert_eq!(
        ctl.list_volumes(&ListVolumesRequest::default())
            .await
            .unwrap()
            .entries
            .len(),
        1
    );
    (ctl, vol)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_driver_registers_and_volume_manager_mounts_it() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    // kubelet plugin discovery.
    let reg_dir = tmp.path().join("plugins_registry");
    std::fs::create_dir_all(&reg_dir).unwrap();
    std::fs::create_dir_all(tmp.path().join("plugins")).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut wc = PluginWatcherConfig::new(&reg_dir);
    wc.fallback_poll_interval = Duration::from_millis(50);
    let _watcher = PluginWatcher::new(wc, registry.clone()).spawn();
    let csi_sock = tmp.path().join("plugins/local.sock");
    let served = serve(
        &d,
        &csi_sock,
        Some(&reg_dir.join("local.csi.rustkube.io-reg.sock")),
    )
    .unwrap();
    let reg = registry
        .wait_for_driver(DRIVER_NAME, T)
        .await
        .expect("driver registered");
    assert_eq!(reg.node_id, "node-a");
    assert!(reg.requires_stage());
    assert!(
        reg.capabilities
            .contains(NodeCapabilities::GET_VOLUME_STATS)
    );
    assert_eq!(
        reg.topology
            .get(rk_csi_local::TOPOLOGY_KEY)
            .map(String::as_str),
        Some("node-a")
    );
    await_registration_ack(&served).await;

    // Identity / Node over the production client.
    let node = CsiNodeClient::new(&csi_sock, T);
    assert_eq!(node.get_plugin_info().await.unwrap().name, DRIVER_NAME);
    assert!(node.probe().await.unwrap().is_ready());
    let (ctl, vol) = controller_over_uds(&csi_sock).await;

    // The kubelet volume manager drives stage/publish over UDS.
    let mounts = Arc::new(DriverMounts(d.clone()));
    let mgr = VolumeManager::new(
        vm_config(&tmp.path().join("kubelet")),
        OverUds(CsiRegistryBackend::new(registry.clone()), d.clone()),
        mounts,
    )
    .unwrap();
    let src = rk_api_core::CSIPersistentVolumeSource {
        driver: DRIVER_NAME.into(),
        volume_handle: vol.volume_id.clone(),
        volume_attributes: Some(vol.volume_context.clone()),
        ..Default::default()
    };
    let p = PodUid::new("pod-1").unwrap();
    mgr.add_pod(
        &PodVolumes::new(p.clone(), "default", "pod-1")
            .with_volume("data", pv_spec("pvc-uds", &src)),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr.mount_state(&p, "data"), MountState::Published);
    let pod_path = mgr.pod_volume_path(&p, "data").unwrap();
    let vol_path = d.volume("pvc-uds").unwrap().path;
    assert_eq!(ino(&pod_path), ino(&vol_path));
    std::fs::write(pod_path.join("from-pod"), b"hi").unwrap();
    assert_eq!(std::fs::read(vol_path.join("from-pod")).unwrap(), b"hi");
    let stats = node
        .node_get_volume_stats(&NodeGetVolumeStatsRequest {
            volume_id: "pvc-uds".into(),
            volume_path: pod_path.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(stats.usage[0].used, 2);
    // Snapshot while in use, over UDS.
    let sn = ctl
        .create_snapshot(&CreateSnapshotRequest {
            source_volume_id: "pvc-uds".into(),
            name: "snap-uds".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(sn.snapshot.unwrap().ready_to_use);

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    stage_released(&d, &mgr).await;
    assert_eq!(std::fs::read(vol_path.join("from-pod")).unwrap(), b"hi");
    ctl.delete_volume(&DeleteVolumeRequest {
        volume_id: "pvc-uds".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(!vol_path.exists());
    mgr.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_backend_mounts_adopted_local_path_pv_in_process_without_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-9c2", "shop", "orders");
    let before = fingerprint(&dir);
    let pv = local_path_pv("pvc-9c2", dir.to_str().unwrap(), "node-a");
    let m = migrate_pv(&pv, DRIVER_NAME, false).unwrap();
    assert!(
        !m.csi
            .volume_attributes
            .as_ref()
            .unwrap()
            .contains_key(rk_csi_local::local_path::CTX_OWNERSHIP_HANDOFF),
        "migrate_pv must never synthesize ownership-handoff in spec.csi.volumeAttributes"
    );

    let backend = HybridBackend::new(d.clone(), CsiRegistryBackend::new(CsiPluginRegistry::new()));
    // Foreign drivers are routed to the registry backend (unregistered here).
    let e = backend
        .node_capabilities("other.csi.example.com")
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
    assert!(
        backend
            .node_capabilities(DRIVER_NAME)
            .await
            .unwrap()
            .contains(NodeCapabilities::STAGE_UNSTAGE_VOLUME)
    );
    let mgr = VolumeManager::new(
        vm_config(&tmp.path().join("kubelet")),
        backend,
        Arc::new(DriverMounts(d.clone())),
    )
    .unwrap();
    let p = PodUid::new("pod-lp").unwrap();
    let mut spec = CsiVolumeSpec::from_persistent_volume(
        "pvc-9c2",
        &m.csi,
        AccessModeKind::SingleNodeWriter,
        &[],
        false,
    );
    // Simulate kubelet deriving live consent from the PV's current annotation.
    spec.volume_attributes.insert(
        rk_csi_local::local_path::CTX_OWNERSHIP_HANDOFF.to_owned(),
        "true".to_owned(),
    );
    mgr.add_pod(
        &PodVolumes::new(p.clone(), "shop", "web-0")
            .with_volume("orders", VolumeSpec::Csi(Box::new(spec))),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let pod_path = mgr.pod_volume_path(&p, "orders").unwrap();
    // Same inode as the directory local-path-provisioner created.
    assert_eq!(ino(&pod_path), ino(&dir));
    assert_eq!(
        std::fs::read(pod_path.join("sub/notes.txt")).unwrap(),
        b"hello from local-path"
    );
    assert!(d.volume("pvc-9c2").unwrap().origin.is_adopted());
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    stage_released(&d, &mgr).await;
    assert_eq!(fingerprint(&dir), before);
    mgr.shutdown();
}
