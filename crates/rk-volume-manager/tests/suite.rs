//! `rk-volume-manager` integration suite.
//!
//! Two backends drive the same production reconciler:
//! * `uds`: the real `rk-csi-node` stack — `PluginWatcher` + stock-compatible
//!   mock `node-driver-registrar` + mock CSI v1 driver over UDS HTTP/2 gRPC,
//!   reached through `CsiRegistryBackend`;
//! * `InProcess`: the same mock driver invoked in-process (no sockets) for
//!   deterministic fault injection (hangs, apply-then-crash, failures).
//!
//! A fake mount table mirrors the driver's (un)mounts so crash reconstruction
//! and the "never remove a mounted directory" guard are exercised exactly as
//! with `/proc/self/mountinfo`.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// No volume handle wanted by a listed pod (the synced pod list names none
/// of the stages a test confirms: [`VolumeManager::confirm_unowned_stages`]).
fn none() -> std::collections::BTreeSet<(String, String)> {
    std::collections::BTreeSet::new()
}

use bytes::Bytes;
use rk_api_core::CSIPersistentVolumeSource;
use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, NODE_EXPAND_VOLUME, NODE_GET_CAPABILITIES, NODE_PUBLISH_VOLUME,
    NODE_STAGE_VOLUME, NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME, NodeExpandVolumeRequest,
    NodeExpandVolumeResponse, NodeGetCapabilitiesRequest, NodeGetCapabilitiesResponse,
    NodePublishVolumeRequest, NodeRpcType, NodeStageVolumeRequest, NodeUnpublishVolumeRequest,
    NodeUnstageVolumeRequest,
};
use rk_csi_node::mock::{
    Fault, GrpcHandler, GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent,
    MountMirror,
};
use rk_csi_node::proto::Message;
use rk_csi_node::{
    Code, CsiPluginRegistry, NodeCapabilities, PluginWatcher, PluginWatcherConfig,
    PluginWatcherHandle, Status,
};
use rk_projected::{EmptyDirMedium, FileProjection, HostPathType};
use rk_volume_manager::{
    CsiOperation, CsiRegistryBackend, CsiVolumeSpec, ErrorKind, FsGroupPolicy, GlobalMountState,
    JournalState, KubeletPaths, MemoryBacking, MountInfoSource, MountState, MountTable,
    NodeExpansion, PayloadSpec, PodMountState, PodUid, PodVolumes, RuntimeUse, SyncRecord,
    SyncTrace, UniqueVolumeName, VolData, VolumeBackend, VolumeManager, VolumeManagerConfig,
    VolumePlugin, VolumeSpec,
};

const T: Duration = Duration::from_secs(15);

// ------------------------------------------------------------------ fakes

/// Fake `/proc/self/mountinfo` fed by the mock driver's mount hook.
#[derive(Clone, Default)]
struct FakeMounts(MountMirror);

impl MountInfoSource for FakeMounts {
    fn snapshot(&self) -> io::Result<MountTable> {
        Ok(MountTable::from_mount_points(self.0.mount_points()))
    }
}

/// The mock driver called in-process (deterministic, no sockets).
#[derive(Clone)]
struct InProcess {
    drivers: Arc<BTreeMap<String, MockCsiDriver>>,
}

impl InProcess {
    async fn rpc<Req: Message, Resp: Message>(
        &self,
        driver: &str,
        method: &str,
        req: &Req,
    ) -> Result<Resp, Status> {
        let d = self.drivers.get(driver).ok_or_else(|| {
            Status::new(Code::Unavailable, format!("driver {driver} not registered"))
        })?;
        let bytes = d.call(method, Bytes::from(req.encode_to_vec())).await?;
        Resp::decode(&bytes).map_err(|e| Status::new(Code::Internal, e.to_string()))
    }
}

impl VolumeBackend for InProcess {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        let r: NodeGetCapabilitiesResponse = self
            .rpc(
                driver,
                NODE_GET_CAPABILITIES,
                &NodeGetCapabilitiesRequest {},
            )
            .await?;
        Ok(NodeCapabilities::from_response(&r))
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.rpc::<_, rk_csi_node::csi::NodeStageVolumeResponse>(driver, NODE_STAGE_VOLUME, &req)
            .await
            .map(drop)
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.rpc::<_, rk_csi_node::csi::NodeUnstageVolumeResponse>(
            driver,
            NODE_UNSTAGE_VOLUME,
            &req,
        )
        .await
        .map(drop)
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.rpc::<_, rk_csi_node::csi::NodePublishVolumeResponse>(
            driver,
            NODE_PUBLISH_VOLUME,
            &req,
        )
        .await
        .map(drop)
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.rpc::<_, rk_csi_node::csi::NodeUnpublishVolumeResponse>(
            driver,
            NODE_UNPUBLISH_VOLUME,
            &req,
        )
        .await
        .map(drop)
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.rpc::<_, NodeExpandVolumeResponse>(driver, NODE_EXPAND_VOLUME, &req)
            .await
            .map(|r| r.capacity_bytes)
    }
}

// ------------------------------------------------------------------ helpers

fn driver(name: &str, staging: bool, mounts: &FakeMounts) -> MockCsiDriver {
    let mut cfg = MockCsiConfig::new(name);
    cfg.real_targets = true;
    if !staging {
        cfg.capabilities = vec![NodeRpcType::GetVolumeStats];
    }
    let d = MockCsiDriver::new(cfg);
    let mirror = mounts.0.clone();
    d.set_mount_hook(move |ev| mirror.apply(ev));
    d
}

fn in_process(drivers: &[&MockCsiDriver]) -> InProcess {
    InProcess {
        drivers: Arc::new(
            drivers
                .iter()
                .map(|d| (d.name().to_owned(), (*d).clone()))
                .collect(),
        ),
    }
}

fn config(root: &Path) -> VolumeManagerConfig {
    let mut c = VolumeManagerConfig::new(root, "node-a");
    c.initial_backoff = Duration::from_millis(20);
    c.max_backoff = Duration::from_millis(200);
    c
}

fn manager<B: VolumeBackend>(root: &Path, backend: B, mounts: &FakeMounts) -> VolumeManager<B> {
    VolumeManager::new(config(root), backend, Arc::new(mounts.clone())).unwrap()
}

fn pv(driver: &str, handle: &str) -> VolumeSpec {
    let src = CSIPersistentVolumeSource {
        driver: driver.into(),
        volume_handle: handle.into(),
        volume_attributes: Some(BTreeMap::from([("tier".into(), "gold".into())])),
        ..CSIPersistentVolumeSource::default()
    };
    VolumeSpec::Csi(Box::new(CsiVolumeSpec::from_persistent_volume(
        &format!("pv-{handle}"),
        &src,
        AccessModeKind::MultiNodeMultiWriter,
        &["noatime".to_owned()],
        false,
    )))
}

fn pod(uid: &str) -> PodVolumes {
    PodVolumes::new(PodUid::new(uid).unwrap(), "default", uid)
}

fn uid(s: &str) -> PodUid {
    PodUid::new(s).unwrap()
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + T;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn tree_is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).map_or(true, |mut it| it.next().is_none())
}

struct Uds {
    _servers: Vec<GrpcServerHandle>,
    _watcher: PluginWatcherHandle,
    registry: CsiPluginRegistry,
}

/// Real UDS stack: driver + stock-compatible registrar + `PluginWatcher`.
async fn uds_stack(base: &Path, drivers: &[&MockCsiDriver]) -> Uds {
    let reg_dir = base.join("plugins_registry");
    std::fs::create_dir_all(&reg_dir).unwrap();
    let registry = CsiPluginRegistry::new();
    let mut wc = PluginWatcherConfig::new(&reg_dir);
    wc.fallback_poll_interval = Duration::from_millis(50);
    let watcher = PluginWatcher::new(wc, registry.clone()).spawn();
    std::fs::create_dir_all(base.join("plugins")).unwrap();
    let mut servers = Vec::new();
    for (i, d) in drivers.iter().enumerate() {
        let csi = base.join("plugins").join(format!("d{i}.sock"));
        servers.push(d.serve(&csi).unwrap());
        let reg = MockRegistrar::csi(d.name(), &csi);
        servers.push(reg.serve(&reg_dir.join(format!("d{i}-reg.sock"))).unwrap());
        assert!(registry.wait_for_driver(d.name(), T).await.is_some());
    }
    Uds {
        _servers: servers,
        _watcher: watcher,
        registry,
    }
}

// ------------------------------------------------------------------ lifecycle

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_lifecycle_with_staging_over_uds() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("uds.csi", true, &mounts);
    let stack = uds_stack(tmp.path(), &[&d]).await;
    let root = tmp.path().join("kubelet");
    let mgr = manager(
        &root,
        CsiRegistryBackend::new(stack.registry.clone()),
        &mounts,
    );
    let p = uid("pod-1");
    mgr.add_pod(&pod("pod-1").with_volume("data", pv("uds.csi", "vol-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr.mount_state(&p, "data"), MountState::Published);
    assert!(!mgr.is_pod_unmounted(&p));

    let paths = mgr.paths().clone();
    let staging = paths.csi_staging_path("uds.csi", "vol-1");
    // Stock kubelet layout: the directory is named by the PV, not the alias.
    let target = paths.csi_publish_target(&p, "pv-vol-1");
    assert_eq!(mgr.pod_volume_path(&p, "data"), Some(target.clone()));
    assert_eq!(
        d.staged().get("vol-1").map(PathBuf::from),
        Some(staging.clone())
    );
    assert_eq!(
        d.published()
            .get(&*target.to_string_lossy())
            .map(String::as_str),
        Some("vol-1")
    );
    assert!(mounts.0.mount_points().contains(&staging));
    assert!(mounts.0.mount_points().contains(&target));
    // Journals recorded completion with upstream field names.
    let g = VolData::load(&paths.csi_global_dir("uds.csi", "vol-1"))
        .unwrap()
        .unwrap();
    assert_eq!(
        (g.driver_name.as_str(), g.volume_handle.as_str(), g.state),
        ("uds.csi", "vol-1", JournalState::Complete)
    );
    let pj = VolData::load(target.parent().unwrap()).unwrap().unwrap();
    assert_eq!(pj.spec_vol_id, "pv-vol-1");
    assert_eq!(pj.alias, "data");
    assert_eq!(pj.pod_uid, "pod-1");
    assert_eq!(pj.state, JournalState::Complete);
    assert_eq!(pj.staging_path, staging.to_string_lossy());
    // Publish carried the PV attributes, mount flags and staging path.
    let key = UniqueVolumeName::csi("uds.csi", "vol-1");
    let st = mgr.volume_status(&key).unwrap();
    assert_eq!(st.global, GlobalMountState::Staged);
    assert_eq!(st.staging_path.as_deref(), Some(staging.as_path()));

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(mgr.mount_state(&p, "data"), MountState::TornDown);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(d.staged().is_empty() && d.published().is_empty());
    assert!(mounts.0.mount_points().is_empty());
    assert!(!paths.csi_global_dir("uds.csi", "vol-1").exists());
    assert!(tree_is_empty(&paths.pod_volumes_dir(&p)));
    wait_until("actors to exit", || mgr.actor_count() == 0).await;
    assert!(mgr.volumes().is_empty());
    // Stage strictly preceded publish; unpublish strictly preceded unstage.
    let order: Vec<String> = d
        .calls()
        .into_iter()
        .filter(|c| !c.volume_id.is_empty())
        .map(|c| c.method)
        .collect();
    assert_eq!(
        order,
        [
            NODE_STAGE_VOLUME,
            NODE_PUBLISH_VOLUME,
            NODE_UNPUBLISH_VOLUME,
            NODE_UNSTAGE_VOLUME
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_plugin_counts_report_csi_and_builtins_in_dsw_and_asw() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("counts.csi", false, &mounts);
    let root = tmp.path().join("kubelet");
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let p = uid("pod-counts");
    let pod_vols = pod("pod-counts")
        .with_volume("data", pv("counts.csi", "vol-1"))
        .with_volume(
            "scratch",
            VolumeSpec::EmptyDir {
                medium: EmptyDirMedium::Disk,
            },
        );
    mgr.add_pod(&pod_vols).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let counts = mgr.volume_plugin_counts();
    assert_eq!(
        counts
            .desired_state_of_world
            .get("kubernetes.io/csi:counts.csi"),
        Some(&1)
    );
    assert_eq!(
        counts.desired_state_of_world.get("kubernetes.io/empty-dir"),
        Some(&1)
    );
    assert_eq!(
        counts
            .actual_state_of_world
            .get("kubernetes.io/csi:counts.csi"),
        Some(&1)
    );
    assert_eq!(
        counts.actual_state_of_world.get("kubernetes.io/empty-dir"),
        Some(&1)
    );

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    let counts = mgr.volume_plugin_counts();
    assert!(counts.desired_state_of_world.is_empty(), "{counts:?}");
    wait_until("actual_state_of_world empty after global unstage", || {
        mgr.volume_plugin_counts().actual_state_of_world.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_lifecycle_without_stage_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("nostage.csi", false, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    mgr.add_pod(&pod("p").with_volume("v", pv("nostage.csi", "h1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
    let pj = VolData::load(&mgr.paths().pod_volume_dir(
        &p,
        rk_volume_manager::VolumePlugin::Csi,
        "pv-h1",
    ))
    .unwrap()
    .unwrap();
    assert!(
        pj.staging_path.is_empty(),
        "no staging path without STAGE_UNSTAGE_VOLUME"
    );
    let key = UniqueVolumeName::csi("nostage.csi", "h1");
    assert_eq!(
        mgr.volume_status(&key).unwrap().global,
        GlobalMountState::NotStaged
    );
    assert!(!mgr.paths().csi_global_dir("nostage.csi", "h1").exists());
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert!(mounts.0.mount_points().is_empty());
}

/// `expand_pod_volume` without `nodeExpandSecretRef` secrets.
async fn grow<B: VolumeBackend>(
    mgr: &VolumeManager<B>,
    pod: &PodUid,
    volume: &str,
    bytes: i64,
) -> rk_volume_manager::Result<NodeExpansion> {
    mgr.expand_pod_volume(pod, volume, bytes, BTreeMap::new())
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn node_expand_volume_targets_the_live_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let staged = driver("grow.staged", true, &mounts);
    let direct = {
        let mut cfg = MockCsiConfig::new("grow.direct");
        cfg.real_targets = true;
        cfg.capabilities = vec![NodeRpcType::ExpandVolume];
        let d = MockCsiDriver::new(cfg);
        let mirror = mounts.0.clone();
        d.set_mount_hook(move |ev| mirror.apply(ev));
        d
    };
    let none = driver("grow.none", false, &mounts);
    let mgr = manager(
        &tmp.path().join("kubelet"),
        in_process(&[&staged, &direct, &none]),
        &mounts,
    );
    let p = uid("pod-g");
    let gi = |n: i64| n << 30;
    let kind = |r: rk_volume_manager::Result<NodeExpansion>| r.unwrap_err().kind();
    assert_eq!(
        kind(grow(&mgr, &p, "a", gi(1)).await),
        ErrorKind::InvalidSpec,
        "pod not desired"
    );
    mgr.add_pod(
        &pod("pod-g")
            .with_volume("a", pv("grow.staged", "va"))
            .with_volume("b", pv("grow.direct", "vb"))
            .with_volume("c", pv("grow.none", "vc")),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    for bad in [0, -1, i64::MIN] {
        assert_eq!(kind(grow(&mgr, &p, "a", bad).await), ErrorKind::InvalidSpec);
    }
    assert_eq!(
        kind(grow(&mgr, &p, "missing", gi(1)).await),
        ErrorKind::InvalidSpec
    );
    let paths = mgr.paths().clone();

    // STAGE_UNSTAGE_VOLUME driver: publish target + staging path.
    assert_eq!(
        grow(&mgr, &p, "a", gi(3)).await.unwrap(),
        NodeExpansion::Expanded {
            capacity_bytes: Some(3 << 30)
        }
    );
    let reqs = staged.expand_requests();
    let [req] = reqs.as_slice() else {
        panic!("one NodeExpandVolume: {reqs:?}")
    };
    assert_eq!(req.volume_id, "va");
    assert_eq!(
        req.volume_path,
        paths.csi_publish_target(&p, "pv-va").to_string_lossy()
    );
    assert_eq!(
        req.staging_target_path,
        paths
            .csi_staging_path("grow.staged", "va")
            .to_string_lossy()
    );
    assert_eq!(
        req.capacity_range,
        Some(CapacityRange {
            required_bytes: gi(3),
            limit_bytes: 0
        })
    );
    let published = staged.publish_requests();
    assert_eq!(
        req.volume_capability,
        published.first().unwrap().volume_capability
    );
    assert!(req.secrets.is_empty());

    // Publish-only driver: no staging_target_path.
    assert!(matches!(
        grow(&mgr, &p, "b", gi(2)).await.unwrap(),
        NodeExpansion::Expanded { .. }
    ));
    let reqs = direct.expand_requests();
    let [req] = reqs.as_slice() else {
        panic!("one NodeExpandVolume: {reqs:?}")
    };
    assert_eq!(
        req.volume_path,
        paths.csi_publish_target(&p, "pv-vb").to_string_lossy()
    );
    assert!(req.staging_target_path.is_empty());

    // No EXPAND_VOLUME: no RPC.
    assert_eq!(
        grow(&mgr, &p, "c", gi(2)).await.unwrap(),
        NodeExpansion::NotSupported
    );
    assert!(none.expand_requests().is_empty());

    // Driver errors keep their gRPC status (the kubelet classifies them).
    staged.inject(
        NODE_EXPAND_VOLUME,
        Fault::Fail(Code::FailedPrecondition, "in use".into()),
    );
    let e = grow(&mgr, &p, "a", gi(4)).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Csi);
    assert_eq!(
        e.grpc_status().map(Status::code),
        Some(Code::FailedPrecondition)
    );

    // Torn down: nothing left to expand, no further RPC.
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(
        kind(grow(&mgr, &p, "a", gi(5)).await),
        ErrorKind::InvalidSpec
    );
    assert_eq!(staged.expand_requests().len(), 2);
    // The stage goes on its own after the pod (a re-added desire before
    // that would keep it: rc17 audit2 r10 (B) dispatch re-check).
    wait_volume_gone(&mgr, &UniqueVolumeName::csi("grow.staged", "va")).await;

    // Unstaged: the remembered size is gone, a re-published volume is
    // expanded again (and the capability check follows the publication).
    mgr.add_pod(
        &pod("pod-g")
            .with_volume("a", pv("grow.staged", "va"))
            .with_volume("c", pv("grow.none", "vc")),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert!(mgr.node_expand_supported(&p, "a").await.unwrap());
    assert!(!mgr.node_expand_supported(&p, "c").await.unwrap());
    assert!(matches!(
        grow(&mgr, &p, "a", gi(3)).await.unwrap(),
        NodeExpansion::Expanded { .. }
    ));
    assert_eq!(staged.expand_requests().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_expansion_is_serialized_with_teardown_and_carries_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("grow.rwx", true, &mounts);
    let mgr = Arc::new(manager(
        &tmp.path().join("kubelet"),
        in_process(&[&d]),
        &mounts,
    ));
    // Two pods of this node share one RWX volume (one global stage).
    let (p1, p2) = (uid("pod-x"), uid("pod-y"));
    for name in ["pod-x", "pod-y"] {
        mgr.add_pod(&pod(name).with_volume("data", pv("grow.rwx", "shared")))
            .unwrap();
    }
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();

    // `nodeExpandSecretRef` secrets reach the driver verbatim.
    let secrets = BTreeMap::from([("token".to_owned(), "s3cr3t".to_owned())]);
    mgr.expand_pod_volume(&p1, "data", 2 << 30, secrets.clone())
        .await
        .unwrap();
    let reqs = d.expand_requests();
    assert_eq!(reqs.first().map(|r| &r.secrets), Some(&secrets));

    // Slow expansions of both pods race the first pod's teardown and a
    // third pod's publication: no two volume ops may overlap.
    for _ in 0..2 {
        d.inject(NODE_EXPAND_VOLUME, Fault::Delay(Duration::from_millis(300)));
    }
    let spawn_grow = |p: &PodUid, bytes: i64| {
        let (m, p) = (Arc::clone(&mgr), p.clone());
        tokio::spawn(async move { grow(&m, &p, "data", bytes).await })
    };
    let first = spawn_grow(&p1, 3 << 30);
    wait_until("first expansion in flight", || {
        d.expand_requests().len() == 2
    })
    .await;
    let p3 = uid("pod-z");
    mgr.add_pod(&pod("pod-z").with_volume("data", pv("grow.rwx", "shared")))
        .unwrap();
    let second = spawn_grow(&p2, 4 << 30);
    mgr.remove_pod(&p1);
    let first = first.await.unwrap();
    let second = second.await.unwrap();
    assert!(
        matches!(first, Ok(NodeExpansion::Expanded { .. })),
        "{first:?}"
    );
    assert!(
        matches!(second, Ok(NodeExpansion::Expanded { .. })),
        "{second:?}"
    );
    assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
    mgr.wait_for_pod_volumes_mounted(&p3, T).await.unwrap();
    assert_eq!(
        d.max_in_flight_per_volume(),
        1,
        "NodeExpandVolume never overlaps a publish / unpublish of the volume"
    );
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.expand_requests().len(), 3);

    // A delayed smaller request never reaches the driver: it would shrink
    // a quota-style volume (seaweedfs sets the collection capacity).
    assert_eq!(
        grow(&mgr, &p2, "data", 3 << 30).await.unwrap(),
        NodeExpansion::Expanded {
            capacity_bytes: Some(4 << 30)
        }
    );
    assert_eq!(d.expand_requests().len(), 3);

    // An expansion waits for an in-flight publication of the volume.
    d.inject(
        NODE_PUBLISH_VOLUME,
        Fault::Delay(Duration::from_millis(300)),
    );
    let publishes = d.publish_requests().len();
    let p4 = uid("pod-w");
    mgr.add_pod(&pod("pod-w").with_volume("data", pv("grow.rwx", "shared")))
        .unwrap();
    wait_until("publication in flight", || {
        d.publish_requests().len() > publishes
    })
    .await;
    assert!(matches!(
        grow(&mgr, &p2, "data", 5 << 30).await.unwrap(),
        NodeExpansion::Expanded { .. }
    ));
    mgr.wait_for_pod_volumes_mounted(&p4, T).await.unwrap();
    assert_eq!(d.max_in_flight_per_volume(), 1);
    assert_eq!(d.expand_requests().len(), 4);

    // Torn-down publication: no further NodeExpandVolume for that pod.
    let gone = grow(&mgr, &p1, "data", 4 << 30).await.unwrap_err();
    assert_eq!(gone.kind(), ErrorKind::InvalidSpec);
    assert_eq!(d.expand_requests().len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn driver_registration_after_pod_admission_is_awaited() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("late.csi", true, &mounts);
    let registry = CsiPluginRegistry::new();
    let mgr = manager(
        &tmp.path().join("kubelet"),
        CsiRegistryBackend::new(registry.clone()),
        &mounts,
    );
    let p = uid("p");
    mgr.add_pod(&pod("p").with_volume("v", pv("late.csi", "h")))
        .unwrap();
    let key = UniqueVolumeName::csi("late.csi", "h");
    wait_until("registration error to be recorded", || {
        mgr.volume_status(&key)
            .and_then(|s| s.last_error)
            .is_some_and(|e| e.contains("not found in the list of registered CSI drivers"))
    })
    .await;
    assert_eq!(mgr.mount_state(&p, "v"), MountState::Unmounted);
    // The driver's node-driver-registrar shows up later.
    let reg_dir = tmp.path().join("plugins_registry");
    std::fs::create_dir_all(&reg_dir).unwrap();
    let mut wc = PluginWatcherConfig::new(&reg_dir);
    wc.fallback_poll_interval = Duration::from_millis(50);
    let _w = PluginWatcher::new(wc, registry.clone()).spawn();
    let plugins_dir = tmp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let csi = plugins_dir.join("late.sock");
    let _s = d.serve(&csi).unwrap();
    let _r = MockRegistrar::csi("late.csi", &csi)
        .serve(&reg_dir.join("late-reg.sock"))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr.volume_status(&key).unwrap().last_error, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtin_empty_dir_projected_and_host_path_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    // Unprivileged test: explicitly opt into the disk fallback for the
    // memory-backed Secret (production default is fail-closed, see
    // `memory_backed_volumes_never_fall_back_to_disk_by_default`).
    let mut cfg = config(&tmp.path().join("kubelet"));
    cfg.memory_backing = MemoryBacking::FailMount;
    cfg.allow_disk_fallback_for_memory_volumes = true;
    let mgr = VolumeManager::new(cfg, in_process(&[]), Arc::new(mounts.clone())).unwrap();
    let p = uid("web-1");
    let host_dir = tmp.path().join("host/data");
    let projected = |content: &str| {
        VolumeSpec::Projected(PayloadSpec {
            payload: BTreeMap::from([
                (
                    "config.yaml".to_owned(),
                    FileProjection::new(content.as_bytes().to_vec(), 0o644),
                ),
                (
                    "nested/token".to_owned(),
                    FileProjection::new(b"tok".to_vec(), 0o600),
                ),
            ]),
            memory_backed: false,
        })
    };
    let spec = |content: &str| {
        pod("web-1")
            .with_volume(
                "cache",
                VolumeSpec::EmptyDir {
                    medium: EmptyDirMedium::Disk,
                },
            )
            .with_volume("cfg", projected(content))
            .with_volume(
                "secret",
                VolumeSpec::Secret(PayloadSpec {
                    payload: BTreeMap::from([(
                        "password".to_owned(),
                        FileProjection::new(b"s3cr3t".to_vec(), 0o400),
                    )]),
                    memory_backed: true, // falls back to disk: explicitly allowed above
                }),
            )
            .with_volume(
                "host",
                VolumeSpec::HostPath {
                    path: host_dir.to_string_lossy().into_owned(),
                    host_path_type: HostPathType::DirectoryOrCreate,
                },
            )
    };
    mgr.add_pod(&spec("a: 1")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();

    let cache = mgr.pod_volume_path(&p, "cache").unwrap();
    assert!(cache.ends_with("pods/web-1/volumes/kubernetes.io~empty-dir/cache"));
    assert!(cache.is_dir());
    std::fs::write(cache.join("scratch"), b"x").unwrap();
    let cfg = mgr.pod_volume_path(&p, "cfg").unwrap();
    assert_eq!(
        std::fs::read_to_string(cfg.join("config.yaml")).unwrap(),
        "a: 1"
    );
    assert_eq!(
        std::fs::read_to_string(cfg.join("nested/token")).unwrap(),
        "tok"
    );
    assert!(cfg.join("..data").is_symlink(), "atomic ..data layout");
    let secret = mgr.pod_volume_path(&p, "secret").unwrap();
    assert_eq!(
        std::fs::read_to_string(secret.join("password")).unwrap(),
        "s3cr3t"
    );
    assert!(host_dir.is_dir(), "DirectoryOrCreate created the host path");
    assert_eq!(mgr.pod_volume_path(&p, "host"), Some(host_dir.clone()));

    // Content update: re-adding the pod with a new payload rewrites atomically.
    mgr.add_pod(&spec("a: 2")).unwrap();
    wait_until("projected payload refresh", || {
        std::fs::read_to_string(cfg.join("config.yaml")).is_ok_and(|s| s == "a: 2")
    })
    .await;
    assert!(
        cache.join("scratch").exists(),
        "emptyDir content survives refreshes"
    );

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert!(!cache.exists() && !cfg.exists() && !secret.exists());
    assert!(host_dir.is_dir(), "hostPath data is never removed");
    assert!(tree_is_empty(&mgr.paths().pod_volumes_dir(&p)));
}

// ------------------------------------------------------------------ crash recovery

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_between_stage_and_publish_resumes_without_restaging() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("crash.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("db-0");
    let spec = pod("db-0").with_volume("data", pv("crash.csi", "vol-c"));

    // Run 1: stage succeeds, publish never returns, then the kubelet "crashes".
    d.inject(NODE_PUBLISH_VOLUME, Fault::Hang);
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&spec).unwrap();
    // Deterministic: the driver has *received* NodePublishVolume (not just
    // the ASW flipping to Publishing) before the kubelet "crashes".
    wait_until("driver to receive NodePublishVolume after stage", || {
        d.call_count(NODE_PUBLISH_VOLUME) == 1
    })
    .await;
    assert_eq!(mgr1.mount_state(&p, "data"), MountState::Publishing);
    assert_eq!(d.staged().len(), 1);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    drop(mgr1);

    // Run 2: fresh manager rebuilt purely from journals + mount table.
    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.staged, 1, "{report:?}");
    assert_eq!(report.uncertain_stages, 0, "{report:?}");
    assert_eq!(report.uncertain_publications, 1, "{report:?}");
    assert!(report.leaked_mounts.is_empty(), "{report:?}");
    assert!(report.errors.is_empty(), "{report:?}");
    // Reconstructed state is not torn down before the DSW is populated.
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr2.mount_state(&p, "data"), MountState::Published);
    assert_eq!(
        d.call_count(NODE_STAGE_VOLUME),
        1,
        "no duplicate NodeStageVolume"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let staging = mgr2.paths().csi_staging_path("crash.csi", "vol-c");
    let target = mgr2.paths().csi_publish_target(&p, "pv-vol-c");
    assert_eq!(
        mounts.0.mount_points().into_iter().collect::<Vec<_>>(),
        {
            let mut v = vec![staging, target];
            v.sort();
            v
        },
        "exactly one stage + one publish mount, nothing leaked"
    );
    mgr2.remove_pod(&p);
    assert!(mgr2.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_volume_gone(&mgr2, &UniqueVolumeName::csi("crash.csi", "vol-c")).await;
    assert!(mounts.0.mount_points().is_empty());
    assert!(d.staged().is_empty() && d.published().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_after_driver_staged_but_before_journal_update_uses_mountinfo() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("mi.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let spec = pod("p").with_volume("v", pv("mi.csi", "h"));

    // The driver mounts the staging path, then the kubelet dies before the
    // RPC returns: the journal still says `pending`.
    d.inject(NODE_STAGE_VOLUME, Fault::ApplyThenHang);
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&spec).unwrap();
    wait_until("driver to stage", || !d.staged().is_empty()).await;
    let gdir = mgr1.paths().csi_global_dir("mi.csi", "h");
    assert_eq!(
        VolData::load(&gdir).unwrap().unwrap().state,
        JournalState::Pending
    );
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.staged, 1, "mountinfo proves the stage: {report:?}");
    assert_eq!(report.uncertain_stages, 0);
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        d.call_count(NODE_STAGE_VOLUME),
        1,
        "no duplicate NodeStageVolume"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_during_teardown_finishes_unstage_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("td.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&pod("p").with_volume("v", pv("td.csi", "h")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    d.inject(NODE_UNSTAGE_VOLUME, Fault::Hang);
    mgr1.remove_pod(&p);
    wait_until("unstage to be in flight", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
    // rc17 audit2 r9 R9-1 (upstream `podVolumesExist` / `UnmountDevice`):
    // the last user is released after its own unpublish; the stage is
    // reported by itself (`volumesInUse`, `csi_holders`) until its unstage
    // and cleanup succeed.
    let key = UniqueVolumeName::csi("td.csi", "h");
    assert!(mgr1.is_pod_unmounted(&p), "the stage pinned its last user");
    assert_eq!(mgr1.mount_state(&p, "v"), MountState::TornDown);
    assert!(mgr1.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    assert_eq!(
        mgr1.volume_status(&key).map(|s| s.global),
        Some(GlobalMountState::Unstaging)
    );
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.uncertain_stages, 1, "{report:?}");
    assert_eq!(
        report.published + report.uncertain_publications,
        0,
        "{report:?}"
    );
    let status = mgr2.volume_status(&key).unwrap();
    assert_eq!(status.global, GlobalMountState::Unstaging);
    // No pod journal references the stage and no pod desires it: it has no
    // derived owner (r8 S1), yet it is held until the DSW is populated, and
    // stays in `volumesInUse` meanwhile (r9 R9-1: the record carries the
    // unstage, never the pod).
    assert!(status.consumers.is_empty(), "{status:?}");
    assert!(mgr2.is_pod_unmounted(&p));
    assert!(mgr2.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    // Nothing is torn down until the DSW is populated (the pod is gone).
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "target is busy", 3);
    mgr2.mark_desired_state_populated();
    wait_until("unstage retries", || {
        mgr2.volume_status(&key).is_some_and(|s| s.failures >= 2)
    })
    .await;
    wait_until("unstage to finish", || mgr2.volume_status(&key).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 5);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert!(mounts.0.mount_points().is_empty());
    assert!(!mgr2.paths().csi_global_dir("td.csi", "h").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconstruction_reports_leaks_and_removes_stale_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[]), &mounts);
    let paths = mgr.paths().clone();
    // A journal-less, unmounted CSI pod dir (crash before the journal write).
    let stale = paths.pod_volume_dir(&uid("gone"), rk_volume_manager::VolumePlugin::Csi, "v");
    std::fs::create_dir_all(&stale).unwrap();
    // A mount nobody accounts for.
    let leaked = paths
        .pod_volume_dir(&uid("ghost"), rk_volume_manager::VolumePlugin::Csi, "w")
        .join("mount");
    std::fs::create_dir_all(&leaked).unwrap();
    mounts.0.insert(leaked.clone());
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.removed_stale_dirs, vec![stale.clone()]);
    assert!(!stale.exists());
    assert_eq!(report.leaked_mounts, vec![leaked.clone()]);
    assert!(leaked.exists(), "leaked mounts are never touched");
}

// ------------------------------------------------------------------ sharing & teardown

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_pod_shared_volume_unstages_only_after_last_consumer() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("rwx.csi", true, &mounts);
    let stack = uds_stack(tmp.path(), &[&d]).await;
    let mgr = manager(
        &tmp.path().join("kubelet"),
        CsiRegistryBackend::new(stack.registry.clone()),
        &mounts,
    );
    let (p1, p2) = (uid("p1"), uid("p2"));
    mgr.add_pod(&pod("p1").with_volume("shared", pv("rwx.csi", "rwx-1")))
        .unwrap();
    mgr.add_pod(&pod("p2").with_volume("shared", pv("rwx.csi", "rwx-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    assert_eq!(
        d.call_count(NODE_STAGE_VOLUME),
        1,
        "one global stage for both pods"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let gdir = mgr.paths().csi_global_dir("rwx.csi", "rwx-1");

    // Pod 1 leaves: unpublish pod 1 only, the stage stays.
    mgr.remove_pod(&p1);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(d.staged().len(), 1);
    assert_eq!(mgr.mount_state(&p1, "shared"), MountState::TornDown);
    assert_eq!(mgr.mount_state(&p2, "shared"), MountState::Published);
    assert!(gdir.exists());

    // Pod 2 (last user) leaves: unpublish, then unstage. Pod 2 is released
    // once its own unpublish and cleanup are done (rc17 audit2 r9 R9-1,
    // upstream `podVolumesExist`); the stage stays in `volumesInUse` until
    // `NodeUnstageVolume` and its cleanup finished.
    d.inject(
        NODE_UNSTAGE_VOLUME,
        Fault::Delay(Duration::from_millis(400)),
    );
    mgr.remove_pod(&p2);
    wait_until("pod 2 unpublished", || d.published().is_empty()).await;
    wait_until("unstage in flight", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
    let key = UniqueVolumeName::csi("rwx.csi", "rwx-1");
    assert!(
        mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()),
        "left volumesInUse before NodeUnstageVolume finished"
    );
    assert!(mgr.is_pod_unmounted(&p2), "the stage pinned its last user");
    assert_eq!(mgr.mount_state(&p2, "shared"), MountState::TornDown);
    wait_volume_gone(&mgr, &key).await;
    assert!(!mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 2);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(d.staged().is_empty());
    assert!(!gdir.exists());
    assert!(mounts.0.mount_points().is_empty());
}

/// [PR52-A2-07-R2-01] rc17 audit2 pr52-fixes-r2: every node CSI start runs
/// a reconstruction (here over an empty root), which leaves the desired
/// state unpopulated. A shared volume's first consumer is still released by
/// its own removal while the second keeps the stage, and the last
/// consumer's removal unstages it: nothing this process set up waits for
/// population.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_07_r2_01_shared_consumers_are_released_after_an_empty_root_reconstruction() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("rwx.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.staged + report.published, 0, "{report:?}");
    let (p1, p2) = (uid("p1"), uid("p2"));
    for name in ["p1", "p2"] {
        mgr.add_pod(&pod(name).with_volume("shared", pv("rwx.csi", "rwx-1")))
            .unwrap();
    }
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    mgr.remove_pod(&p1);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&p1, T).await,
        "the first consumer stays pinned while the second uses the stage"
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(mgr.mount_state(&p2, "shared"), MountState::Published);
    mgr.remove_pod(&p2);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p2, T).await);
    wait_volume_gone(&mgr, &UniqueVolumeName::csi("rwx.csi", "rwx-1")).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(d.staged().is_empty() && d.published().is_empty());
}

/// [PR52-A2-07-R2-01] rc17 audit2 pr52-fixes-r2: a restart that finds only
/// the global journal of an interrupted unstage (the pod was released
/// before the crash, its journal is gone). The kubelet's removal of the pod
/// (what the node CSI stack forwards) attributes nothing; the synced
/// population does: refused while the pass still wants the stage, then the
/// stage's unstage retries and finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_07_r2_01_a_global_journal_only_restart_unstages_once_population_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("td.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&pod("p").with_volume("v", pv("td.csi", "h")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    d.inject(NODE_UNSTAGE_VOLUME, Fault::Hang);
    mgr1.remove_pod(&p);
    wait_until("unstage to be in flight", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.uncertain_stages, 1, "{report:?}");
    let key = UniqueVolumeName::csi("td.csi", "h");
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "target is busy", 3);
    mgr2.remove_pod(&p);
    let wanted = std::collections::BTreeSet::from([("h".to_owned(), "pv-h".to_owned())]);
    assert!(
        mgr2.complete_population(&wanted).is_err(),
        "a pass that still wants the stage completes nothing"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        1,
        "unstaged while a pod still wants it"
    );
    assert_eq!(mgr2.complete_population(&none()), Ok(true));
    wait_until("unstage retries", || {
        mgr2.volume_status(&key).is_some_and(|s| s.failures >= 2)
    })
    .await;
    wait_until("unstage to finish", || mgr2.volume_status(&key).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 5);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert!(mounts.0.mount_points().is_empty());
    assert!(!mgr2.paths().csi_global_dir("td.csi", "h").exists());
    assert_eq!(mgr2.complete_population(&none()), Ok(false));
}

/// [PR52-A2-07-R2-01] rc17 audit2 pr52-fixes-r2, the safety side: a
/// reconstructed publication of a pod the kubelet neither added again nor
/// removed keeps population pending, so population never unpublishes it;
/// the pod's removal does, and population then completes and unstages the
/// reconstructed stage nobody wants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_07_r2_01_population_waits_for_the_pod_of_a_reconstructed_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rp.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&pod("p").with_volume("v", pv("rp.csi", "h")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(
        report.published + report.uncertain_publications,
        1,
        "{report:?}"
    );
    let why = mgr2
        .complete_population(&none())
        .expect_err("the publication's pod was neither added nor removed");
    assert!(why.contains("pod p"), "{why}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    mgr2.remove_pod(&p);
    assert!(mgr2.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "the stage waits for population"
    );
    assert_eq!(mgr2.complete_population(&none()), Ok(true));
    wait_volume_gone(&mgr2, &UniqueVolumeName::csi("rp.csi", "h")).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mounts.0.mount_points().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_teardown_blocks_pod_deletion_until_unpublish_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("slow.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    mgr.add_pod(&pod("p").with_volume("v", pv("slow.csi", "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let pod_dir = mgr
        .paths()
        .pod_volume_dir(&p, rk_volume_manager::VolumePlugin::Csi, "pv-h");
    let key = UniqueVolumeName::csi("slow.csi", "h");

    d.fail_next(NODE_UNPUBLISH_VOLUME, Code::Internal, "device busy", 3);
    d.inject(
        NODE_UNPUBLISH_VOLUME,
        Fault::Delay(Duration::from_millis(200)),
    );
    mgr.remove_pod(&p);
    wait_until("unpublish failures", || {
        mgr.volume_status(&key).is_some_and(|s| s.failures >= 2)
    })
    .await;
    assert!(
        !mgr.is_pod_unmounted(&p),
        "failing NodeUnpublishVolume blocks deletion"
    );
    assert!(
        !mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_millis(20))
            .await
    );
    assert_eq!(mgr.mount_state(&p, "v"), MountState::Unpublishing);
    assert!(pod_dir.exists());
    assert!(
        mgr.volume_status(&key)
            .unwrap()
            .last_error
            .unwrap()
            .contains("device busy")
    );
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert!(mgr.is_pod_unmounted(&p));
    assert!(!pod_dir.exists());
    wait_volume_gone(&mgr, &key).await;
    // Three failures, then the delayed success.
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 4);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mounted_directories_are_never_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("leaky.csi", false, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    mgr.add_pod(&pod("p").with_volume("v", pv("leaky.csi", "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    // A buggy driver leaves a submount behind after NodeUnpublishVolume.
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    let sub = target.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    mounts.0.insert(sub.clone());
    std::fs::write(sub.join("precious"), b"data").unwrap();
    mgr.remove_pod(&p);
    let key = UniqueVolumeName::csi("leaky.csi", "h");
    wait_until("still-mounted refusal", || {
        mgr.volume_status(&key)
            .and_then(|s| s.last_error)
            .is_some_and(|e| e.contains("still a mount point"))
    })
    .await;
    assert!(!mgr.is_pod_unmounted(&p));
    assert_eq!(std::fs::read(sub.join("precious")).unwrap(), b"data");
    // Operator unmounts it: teardown completes on the next retry.
    mounts.0.apply(&rk_csi_node::mock::MountEvent::Unpublished {
        volume_id: "h".into(),
        path: sub.to_string_lossy().into_owned(),
    });
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

// ------------------------------------------------------------------ concurrency

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_volume_serialization_and_independent_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("cc.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    // Volume A's stage is slow; volume B must not wait for it.
    d.inject_for_volume(
        NODE_STAGE_VOLUME,
        "vol-a",
        Fault::Delay(Duration::from_millis(1500)),
    );
    mgr.add_pod(&pod("pa").with_volume("a", pv("cc.csi", "vol-a")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("b", pv("cc.csi", "vol-b")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("pb"), T)
        .await
        .unwrap();
    assert_eq!(mgr.mount_state(&uid("pa"), "a"), MountState::Staging);
    mgr.wait_for_pod_volumes_mounted(&uid("pa"), T)
        .await
        .unwrap();

    // Many pods racing on one shared volume, with slow publishes: the
    // driver never sees two concurrent operations on the same volume.
    for i in 0..6 {
        d.inject_for_volume(
            NODE_PUBLISH_VOLUME,
            "vol-s",
            Fault::Delay(Duration::from_millis(30)),
        );
        mgr.add_pod(&pod(&format!("s{i}")).with_volume("s", pv("cc.csi", "vol-s")))
            .unwrap();
    }
    for i in 0..6 {
        mgr.wait_for_pod_volumes_mounted(&uid(&format!("s{i}")), T)
            .await
            .unwrap();
    }
    for i in 0..6 {
        mgr.remove_pod(&uid(&format!("s{i}")));
    }
    for i in 0..6 {
        assert!(
            mgr.wait_for_pod_volumes_torn_down(&uid(&format!("s{i}")), T)
                .await
        );
    }
    wait_volume_gone(&mgr, &UniqueVolumeName::csi("cc.csi", "vol-s")).await;
    assert_eq!(
        d.max_in_flight_per_volume(),
        1,
        "operations on one volume are serialized"
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_failures_back_off_and_recover() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("flaky.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    d.fail_next(
        NODE_STAGE_VOLUME,
        Code::Unavailable,
        "transport is closing",
        3,
    );
    d.inject(
        NODE_PUBLISH_VOLUME,
        Fault::Fail(Code::DeadlineExceeded, "slow".into()),
    );
    let p = uid("p");
    let started = Instant::now();
    mgr.add_pod(&pod("p").with_volume("v", pv("flaky.csi", "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    // 20 + 40 + 80 ms of backoff for the stage, 20 ms for the publish.
    assert!(
        started.elapsed() >= Duration::from_millis(140),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 4);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let st = mgr
        .volume_status(&UniqueVolumeName::csi("flaky.csi", "h"))
        .unwrap();
    assert_eq!((st.failures, st.last_error), (0, None));

    // A driver that lost its stage (FAILED_PRECONDITION on publish) is re-staged.
    d.inject(
        NODE_PUBLISH_VOLUME,
        Fault::Fail(Code::FailedPrecondition, "not staged".into()),
    );
    mgr.add_pod(&pod("q").with_volume("v", pv("flaky.csi", "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("q"), T)
        .await
        .unwrap();
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_specs_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mgr = manager(tmp.path(), in_process(&[]), &mounts);
    let dup = pod("p")
        .with_volume(
            "v",
            VolumeSpec::EmptyDir {
                medium: EmptyDirMedium::Disk,
            },
        )
        .with_volume(
            "v",
            VolumeSpec::EmptyDir {
                medium: EmptyDirMedium::Disk,
            },
        );
    assert_eq!(
        mgr.add_pod(&dup).unwrap_err().kind(),
        ErrorKind::InvalidSpec
    );
    let bad_driver = pod("p").with_volume("v", pv("../evil", "h"));
    assert_eq!(
        mgr.add_pod(&bad_driver).unwrap_err().kind(),
        ErrorKind::InvalidSpec
    );
    let bad_name = pod("p").with_volume(
        "a/b",
        VolumeSpec::EmptyDir {
            medium: EmptyDirMedium::Disk,
        },
    );
    assert_eq!(
        mgr.add_pod(&bad_name).unwrap_err().kind(),
        ErrorKind::InvalidSpec
    );
    assert_eq!(mgr.actor_count(), 0);
    assert!(mgr.is_pod_unmounted(&uid("p")));
    assert_eq!(
        mgr.wait_for_pod_volumes_mounted(&uid("p"), Duration::from_millis(50))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSpec
    );
    // Unsupported core volume types are explicit errors.
    let nfs = rk_api_core::Volume {
        name: "n".into(),
        ..rk_api_core::Volume::default()
    };
    assert_eq!(
        rk_volume_manager::classify_core_volume(&uid("p"), &nfs)
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
}

// ------------------------------------------------------------------ Astra 6.2 R1 regressions

fn csi_spec(driver: &str, handle: &str, pv_name: &str) -> CsiVolumeSpec {
    let src = CSIPersistentVolumeSource {
        driver: driver.into(),
        volume_handle: handle.into(),
        ..CSIPersistentVolumeSource::default()
    };
    CsiVolumeSpec::from_persistent_volume(
        pv_name,
        &src,
        AccessModeKind::SingleNodeWriter,
        &[],
        false,
    )
}

/// Waits until `key` is gone from the actual state. Since rc17 audit2 r8
/// S1 a pod is released at its own unpublish (its publication is what
/// attributes the stage to it, as upstream); the last user's unstage and
/// cleanup follow on the volume's own actor.
async fn wait_volume_gone<B: VolumeBackend>(mgr: &VolumeManager<B>, key: &UniqueVolumeName) {
    wait_until("the volume unstaged and cleaned up", || {
        mgr.volume_status(key).is_none()
    })
    .await;
}

fn manager_with<B: VolumeBackend>(
    cfg: VolumeManagerConfig,
    backend: B,
    mounts: &FakeMounts,
) -> VolumeManager<B> {
    VolumeManager::new(cfg, backend, Arc::new(mounts.clone())).unwrap()
}

/// Simulates a node reboot for the fake mount table (every mount gone).
fn reboot(mounts: &FakeMounts) {
    for path in mounts.0.mount_points() {
        mounts.0.apply(&MountEvent::Unpublished {
            volume_id: String::new(),
            path: path.to_string_lossy().into_owned(),
        });
    }
}

/// [P1-1b] The sole pod removed while `NodeStageVolume` is in flight: the
/// pod holds no publication and is released at once (rc17 audit2 r9 R9-1,
/// upstream `podVolumesExist`), while its stage stays in `volumesInUse`
/// and `csi_holders` until the stage finished *and* the unstage + cleanup
/// succeeded. The global record never carries an owner list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sole_pod_removed_mid_stage_keeps_its_stage_in_use_until_unstage_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("ms.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    d.inject(NODE_STAGE_VOLUME, Fault::Delay(Duration::from_millis(400)));
    d.inject(
        NODE_UNSTAGE_VOLUME,
        Fault::Delay(Duration::from_millis(300)),
    );
    mgr.add_pod(&pod("p").with_volume("v", pv("ms.csi", "h")))
        .unwrap();
    wait_until("stage in flight", || d.call_count(NODE_STAGE_VOLUME) == 1).await;
    // The stage intent was journaled before NodeStageVolume, without owners.
    let gdir = mgr.paths().csi_global_dir("ms.csi", "h");
    assert!(VolData::load(&gdir).unwrap().unwrap().is_current());
    mgr.remove_pod(&p);
    let key = UniqueVolumeName::csi("ms.csi", "h");
    let id = ("ms.csi".to_owned(), "h".to_owned());
    let in_use = || {
        mgr.csi_volumes_in_use().contains(&key.as_str().to_owned())
            && mgr.csi_holders().contains_key(&id)
    };
    assert!(mgr.is_pod_unmounted(&p), "a stage pinned the pod");
    assert_eq!(mgr.mount_state(&p, "v"), MountState::TornDown);
    assert!(in_use(), "a stage in flight left volumesInUse");
    wait_until("unstage in flight", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
    assert!(
        in_use(),
        "left volumesInUse before NodeUnstageVolume finished"
    );
    wait_volume_gone(&mgr, &key).await;
    assert!(!in_use());
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 0);
    assert!(d.staged().is_empty());
    assert!(!gdir.exists());
}

/// [P1-2] Two pods on one volume keep their own publish settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_pod_publish_settings_are_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("pp.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let spec = |read_only: bool, secret: &str| {
        let mut c = csi_spec("pp.csi", "shared", "pv-shared");
        c.read_only = read_only;
        c.publish_secrets = BTreeMap::from([("token".to_owned(), secret.to_owned())]);
        c.publish_context = BTreeMap::from([("pod".to_owned(), secret.to_owned())]);
        VolumeSpec::Csi(Box::new(c))
    };
    // Both pods are admitted before any publish runs (the stage is slow).
    d.inject(NODE_STAGE_VOLUME, Fault::Delay(Duration::from_millis(300)));
    mgr.add_pod(&pod("pa").with_volume("v", spec(true, "a")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("v", spec(false, "b")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("pa"), T)
        .await
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("pb"), T)
        .await
        .unwrap();
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1, "one global stage");
    let reqs = d.publish_requests();
    assert_eq!(reqs.len(), 2);
    for (p, ro, secret) in [("pa", true, "a"), ("pb", false, "b")] {
        let target = mgr.paths().csi_publish_target(&uid(p), "pv-shared");
        let r = reqs
            .iter()
            .find(|r| r.target_path == target.to_string_lossy())
            .unwrap();
        assert_eq!(r.readonly, ro, "{p}");
        assert_eq!(
            r.secrets.get("token").map(String::as_str),
            Some(secret),
            "{p}"
        );
        assert_eq!(
            r.publish_context.get("pod").map(String::as_str),
            Some(secret),
            "{p}"
        );
    }
}

/// [P1-3a] A `complete` pod journal that survived a reboot (mount gone) is
/// re-staged and re-published before the pod counts as mounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reboot_with_complete_journal_but_no_mount_republishes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let p = uid("p");
    let spec = pod("p").with_volume("v", pv("rb.csi", "h"));
    {
        let d1 = driver("rb.csi", true, &mounts);
        let mgr1 = manager(&root, in_process(&[&d1]), &mounts);
        mgr1.add_pod(&spec).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    // Node reboot: journals survive on disk, every mount and the driver's
    // state are gone.
    reboot(&mounts);
    let d2 = driver("rb.csi", true, &mounts);
    let mgr2 = manager(&root, in_process(&[&d2]), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!((report.staged, report.published), (0, 0), "{report:?}");
    assert_eq!(report.uncertain_stages, 1, "{report:?}");
    assert_eq!(report.uncertain_publications, 1, "{report:?}");
    assert_ne!(mgr2.mount_state(&p, "v"), MountState::Published);
    mgr2.add_pod(&spec).unwrap();
    assert_ne!(mgr2.mount_state(&p, "v"), MountState::Published);
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        d2.call_count(NODE_STAGE_VOLUME),
        1,
        "re-staged after reboot"
    );
    assert_eq!(
        d2.call_count(NODE_PUBLISH_VOLUME),
        1,
        "re-published after reboot"
    );
    let target = mgr2.paths().csi_publish_target(&p, "pv-h");
    assert!(mounts.0.mount_points().contains(&target));
}

/// [P1-3b] Crash after the driver mounted the target but before local
/// `fsGroup` setup / journal completion: the restart finishes both before
/// the pod counts as mounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_before_fs_group_completes_local_setup_before_published() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    // The driver creates the target directory when it "mounts" it.
    let mut cfg = MockCsiConfig::new("fsg.csi");
    cfg.real_targets = true;
    let d = MockCsiDriver::new(cfg);
    let mirror = mounts.0.clone();
    d.set_mount_hook(move |ev| {
        if let MountEvent::Published { path, .. } = ev {
            std::fs::create_dir_all(path).unwrap();
        }
        mirror.apply(ev);
    });
    let backend = in_process(&[&d]);
    let p = uid("p");
    let mut c = csi_spec("fsg.csi", "h", "pv-fsg");
    c.fs_type = "ext4".into();
    let mut spec = pod("p").with_volume("data", VolumeSpec::Csi(Box::new(c)));
    spec.fs_group = Some(gid);

    d.inject(NODE_PUBLISH_VOLUME, Fault::ApplyThenHang);
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&spec).unwrap();
    let target = mgr1.paths().csi_publish_target(&p, "pv-fsg");
    // [R2 P2-4] Synchronize on the mount hook's *completion* (it creates the
    // directory before mirroring the mount), not on the driver's pre-hook
    // `published` map.
    wait_until("mount hook to mount the target", || {
        mounts.0.mount_points().contains(&target)
    })
    .await;
    let pdir = target.parent().unwrap().to_path_buf();
    assert_eq!(
        VolData::load(&pdir).unwrap().unwrap().state,
        JournalState::Pending
    );
    assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o2000, 0);
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(
        report.published, 0,
        "pending + mounted is not Published: {report:?}"
    );
    assert_eq!(report.uncertain_publications, 1, "{report:?}");
    assert_eq!(mgr2.mount_state(&p, "data"), MountState::Publishing);
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let meta = std::fs::metadata(&target).unwrap();
    assert_eq!(meta.gid(), gid);
    assert_ne!(
        meta.mode() & 0o2000,
        0,
        "fsGroup setgid applied before Published"
    );
    assert_eq!(
        VolData::load(&pdir).unwrap().unwrap().state,
        JournalState::Complete
    );
    assert_eq!(
        d.call_count(NODE_PUBLISH_VOLUME),
        2,
        "idempotent re-publish"
    );
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
}

/// [P1-4] A live pod mount without a readable journal blocks every
/// `NodeUnstageVolume` until it is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unattributed_live_pod_mount_blocks_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ua.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("p").with_volume("v", pv("ua.csi", "h")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = rk_volume_manager::KubeletPaths::new(std::fs::canonicalize(&root).unwrap());
    let target = paths.csi_publish_target(&p, "pv-h");
    // The pod journal is lost (corrupt); the global journal is valid.
    std::fs::write(target.parent().unwrap().join("vol_data.json"), b"{corrupt").unwrap();

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.staged, 1, "{report:?}");
    assert_eq!(report.unresolved_mounts, vec![target.clone()], "{report:?}");
    assert_eq!(mgr2.unresolved_mounts(), vec![target.clone()]);
    // Empty DSW: the global stage is orphaned, but must not be unstaged
    // under a live, unattributed pod mount.
    mgr2.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("ua.csi", "h");
    wait_until("unstage to be held", || {
        mgr2.volume_status(&key)
            .and_then(|s| s.last_error)
            .is_some_and(|e| e.contains("NodeUnstageVolume held"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged under a live mount"
    );
    assert_eq!(d.staged().len(), 1);
    // An operator unmounts the stray target: the hold clears and the
    // orphaned stage is torn down.
    let req = NodeUnpublishVolumeRequest {
        volume_id: "h".into(),
        target_path: target.to_string_lossy().into_owned(),
    };
    d.call(NODE_UNPUBLISH_VOLUME, Bytes::from(req.encode_to_vec()))
        .await
        .unwrap();
    wait_until("unstage after the hold cleared", || {
        mgr2.volume_status(&key).is_none()
    })
    .await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr2.unresolved_mounts().is_empty());
}

/// [P1-5, rc17 audit2 r10 (E)] Stock kubelet published PV `pvc-123` under
/// its PV-named directory; the pod calls it `app-data`. Its upstream-format
/// `vol_data.json` (no current `rkFormat`) is a foreign record: held. The
/// live target is never unpublished, adopted under the alias or duplicated,
/// the journal's bytes stay, and the volume carries the operator hint (with
/// a running sandbox too, and after the pod's removal).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stock_kubelet_pv_named_directory_with_pod_alias() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("stock.csi", false, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("web-0");
    let paths = mgr.paths().clone();
    let dir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pvc-123");
    let target = paths.csi_publish_target(&p, "pvc-123");
    std::fs::create_dir_all(&target).unwrap();
    // Exactly what stock kubelet writes (no rk* fields).
    let stock = br#"{"attachmentID":"csi-abc","driverName":"stock.csi","nodeName":"node-a","specVolID":"pvc-123","volumeHandle":"h-123","volumeLifecycleMode":"Persistent","podUID":"web-0"}"#;
    std::fs::write(dir.join("vol_data.json"), stock).unwrap();
    let pre = NodePublishVolumeRequest {
        volume_id: "h-123".into(),
        target_path: target.to_string_lossy().into_owned(),
        volume_capability: Some(rk_csi_node::csi::VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )),
        ..NodePublishVolumeRequest::default()
    };
    d.call(NODE_PUBLISH_VOLUME, Bytes::from(pre.encode_to_vec()))
        .await
        .unwrap();
    assert!(mounts.0.mount_points().contains(&target));

    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(
        report.foreign_records,
        std::slice::from_ref(&dir),
        "{report:?}"
    );
    let spec = VolumeSpec::Csi(Box::new(csi_spec("stock.csi", "h-123", "pvc-123")));
    let mut web = pod("web-0").with_volume("app-data", spec);
    web.runtime_use = RuntimeUse::InUse;
    mgr.add_pod(&web).unwrap();
    mgr.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("stock.csi", "h-123");
    wait_until("the stock publication held as foreign", || {
        mgr.volume_status(&key)
            .and_then(|s| s.held)
            .is_some_and(|h| h.contains("record format 0"))
    })
    .await;
    assert!(
        mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(600))
            .await
            .is_err()
    );
    mgr.remove_pod(&p);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(mgr.mount_state(&p, "app-data"), MountState::Published);
    assert_eq!(
        d.call_count(NODE_UNPUBLISH_VOLUME),
        0,
        "torn down while held"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1, "published over it");
    assert!(mounts.0.mount_points().contains(&target));
    assert!(
        !paths
            .pod_volume_dir(&p, VolumePlugin::Csi, "app-data")
            .exists(),
        "no duplicate alias-named directory"
    );
    assert_eq!(std::fs::read(dir.join("vol_data.json")).unwrap(), stock);
}

/// [P1-6] By default a memory-backed Secret / `emptyDir{Memory}` whose tmpfs
/// cannot be mounted fails setup; it never silently lands on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_backed_volumes_never_fall_back_to_disk_by_default() {
    let defaults = VolumeManagerConfig::new("/var/lib/kubelet", "n");
    assert!(!defaults.allow_disk_fallback_for_memory_volumes);
    assert_eq!(defaults.memory_backing, MemoryBacking::Tmpfs);

    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mut cfg = config(&tmp.path().join("kubelet"));
    // The tmpfs mount fails (as for an unprivileged kubelet); fallback stays
    // at its default (off).
    cfg.memory_backing = MemoryBacking::FailMount;
    let mgr = manager_with(cfg, in_process(&[]), &mounts);
    let p = uid("s");
    let secret = VolumeSpec::Secret(PayloadSpec {
        payload: BTreeMap::from([(
            "password".to_owned(),
            FileProjection::new(b"hunter2".to_vec(), 0o400),
        )]),
        memory_backed: true,
    });
    let mem = VolumeSpec::EmptyDir {
        medium: EmptyDirMedium::Memory {
            size_limit_bytes: Some(1 << 20),
        },
    };
    mgr.add_pod(
        &pod("s")
            .with_volume("creds", secret)
            .with_volume("scratch", mem),
    )
    .unwrap();
    let err = mgr
        .wait_for_pod_volumes_mounted(&p, Duration::from_millis(500))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert!(err.detail().contains("disk fallback is disabled"), "{err}");
    let creds = mgr
        .paths()
        .pod_volume_dir(&p, VolumePlugin::Secret, "creds");
    assert!(
        !creds.join("password").exists(),
        "secret bytes never hit the disk"
    );
    assert!(!creds.join("..data").exists());
    assert_eq!(mgr.mount_state(&p, "creds"), MountState::Publishing);
    assert_eq!(mgr.mount_state(&p, "scratch"), MountState::Publishing);
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

/// [P1-7] A tmpfs-backed built-in volume with a nested child mount: the
/// teardown refuses *before* detaching anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_teardown_refuses_descendant_mounts_before_detach() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mut cfg = config(&tmp.path().join("kubelet"));
    cfg.memory_backing = MemoryBacking::FailMount;
    cfg.allow_disk_fallback_for_memory_volumes = true;
    let mgr = manager_with(cfg, in_process(&[]), &mounts);
    let p = uid("t");
    let mem = VolumeSpec::EmptyDir {
        medium: EmptyDirMedium::Memory {
            size_limit_bytes: None,
        },
    };
    mgr.add_pod(&pod("t").with_volume("scratch", mem)).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let dir = mgr.pod_volume_path(&p, "scratch").unwrap();
    let child = dir.join("child");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(child.join("precious"), b"data").unwrap();
    // The volume is a tmpfs with a bind mount nested inside it.
    mounts.0.insert(dir.clone());
    mounts.0.insert(child.clone());
    mgr.remove_pod(&p);
    let key = UniqueVolumeName::new(format!("kubernetes.io/empty-dir/{p}-scratch"));
    wait_until("descendant-mount refusal", || {
        mgr.volume_status(&key)
            .and_then(|s| s.last_error)
            .is_some_and(|e| e.contains("descendant mount") && e.contains("nothing was detached"))
    })
    .await;
    assert!(!mgr.is_pod_unmounted(&p));
    assert!(
        mounts.0.mount_points().contains(&dir),
        "parent never detached"
    );
    assert!(mounts.0.mount_points().contains(&child), "child untouched");
    assert_eq!(std::fs::read(child.join("precious")).unwrap(), b"data");
    // The operator unmounts both: teardown completes.
    for path in [&child, &dir] {
        mounts.0.apply(&MountEvent::Unpublished {
            volume_id: String::new(),
            path: path.to_string_lossy().into_owned(),
        });
    }
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

/// [P1-8] Startup cleanup only removes validated manager-owned layouts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_cleanup_leaves_foreign_csi_directories_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[]), &mounts);
    let paths = mgr.paths().clone();
    let csi = paths.csi_plugins_dir();
    let hex = rk_volume_manager::sha256_hex;
    let foreign = [
        csi.join("volumeDevices/staging/pvc-1/dev"),
        csi.join("volumeDevices/publish/pvc-1/pod-uid"),
        csi.join(format!("volumeDevices/{}/globalmount/x", hex(b"v"))),
        csi.join("my.csi/custom-dir/state.json"),
        csi.join(format!("my.csi/{}/notes.txt", hex(b"x"))),
        paths
            .pod_volume_dir(&uid("u"), VolumePlugin::Csi, "odd")
            .join("data.txt"),
    ];
    for f in &foreign {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, b"keep").unwrap();
    }
    std::fs::create_dir_all(csi.join("volumeDevices/empty")).unwrap();
    // Positive controls: our exact layouts left by a crash before the journal.
    let ours_global = csi.join(format!("my.csi/{}", hex(b"y")));
    std::fs::create_dir_all(ours_global.join("globalmount")).unwrap();
    let ours_pod = paths.pod_volume_dir(&uid("u"), VolumePlugin::Csi, "leftover");
    std::fs::create_dir_all(ours_pod.join("mount")).unwrap();

    let report = mgr.reconstruct().await.unwrap();
    for f in &foreign {
        assert_eq!(
            std::fs::read(f).unwrap(),
            b"keep",
            "{} touched",
            f.display()
        );
    }
    assert!(csi.join("volumeDevices/empty").is_dir());
    assert!(csi.join("my.csi/custom-dir").is_dir());
    assert_eq!(
        report.removed_stale_dirs,
        vec![ours_global.clone(), ours_pod.clone()]
    );
    assert!(!ours_global.exists() && !ours_pod.exists());
}

/// [P2-1] `volume_mount_group` reaches NodeStageVolume and NodePublishVolume,
/// and the capability is re-probed after reconstruction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_mount_group_is_passed_and_reprobed_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let mut cfg = MockCsiConfig::new("mg.csi");
    cfg.real_targets = true;
    cfg.capabilities = vec![
        NodeRpcType::StageUnstageVolume,
        NodeRpcType::VolumeMountGroup,
    ];
    let d = MockCsiDriver::new(cfg);
    let mirror = mounts.0.clone();
    d.set_mount_hook(move |ev| mirror.apply(ev));
    let backend = in_process(&[&d]);
    let p = uid("p");
    let mut spec = pod("p").with_volume("v", pv("mg.csi", "h"));
    spec.fs_group = Some(4321);
    let group = |c: &Option<rk_csi_node::csi::VolumeCapability>| {
        c.as_ref()
            .and_then(|c| c.as_mount())
            .map(|m| m.volume_mount_group.clone())
    };

    d.inject(NODE_PUBLISH_VOLUME, Fault::Hang);
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&spec).unwrap();
    wait_until("publish received", || {
        d.call_count(NODE_PUBLISH_VOLUME) == 1
    })
    .await;
    drop(mgr1);
    let stage = d.stage_requests();
    assert_eq!(group(&stage[0].volume_capability).as_deref(), Some("4321"));
    assert_eq!(
        group(&d.publish_requests()[0].volume_capability).as_deref(),
        Some("4321")
    );

    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        d.call_count(NODE_GET_CAPABILITIES),
        2,
        "re-probed after restart"
    );
    assert_eq!(
        group(&d.publish_requests()[1].volume_capability).as_deref(),
        Some("4321")
    );
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
}

/// [P2-2] The deletion gate fails closed on an unreadable volumes tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_gate_fails_closed_on_io_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let mgr = manager(tmp.path(), in_process(&[]), &mounts);
    let p = uid("odd");
    let vols = mgr.paths().pod_volumes_dir(&p);
    std::fs::create_dir_all(vols.parent().unwrap()).unwrap();
    // `volumes` is not a directory: read_dir fails with ENOTDIR.
    std::fs::write(&vols, b"").unwrap();
    assert!(!mgr.is_pod_unmounted(&p), "I/O errors never open the gate");
    std::fs::remove_file(&vols).unwrap();
    assert!(mgr.is_pod_unmounted(&p));
}

// ------------------------------------------------------------------ Astra 6.2 R2 regressions

fn canonical_paths(root: &Path) -> KubeletPaths {
    KubeletPaths::new(std::fs::canonicalize(root).unwrap())
}

fn last_error_contains<B: VolumeBackend>(
    mgr: &VolumeManager<B>,
    key: &UniqueVolumeName,
    needle: &str,
) -> bool {
    mgr.volume_status(key)
        .and_then(|s| s.last_error)
        .is_some_and(|e| e.contains(needle))
}

/// [RC16FC-05-R9-10] rc17 audit2 r10 (E): a record without the current
/// format (an rc16 .. r9 global record, here an r7 one with its
/// `rkConsumers` list and no `rkFormat`) is held whole: never published,
/// unstaged, rewritten or removed, its bytes untouched, the volume reported
/// in use with the operator hint and no in-memory promotion, through a
/// complete synced pass and a restart alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_foreign_format_record_is_held_whole_never_adopted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("lc.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("p").with_volume("v", pv("lc.csi", "h")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let gdir = paths.csi_global_dir("lc.csi", "h");
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    let raw = std::fs::read_to_string(gdir.join("vol_data.json")).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["rkFormat"], 1, "{raw}");
    v.as_object_mut().unwrap().remove("rkFormat");
    v["rkConsumers"] = serde_json::json!(["p", "ghost"]);
    std::fs::write(gdir.join("vol_data.json"), v.to_string()).unwrap();
    let held_bytes = std::fs::read(gdir.join("vol_data.json")).unwrap();
    let pod_bytes = std::fs::read(pdir.join("vol_data.json")).unwrap();
    let key = UniqueVolumeName::csi("lc.csi", "h");
    for round in 0..2 {
        let mgr = manager(&root, backend.clone(), &mounts);
        let report = mgr.reconstruct().await.unwrap();
        assert_eq!(
            report.foreign_records,
            std::slice::from_ref(&gdir),
            "round {round}"
        );
        let st = mgr.volume_status(&key).expect("held volume");
        let held = st.held.clone().unwrap_or_default();
        assert!(
            held.contains("record format 0") && held.contains("Hint"),
            "{st:?}"
        );
        assert!(mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
        // A complete synced pass (nothing wanted) and an explicit removal.
        mgr.mark_desired_state_populated();
        drop(mgr.confirm_unowned_stages(&none()));
        mgr.remove_pod(&p);
        assert!(
            !mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_millis(600))
                .await,
            "a held volume's publication is never torn down"
        );
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0, "round {round}");
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "round {round}");
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1, "round {round}");
        assert_eq!(
            std::fs::read(gdir.join("vol_data.json")).unwrap(),
            held_bytes
        );
        assert_eq!(
            std::fs::read(pdir.join("vol_data.json")).unwrap(),
            pod_bytes
        );
    }
}

/// [R2 P1-4a] A `Publishing` intent at a held, unattributed live mount path
/// (the publish is still failing) never resolves the hold: another actor
/// still refuses `NodeUnstageVolume` until the driver confirms the publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishing_intent_never_resolves_an_unattributed_mount_hold() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ph.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let spec_p = pod("p").with_volume("v", pv("ph.csi", "h"));
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&spec_p).unwrap();
        mgr1.add_pod(&pod("o").with_volume("v", pv("ph.csi", "b")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        mgr1.wait_for_pod_volumes_mounted(&uid("o"), T)
            .await
            .unwrap();
    }
    let paths = canonical_paths(&root);
    let target = paths.csi_publish_target(&p, "pv-h");
    std::fs::write(target.parent().unwrap().join("vol_data.json"), b"{corrupt").unwrap();

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unresolved_mounts, vec![target.clone()], "{report:?}");
    assert!(report.unreadable_dirs.is_empty(), "{report:?}");
    d.fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "publish fails", 1_000);
    let publishes = d.call_count(NODE_PUBLISH_VOLUME);
    mgr2.add_pod(&spec_p).unwrap();
    // R10-11. First establish that an unreadable journal holds the
    // operation. Only confirmed absence permits writing a new intent.
    let journal = target.parent().unwrap().join("vol_data.json");
    let key = UniqueVolumeName::csi("ph.csi", "h");
    wait_until("unreadable record held", || {
        last_error_contains(&mgr2, &key, "corrupt")
    })
    .await;
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), publishes);
    assert_eq!(std::fs::read(&journal).unwrap(), b"{corrupt");
    std::fs::remove_file(journal).unwrap();
    wait_until("publish attempts at the held path", || {
        d.call_count(NODE_PUBLISH_VOLUME) >= publishes + 2
    })
    .await;
    assert_eq!(mgr2.mount_state(&p, "v"), MountState::Publishing);
    // Pod `o` is gone: its stage `b` is orphaned but must stay held.
    mgr2.mark_desired_state_populated();
    let key_b = UniqueVolumeName::csi("ph.csi", "b");
    wait_until("unstage of b held", || {
        last_error_contains(&mgr2, &key_b, "NodeUnstageVolume held")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(last_error_contains(&mgr2, &key_b, "NodeUnstageVolume held"));
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "a Publishing intent never attributes the live mount"
    );
    assert_eq!(mgr2.unresolved_mounts(), vec![target.clone()]);
    // The driver confirms the publish: the mount is owned and Published,
    // the hold resolves and `b` is unstaged.
    d.clear_faults();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    wait_until("b unstaged", || mgr2.volume_status(&key_b).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr2.unresolved_mounts().is_empty());
}

/// [R2 P1-4b] An unreadable `pods/` directory hold survives an empty mount
/// table: it clears only after a re-scan of that directory succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_pod_dir_hold_clears_only_after_clean_rescan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ur.csi", true, &mounts);
    let backend = in_process(&[&d]);
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("o").with_volume("v", pv("ur.csi", "b")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&uid("o"), T)
            .await
            .unwrap();
    }
    let paths = canonical_paths(&root);
    let vols = paths.pod_volumes_dir(&uid("q"));
    std::fs::create_dir_all(vols.parent().unwrap()).unwrap();
    // `volumes` cannot be enumerated (ENOTDIR, independent of privileges).
    std::fs::write(&vols, b"").unwrap();

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    assert_eq!(report.unresolved_mounts, vec![vols.clone()], "{report:?}");
    mgr2.mark_desired_state_populated();
    let key_b = UniqueVolumeName::csi("ur.csi", "b");
    wait_until("unstage held by the unreadable dir", || {
        last_error_contains(&mgr2, &key_b, "cannot be re-scanned")
    })
    .await;
    assert!(
        mounts
            .0
            .mount_points()
            .iter()
            .all(|m| !m.starts_with(&vols)),
        "nothing mounted beneath the held dir"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "an empty mount table alone never clears an unreadable-dir hold"
    );
    assert_eq!(mgr2.unresolved_mounts(), vec![vols.clone()]);
    // The directory becomes readable and re-scans cleanly.
    std::fs::remove_file(&vols).unwrap();
    std::fs::create_dir_all(&vols).unwrap();
    wait_until("b unstaged", || mgr2.volume_status(&key_b).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr2.unresolved_mounts().is_empty());
}

/// [R2 P1-5] A reconstructed live publication at an alias-named directory is
/// never overwritten when the DSW wants the PV-named directory: readiness
/// checks the desired target, and the alias publication is unpublished
/// (once the DSW is populated) before the pod publishes at its new target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconstructed_alias_publication_is_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("al.csi", false, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("p");
    let paths = mgr.paths().clone();
    let alias_dir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "v");
    let alias_target = paths.csi_publish_target(&p, "v");
    let pv_dir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    let pv_target = paths.csi_publish_target(&p, "pv-h");
    std::fs::create_dir_all(&alias_target).unwrap();
    VolData {
        driver_name: "al.csi".into(),
        volume_handle: "h".into(),
        spec_vol_id: "v".into(),
        pod_uid: "p".into(),
        node_name: "node-a".into(),
        volume_lifecycle_mode: "Persistent".into(),
        state: JournalState::Complete,
        alias: "v".into(),
        ..VolData::default()
    }
    .store(&alias_dir)
    .unwrap();
    let pre = NodePublishVolumeRequest {
        volume_id: "h".into(),
        target_path: alias_target.to_string_lossy().into_owned(),
        volume_capability: Some(rk_csi_node::csi::VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )),
        ..NodePublishVolumeRequest::default()
    };
    d.call(NODE_PUBLISH_VOLUME, Bytes::from(pre.encode_to_vec()))
        .await
        .unwrap();
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.published, 1, "{report:?}");
    mgr.add_pod(&pod("p").with_volume(
        "v",
        VolumeSpec::Csi(Box::new(csi_spec("al.csi", "h", "pv-h"))),
    ))
    .unwrap();
    // Not populated yet: the alias publication is neither overwritten nor
    // mistaken for the desired (PV-named) target.
    let err = mgr
        .wait_for_pod_volumes_mounted(&p, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout);
    let key = UniqueVolumeName::csi("al.csi", "h");
    // Round 4: a recovered publication is not re-verified (republished)
    // at a directory the pod no longer wants, so it never reads as
    // `Published`.
    assert_eq!(
        mgr.volume_status(&key).unwrap().pods.get(&p),
        Some(&PodMountState::Publishing)
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1, "no publish yet");
    assert!(mounts.0.mount_points().contains(&alias_target));
    assert!(!pv_dir.exists());
    // Populated: unpublish the alias publication, then publish the target.
    mgr.mark_desired_state_populated();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let points = mounts.0.mount_points();
    assert!(!points.contains(&alias_target), "alias cleanly unpublished");
    assert!(points.contains(&pv_target));
    assert!(!alias_dir.exists(), "alias dir never orphaned");
    assert_eq!(mgr.pod_volume_path(&p, "v"), Some(pv_target));
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert!(mounts.0.mount_points().is_empty());
}

/// [R2 P1-6] Surviving memory-backed built-in directories (Secret,
/// `emptyDir{Memory}`) without their tmpfs in the mount table (reboot) are
/// not `Published` until setup re-establishes the tmpfs (or surfaces its
/// error); with the tmpfs still mounted (plain restart) only the
/// payload-less `emptyDir` is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconstructed_memory_backed_volume_needs_tmpfs_before_published() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let p = uid("s");
    let secret = VolumeSpec::Secret(PayloadSpec {
        payload: BTreeMap::from([(
            "password".to_owned(),
            FileProjection::new(b"hunter2".to_vec(), 0o400),
        )]),
        memory_backed: true,
    });
    let mem = VolumeSpec::EmptyDir {
        medium: EmptyDirMedium::Memory {
            size_limit_bytes: Some(1 << 20),
        },
    };
    let spec = pod("s")
        .with_volume("creds", secret)
        .with_volume("scratch", mem);
    // `FailMount` + disk fallback stands in for a working tmpfs.
    let cfg = |fallback: bool| {
        let mut c = config(&root);
        c.memory_backing = MemoryBacking::FailMount;
        c.allow_disk_fallback_for_memory_volumes = fallback;
        c
    };
    {
        let mgr1 = manager_with(cfg(true), in_process(&[]), &mounts);
        mgr1.add_pod(&spec).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let creds = paths.pod_volume_dir(&p, VolumePlugin::Secret, "creds");
    let scratch = paths.pod_volume_dir(&p, VolumePlugin::EmptyDir, "scratch");
    // Reboot: the tmpfs contents are gone, the directories survive and
    // nothing is in the mount table.
    std::fs::remove_dir_all(&creds).unwrap();
    std::fs::create_dir(&creds).unwrap();
    assert!(mounts.0.mount_points().is_empty());
    {
        // tmpfs setup fails: the error surfaces, never `Published`.
        let mgr2 = manager_with(cfg(false), in_process(&[]), &mounts);
        let report = mgr2.reconstruct().await.unwrap();
        assert_eq!(report.builtin, 2, "{report:?}");
        assert_eq!(mgr2.mount_state(&p, "creds"), MountState::Publishing);
        assert_eq!(mgr2.mount_state(&p, "scratch"), MountState::Publishing);
        mgr2.add_pod(&spec).unwrap();
        mgr2.mark_desired_state_populated();
        let err = mgr2
            .wait_for_pod_volumes_mounted(&p, Duration::from_millis(500))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(err.detail().contains("disk fallback is disabled"), "{err}");
        assert!(!creds.join("password").exists());
    }
    {
        // tmpfs setup succeeds: Published only after the payload is back.
        let mgr3 = manager_with(cfg(true), in_process(&[]), &mounts);
        mgr3.reconstruct().await.unwrap();
        assert_eq!(mgr3.mount_state(&p, "creds"), MountState::Publishing);
        mgr3.add_pod(&spec).unwrap();
        mgr3.mark_desired_state_populated();
        mgr3.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert_eq!(std::fs::read(creds.join("password")).unwrap(), b"hunter2");
    }
    // Plain kubelet restart: the tmpfs mounts are still in the mount table.
    // The payload-less emptyDir is `Published`; the Secret still owes a
    // payload rewrite ([R3 P1-4]: the tmpfs may have been mounted by a crash
    // right before the payload write).
    mounts.0.insert(creds.clone());
    mounts.0.insert(scratch.clone());
    let mgr4 = manager_with(cfg(false), in_process(&[]), &mounts);
    mgr4.reconstruct().await.unwrap();
    assert_eq!(mgr4.mount_state(&p, "creds"), MountState::Publishing);
    assert_eq!(mgr4.mount_state(&p, "scratch"), MountState::Published);
}

// ------------------------------------------------------------------ Astra 6.2 R3 regressions

fn operator_unpublish(target: &Path, volume_id: &str) -> Bytes {
    Bytes::from(
        NodeUnpublishVolumeRequest {
            volume_id: volume_id.into(),
            target_path: target.to_string_lossy().into_owned(),
        }
        .encode_to_vec(),
    )
}

/// [R3 P1-1] A live target mount of stage `a` whose journal is corrupt, at a
/// path where the desired state now names volume `b`: `b`'s `pending`
/// intent journal (written before its failing `NodePublishVolume`) must
/// not attribute the mount after a second restart. The hold survives every
/// restart until `b` is driver-confirmed (`Published`) or the mount is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_journal_on_live_mount_keeps_unattributed_hold_across_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("pj.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    let wants = |handle: &str| {
        pod("p").with_volume(
            "v",
            VolumeSpec::Csi(Box::new(csi_spec("pj.csi", handle, "pv-x"))),
        )
    };
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&wants("a")).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let target = paths.csi_publish_target(&p, "pv-x");
    let pdir = target.parent().unwrap().to_path_buf();
    std::fs::write(pdir.join("vol_data.json"), b"{corrupt").unwrap();

    // Restart 1. The driver sees no intent until the fixture removes
    // the corrupt record, then refuses to publish over stage A's live mount.
    {
        let mgr2 = manager(&root, backend.clone(), &mounts);
        let report = mgr2.reconstruct().await.unwrap();
        assert_eq!(report.unresolved_mounts, vec![target.clone()], "{report:?}");
        mgr2.add_pod(&wants("b")).unwrap();
        let key = UniqueVolumeName::csi("pj.csi", "b");
        wait_until("the corrupt journal held before intent", || {
            last_error_contains(&mgr2, &key, "corrupt")
        })
        .await;
        let file = pdir.join("vol_data.json");
        assert_eq!(std::fs::read(&file).unwrap(), b"{corrupt");
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
        std::fs::remove_file(file).unwrap();
        wait_until("b's pending journal over a's live mount", || {
            d.call_count(NODE_PUBLISH_VOLUME) >= 2
                && VolData::load(&pdir)
                    .ok()
                    .flatten()
                    .is_some_and(|j| j.volume_handle == "b" && j.state == JournalState::Pending)
        })
        .await;
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    }
    assert!(mounts.0.mount_points().contains(&target), "a still mounted");

    // Restart 2: the `pending` journal of `b` never attributes the mount.
    let mgr3 = manager(&root, backend.clone(), &mounts);
    let report = mgr3.reconstruct().await.unwrap();
    assert_eq!(
        report.unresolved_mounts,
        vec![target.clone()],
        "hold survives the second restart: {report:?}"
    );
    assert_eq!(mgr3.unresolved_mounts(), vec![target.clone()]);
    mgr3.add_pod(&wants("b")).unwrap();
    mgr3.mark_desired_state_populated();
    // Stage `a` is orphaned, but must never be unstaged under its live mount.
    let key_a = UniqueVolumeName::csi("pj.csi", "a");
    wait_until("unstage of a held", || {
        last_error_contains(&mgr3, &key_a, "NodeUnstageVolume held")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged under a live mount"
    );
    assert!(d.staged().contains_key("a"));
    assert_eq!(mgr3.mount_state(&p, "v"), MountState::Publishing);
    assert_eq!(mgr3.unresolved_mounts(), vec![target.clone()]);
    // Convergence: the stray mount goes away, `b` publishes (`Published`),
    // the hold resolves and `a` is unstaged.
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&target, "a"))
        .await
        .unwrap();
    mgr3.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    wait_until("a unstaged", || mgr3.volume_status(&key_a).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr3.unresolved_mounts().is_empty());
    assert_eq!(
        d.published()
            .get(&*target.to_string_lossy())
            .map(String::as_str),
        Some("b")
    );
    assert_eq!(
        VolData::load(&pdir).unwrap().unwrap().state,
        JournalState::Complete
    );
}

/// [R3 P1-2] A `pods/<uid>/volumes` directory that could not be read at
/// startup hides the mounted publication of a deleted pod. Once a re-scan
/// reads it, its journal is adopted: the publication is unpublished, both
/// holds (unreadable dir + unattributed mount) clear and the orphaned stage
/// is unstaged — never left pinned forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rescan_after_unreadable_pod_dir_adopts_and_unpublishes_deleted_pod_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rs.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let o = uid("o");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("o").with_volume("v", pv("rs.csi", "b")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&o, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let vols = paths.pod_volumes_dir(&o);
    let hidden = vols.with_file_name("volumes.hidden");
    let target = paths.csi_publish_target(&o, "pv-b");
    // Transient I/O error: `volumes` cannot be enumerated (ENOTDIR,
    // independent of privileges); the publication is still mounted.
    assert_eq!(hide_dir(&vols), hidden);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    assert_eq!(
        report.unresolved_mounts,
        vec![vols.clone(), target.clone()],
        "{report:?}"
    );
    // Pod `o` was deleted while the kubelet was down.
    mgr2.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("rs.csi", "b");
    wait_until("unstage held by the unreadable dir", || {
        last_error_contains(&mgr2, &key, "cannot be re-scanned")
    })
    .await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(!mgr2.is_pod_unmounted(&o));
    // The directory becomes readable again: the re-scan adopts the journal.
    unhide_dir(&vols, &hidden);
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&o, T).await,
        "adopted publication unpublished: {:?}",
        mgr2.volume_status(&key)
    );
    wait_volume_gone(&mgr2, &key).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        1,
        "unstaged once, after the unpublish"
    );
    assert!(mounts.0.mount_points().is_empty());
    assert!(d.published().is_empty() && d.staged().is_empty());
    assert!(mgr2.unresolved_mounts().is_empty());
    assert!(!target.parent().unwrap().exists());
}

/// [R3 P1-3] An older kubelet left the same `(pod, volume)` published at both
/// an alias-named and a PV-named directory. Reconstruction keeps both; once
/// the pod is gone both are unpublished before the single, successful
/// `NodeUnstageVolume`, and the pod stays mounted until both are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconstructed_duplicate_alias_and_pv_dirs_both_unpublish_before_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dp.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("p").with_volume(
            "v",
            VolumeSpec::Csi(Box::new(csi_spec("dp.csi", "h", "pv-h"))),
        ))
        .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let staging = paths.csi_staging_path("dp.csi", "h");
    let alias_dir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "v");
    let alias_target = paths.csi_publish_target(&p, "v");
    let pv_dir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    let pv_target = paths.csi_publish_target(&p, "pv-h");
    std::fs::create_dir_all(&alias_target).unwrap();
    VolData {
        driver_name: "dp.csi".into(),
        volume_handle: "h".into(),
        spec_vol_id: "v".into(),
        pod_uid: "p".into(),
        node_name: "node-a".into(),
        volume_lifecycle_mode: "Persistent".into(),
        state: JournalState::Complete,
        staging_path: staging.to_string_lossy().into_owned(),
        alias: "v".into(),
        ..VolData::default()
    }
    .store(&alias_dir)
    .unwrap();
    let pre = NodePublishVolumeRequest {
        volume_id: "h".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
        target_path: alias_target.to_string_lossy().into_owned(),
        volume_capability: Some(rk_csi_node::csi::VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )),
        ..NodePublishVolumeRequest::default()
    };
    d.call(NODE_PUBLISH_VOLUME, Bytes::from(pre.encode_to_vec()))
        .await
        .unwrap();
    let points = mounts.0.mount_points();
    assert!(points.contains(&alias_target) && points.contains(&pv_target));

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.published, 2, "{report:?}");
    assert!(report.unresolved_mounts.is_empty(), "{report:?}");
    assert!(!mgr2.is_pod_unmounted(&p));
    // The pod was deleted: both directories go before the unstage.
    mgr2.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("dp.csi", "h");
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&p, T).await,
        "{:?}",
        mgr2.volume_status(&key)
    );
    wait_volume_gone(&mgr2, &key).await;
    assert_eq!(
        d.call_count(NODE_UNPUBLISH_VOLUME),
        2,
        "both directories unpublished"
    );
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        1,
        "one unstage, never issued while a duplicate was still published"
    );
    assert!(mounts.0.mount_points().is_empty());
    assert!(d.published().is_empty() && d.staged().is_empty());
    assert!(!alias_dir.exists() && !pv_dir.exists());
}

/// [R3 P1-4] Reconstructed payload volumes stay `Publishing` until setup has
/// (re-)established their tmpfs *and* rewritten the payload:
/// * a crash right after mounting a `Secret` / `projected` tmpfs but before
///   the payload write leaves a live, empty tmpfs;
/// * after a reboot, memory-backed `ConfigMap` / `downwardAPI` directories
///   survive on disk while their tmpfs is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconstructed_payload_volumes_wait_for_write_and_memory_backed_remount() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let p = uid("s");
    let payload = |file: &str| PayloadSpec {
        payload: BTreeMap::from([(
            file.to_owned(),
            FileProjection::new(file.as_bytes().to_vec(), 0o444),
        )]),
        memory_backed: true,
    };
    let spec = pod("s")
        .with_volume("creds", VolumeSpec::Secret(payload("password")))
        .with_volume("proj", VolumeSpec::Projected(payload("token")))
        .with_volume("cm", VolumeSpec::ConfigMap(payload("config")))
        .with_volume("dapi", VolumeSpec::DownwardApi(payload("labels")));
    let names = ["creds", "proj", "cm", "dapi"];
    // `FailMount` + disk fallback stands in for a working tmpfs.
    let cfg = |fallback: bool| {
        let mut c = config(&root);
        c.memory_backing = MemoryBacking::FailMount;
        c.allow_disk_fallback_for_memory_volumes = fallback;
        c
    };
    {
        let mgr1 = manager_with(cfg(true), in_process(&[]), &mounts);
        mgr1.add_pod(&spec).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let creds = paths.pod_volume_dir(&p, VolumePlugin::Secret, "creds");
    let proj = paths.pod_volume_dir(&p, VolumePlugin::Projected, "proj");
    let cm = paths.pod_volume_dir(&p, VolumePlugin::ConfigMap, "cm");
    let dapi = paths.pod_volume_dir(&p, VolumePlugin::DownwardApi, "dapi");
    // Crash between the tmpfs mount and the payload write: live, empty.
    for dir in [&creds, &proj] {
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::create_dir(dir).unwrap();
        mounts.0.insert(dir.clone());
    }
    // Reboot of the memory-backed ConfigMap / downwardAPI: the directories
    // (and stale files) survive, the tmpfs is gone.
    assert!(cm.join("config").exists() && dapi.join("labels").exists());
    assert!(!mounts.0.mount_points().contains(&cm));
    {
        // The tmpfs cannot be (re-)mounted: never released to the pod.
        let mgr2 = manager_with(cfg(false), in_process(&[]), &mounts);
        let report = mgr2.reconstruct().await.unwrap();
        assert_eq!(report.builtin, 4, "{report:?}");
        for name in names {
            assert_eq!(mgr2.mount_state(&p, name), MountState::Publishing, "{name}");
        }
        mgr2.add_pod(&spec).unwrap();
        mgr2.mark_desired_state_populated();
        let err = mgr2
            .wait_for_pod_volumes_mounted(&p, Duration::from_millis(500))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(err.detail().contains("disk fallback is disabled"), "{err}");
        for name in names {
            assert_eq!(mgr2.mount_state(&p, name), MountState::Publishing, "{name}");
        }
        assert!(!creds.join("password").exists());
        assert!(!proj.join("token").exists());
    }
    // Setup works: `Published` only once every payload was rewritten.
    let mgr3 = manager_with(cfg(true), in_process(&[]), &mounts);
    mgr3.reconstruct().await.unwrap();
    for name in names {
        assert_eq!(mgr3.mount_state(&p, name), MountState::Publishing, "{name}");
    }
    mgr3.add_pod(&spec).unwrap();
    mgr3.mark_desired_state_populated();
    mgr3.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    for (dir, file) in [
        (&creds, "password"),
        (&proj, "token"),
        (&cm, "config"),
        (&dapi, "labels"),
    ] {
        assert_eq!(std::fs::read(dir.join(file)).unwrap(), file.as_bytes());
    }
    // Teardown of the (formerly reconstructed) volumes still works.
    mgr3.remove_pod(&p);
    assert!(mgr3.wait_for_pod_volumes_torn_down(&p, T).await);
    assert!(!creds.exists() && !cm.exists());
}

/// [R3 P1-5] A failed ancestor-directory `fsync` after the journal was
/// renamed into place is never bypassed by the retry (the journal now
/// exists): the stage and publish retries sync the ancestors again, and no
/// `NodeStageVolume` / `NodePublishVolume` is issued until they succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_ancestor_fsync_is_retried_before_csi_publish_and_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("fs.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("p");
    let paths = mgr.paths().clone();
    let gdir = paths.csi_global_dir("fs.csi", "h");
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    let stage_ancestor = gdir.parent().unwrap().to_path_buf();
    let publish_ancestor = pdir.parent().unwrap().to_path_buf();
    // Two consecutive failures each: the first attempt creates the journal
    // and fails; the retry (journal already present) must fail again.
    mgr.durable_dirs().inject_failure(&stage_ancestor, 2);
    mgr.durable_dirs().inject_failure(&publish_ancestor, 2);
    mgr.add_pod(&pod("p").with_volume("v", pv("fs.csi", "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        mgr.durable_dirs().pending_failures(),
        0,
        "every retry re-synced the failed ancestor before any CSI call"
    );
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    assert_eq!(
        VolData::load(&gdir).unwrap().unwrap().state,
        JournalState::Complete
    );
    assert_eq!(
        VolData::load(&pdir).unwrap().unwrap().state,
        JournalState::Complete
    );
}

// ------------------------------------------------------------------ Astra 6.2 R4 regressions

/// [R4 P1 #1] A deleted pod's publication hidden by an unreadable
/// `pods/<uid>/volumes` directory, on a volume whose stage a surviving pod
/// keeps alive (so `NodeUnstageVolume` never runs): the hold re-scanner
/// re-reads the directory once access recovers, adopts the publication and
/// unpublishes it, without ever unstaging.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciler_rescans_unreadable_dir_and_unpublishes_deleted_pod_without_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rr.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let (o, s) = (uid("o"), uid("s"));
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        for p in ["o", "s"] {
            mgr1.add_pod(&pod(p).with_volume("v", pv("rr.csi", "b")))
                .unwrap();
            mgr1.wait_for_pod_volumes_mounted(&uid(p), T).await.unwrap();
        }
    }
    let paths = canonical_paths(&root);
    let vols = paths.pod_volumes_dir(&o);
    let hidden = vols.with_file_name("volumes.hidden");
    let target_o = paths.csi_publish_target(&o, "pv-b");
    let target_s = paths.csi_publish_target(&s, "pv-b");
    // Transient I/O error (ENOTDIR, independent of privileges).
    assert_eq!(hide_dir(&vols), hidden);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    // `s` survives; `o` was deleted while the kubelet was down.
    mgr2.add_pod(&pod("s").with_volume("v", pv("rr.csi", "b")))
        .unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&s, T).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert!(!mgr2.is_pod_unmounted(&o));
    assert!(mgr2.unresolved_mounts().contains(&vols));
    // Access recovers: no unstage is ever planned (`s` keeps the stage), yet
    // the re-scanner adopts and unpublishes `o`'s publication.
    unhide_dir(&vols, &hidden);
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&o, T).await,
        "hidden publication adopted and unpublished: {:?}",
        mgr2.volume_status(&UniqueVolumeName::csi("rr.csi", "b"))
    );
    wait_until("holds cleared", || mgr2.unresolved_mounts().is_empty()).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "the stage is kept for s"
    );
    let live = mounts.0.mount_points();
    assert!(
        !live.contains(&target_o) && live.contains(&target_s),
        "{live:?}"
    );
    assert!(!target_o.parent().unwrap().exists());
}

/// Replaces `<dir>/vol_data.json` by a directory, so reading it fails with
/// an I/O error (`EISDIR`, independent of privileges) while the directory
/// itself still enumerates; returns the stash of the real journal.
fn make_journal_unreadable(dir: &Path, stash: &Path) {
    std::fs::rename(dir.join("vol_data.json"), stash).unwrap();
    std::fs::create_dir(dir.join("vol_data.json")).unwrap();
}

fn restore_journal(dir: &Path, stash: &Path) {
    std::fs::remove_dir(dir.join("vol_data.json")).unwrap();
    std::fs::rename(stash, dir.join("vol_data.json")).unwrap();
}

/// [R4 P1 #2] A transient read error on a pod `vol_data.json` (directory
/// enumeration fine) keeps an unreadable-dir hold on its volume directory
/// (never downgraded to a mount-only hold), so a re-scan re-reads the
/// journal once the error clears, adopts and unpublishes the deleted pod's
/// publication, and the stage is unstaged. Malformed JSON, in contrast, is
/// never re-read forever: it stays an unattributed mount hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_journal_read_eio_retains_unreadable_hold_and_adopts_on_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("eio.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let o = uid("o");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("o").with_volume("v", pv("eio.csi", "b")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&o, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let pdir = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-b");
    let target = paths.csi_publish_target(&o, "pv-b");
    let stash = tmp.path().join("vol_data.stash");
    make_journal_unreadable(&pdir, &stash);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![pdir.clone()], "{report:?}");
    assert_eq!(
        report.unresolved_mounts,
        vec![pdir.clone(), target.clone()],
        "{report:?}"
    );
    mgr2.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("eio.csi", "b");
    wait_until("unstage held by the unreadable journal", || {
        last_error_contains(&mgr2, &key, "cannot be re-scanned")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(
        mgr2.unresolved_mounts().contains(&pdir),
        "hold kept while EIO persists"
    );
    assert!(!mgr2.is_pod_unmounted(&o));
    // The read error clears: the journal is re-read and adopted.
    restore_journal(&pdir, &stash);
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&o, T).await,
        "adopted publication unpublished and stage released: {:?}",
        mgr2.volume_status(&key)
    );
    wait_until("b unstaged", || mgr2.volume_status(&key).is_none()).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mounts.0.mount_points().is_empty());
    assert!(mgr2.unresolved_mounts().is_empty());

    // Malformed JSON is not an I/O error: an unattributed mount hold only.
    let c = uid("c");
    mgr2.add_pod(&pod("c").with_volume("v", pv("eio.csi", "k")))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&c, T).await.unwrap();
    drop(mgr2);
    let cdir = paths.pod_volume_dir(&c, VolumePlugin::Csi, "pv-k");
    let ctarget = paths.csi_publish_target(&c, "pv-k");
    std::fs::write(cdir.join("vol_data.json"), b"{not json").unwrap();
    let mgr3 = manager(&root, backend.clone(), &mounts);
    let report = mgr3.reconstruct().await.unwrap();
    assert!(report.unreadable_dirs.is_empty(), "{report:?}");
    assert_eq!(
        report.unresolved_mounts,
        vec![ctarget.clone()],
        "{report:?}"
    );
    assert!(
        report.errors.iter().any(|e| e.contains("corrupt")),
        "{report:?}"
    );
    mgr3.mark_desired_state_populated();
    let key_k = UniqueVolumeName::csi("eio.csi", "k");
    wait_until("unstage held by the unattributed mount", || {
        last_error_contains(&mgr3, &key_k, "unattributed live pod mount")
    })
    .await;
    assert_eq!(mgr3.unresolved_mounts(), vec![ctarget]);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
}

/// Records, at every mount the driver performs, how many directory
/// `fsync`s had been traced so far.
fn trace_mounts(
    d: &MockCsiDriver,
    mounts: &FakeMounts,
    trace: &SyncTrace,
) -> Arc<std::sync::Mutex<Vec<(PathBuf, usize)>>> {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (mirror, trace, ev) = (mounts.0.clone(), Arc::clone(trace), Arc::clone(&events));
    d.set_mount_hook(move |e| {
        let path = match e {
            MountEvent::Staged { path, .. } | MountEvent::Published { path, .. } => {
                Some(PathBuf::from(path))
            }
            _ => None,
        };
        if let Some(path) = path {
            let n = trace.lock().unwrap().len();
            ev.lock().unwrap().push((path, n));
        }
        mirror.apply(e);
    });
    events
}

/// Asserts that before the mount of `mount_path` (traced in `events`) the
/// journal dir `jdir` and every ancestor up to `root` were `fsync`ed, with
/// the parent's `fsync` *after* `jdir` existed in it.
fn assert_chain_synced_before_rpc(
    trace: &[SyncRecord],
    events: &[(PathBuf, usize)],
    mount_path: &Path,
    jdir: &Path,
    root: &Path,
) {
    let n = events
        .iter()
        .find(|(p, _)| p == mount_path)
        .unwrap_or_else(|| panic!("no mount of {}: {events:?}", mount_path.display()))
        .1;
    let before = &trace[..n];
    for dir in jdir.ancestors().take_while(|a| a.starts_with(root)) {
        assert!(
            before.iter().any(|r| r.dir == dir),
            "{} not synced before the CSI RPC for {}",
            dir.display(),
            mount_path.display()
        );
    }
    let parent = jdir.parent().unwrap();
    let name = jdir.file_name().unwrap();
    assert!(
        before
            .iter()
            .any(|r| r.dir == parent && r.entries.iter().any(|e| e == name)),
        "{} never synced after {} was created (stale skip) before the CSI RPC",
        parent.display(),
        jdir.display()
    );
    assert!(
        before
            .iter()
            .any(|r| r.dir == jdir && r.entries.iter().any(|e| e == "vol_data.json")),
        "journal dir {} never synced after the rename",
        jdir.display()
    );
}

/// [R4 P1 #3] The `fsync` of the journal directory itself fails after the
/// `rename(2)` (for both the stage and the publish journal). The retry sees
/// the journal already in place and must still sync the journal dir and its
/// whole ancestor chain (including a parent shared with an earlier,
/// already-synced sibling volume) before `NodeStageVolume` /
/// `NodePublishVolume`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_journal_dir_sync_after_rename_still_syncs_ancestors_on_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("jd.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("p");
    let paths = mgr.paths().clone();
    // A first volume syncs the shared parents (driver dir, pod CSI dir).
    mgr.add_pod(&pod("p").with_volume("v", pv("jd.csi", "a")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let trace = SyncTrace::default();
    mgr.durable_dirs().trace_into(Arc::clone(&trace));
    let events = trace_mounts(&d, &mounts, &trace);
    let gdir = paths.csi_global_dir("jd.csi", "b");
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-b");
    mgr.durable_dirs().inject_failure(&gdir, 1);
    mgr.durable_dirs().inject_failure(&pdir, 1);
    mgr.add_pod(
        &pod("p")
            .with_volume("v", pv("jd.csi", "a"))
            .with_volume("w", pv("jd.csi", "b")),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr.durable_dirs().pending_failures(), 0);
    let key = UniqueVolumeName::csi("jd.csi", "b");
    assert_eq!(mgr.volume_status(&key).unwrap().last_error, None);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 2);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let trace = trace.lock().unwrap().clone();
    let events = events.lock().unwrap().clone();
    let root = paths.root();
    assert_chain_synced_before_rpc(
        &trace,
        &events,
        &paths.csi_staging_path("jd.csi", "b"),
        &gdir,
        root,
    );
    assert_chain_synced_before_rpc(
        &trace,
        &events,
        &paths.csi_publish_target(&p, "pv-b"),
        &pdir,
        root,
    );
}

/// [R4 P1 #4] Many actors concurrently create sibling volume directories
/// under shared parents (one driver dir for every stage, one pod CSI dir for
/// every publication): each of them `fsync`s the shared parent *after* its
/// own directory exists, before its CSI RPC — no actor ever skips a sync
/// because another one synced (or marked) the parent earlier.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_sibling_volume_sync_always_fsyncs_shared_parent_after_mkdir() {
    const N: usize = 8;
    for round in 0..4 {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("cc.csi", true, &mounts);
        let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
        let trace = SyncTrace::default();
        mgr.durable_dirs().trace_into(Arc::clone(&trace));
        let events = trace_mounts(&d, &mounts, &trace);
        let p = uid("p");
        let paths = mgr.paths().clone();
        let mut spec = pod("p");
        for i in 0..N {
            spec = spec.with_volume(&format!("v{i}"), pv("cc.csi", &format!("h{i}")));
        }
        mgr.add_pod(&spec).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), N, "round {round}");
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), N, "round {round}");
        let trace = trace.lock().unwrap().clone();
        let events = events.lock().unwrap().clone();
        let root = paths.root();
        for i in 0..N {
            let h = format!("h{i}");
            let gdir = paths.csi_global_dir("cc.csi", &h);
            let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, &format!("pv-{h}"));
            assert_chain_synced_before_rpc(
                &trace,
                &events,
                &paths.csi_staging_path("cc.csi", &h),
                &gdir,
                root,
            );
            assert_chain_synced_before_rpc(
                &trace,
                &events,
                &paths.csi_publish_target(&p, &format!("pv-{h}")),
                &pdir,
                root,
            );
        }
        // Zero skipped syncs: every stage and every publish synced its
        // shared parent itself.
        let driver_dir = paths
            .csi_global_dir("cc.csi", "h0")
            .parent()
            .unwrap()
            .to_path_buf();
        let pod_csi_dir = paths
            .pod_volume_dir(&p, VolumePlugin::Csi, "pv-h0")
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(trace.iter().filter(|r| r.dir == driver_dir).count() >= N);
        assert!(trace.iter().filter(|r| r.dir == pod_csi_dir).count() >= N);
    }
}

// ------------------------------------------------------------------ Astra 6.2 R5 regressions

/// Atomically swaps the entries at `a` and `b` (`renameat2(RENAME_EXCHANGE)`).
///
/// `hide_dir` / `unhide_dir` must never leave `dir` missing, not even
/// briefly: the hold re-scanner reads a missing directory as readable and
/// empty (`read_dir_names` maps `NotFound` to `Ok(vec![])`), resolves the
/// hold without adopting anything, and never re-scans it. A
/// remove-then-rename swap leaves exactly that window, and under CPU load a
/// re-scan tick landed in it (flaky
/// `rescan_adopts_readable_pod_while_retaining_unreadable_sibling_hold`).
///
/// Filesystems without `RENAME_EXCHANGE` (`EINVAL`, e.g. FUSE test venues)
/// fall back to a three-rename swap: non-atomic (the old, rarely racy
/// behaviour) but never a false red.
fn exchange(a: &Path, b: &Path) {
    use rk_mount::rustix::fs::{CWD, RenameFlags, renameat_with};
    use rk_mount::rustix::io::Errno;
    match renameat_with(CWD, a, CWD, b, RenameFlags::EXCHANGE) {
        Ok(()) => {}
        Err(Errno::INVAL) => {
            let tmp =
                a.with_file_name(format!("{}.swap", a.file_name().unwrap().to_str().unwrap()));
            std::fs::rename(a, &tmp).unwrap();
            std::fs::rename(b, a).unwrap();
            std::fs::rename(&tmp, b).unwrap();
        }
        Err(e) => panic!("renameat2(RENAME_EXCHANGE) {}: {e}", a.display()),
    }
}

/// Turns `dir` into a regular file (`ENOTDIR` on enumeration, independent
/// of privileges), stashing the real directory at `<dir>.hidden`. `dir` is
/// a directory or a file at every instant, never missing.
fn hide_dir(dir: &Path) -> PathBuf {
    let hidden = dir.with_file_name(format!(
        "{}.hidden",
        dir.file_name().unwrap().to_str().unwrap()
    ));
    std::fs::write(&hidden, b"").unwrap();
    exchange(dir, &hidden);
    hidden
}

/// Inverse of [`hide_dir`], equally atomic for anyone reading `dir`.
fn unhide_dir(dir: &Path, hidden: &Path) {
    exchange(dir, hidden);
    std::fs::remove_file(hidden).unwrap();
}

/// [R5 P1-1] `pods/` was unreadable at startup and recovers while
/// `pods/b/volumes` still fails (`ENOTDIR`): the re-scan is best-effort
/// across siblings, so pod `a`'s journal is adopted (and its deleted pod's
/// publication unpublished) right away, while the hold narrows down to the
/// still-unreadable `pods/b/volumes` and pod `b` stays untouched until it
/// reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rescan_adopts_readable_pod_while_retaining_unreadable_sibling_hold() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    // Publish-only driver: nothing is ever unstaged, so only the re-scanner
    // can discover the hidden publications.
    let d = driver("sib.csi", false, &mounts);
    let backend = in_process(&[&d]);
    let (a, b) = (uid("a"), uid("b"));
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("a").with_volume("v", pv("sib.csi", "ha")))
            .unwrap();
        mgr1.add_pod(&pod("b").with_volume("v", pv("sib.csi", "hb")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
        mgr1.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let pods_dir = paths.pods_dir();
    let vols_b = paths.pod_volumes_dir(&b);
    let target_a = paths.csi_publish_target(&a, "pv-ha");
    let target_b = paths.csi_publish_target(&b, "pv-hb");
    let pods_hidden = hide_dir(&pods_dir);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![pods_dir.clone()], "{report:?}");
    // Both pods were deleted while the kubelet was down.
    mgr2.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    // `pods/` recovers, but `pods/b/volumes` still cannot be enumerated.
    hide_dir(&pods_hidden.join("b").join("volumes"));
    unhide_dir(&pods_dir, &pods_hidden);
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&a, T).await,
        "readable sibling a adopted and unpublished despite unreadable b: {:?}",
        mgr2.volume_status(&UniqueVolumeName::csi("sib.csi", "ha"))
    );
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    let live = mounts.0.mount_points();
    assert!(
        !live.contains(&target_a) && live.contains(&target_b),
        "{live:?}"
    );
    wait_until("hold narrowed to pods/b/volumes", || {
        mgr2.unresolved_mounts().contains(&vols_b)
    })
    .await;
    assert!(!mgr2.is_pod_unmounted(&b), "b stays held");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1, "b untouched");
    // `pods/b/volumes` recovers too: b is adopted and unpublished.
    unhide_dir(&vols_b, &vols_b.with_file_name("volumes.hidden"));
    assert!(mgr2.wait_for_pod_volumes_torn_down(&b, T).await);
    wait_until("holds cleared", || mgr2.unresolved_mounts().is_empty()).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 2);
    assert!(mounts.0.mount_points().is_empty());
}

/// [R5 P1-2] A crash after creating a pod CSI volume directory but before
/// writing its `vol_data.json`, hidden at startup behind an unreadable
/// `pods/<uid>/volumes`: once it reads again (and the desired state is
/// populated, the pod not wanting that directory) the hold re-scan removes
/// the unmounted, journal-less, manager-owned directory exactly like
/// startup reconstruction would, so `is_pod_unmounted()` becomes `true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rescan_cleans_up_unmounted_orphan_csi_dir_so_is_pod_unmounted_becomes_true() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    std::fs::create_dir_all(orphan.join("mount")).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let mgr = manager(&root, in_process(&[]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    assert!(!mgr.is_pod_unmounted(&o));
    // Access recovers before the desired state is populated: nothing is
    // removed yet (the pod may still be about to be added).
    unhide_dir(&vols, &hidden);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(orphan.join("mount").exists(), "kept until DSW populated");
    assert!(mgr.unresolved_mounts().contains(&vols));
    assert!(!mgr.is_pod_unmounted(&o));
    // Pod `o` is gone: the orphan is cleaned up.
    mgr.mark_desired_state_populated();
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&o, T).await,
        "orphan dir left behind: {:?}",
        std::fs::read_dir(&vols).map(Iterator::count)
    );
    assert!(!orphan.exists());
    wait_until("holds cleared", || mgr.unresolved_mounts().is_empty()).await;
}

/// [R5 P1-3, rc17 audit2 r8 S1] The unpublish path never writes the
/// global record: owners are derived from pod journals, so there is no
/// owner list to persist before `NodeUnpublishVolume` deletes the pod
/// journal (the r5 retry-fsync hazard of that write no longer exists). The
/// record is byte-identical across the unpublish, and the pod is released
/// once its publication is torn down although the unstage keeps failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpublish_never_writes_the_global_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ac.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let p = uid("p");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("p").with_volume("v", pv("ac.csi", "h")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let gdir = paths.csi_global_dir("ac.csi", "h");
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    let target = paths.csi_publish_target(&p, "pv-h");
    let record = gdir.join("vol_data.json");
    let bytes = std::fs::read(&record).unwrap();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "keep stage", 1_000);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    let trace = SyncTrace::default();
    mgr2.durable_dirs().trace_into(Arc::clone(&trace));
    let unpublished = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    {
        let (mirror, seen, target, record) = (
            mounts.0.clone(),
            Arc::clone(&unpublished),
            target.clone(),
            record.clone(),
        );
        d.set_mount_hook(move |e| {
            if let MountEvent::Unpublished { path, .. } = e {
                if Path::new(path) == target {
                    let now = std::fs::read(&record).unwrap_or_default();
                    seen.lock().unwrap().get_or_insert(now);
                }
            }
            mirror.apply(e);
        });
    }
    // Pod `p` was deleted while the kubelet was down.
    mgr2.mark_desired_state_populated();
    wait_until("unpublished and pod journal deleted", || !pdir.exists()).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    let at_unpublish = unpublished.lock().unwrap().clone().expect("unpublish seen");
    assert_eq!(
        at_unpublish, bytes,
        "the unpublish rewrote the global record"
    );
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&p, T).await,
        "a failing unstage does not pin a pod without a publication"
    );
}

// ------------------------------------------------------------------ Astra 6.2 R6 regressions

/// [R6 P1-1] A journal-less pod CSI volume directory hidden behind an
/// unreadable `pods/<uid>/volumes` at startup, whose pod still desires it
/// while the driver's capability probe keeps failing (so no publication
/// ever owns it). Once the directory reads again the hold resolves, but
/// the directory stays a *pending orphan*: it never blocks an unrelated
/// unstage, and once the pod is deleted it is removed, so
/// `is_pod_unmounted()` becomes `true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desired_pod_orphan_with_failing_probe_still_cleans_up_after_pod_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    // Only `ok.csi` is registered: every probe of `gone.csi` fails.
    let d = driver("ok.csi", true, &mounts);
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    std::fs::create_dir_all(orphan.join("mount")).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    mgr.add_pod(&pod("o").with_volume("v", pv("gone.csi", "x")))
        .unwrap();
    mgr.mark_desired_state_populated();
    let key_x = UniqueVolumeName::csi("gone.csi", "x");
    wait_until("capability probe failing", || {
        last_error_contains(&mgr, &key_x, "NodeGetCapabilities")
    })
    .await;
    // Access recovers while the pod still wants the directory: it is kept
    // (never removed under a desired pod) and the hold resolves.
    unhide_dir(&vols, &hidden);
    wait_until("hold resolved", || mgr.unresolved_mounts().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(orphan.join("mount").exists(), "desired dir never removed");
    assert!(!mgr.is_pod_unmounted(&o));
    // The unmounted pending orphan never holds an unrelated unstage.
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("ok.csi", "c")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    mgr.remove_pod(&n);
    let key_c = UniqueVolumeName::csi("ok.csi", "c");
    wait_until("unrelated c unstaged", || {
        mgr.volume_status(&key_c).is_none()
    })
    .await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr.is_pod_unmounted(&n));
    // The pod is deleted before any publication ever owned the directory:
    // the pending orphan is removed.
    mgr.remove_pod(&o);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&o, T).await,
        "orphan dir left behind: {:?}",
        std::fs::read_dir(&vols).map(Iterator::count)
    );
    assert!(!orphan.exists());
    assert!(mgr.unresolved_mounts().is_empty());
}

/// [R6 P1-2] A bind mount directly on a pod CSI volume directory (not on
/// its `mount` target) whose `vol_data.json` was unreadable at startup.
/// The journal later disappears and the directory looks empty: it is an
/// unattributed live mount (never an unmounted orphan), so
/// `NodeUnstageVolume` stays held while the mount is live and proceeds only
/// once it is gone. [R7 P1-1] The now-unmounted, unowned directory then
/// becomes a pending orphan and is removed, so `is_pod_unmounted()` becomes
/// `true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_mount_on_csi_volume_dir_itself_blocks_unstage_after_journal_disappears() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("vd.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let o = uid("o");
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod("o").with_volume("v", pv("vd.csi", "b")))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&o, T).await.unwrap();
    }
    let paths = canonical_paths(&root);
    let pdir = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-b");
    let target = paths.csi_publish_target(&o, "pv-b");
    // The live mount sits on `<pdir>` itself, not on `<pdir>/mount`.
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&target, "b"))
        .await
        .unwrap();
    mounts.0.insert(pdir.clone());
    let stash = tmp.path().join("vol_data.stash");
    make_journal_unreadable(&pdir, &stash);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![pdir.clone()], "{report:?}");
    assert_eq!(report.unresolved_mounts, vec![pdir.clone()], "{report:?}");
    // Pod `o` was deleted while the kubelet was down.
    mgr2.mark_desired_state_populated();
    let key = UniqueVolumeName::csi("vd.csi", "b");
    wait_until("unstage held by the unreadable journal", || {
        last_error_contains(&mgr2, &key, "cannot be re-scanned")
    })
    .await;
    // The journal disappears: the directory now looks empty, yet its
    // mount is still live.
    std::fs::remove_dir(pdir.join("vol_data.json")).unwrap();
    wait_until("unstage held by the live mount on the volume dir", || {
        last_error_contains(&mgr2, &key, "unattributed live pod mount")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged under the live mount on {pdir:?}"
    );
    assert!(d.staged().contains_key("b"));
    assert_eq!(mgr2.unresolved_mounts(), vec![pdir.clone()]);
    assert!(pdir.exists(), "a mounted directory is never removed");
    // The mount goes away: the hold resolves and `b` is unstaged.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: "b".into(),
        path: pdir.to_string_lossy().into_owned(),
    });
    wait_until("b unstaged", || mgr2.volume_status(&key).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr2.unresolved_mounts().is_empty());
    assert!(mounts.0.mount_points().is_empty());
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&o, T).await,
        "empty CSI volume dir left behind: {:?}",
        std::fs::read_dir(&pdir).map(Iterator::count)
    );
    assert!(mgr2.is_pod_unmounted(&o));
    assert!(!pdir.exists());
}

/// [R6 P1-2b] An unreadable-dir hold that survives only because the
/// removal of a journal-less directory beneath it is not done yet (here:
/// the desired state is not populated) still holds every
/// `NodeUnstageVolume`, even of an unrelated volume; it is released once
/// the orphan is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unremoved_orphan_beneath_unreadable_hold_blocks_unrelated_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    let d = driver("ub.csi", true, &mounts);
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    std::fs::create_dir_all(orphan.join("mount")).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    unhide_dir(&vols, &hidden);
    // A fresh (non-reconstructed) volume is torn down before the desired
    // state is populated: its unstage is held by the unresolved hold.
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("ub.csi", "c")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    mgr.remove_pod(&n);
    let key_c = UniqueVolumeName::csi("ub.csi", "c");
    wait_until("unstage of c held", || {
        last_error_contains(&mgr, &key_c, "is not resolved yet")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(orphan.exists());
    assert!(mgr.unresolved_mounts().contains(&vols));
    // Populated: the orphan is removed, the hold resolves, c is unstaged.
    mgr.mark_desired_state_populated();
    wait_until("c unstaged", || mgr.volume_status(&key_c).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr.wait_for_pod_volumes_torn_down(&o, T).await);
    assert!(!orphan.exists());
    assert!(mgr.unresolved_mounts().is_empty());
}

// ------------------------------------------------------------------ Astra 6.2 R7 regressions

/// A [`FakeMounts`] whose `snapshot()` runs a one-shot hook on its `n`-th
/// call (counted from arming), e.g. to change state in the middle of a
/// hold-check pass, and (before reading) a gate re-run on every call until
/// it returns `true`.
#[derive(Clone, Default)]
struct HookedMounts {
    inner: FakeMounts,
    #[allow(clippy::type_complexity)]
    hook: Arc<std::sync::Mutex<Option<(usize, Box<dyn FnOnce() + Send>)>>>,
    #[allow(clippy::type_complexity)]
    pre: Arc<std::sync::Mutex<Option<Box<dyn FnMut() -> bool + Send>>>>,
}

impl HookedMounts {
    fn arm(&self, skip: usize, f: impl FnOnce() + Send + 'static) {
        *self.hook.lock().unwrap() = Some((skip, Box::new(f)));
    }

    /// Runs `f` before every `snapshot()` read until it returns `true`.
    fn arm_pre(&self, f: impl FnMut() -> bool + Send + 'static) {
        *self.pre.lock().unwrap() = Some(Box::new(f));
    }
}

impl MountInfoSource for HookedMounts {
    fn snapshot(&self) -> io::Result<MountTable> {
        {
            let mut pre = self.pre.lock().unwrap();
            if pre.as_mut().is_some_and(|f| f()) {
                *pre = None;
            }
        }
        let snap = self.inner.snapshot();
        let fire = {
            let mut h = self.hook.lock().unwrap();
            match h.as_mut() {
                Some((0, _)) => h.take().map(|(_, f)| f),
                Some((n, _)) => {
                    *n -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some(f) = fire {
            f();
        }
        snap
    }
}

/// [R7 P1-2] An unreadable-dir hold recorded while a hold-check pass is
/// between its filesystem snapshot and its verdict (here by a concurrent
/// `reconstruct()`, which does not take the scan lock) must never let that
/// pass return `Ok(())`: the `NodeUnstageVolume` it guards stays held until
/// the hold resolves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hold_recorded_mid_scan_never_lets_the_scan_return_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let hooked = HookedMounts::default();
    let d = driver("mid.csi", true, &hooked.inner);
    let paths = canonical_paths(&root);
    // A stale unattributed mount (no directory) gives the unstage's
    // hold-check pass something to check; it is gone by that pass's read.
    let stale = paths.pods_dir().join("q").join("leftover");
    hooked.inner.0.insert(stale.clone());
    let vols_z = paths.pod_volumes_dir(&uid("z"));
    std::fs::create_dir_all(&vols_z).unwrap();
    let mgr = Arc::new(
        VolumeManager::new(config(&root), in_process(&[&d]), Arc::new(hooked.clone())).unwrap(),
    );
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unresolved_mounts, vec![stale.clone()], "{report:?}");
    mgr.mark_desired_state_populated();
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("mid.csi", "c")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    // The hold re-scanner re-checks the stale hold on its own, so its mount
    // stays live until the unstage's hold-check pass: the first mount-table
    // read after c's unpublish cleanup removed its pod volume directory
    // drops the stale mount right before it is taken. In the middle of that
    // pass `pods/z/volumes` turns unreadable and is recorded as an
    // unreadable-dir hold.
    let c_dir = paths.pod_volume_dir(&n, VolumePlugin::Csi, "pv-c");
    assert!(c_dir.exists());
    {
        let (mgr, vols_z, h) = (Arc::clone(&mgr), vols_z.clone(), hooked.clone());
        hooked.arm_pre(move || {
            if c_dir.exists() {
                return false;
            }
            h.inner.0.apply(&MountEvent::Unpublished {
                volume_id: String::new(),
                path: stale.to_string_lossy().into_owned(),
            });
            let (mgr, vols_z) = (Arc::clone(&mgr), vols_z.clone());
            h.arm(0, move || {
                hide_dir(&vols_z);
                // Never panics here (that would only fail the pass): checked
                // through `unresolved_mounts()` below.
                drop(tokio::runtime::Handle::current().block_on(mgr.reconstruct()));
            });
            true
        });
    }
    mgr.remove_pod(&n);
    let key_c = UniqueVolumeName::csi("mid.csi", "c");
    wait_until("unstage of c held", || {
        last_error_contains(&mgr, &key_c, "NodeUnstageVolume held")
    })
    .await;
    assert!(hooked.pre.lock().unwrap().is_none(), "gate fired");
    assert!(hooked.hook.lock().unwrap().is_none(), "hook fired");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged while an unreadable-dir hold is present"
    );
    assert!(mgr.unresolved_mounts().contains(&vols_z));
    // The directory reads again: the hold resolves and c is unstaged.
    unhide_dir(&vols_z, &vols_z.with_file_name("volumes.hidden"));
    mgr.mark_desired_state_populated();
    wait_until("c unstaged", || mgr.volume_status(&key_c).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr.unresolved_mounts().is_empty());
    assert!(mgr.is_pod_unmounted(&n));
}

/// [`InProcess`] whose `NodeGetCapabilities` for one driver fails until
/// [`GatedProbe::open`]; the first probe after that first inserts the given
/// mount point (so it is live right before the volume's `NodePublishVolume`
/// intent is recorded, with no hold-check pass in between).
#[derive(Clone)]
struct GatedProbe {
    inner: InProcess,
    driver: &'static str,
    mounts: FakeMounts,
    gate: Arc<std::sync::Mutex<Option<Option<PathBuf>>>>,
}

impl GatedProbe {
    fn open(&self, mount_first: PathBuf) {
        *self.gate.lock().unwrap() = Some(Some(mount_first));
    }
}

impl VolumeBackend for GatedProbe {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        if driver == self.driver {
            let mount = match self.gate.lock().unwrap().as_mut() {
                None => {
                    return Err(Status::new(
                        Code::Unavailable,
                        format!("driver {driver} not ready"),
                    ));
                }
                Some(first) => first.take(),
            };
            if let Some(m) = mount {
                self.mounts.0.insert(m);
            }
        }
        self.inner.node_capabilities(driver).await
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_stage_volume(driver, req).await
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_publish_volume(driver, req).await
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
}

/// [R7 P1-3] A pending orphan (journal-less pod CSI volume directory its
/// pod desires) gets a live mount of another volume's stage `a` on it right
/// before the pod's own volume `x` records its `Publishing` intent there
/// (its `NodePublishVolume` keeps failing). The live mount is checked
/// before ownership: a `Publishing` intent never releases it, so `a`'s
/// `NodeUnstageVolume` stays held until the mount is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishing_intent_never_releases_live_mount_on_pending_orphan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    let da = driver("a.csi", true, &mounts);
    let dx = driver("x.csi", false, &mounts);
    dx.fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "publish fails", 1_000);
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    let target = paths.csi_publish_target(&o, "pv-x");
    std::fs::create_dir_all(&target).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let backend = GatedProbe {
        inner: in_process(&[&da, &dx]),
        driver: "x.csi",
        mounts: mounts.clone(),
        gate: Arc::default(),
    };
    let mgr = manager(&root, backend.clone(), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    // `x`'s capability probe fails: no publication owns the directory yet.
    mgr.add_pod(&pod("o").with_volume("v", pv("x.csi", "x")))
        .unwrap();
    mgr.mark_desired_state_populated();
    let key_x = UniqueVolumeName::csi("x.csi", "x");
    wait_until("capability probe failing", || {
        last_error_contains(&mgr, &key_x, "NodeGetCapabilities")
    })
    .await;
    // Stage `a` for pod n.
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("a.csi", "a")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    // The orphan reads again while `o` still desires it: a pending orphan.
    unhide_dir(&vols, &hidden);
    wait_until("hold resolved", || mgr.unresolved_mounts().is_empty()).await;
    assert!(orphan.exists());
    assert_eq!(dx.call_count(NODE_PUBLISH_VOLUME), 0);
    // `x` probes fine now (a live mount of stage `a` shows up on the
    // pending orphan's target first), but its NodePublishVolume keeps
    // failing: a `Publishing` intent owns the mounted pending orphan.
    backend.open(target.clone());
    wait_until("publish attempts on the pending orphan", || {
        dx.call_count(NODE_PUBLISH_VOLUME) >= 2
    })
    .await;
    assert_eq!(mgr.mount_state(&o, "v"), MountState::Publishing);
    // Pod n is gone: stage `a` must stay staged under the live mount.
    mgr.remove_pod(&n);
    let key_a = UniqueVolumeName::csi("a.csi", "a");
    wait_until("unstage of a held", || {
        last_error_contains(&mgr, &key_a, "NodeUnstageVolume held")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        da.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "a Publishing intent never releases a live mount on a pending orphan"
    );
    assert!(da.staged().contains_key("a"));
    assert!(
        mgr.unresolved_mounts().contains(&orphan),
        "{:?}",
        mgr.unresolved_mounts()
    );
    // The mount goes away: `a` is unstaged; once `o` is deleted its
    // (never published) directory is removed.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: "a".into(),
        path: target.to_string_lossy().into_owned(),
    });
    wait_until("a unstaged", || mgr.volume_status(&key_a).is_none()).await;
    assert_eq!(da.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr.unresolved_mounts().is_empty());
    mgr.remove_pod(&o);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&o, T).await,
        "{:?}",
        mgr.volume_status(&key_x)
    );
    assert!(!orphan.exists());
}

// ------------------------------------------------------------------ Astra 6.2 R8 regressions

/// [R8 P1-1] A pending orphan (journal-less pod CSI volume directory its
/// pod desires, no publication: the driver is never registered) acquires
/// an unattributed live mount and turns into a mount hold. Nothing is ever
/// staged, so no `NodeUnstageVolume` ever re-checks the hold: the hold
/// re-scanner keeps running for it, so once the pod is deleted and the
/// mount disappears the directory becomes a pending orphan again, is
/// removed, and `is_pod_unmounted()` becomes `true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mount_hold_from_pending_orphan_cleans_empty_dir_without_any_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    let target = paths.csi_publish_target(&o, "pv-x");
    std::fs::create_dir_all(&target).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let mgr = manager(&root, in_process(&[]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    mgr.add_pod(&pod("o").with_volume("v", pv("gone.csi", "x")))
        .unwrap();
    mgr.mark_desired_state_populated();
    let key_x = UniqueVolumeName::csi("gone.csi", "x");
    wait_until("capability probe failing", || {
        last_error_contains(&mgr, &key_x, "NodeGetCapabilities")
    })
    .await;
    // Access recovers while `o` still desires the directory: a pending
    // orphan.
    unhide_dir(&vols, &hidden);
    wait_until("hold resolved", || mgr.unresolved_mounts().is_empty()).await;
    assert!(orphan.exists());
    // An unattributed mount shows up on it: a mount hold.
    mounts.0.insert(target.clone());
    wait_until("pending orphan became a mount hold", || {
        mgr.unresolved_mounts().contains(&orphan)
    })
    .await;
    // Pod `o` is deleted while the mount is still live: nothing is removed.
    mgr.remove_pod(&o);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(orphan.exists(), "a mounted directory is never removed");
    assert!(!mgr.is_pod_unmounted(&o));
    assert_eq!(mgr.unresolved_mounts(), vec![orphan.clone()]);
    // The mount disappears; no unstage ever runs.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: String::new(),
        path: target.to_string_lossy().into_owned(),
    });
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&o, T).await,
        "empty CSI volume dir left behind: {:?} (holds {:?})",
        std::fs::read_dir(&orphan).map(Iterator::count),
        mgr.unresolved_mounts()
    );
    assert!(!orphan.exists());
    assert!(mgr.is_pod_unmounted(&o));
    wait_until("holds cleared", || mgr.unresolved_mounts().is_empty()).await;
}

/// [R8 P1-2] A hold-check pass snapshots a mount hold on `pods/z/volumes`;
/// the mount is gone by its mount-table read, but in the middle of that
/// pass the same path turns unreadable and a concurrent `reconstruct()`
/// upgrades the hold to an unreadable-dir hold. The stale mount snapshot
/// must never erase that upgrade: the hold survives and keeps every
/// `NodeUnstageVolume` held until the directory reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_mount_scan_never_erases_same_path_unreadable_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let hooked = HookedMounts::default();
    let d = driver("up.csi", true, &hooked.inner);
    let paths = canonical_paths(&root);
    let vols_z = paths.pod_volumes_dir(&uid("z"));
    std::fs::create_dir_all(&vols_z).unwrap();
    // An unattributed live mount on `pods/z/volumes` itself.
    hooked.inner.0.insert(vols_z.clone());
    let mgr = Arc::new(
        VolumeManager::new(config(&root), in_process(&[&d]), Arc::new(hooked.clone())).unwrap(),
    );
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Snapshot #0 after arming: `reconstruct()`; #1: the first re-scanner
    // pass (still sees the mount; the mount then goes away); #2: the next
    // pass (no mount), in the middle of which `pods/z/volumes` turns
    // unreadable and `reconstruct()` upgrades the same-path hold.
    {
        let (mgr, vols_z, fired) = (Arc::clone(&mgr), vols_z.clone(), Arc::clone(&fired));
        let h = hooked.clone();
        hooked.arm(1, move || {
            h.inner.0.apply(&MountEvent::Unpublished {
                volume_id: String::new(),
                path: vols_z.to_string_lossy().into_owned(),
            });
            h.arm(0, move || {
                hide_dir(&vols_z);
                // Never panics here (that would only fail the pass):
                // checked through `unresolved_mounts()` below.
                drop(tokio::runtime::Handle::current().block_on(mgr.reconstruct()));
                fired.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        });
    }
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unresolved_mounts, vec![vols_z.clone()], "{report:?}");
    assert!(report.unreadable_dirs.is_empty(), "{report:?}");
    wait_until("upgrade recorded mid-scan", || {
        fired.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        mgr.unresolved_mounts(),
        vec![vols_z.clone()],
        "the unreadable upgrade survives the stale mount snapshot"
    );
    mgr.mark_desired_state_populated();
    // An unrelated volume's unstage stays held by the unreadable hold.
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("up.csi", "c")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    mgr.remove_pod(&n);
    let key_c = UniqueVolumeName::csi("up.csi", "c");
    wait_until("unstage of c held", || {
        last_error_contains(&mgr, &key_c, "NodeUnstageVolume held")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged while the unreadable-dir hold is present"
    );
    assert!(mgr.unresolved_mounts().contains(&vols_z));
    // The directory reads again: the hold resolves and c is unstaged.
    unhide_dir(&vols_z, &vols_z.with_file_name("volumes.hidden"));
    wait_until("c unstaged", || mgr.volume_status(&key_c).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    wait_until("holds cleared", || mgr.unresolved_mounts().is_empty()).await;
    assert!(mgr.is_pod_unmounted(&n));
}

/// [R8 P1-3] A live mount turns a pending orphan into a mount hold while
/// the pod's own volume `x` only holds a `Publishing` intent on it (its
/// `NodePublishVolume` keeps failing). The mount briefly disappears: the
/// cleared hold becomes a pending orphan again (a mere `Publishing` intent
/// never takes the directory over), so when the mount returns it is held
/// again and stage `a`'s `NodeUnstageVolume` stays blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clearing_mount_hold_under_publishing_intent_retains_pending_orphan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    std::fs::create_dir_all(&root).unwrap();
    let mounts = FakeMounts::default();
    let da = driver("a.csi", true, &mounts);
    let dx = driver("x.csi", false, &mounts);
    dx.fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "publish fails", 1_000);
    let paths = canonical_paths(&root);
    let o = uid("o");
    let orphan = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-x");
    let target = paths.csi_publish_target(&o, "pv-x");
    std::fs::create_dir_all(&target).unwrap();
    let vols = paths.pod_volumes_dir(&o);
    let hidden = hide_dir(&vols);

    let backend = GatedProbe {
        inner: in_process(&[&da, &dx]),
        driver: "x.csi",
        mounts: mounts.clone(),
        gate: Arc::default(),
    };
    let mgr = manager(&root, backend.clone(), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![vols.clone()], "{report:?}");
    mgr.add_pod(&pod("o").with_volume("v", pv("x.csi", "x")))
        .unwrap();
    mgr.mark_desired_state_populated();
    let key_x = UniqueVolumeName::csi("x.csi", "x");
    wait_until("capability probe failing", || {
        last_error_contains(&mgr, &key_x, "NodeGetCapabilities")
    })
    .await;
    unhide_dir(&vols, &hidden);
    wait_until("hold resolved", || mgr.unresolved_mounts().is_empty()).await;
    assert!(orphan.exists());
    // A live mount shows up on the pending orphan's target right before
    // `x` records its (forever failing) `Publishing` intent there.
    backend.open(target.clone());
    wait_until("publish attempts on the pending orphan", || {
        dx.call_count(NODE_PUBLISH_VOLUME) >= 2
    })
    .await;
    assert_eq!(mgr.mount_state(&o, "v"), MountState::Publishing);
    wait_until("live mount held", || {
        mgr.unresolved_mounts().contains(&orphan)
    })
    .await;
    // The mount briefly disappears while `x` is still only `Publishing`.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: String::new(),
        path: target.to_string_lossy().into_owned(),
    });
    wait_until("mount hold cleared", || mgr.unresolved_mounts().is_empty()).await;
    assert_eq!(mgr.mount_state(&o, "v"), MountState::Publishing);
    assert!(orphan.exists());
    // It returns: the retained pending orphan re-finds it.
    mounts.0.insert(target.clone());
    wait_until("returning mount held again", || {
        mgr.unresolved_mounts().contains(&orphan)
    })
    .await;
    // Stage `a` for pod n; n is deleted: `a` stays staged under the mount.
    let n = uid("n");
    mgr.add_pod(&pod("n").with_volume("v", pv("a.csi", "a")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&n, T).await.unwrap();
    mgr.remove_pod(&n);
    let key_a = UniqueVolumeName::csi("a.csi", "a");
    wait_until("unstage of a held", || {
        last_error_contains(&mgr, &key_a, "NodeUnstageVolume held")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        da.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "never unstaged under the returning mount"
    );
    assert!(da.staged().contains_key("a"));
    // The mount goes away for good: `a` is unstaged; once `o` is deleted
    // its (never published) directory is removed.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: String::new(),
        path: target.to_string_lossy().into_owned(),
    });
    wait_until("a unstaged", || mgr.volume_status(&key_a).is_none()).await;
    assert_eq!(da.call_count(NODE_UNSTAGE_VOLUME), 1);
    mgr.remove_pod(&o);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&o, T).await,
        "{:?}",
        mgr.volume_status(&key_x)
    );
    assert!(!orphan.exists());
    wait_until("holds cleared", || mgr.unresolved_mounts().is_empty()).await;
}

#[tokio::test]
async fn csi_requires_republish_republishes_on_spec_change_and_ephemeral_skips_stage() {
    let dir = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let drv = driver("repub.csi.example.com", true, &mounts);
    let mgr = manager(dir.path(), in_process(&[&drv]), &mounts);

    let p = uid("pod-repub-1");
    let mut spec = csi_spec("repub.csi.example.com", "vol-tok", "pv-tok");
    spec.requires_republish = true;
    spec.republish_generation = 0;
    spec.volume_attributes
        .insert("pv-attr".to_owned(), "shared-val".to_owned());
    spec.publish_attributes.insert(
        "csi.storage.k8s.io/pod.uid".to_owned(),
        "pod-repub-1".to_owned(),
    );
    spec.publish_attributes.insert(
        "csi.storage.k8s.io/serviceAccount.tokens".to_owned(),
        "{\"aud\":{\"token\":\"sentinel-tok-1\"}}".to_owned(),
    );
    // Debug must redact token material and secrets.
    spec.publish_secrets
        .insert("secret-key".to_owned(), "super-secret-val".to_owned());
    let dbg = format!("{spec:?}");
    assert!(
        !dbg.contains("sentinel-tok-1"),
        "token leaked in Debug: {dbg}"
    );
    assert!(
        !dbg.contains("super-secret-val"),
        "publish secret leaked in Debug: {dbg}"
    );

    mgr.add_pod(&pod("pod-repub-1").with_volume("data", VolumeSpec::Csi(Box::new(spec.clone()))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(drv.call_count(NODE_PUBLISH_VOLUME), 1);

    // Periodic refresh with identical attributes/tokens but incremented
    // republish_generation must trigger another NodePublishVolume without
    // re-staging, and wait_for_pod_volumes_mounted must wait for it.
    let mut periodic = spec.clone();
    periodic.republish_generation = 1;
    mgr.add_pod(&pod("pod-repub-1").with_volume("data", VolumeSpec::Csi(Box::new(periodic))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(drv.call_count(NODE_PUBLISH_VOLUME), 2);

    // A second pod sharing the staged PV gets its own publish_attributes
    // without triggering a second NodeStageVolume.
    let p2 = uid("pod-repub-2");
    let mut spec2 = csi_spec("repub.csi.example.com", "vol-tok", "pv-tok");
    spec2
        .volume_attributes
        .insert("pv-attr".to_owned(), "shared-val".to_owned());
    spec2.publish_attributes.insert(
        "csi.storage.k8s.io/pod.uid".to_owned(),
        "pod-repub-2".to_owned(),
    );
    mgr.add_pod(&pod("pod-repub-2").with_volume("data", VolumeSpec::Csi(Box::new(spec2))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(drv.call_count(NODE_PUBLISH_VOLUME), 3);

    // Verify pod_volume_paths returns all desired paths in one pass.
    let all_paths = mgr.pod_volume_paths(&p);
    assert!(all_paths.contains_key("data"));

    // Inline ephemeral CSI volume: never stages even though driver has
    // STAGE_UNSTAGE_VOLUME, and never appears in csi_volumes_in_use().
    let ep_uid = uid("pod-inline-1");
    let ep_spec = CsiVolumeSpec::from_inline(
        &rk_api_core::CSIVolumeSource {
            driver: "repub.csi.example.com".to_owned(),
            read_only: Some(true),
            volume_attributes: Some(BTreeMap::from([("k".to_owned(), "v".to_owned())])),
            ..Default::default()
        },
        &ep_uid,
        "ephem",
    );
    mgr.add_pod(&pod("pod-inline-1").with_volume("ephem", VolumeSpec::Csi(Box::new(ep_spec))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&ep_uid, T).await.unwrap();
    assert_eq!(
        drv.call_count(NODE_STAGE_VOLUME),
        1,
        "inline ephemeral volume must never invoke NodeStageVolume"
    );
    assert_eq!(drv.call_count(NODE_PUBLISH_VOLUME), 4);
    let in_use = mgr.csi_volumes_in_use();
    assert_eq!(
        in_use.len(),
        1,
        "only persistent PV should be in_use: {in_use:?}"
    );
    assert!(in_use[0].contains("vol-tok"));

    mgr.remove_pod(&ep_uid);
    assert!(mgr.wait_for_pod_volumes_torn_down(&ep_uid, T).await);
    mgr.remove_pod(&p2);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p2, T).await);
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

// ------------------------------------------------------------------ alloc probes

/// `CountingAlloc` probes. Counting is thread-isolated via `const`-initialised
/// native TLS, so allocations made by libtest's other threads (and the other
/// suite tests running in parallel) never pollute a measurement.
mod alloc_probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::fmt::Write as _;
    use std::path::Path;

    use rk_volume_manager::MountTable;

    struct CountingAlloc;

    #[derive(Clone, Copy)]
    struct ThreadAllocState {
        tracking: bool,
        calls: usize,
        bytes: usize,
    }

    thread_local! {
        static THREAD_ALLOC: Cell<ThreadAllocState> = const {
            Cell::new(ThreadAllocState { tracking: false, calls: 0, bytes: 0 })
        };
    }

    #[inline]
    fn record_alloc(size: usize) {
        if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
            let mut state = cell.get();
            if state.tracking {
                state.calls = state.calls.saturating_add(1);
                state.bytes = state.bytes.saturating_add(size);
                cell.set(state);
            }
        }) {}
    }

    // SAFETY: Delegates every allocator operation directly to
    // `std::alloc::System` while counting only the measuring thread's calls
    // via `const` native TLS.
    #[allow(unsafe_code)]
    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record_alloc(layout.size());
            // SAFETY: Delegates directly to the standard `System` allocator.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: Delegates directly to the standard `System` allocator.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record_alloc(layout.size());
            // SAFETY: Delegates directly to the standard `System` allocator.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            record_alloc(new_size);
            // SAFETY: Delegates directly to the standard `System` allocator.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static ALLOC: CountingAlloc = CountingAlloc;

    fn arm() {
        THREAD_ALLOC.with(|cell| {
            cell.set(ThreadAllocState {
                tracking: true,
                calls: 0,
                bytes: 0,
            });
        });
    }

    fn disarm() -> (usize, usize) {
        THREAD_ALLOC.with(|cell| {
            let state = cell.get();
            cell.set(ThreadAllocState {
                tracking: false,
                calls: 0,
                bytes: 0,
            });
            (state.calls, state.bytes)
        })
    }

    /// A busy kubelet node's `/proc/self/mountinfo`: projected-token tmpfs,
    /// CSI publications (with a `\040` escape), container rootfs overlays
    /// and pod `shm` mounts, one line each in rotation.
    fn mountinfo_fixture(lines: usize) -> Vec<u8> {
        let mut s = String::new();
        for i in 0..lines {
            let id = 100 + i;
            let uid = format!("{i:08x}-0000-4000-8000-000000000000");
            let written = match i % 4 {
                0 => writeln!(
                    s,
                    "{id} 22 0:{i} / /var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~projected/kube-api-access-{i} rw,relatime shared:{i} - tmpfs tmpfs rw,size=262144k,inode64"
                ),
                1 => writeln!(
                    s,
                    "{id} 22 8:{i} /pv{i} /var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~csi/pvc\\040{i}/mount rw,noatime master:{i} - ext4 /dev/sdb{i} rw,errors=remount-ro"
                ),
                2 => writeln!(
                    s,
                    "{id} 22 0:{i} / /run/containerd/io.containerd.runtime.v2.task/k8s.io/{uid}/rootfs rw,relatime - overlay overlay rw,lowerdir=/var/lib/l{i}:/var/lib/l0,upperdir=/var/lib/u{i},workdir=/var/lib/w{i}"
                ),
                _ => writeln!(
                    s,
                    "{id} 22 0:{i} / /run/containerd/io.containerd.grpc.v1.cri/sandboxes/{uid}/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k,inode64"
                ),
            };
            written.unwrap();
        }
        s.into_bytes()
    }

    /// Probe: allocations of one full `/proc/self/mountinfo` parse (done
    /// for every built-in teardown, unpublish, unstage and hold re-scan).
    #[test]
    fn mountinfo_parse_alloc_probe() {
        const LINES: usize = 512;
        let raw = mountinfo_fixture(LINES);
        arm();
        let table = MountTable::parse_bytes(&raw);
        let (calls, bytes) = disarm();
        assert_eq!(table.entries().len(), LINES);
        assert!(table.is_mount_point(Path::new(
            "/var/lib/kubelet/pods/00000001-0000-4000-8000-000000000000/volumes/kubernetes.io~csi/pvc 1/mount"
        )));
        assert_eq!(table.entries()[2].fs_type, "overlay");
        assert_eq!(table.entries()[3].source, "shm");
        assert_eq!(table.entries()[1].mount_options, "rw,noatime");
        drop(table);

        const MOUNTINFO_PARSE_ALLOC_BYTES_BUDGET: usize = 270_897;
        assert!(
            bytes <= MOUNTINFO_PARSE_ALLOC_BYTES_BUDGET,
            "MOUNTINFO_PARSE_ALLOC_BYTES measured {bytes}"
        );
        const MOUNTINFO_PARSE_ALLOC_BUDGET: usize = 4_147;
        assert!(
            calls <= MOUNTINFO_PARSE_ALLOC_BUDGET,
            "MOUNTINFO_PARSE_ALLOC measured {calls}"
        );
    }
}

// ------------------------------------------------------------------ rc17 audit2 round 3

/// rc17 audit2 RC16FC-05-D: before the desired state is ever declared
/// populated, a pod the kubelet removes is released (unpublished and
/// unpinned from the stage) while a reconstructed consumer it never
/// re-added still holds the stage: no unstage under that consumer. Its own
/// removal releases it after its unpublish, but the stage it leaves is
/// unstaged only once the desired state is synced (rc17 audit2 r8 S1:
/// owners are derived, so an unsynced node may still hold an unseen user).
/// No pod is pinned to that wait (r9 R9-1): the stage is held by its own
/// reservation, with the reason reported (r8 item 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_pod_is_released_while_a_reconstructed_consumer_holds_the_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rel.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let (a, b) = (uid("a"), uid("b"));
    let spec_a = pod("a").with_volume("data", pv("rel.csi", "vol-r"));
    let spec_b = pod("b").with_volume("data", pv("rel.csi", "vol-r"));
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&spec_a).unwrap();
    mgr1.add_pod(&spec_b).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr1.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.published, 2, "{report:?}");
    mgr2.add_pod(&spec_b).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    mgr2.remove_pod(&b);
    assert!(
        mgr2.wait_for_pod_volumes_torn_down(&b, T).await,
        "b stays pinned to a stage the reconstructed a still holds"
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "unstaged under a");
    assert_eq!(d.published().len(), 1, "a's publication is untouched");

    mgr2.remove_pod(&a);
    assert!(mgr2.wait_for_pod_volumes_torn_down(&a, T).await);
    assert!(d.published().is_empty());
    let key = UniqueVolumeName::csi("rel.csi", "vol-r");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "unsynced unstage");
    assert!(mgr2.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    let held = mgr2.volume_status(&key).and_then(|s| s.held);
    assert!(
        held.is_some_and(|r| r.contains("synced")),
        "unreported hold"
    );
    mgr2.mark_desired_state_populated();
    wait_volume_gone(&mgr2, &key).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1, "last-user unstage");
    assert!(d.staged().is_empty());
    assert!(mounts.0.mount_points().is_empty());
}

/// A driver that creates its target with a `0o600` `child` file on
/// "mount" (re-created on every publish).
fn owning_driver(name: &str, mounts: &FakeMounts) -> MockCsiDriver {
    use std::os::unix::fs::PermissionsExt;
    let mut cfg = MockCsiConfig::new(name);
    cfg.real_targets = true;
    let d = MockCsiDriver::new(cfg);
    let mirror = mounts.0.clone();
    d.set_mount_hook(move |ev| {
        if let MountEvent::Published { path, .. } = ev {
            let p = Path::new(path);
            std::fs::create_dir_all(p).unwrap();
            // The volume's content: only a fresh mount brings it (a
            // re-mount of the same volume keeps what is there).
            let child = p.join("child");
            if !child.exists() {
                std::fs::write(&child, b"data").unwrap();
                std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        mirror.apply(ev);
    });
    d
}

fn child_mode(target: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(target.join("child"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// A pod using an adopted-`local`-policy volume with `fsGroup` = our gid.
fn local_policy_pod(name: &str, gid: u32) -> PodVolumes {
    let mut c = csi_spec("own.csi", "h-own", "pv-own");
    c.fs_group_policy = FsGroupPolicy::LocalVolume;
    let mut p = pod(name).with_volume("data", VolumeSpec::Csi(Box::new(c)));
    p.fs_group = Some(gid);
    p
}

/// rc17 audit2 RC16FC-05-A: upstream `local` counts live mount references
/// (`GetMountRefs`), not records: the first mount applies ownership, the
/// second, seeing the first mounted, does not. A restart without a reboot
/// re-publishes each live publication (round 4: upstream re-runs `SetUp`
/// after reconstruction) without any ownership change, so a running pod's
/// files are never re-owned. Since rc17 audit2 r8 S2 a reboot (journals
/// left, mounts gone) re-publishes both without a walk either: each
/// publication completed before, and only a first-ever completion walks
/// ([parity]-conservative: upstream would walk the first again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_volume_ownership_counts_live_mounts_across_restart_and_reboot() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let backend = in_process(&[&d]);
    let (a, b) = (uid("a"), uid("b"));
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&local_policy_pod("a", gid)).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr1.add_pod(&local_policy_pod("b", gid)).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let (ta, tb) = (
        mgr1.paths().csi_publish_target(&a, "pv-own"),
        mgr1.paths().csi_publish_target(&b, "pv-own"),
    );
    assert_eq!(child_mode(&ta), 0o660, "first mount");
    assert_eq!(child_mode(&tb), 0o600, "shared");
    drop(mgr1);

    // Restart (mounts stay): re-published, never re-owned.
    let private = ta.join("private");
    std::fs::write(&private, b"x").unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&local_policy_pod("a", gid)).unwrap();
    mgr2.add_pod(&local_policy_pod("b", gid)).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr2.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 4, "one republish each");
    assert_eq!(
        std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(mgr2);

    // Reboot: both journals remain; no mount and no driver state does.
    set_mode(&ta.join("child"), 0o600);
    reboot(&mounts);
    let d3 = owning_driver("own.csi", &mounts);
    let mgr3 = manager(&root, in_process(&[&d3]), &mounts);
    mgr3.reconstruct().await.unwrap();
    mgr3.add_pod(&local_policy_pod("a", gid)).unwrap();
    mgr3.add_pod(&local_policy_pod("b", gid)).unwrap();
    mgr3.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr3.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let owned = [&ta, &tb].iter().filter(|t| child_mode(t) == 0o660).count();
    assert_eq!(d3.call_count(NODE_PUBLISH_VOLUME), 2, "both re-published");
    assert_eq!(
        owned, 0,
        "after a reboot no re-publication walks again (r8 S2: completed before)"
    );
}

// ------------------------------------------------------------------ rc17 audit2 round 4

/// A `local`-policy pod (fsGroup `gid`) of volume `own.csi` / `handle`.
fn local_policy_pod_of(name: &str, handle: &str, gid: u32) -> PodVolumes {
    let mut c = csi_spec("own.csi", handle, &format!("pv-{handle}"));
    c.fs_group_policy = FsGroupPolicy::LocalVolume;
    let mut p = pod(name).with_volume("data", VolumeSpec::Csi(Box::new(c)));
    p.fs_group = Some(gid);
    p
}

/// Rewrites the publication journal in `dir` as an interrupted first bind:
/// `pending`, ownership still owed (as written before `NodePublishVolume`).
/// A journal of a first setup that never completed: the sticky
/// `rkEverCompleted` mark (rc17 audit2 r8 S2) of the completed `text` is
/// dropped, as a crash before the first completion never wrote it.
fn never_completed(text: &str) -> String {
    let text = text
        .replace(",\"rkEverCompleted\":true", "")
        .replace("\"rkEverCompleted\":true,", "");
    assert!(!text.contains("rkEverCompleted"), "{text}");
    text
}

/// Rewrites the completed journal in `dir` as a first setup interrupted
/// with its fsGroup walk owed.
fn interrupt_publication(dir: &Path) {
    let file = dir.join("vol_data.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"rkState\":\"complete\""), "{text}");
    let text = never_completed(&text).replace(
        "\"rkState\":\"complete\"",
        "\"rkState\":\"pending\",\"rkOwnershipOwed\":true",
    );
    std::fs::write(&file, text).unwrap();
}

fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// rc17 audit2 RC16FC-05-H: a crash after an adopted `local` volume's
/// first bind is live but before (`during == false`) or during its owed
/// fsGroup walk leaves a `pending` journal with ownership owed and an
/// unresolved mount. The retry finishes the walk over every file (private
/// children included) before the pod is released: its own pending bind is
/// never mistaken for another user. A second pod that only arrives once
/// the first is mounted is a verified live user: it never walks again.
async fn interrupted_local_walk_is_finished_on_retry(during: bool) {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let backend = in_process(&[&d]);
    let (a, b) = (uid("a"), uid("b"));
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&local_policy_pod_of("a", "h-int", gid))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-h-int");
    drop(mgr1);

    // The crash: the bind is live, the walk owed (not started, or only
    // part done: `child` owned, `private` not yet).
    interrupt_publication(ta.parent().unwrap());
    let private = ta.join("private");
    std::fs::write(&private, b"x").unwrap();
    set_mode(&private, 0o600);
    set_mode(&ta.join("child"), if during { 0o660 } else { 0o600 });

    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&local_policy_pod_of("a", "h-int", gid))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(
        (mode_of(&ta.join("child")), mode_of(&private)),
        (0o660, 0o660),
        "the owed walk was skipped (its own pending bind counted as sharing)"
    );
    let journal = std::fs::read_to_string(ta.parent().unwrap().join("vol_data.json")).unwrap();
    assert!(journal.contains("\"rkState\":\"complete\""), "{journal}");
    assert!(!journal.contains("rkOwnershipOwed"), "{journal}");

    mgr2.add_pod(&local_policy_pod_of("b", "h-int", gid))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let tb = mgr2.paths().csi_publish_target(&b, "pv-h-int");
    assert_eq!(mode_of(&tb.join("child")), 0o600, "b walked a live volume");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_walk_interrupted_before_it_started_is_finished_on_retry() {
    interrupted_local_walk_is_finished_on_retry(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_walk_interrupted_midway_is_finished_on_retry() {
    interrupted_local_walk_is_finished_on_retry(true).await;
}

/// rc17 audit2 RC16FC-05-H: while an unattributed mount that may be
/// another use of the volume (a live mount in another pod's CSI volume
/// directory, no journal) is present, an owed walk is never finalized:
/// the publication is held (`pending`, still owed, the pod not released)
/// and nothing is re-owned. Once that mount is gone the retry finishes the
/// walk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owed_local_walk_is_held_while_an_unattributed_mount_may_share_the_volume() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let backend = in_process(&[&d]);
    let a = uid("a");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&local_policy_pod_of("a", "h-unc", gid))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-h-unc");
    let stray = mgr1.paths().csi_publish_target(&uid("x"), "pv-stray");
    drop(mgr1);
    interrupt_publication(ta.parent().unwrap());
    set_mode(&ta.join("child"), 0o600);
    std::fs::create_dir_all(&stray).unwrap();
    mounts.0.insert(&stray);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&local_policy_pod_of("a", "h-unc", gid))
        .unwrap();
    let key = UniqueVolumeName::csi("own.csi", "h-unc");
    wait_until("the owed walk held", || {
        last_error_contains(&mgr2, &key, "owed but held")
    })
    .await;
    assert_ne!(mgr2.mount_state(&a, "data"), MountState::Published);
    assert_eq!(
        mode_of(&ta.join("child")),
        0o600,
        "walked under uncertainty"
    );
    let journal = std::fs::read_to_string(ta.parent().unwrap().join("vol_data.json")).unwrap();
    assert!(
        journal.contains("\"rkState\":\"pending\""),
        "finalized: {journal}"
    );

    // The stray mount goes away: the retry finishes the walk.
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: String::new(),
        path: stray.to_string_lossy().into_owned(),
    });
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(mode_of(&ta.join("child")), 0o660);
    let journal = std::fs::read_to_string(ta.parent().unwrap().join("vol_data.json")).unwrap();
    assert!(journal.contains("\"rkState\":\"complete\""), "{journal}");
}

// ------------------------------------------------------------------ rc17 audit2 round 5

/// [`InProcess`] with per-target faults. `NodePublishVolume`: a refused
/// target fails without the driver applying anything (until allowed
/// again), a `bind_then_fail` target is applied by the driver once and
/// then reported failed, a `precondition` target answers
/// `FAILED_PRECONDITION`, a `slow` target fails with its code after its
/// delay. `NodeUnpublishVolume`: a `slow_unpublish` target fails after its
/// delay. `refresh_spec` (the preflight): a held pod's publish is refused
/// after its delay, and every stage is refused while `hold_stage` is set
/// (its stage-only Secret is missing). Every publish attempt is logged.
#[derive(Clone)]
struct TargetFaults {
    inner: InProcess,
    refused: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    bind_then_fail: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    precondition: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    slow: Arc<std::sync::Mutex<BTreeMap<String, Duration>>>,
    slow_unpublish: Arc<std::sync::Mutex<BTreeMap<String, Duration>>>,
    held_pods: Arc<std::sync::Mutex<BTreeMap<String, Duration>>>,
    hold_stage: Arc<std::sync::atomic::AtomicBool>,
    refusals: Arc<std::sync::atomic::AtomicUsize>,
    holds: Arc<std::sync::atomic::AtomicUsize>,
    stage_holds: Arc<std::sync::atomic::AtomicUsize>,
    attempts: Arc<std::sync::Mutex<Vec<(Instant, String)>>>,
    /// Mount table a successful `NodeStageVolume` mounts its staging path
    /// in (the mock driver's idempotent re-stage reports no mount).
    stage_mounts: Arc<std::sync::Mutex<Option<FakeMounts>>>,
    /// When each successful `NodeStageVolume` returned.
    stages: Arc<std::sync::Mutex<Vec<Instant>>>,
    /// Pods whose successful publish preflight is paused (rc17 r8 tests).
    paused: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    /// Paused preflights entered so far.
    pauses: Arc<std::sync::atomic::AtomicUsize>,
    /// After a successful publish at `.0`: the target is replaced by a
    /// symlink to `.1` and its mirror point cleared in `.2`.
    swap_to_link: Arc<std::sync::Mutex<Option<(PathBuf, PathBuf, FakeMounts)>>>,
}

fn path_key(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn toggle<V>(m: &std::sync::Mutex<BTreeMap<String, V>>, k: String, v: Option<V>) {
    let mut m = m.lock().unwrap();
    match v {
        Some(v) => drop(m.insert(k, v)),
        None => drop(m.remove(&k)),
    }
}

fn toggle_set(s: &std::sync::Mutex<std::collections::BTreeSet<String>>, k: String, on: bool) {
    let mut s = s.lock().unwrap();
    if on {
        s.insert(k);
    } else {
        s.remove(&k);
    }
}

impl TargetFaults {
    fn new(inner: InProcess) -> Self {
        Self {
            inner,
            refused: Arc::default(),
            bind_then_fail: Arc::default(),
            precondition: Arc::default(),
            slow: Arc::default(),
            slow_unpublish: Arc::default(),
            held_pods: Arc::default(),
            hold_stage: Arc::default(),
            refusals: Arc::default(),
            holds: Arc::default(),
            stage_holds: Arc::default(),
            attempts: Arc::default(),
            stage_mounts: Arc::default(),
            stages: Arc::default(),
            paused: Arc::default(),
            pauses: Arc::default(),
            swap_to_link: Arc::default(),
        }
    }

    /// Pauses (or releases) `pod`'s next successful publish preflights.
    fn pause_preflight(&self, pod: &PodUid, on: bool) {
        toggle_set(&self.paused, pod.as_str().to_owned(), on);
    }

    fn pauses(&self) -> usize {
        self.pauses.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// After the next successful publish at `target`: replaces it by a
    /// symlink to `to` and clears its point in `mounts`.
    fn swap_to_link(&self, target: &Path, to: &Path, mounts: &FakeMounts) {
        *self.swap_to_link.lock().unwrap() =
            Some((target.to_path_buf(), to.to_path_buf(), mounts.clone()));
    }

    /// When each successful `NodeStageVolume` returned.
    fn stage_times(&self) -> Vec<Instant> {
        self.stages.lock().unwrap().clone()
    }

    /// When the first publish attempt at `target` started.
    fn first_attempt_at(&self, target: &Path) -> Option<Instant> {
        let t = path_key(target);
        self.attempts
            .lock()
            .unwrap()
            .iter()
            .find(|(_, p)| *p == t)
            .map(|(at, _)| *at)
    }

    fn remount_stages(&self, mounts: &FakeMounts) {
        *self.stage_mounts.lock().unwrap() = Some(mounts.clone());
    }

    fn refuse(&self, target: &Path, on: bool) {
        toggle_set(&self.refused, path_key(target), on);
    }

    fn fail_after_bind(&self, target: &Path) {
        toggle_set(&self.bind_then_fail, path_key(target), true);
    }

    fn precondition(&self, target: &Path, on: bool) {
        toggle_set(&self.precondition, path_key(target), on);
    }

    fn slow_failure(&self, target: &Path, delay: Option<Duration>) {
        toggle(&self.slow, path_key(target), delay);
    }

    fn slow_unpublish(&self, target: &Path, delay: Option<Duration>) {
        toggle(&self.slow_unpublish, path_key(target), delay);
    }

    fn hold_pod(&self, pod: &PodUid, delay: Option<Duration>) {
        toggle(&self.held_pods, pod.as_str().to_owned(), delay);
    }

    fn hold_stage(&self, on: bool) {
        self.hold_stage
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    fn refusals(&self) -> usize {
        self.refusals.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn holds(&self) -> usize {
        self.holds.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn stage_holds(&self) -> usize {
        self.stage_holds.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Publish attempts (any outcome) at `target`.
    fn attempts_at(&self, target: &Path) -> usize {
        let t = path_key(target);
        self.attempts
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| *p == t)
            .count()
    }

    fn total_attempts(&self) -> usize {
        self.attempts.lock().unwrap().len()
    }
}

impl VolumeBackend for TargetFaults {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.inner.node_capabilities(driver).await
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        self.inner.publication_link(driver, volume_id, target)
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        let (volume_id, path) = (req.volume_id.clone(), req.staging_target_path.clone());
        self.inner.node_stage_volume(driver, req).await?;
        let mounts = self.stage_mounts.lock().unwrap().clone();
        if let Some(m) = mounts {
            m.0.apply(&MountEvent::Staged { volume_id, path });
        }
        self.stages.lock().unwrap().push(Instant::now());
        Ok(())
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.attempts
            .lock()
            .unwrap()
            .push((Instant::now(), req.target_path.clone()));
        if self.refused.lock().unwrap().contains(&req.target_path) {
            self.refusals
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Err(Status::new(Code::PermissionDenied, "refused target"));
        }
        if self.precondition.lock().unwrap().contains(&req.target_path) {
            return Err(Status::new(
                Code::FailedPrecondition,
                "this target is not usable",
            ));
        }
        let slow = self.slow.lock().unwrap().get(&req.target_path).copied();
        if let Some(delay) = slow {
            tokio::time::sleep(delay).await;
            return Err(Status::new(Code::Unavailable, "slow failure"));
        }
        let fail = self.bind_then_fail.lock().unwrap().remove(&req.target_path);
        let target = PathBuf::from(&req.target_path);
        self.inner.node_publish_volume(driver, req).await?;
        let swap = {
            let mut s = self.swap_to_link.lock().unwrap();
            s.take_if(|(t, _, _)| *t == target)
        };
        if let Some((target, to, mounts)) = swap {
            mounts.0.apply(&MountEvent::Unpublished {
                volume_id: String::new(),
                path: target.to_string_lossy().into_owned(),
            });
            std::fs::remove_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&to, &target).unwrap();
        }
        if fail {
            return Err(Status::new(
                Code::Unavailable,
                "bound, then the call failed",
            ));
        }
        Ok(())
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        let slow = self
            .slow_unpublish
            .lock()
            .unwrap()
            .get(&req.target_path)
            .copied();
        if let Some(delay) = slow {
            tokio::time::sleep(delay).await;
            return Err(Status::new(Code::Unavailable, "slow unpublish failure"));
        }
        self.inner.node_unpublish_volume(driver, req).await
    }

    async fn refresh_spec(
        &self,
        op: CsiOperation,
        _spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        match op {
            CsiOperation::Stage { .. } => {
                if self.hold_stage.load(std::sync::atomic::Ordering::SeqCst) {
                    self.stage_holds
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Err(Status::new(Code::Unavailable, "stage secret missing"));
                }
            }
            CsiOperation::Publish { pod, .. } => {
                let held = self.held_pods.lock().unwrap().get(pod.as_str()).copied();
                if let Some(delay) = held {
                    tokio::time::sleep(delay).await;
                    self.holds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Err(Status::new(Code::Unavailable, "publish secret missing"));
                }
                if self.paused.lock().unwrap().contains(pod.as_str()) {
                    self.pauses
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    while self.paused.lock().unwrap().contains(pod.as_str()) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        }
        Ok(None)
    }
}

/// rc17 audit2 RC16FC-05-K (per-target independence, upstream
/// `reconciler_common.go` reconciles every `(volume, pod)` on its own): two
/// publications of one volume recovered at startup, the driver refusing
/// only the first one's republish, persistently. The second still
/// verifies (`Published`) while the first backs off; neither is torn down
/// and no ownership changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persistently_refused_recovered_target_never_starves_another() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&local_policy_pod_of("a", "h-k", gid)).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr1.add_pod(&local_policy_pod_of("b", "h-k", gid)).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-h-k");
    let tb = mgr1.paths().csi_publish_target(&b, "pv-h-k");
    drop(mgr1);
    for t in [&ta, &tb] {
        set_mode(&t.join("child"), 0o600);
    }

    let backend = TargetFaults::new(in_process(&[&d]));
    backend.refuse(&ta, true);
    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&local_policy_pod_of("a", "h-k", gid)).unwrap();
    mgr2.add_pod(&local_policy_pod_of("b", "h-k", gid)).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&b, T)
        .await
        .expect("the second recovered target verified while the first is refused");
    assert!(backend.refusals() >= 1, "the first target was never tried");
    assert_ne!(mgr2.mount_state(&a, "data"), MountState::Published);
    wait_until("a refused again after its back-off", || {
        backend.refusals() >= 3
    })
    .await;
    assert_eq!(
        d.call_count(NODE_UNPUBLISH_VOLUME),
        0,
        "a target was torn down"
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(mounts.0.mount_points().contains(&ta));
    assert!(mounts.0.mount_points().contains(&tb));
    assert_eq!(
        (mode_of(&ta.join("child")), mode_of(&tb.join("child"))),
        (0o600, 0o600),
        "ownership changed"
    );
    // Allowed again: the first one verifies too, still without a walk.
    backend.refuse(&ta, false);
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(mode_of(&ta.join("child")), 0o600);
}

/// rc17 audit2 RC16FC-05-J: a recovered (`complete`, mounted) publication
/// whose target is lost between reconstruction and its delayed republish
/// is a first setup again, in memory as durably: the driver binding the
/// target and then failing the call leaves it `pending` with ownership
/// owed, and the retry runs the whole setup (walk included: no sandbox of
/// the pod runs, rc17 r7 I5) before the pod counts as mounted; it never
/// completes through the live shortcut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_target_lost_before_its_republish_is_set_up_with_its_walk() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let a = uid("a");
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&local_policy_pod_of("a", "h-j", gid)).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-h-j");
    drop(mgr1);

    let backend = TargetFaults::new(in_process(&[&d]));
    backend.refuse(&ta, true);
    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    // No sandbox of the pod runs: a lost target's re-setup owes its walk
    // (rc17 r7 I5; an unknown runtime use would hold it).
    let mut spec = local_policy_pod_of("a", "h-j", gid);
    spec.runtime_use = RuntimeUse::NotInUse;
    mgr2.add_pod(&spec).unwrap();
    wait_until("the recovered republish delayed", || {
        backend.refusals() >= 1
    })
    .await;
    // The target is lost meanwhile (its driver unmounted it).
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&ta, "h-j"))
        .await
        .unwrap();
    assert!(!mounts.0.mount_points().contains(&ta));
    backend.fail_after_bind(&ta);
    backend.refuse(&ta, false);
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert!(
        d.call_count(NODE_PUBLISH_VOLUME) >= 3,
        "bound once, then retried"
    );
    assert_eq!(
        mode_of(&ta.join("child")),
        0o660,
        "the re-bound target completed without its first-setup walk"
    );
    let journal = std::fs::read_to_string(ta.parent().unwrap().join("vol_data.json")).unwrap();
    assert!(journal.contains("\"rkState\":\"complete\""), "{journal}");
    assert!(!journal.contains("rkOwnershipOwed"), "{journal}");
}

/// An rc16 interrupted republish: the live `complete` journal rewritten
/// `pending` before `NodePublishVolume`, without `rkOwnershipOwed` (rc16
/// never recorded it) and without the current `rkFormat`.
fn interrupt_publication_rc16(dir: &Path) {
    let file = dir.join("vol_data.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"rkState\":\"complete\""), "{text}");
    let text =
        never_completed(&text).replace("\"rkState\":\"complete\"", "\"rkState\":\"pending\"");
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v.as_object_mut().unwrap().remove("rkFormat");
    std::fs::write(&file, v.to_string()).unwrap();
}

/// Publishes `(pod, handle)` local-policy volumes of `own.csi` under a
/// fresh kubelet root, then rewrites their journals as an interrupted
/// publication (`rc16`: without `rkOwnershipOwed`; otherwise owed) and adds
/// a private `0600` file next to the `0600` child of each target.
async fn interrupted_publications(
    root: &Path,
    backend: &InProcess,
    mounts: &FakeMounts,
    gid: u32,
    pods: &[(&str, &str, bool)],
) -> Vec<PathBuf> {
    let mgr = manager(root, backend.clone(), mounts);
    let mut targets = Vec::new();
    for (name, handle, _) in pods {
        mgr.add_pod(&local_policy_pod_of(name, handle, gid))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid(name), T)
            .await
            .unwrap();
        targets.push(
            mgr.paths()
                .csi_publish_target(&uid(name), &format!("pv-{handle}")),
        );
    }
    drop(mgr);
    for (t, (_, _, rc16)) in targets.iter().zip(pods) {
        if *rc16 {
            interrupt_publication_rc16(t.parent().unwrap());
        } else {
            interrupt_publication(t.parent().unwrap());
        }
        set_mode(&t.join("child"), 0o600);
        let private = t.join("private");
        std::fs::write(&private, b"x").unwrap();
        set_mode(&private, 0o600);
    }
    targets
}

/// rc17 audit2 RC16FC-05-D (upstream unmounts an unused device once the
/// desired state is synced): a crash after the last publication was
/// unpublished but before the unstage leaves a stage no pod journal
/// references (its pod is gone). Once the caller confirms the synced
/// desired state, the stage is unstaged; until that unstage and its cleanup
/// succeed (a failing unstage, a restart during it) the stage, its global
/// record and its `volumesInUse` entry all stay. Since r8 S1 the pod itself
/// is not pinned: owners are derived from pod journals and desired pods.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_departed_last_consumer_stage_stays_in_use_until_the_unstage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dep.csi", true, &mounts);
    let backend = in_process(&[&d]);
    let a = uid("a");
    let key = UniqueVolumeName::csi("dep.csi", "vol-d");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&pod("a").with_volume("data", pv("dep.csi", "vol-d")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "unstage down", 100_000);
    mgr1.remove_pod(&a);
    wait_until("unpublished, unstage failing", || {
        d.call_count(NODE_UNPUBLISH_VOLUME) == 1 && d.call_count(NODE_UNSTAGE_VOLUME) >= 1
    })
    .await;
    drop(mgr1);
    let gdir = canonical_paths(&root).csi_global_dir("dep.csi", "vol-d");

    let in_use =
        |m: &VolumeManager<InProcess>| m.csi_volumes_in_use().contains(&key.as_str().to_owned());
    for round in 0..2 {
        let mgr = manager(&root, backend.clone(), &mounts);
        mgr.reconstruct().await.unwrap();
        assert!(!mgr.pod_has_actual_volumes(&a), "round {round}: pinned");
        assert!(
            !mgr.confirm_unowned_stages(&none()).is_empty(),
            "round {round}: the unowned stage was not found"
        );
        let unstages = d.call_count(NODE_UNSTAGE_VOLUME);
        wait_until("an unstage attempt", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > unstages
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            mgr.volume_status(&key).is_some(),
            "round {round}: the stage went before the unstage succeeded"
        );
        assert!(
            in_use(&mgr),
            "round {round}: left volumesInUse while staged"
        );
        assert!(gdir.join("vol_data.json").exists(), "round {round}");
        assert!(d.staged().contains_key("vol-d"));
    }
    d.clear_faults();
    let mgr = manager(&root, backend.clone(), &mounts);
    mgr.reconstruct().await.unwrap();
    assert!(!mgr.confirm_unowned_stages(&none()).is_empty());
    wait_until("unstage to finish", || mgr.volume_status(&key).is_none()).await;
    assert!(d.staged().is_empty(), "never unstaged");
    assert!(!in_use(&mgr));
    assert!(mounts.0.mount_points().is_empty());
    assert!(!gdir.exists());
}

// ------------------------------------------------------------------ rc17 audit2 round 6

/// A `config()` whose per-target back-off caps at `cap`.
fn target_capped(root: &Path, cap: Duration) -> VolumeManagerConfig {
    let mut c = config(root);
    c.max_target_backoff = cap;
    c
}

/// rc17 audit2 RC16FC-05-K (upstream `reconciler_common.go` gives every
/// `(volume, pod)` its own turn): on one volume, pods `a` and `b` each fail
/// slower than the per-target back-off cap while `c` would succeed at
/// once. `c` still mounts promptly, and the failing targets keep taking
/// turns: when their publish fails slowly, when their preflight holds
/// slowly, and when two slow-failing unpublishes are owed beside `c`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_slow_failures_never_starve_a_third_target() {
    const SLOW: Duration = Duration::from_millis(400);
    const PROMPT: Duration = Duration::from_secs(4);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("k.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let cfg = target_capped(&root, Duration::from_millis(100));
    let mgr = manager_with(cfg, faults.clone(), &mounts);
    let paths = mgr.paths().clone();
    let on = |p: &str, h: &str| pod(p).with_volume("data", pv("k.csi", h));
    let target = |p: &str, h: &str| paths.csi_publish_target(&uid(p), &format!("pv-{h}"));

    // Slow publish failures.
    for p in ["a1", "b1"] {
        faults.slow_failure(&target(p, "k1"), Some(SLOW));
    }
    for p in ["a1", "b1", "c1"] {
        mgr.add_pod(&on(p, "k1")).unwrap();
    }
    mgr.wait_for_pod_volumes_mounted(&uid("c1"), PROMPT)
        .await
        .expect("c1 starved by two slow publish failures");
    wait_until("both slow targets retried", || {
        faults.attempts_at(&target("a1", "k1")) >= 2 && faults.attempts_at(&target("b1", "k1")) >= 2
    })
    .await;

    // Slow preflight holds.
    for p in ["a2", "b2"] {
        faults.hold_pod(&uid(p), Some(SLOW));
    }
    for p in ["a2", "b2", "c2"] {
        mgr.add_pod(&on(p, "k2")).unwrap();
    }
    mgr.wait_for_pod_volumes_mounted(&uid("c2"), PROMPT)
        .await
        .expect("c2 starved by two slow preflight holds");
    wait_until("both held targets retried", || faults.holds() >= 4).await;

    // Slow unpublish failures.
    for p in ["a3", "b3"] {
        mgr.add_pod(&on(p, "k3")).unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid(p), T).await.unwrap();
        faults.slow_unpublish(&target(p, "k3"), Some(SLOW));
        mgr.remove_pod(&uid(p));
    }
    mgr.add_pod(&on("c3", "k3")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("c3"), PROMPT)
        .await
        .expect("c3 starved by two slow unpublish failures");
    assert!(mgr.pod_has_actual_volumes(&uid("a3")));
    assert!(mgr.pod_has_actual_volumes(&uid("b3")));
    for p in ["a3", "b3"] {
        faults.slow_unpublish(&target(p, "k3"), None);
    }
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("a3"), T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("b3"), T).await);
    assert_eq!(
        d.call_count(NODE_UNPUBLISH_VOLUME),
        2,
        "only the removed pods were torn down"
    );
}

/// rc17 audit2 RC16FC-05-L (CSI spec: `FAILED_PRECONDITION` from
/// `NodePublishVolume` does not say the stage is gone): two publications
/// of an intact recovered stage whose stage-only Secret was since deleted.
/// The driver refuses only `a`'s target with `FAILED_PRECONDITION`. `b`
/// still republishes and verifies; the stage verify that `a`'s refusal
/// queued is held by the missing Secret without demoting the stage, and
/// nothing is unpublished or unstaged. Once the Secret is back the verify
/// re-stages idempotently, and `a` publishes once its target is usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_targets_failed_precondition_never_blocks_its_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("fp.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str| pod(p).with_volume("data", pv("fp.csi", "vol-fp"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&on("a")).unwrap();
    mgr1.add_pod(&on("b")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    mgr1.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-vol-fp");
    let staging = mgr1.paths().csi_staging_path("fp.csi", "vol-fp");
    drop(mgr1);
    let stages = d.call_count(NODE_STAGE_VOLUME);

    let faults = TargetFaults::new(in_process(&[&d]));
    faults.precondition(&ta, true);
    faults.hold_stage(true);
    let mgr2 = manager(&root, faults.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&on("a")).unwrap();
    mgr2.add_pod(&on("b")).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&b, T)
        .await
        .expect("b blocked by a's target-specific FAILED_PRECONDITION");
    wait_until("the queued stage verify held by the missing Secret", || {
        faults.stage_holds() >= 1
    })
    .await;
    assert_ne!(mgr2.mount_state(&a, "data"), MountState::Published);
    let key = UniqueVolumeName::csi("fp.csi", "vol-fp");
    assert_eq!(
        mgr2.volume_status(&key).unwrap().global,
        GlobalMountState::Staged,
        "the intact stage was demoted"
    );
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), stages);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(mounts.0.mount_points().contains(&staging));

    // The Secret is back: the verify re-stages idempotently.
    faults.hold_stage(false);
    wait_until("the stage verified", || {
        d.call_count(NODE_STAGE_VOLUME) > stages
    })
    .await;
    faults.precondition(&ta, false);
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(d.staged().len(), 1);
}

/// The other side of RC16FC-05-L: a stage journaled as mounted whose mount
/// is gone is a confirmed loss. A publish refused with
/// `FAILED_PRECONDITION` then demotes it and re-stages it before the
/// publication is retried; the publication is never torn down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_stage_loss_is_restaged_before_the_publish_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("sl.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let a = uid("a");
    let mut c = csi_spec("sl.csi", "vol-sl", "pv-sl");
    c.requires_republish = true;
    let spec = pod("a").with_volume("data", VolumeSpec::Csi(Box::new(c)));
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.add_pod(&spec).unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr.paths().csi_publish_target(&a, "pv-sl");
    let staging = mgr.paths().csi_staging_path("sl.csi", "vol-sl");
    let journal = std::fs::read_to_string(
        mgr.paths()
            .csi_global_dir("sl.csi", "vol-sl")
            .join("vol_data.json"),
    )
    .unwrap();
    assert!(
        journal.contains("\"rkStageMounted\":true"),
        "the stage mount was not journaled: {journal}"
    );

    // The stage mount is lost; the periodic republish is refused.
    faults.remount_stages(&mounts);
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "vol-sl".into(),
        path: staging.to_string_lossy().into_owned(),
    });
    assert!(!mounts.0.mount_points().contains(&staging));
    let (stages, publishes) = (
        d.call_count(NODE_STAGE_VOLUME),
        d.call_count(NODE_PUBLISH_VOLUME),
    );
    faults.precondition(&ta, true);
    mgr.add_pod(&spec).unwrap();
    wait_until("the lost stage re-staged", || {
        d.call_count(NODE_STAGE_VOLUME) > stages
    })
    .await;
    assert!(mounts.0.mount_points().contains(&staging));
    faults.precondition(&ta, false);
    wait_until("the publication retried after the re-stage", || {
        d.call_count(NODE_PUBLISH_VOLUME) > publishes
            && mgr.mount_state(&a, "data") == MountState::Published
    })
    .await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// Whether the global record of `driver` / `handle` exists.
fn recorded(paths: &KubeletPaths, driver: &str, handle: &str) -> bool {
    VolData::load(&paths.csi_global_dir(driver, handle))
        .unwrap()
        .is_some()
}

/// rc17 audit2 RC16FC-05-D: `a` is recovered as the sole user of a live
/// stage; `b` (same PV) is added while its publish preflight holds, so it
/// is desired but has no publication. Since r8 S1 `b`'s desire is the
/// stage's derived owner: tearing `a` down never unstages it. The desire is
/// in memory only, so across a restart the stage keeps its reservation
/// (`volumesInUse`, an empty holder set) until the synced desired state
/// confirms it unowned, and then it is unstaged. Without a restart,
/// removing `b` before its first successful preflight releases `b` (a
/// stage never holds a pod, r9 R9-1) and leaves the stage held until the
/// desired state is synced, and then it is unstaged as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_successor_desire_keeps_the_stage_after_the_last_user_goes() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("dd.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str, h: &str| pod(p).with_volume("data", pv("dd.csi", h));
    for (round, restart) in [(0, true), (1, false)] {
        let root = tmp.path().join(format!("kubelet-{round}"));
        let h = format!("vol-dd{round}");
        let key = UniqueVolumeName::csi("dd.csi", &h);
        let id = ("dd.csi".to_owned(), h.clone());
        let unstages = d.call_count(NODE_UNSTAGE_VOLUME);
        let mgr1 = manager(&root, in_process(&[&d]), &mounts);
        mgr1.add_pod(&on("a", &h)).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
        let paths = mgr1.paths().clone();
        drop(mgr1);

        let faults = TargetFaults::new(in_process(&[&d]));
        faults.hold_pod(&b, Some(Duration::ZERO));
        let mgr2 = manager(&root, faults.clone(), &mounts);
        mgr2.reconstruct().await.unwrap();
        mgr2.add_pod(&on("a", &h)).unwrap();
        mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
        let holds = faults.holds();
        mgr2.add_pod(&on("b", &h)).unwrap();
        wait_until("b's publish held", || faults.holds() > holds).await;
        mgr2.remove_pod(&a);
        assert!(mgr2.wait_for_pod_volumes_torn_down(&a, T).await);
        assert_eq!(
            mgr2.csi_holders().get(&id),
            Some(&std::collections::BTreeSet::from([b.clone()])),
            "round {round}: b's desire is the derived owner"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(d.staged().contains_key(&h));
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), unstages, "round {round}");
        let mgr = if restart {
            drop(mgr2);
            let mgr3 = manager(&root, TargetFaults::new(in_process(&[&d])), &mounts);
            mgr3.reconstruct().await.unwrap();
            assert_eq!(
                mgr3.csi_holders().get(&id),
                Some(&std::collections::BTreeSet::new()),
                "round {round}: the restarted stage is reserved without an owner"
            );
            assert!(mgr3.csi_volumes_in_use().contains(&key.as_str().to_owned()));
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(d.staged().contains_key(&h), "unstaged unconfirmed");
            assert!(!mgr3.confirm_unowned_stages(&none()).is_empty());
            mgr3
        } else {
            mgr2.remove_pod(&b);
            assert!(mgr2.wait_for_pod_volumes_torn_down(&b, T).await);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(d.staged().contains_key(&h), "unstaged unsynced");
            mgr2.mark_desired_state_populated();
            mgr2
        };
        wait_until("the ownerless stage unstaged", || {
            !d.staged().contains_key(&h)
        })
        .await;
        wait_until("its record removed", || {
            !recorded(&paths, "dd.csi", &h)
                && !mgr.csi_volumes_in_use().contains(&key.as_str().to_owned())
        })
        .await;
        assert!(mgr.wait_for_pod_volumes_torn_down(&b, T).await);
    }
}

/// rc17 audit2 RC16FC-05-D, ownerless recovered stage (option (a)): a
/// stage recovered with no pod journal attributing it (no derived owner,
/// r8 S1) keeps its reservation
/// (`csi_holders`, `volumesInUse`) and is unstaged only behind the gates of
/// a departed consumer's unstage: not before a complete pod list confirmed
/// it unowned, not while a live pod mount of unknown owner may use it, and
/// only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ownerless_recovered_stage_is_unstaged_only_behind_every_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ol.csi", true, &mounts);
    let p = uid("p");
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&pod("p").with_volume("v", pv("ol.csi", "h-ol")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    // The pod's own journal is lost: no pod journal attributes the stage
    // (no derived owner, r8 S1) and its live mount has no known owner.
    let target = paths.csi_publish_target(&p, "pv-h-ol");
    std::fs::write(target.parent().unwrap().join("vol_data.json"), b"{corrupt").unwrap();

    let key = UniqueVolumeName::csi("ol.csi", "h-ol");
    let mgr2 = manager(&root, in_process(&[&d]), &mounts);
    mgr2.reconstruct().await.unwrap();
    let reserved = |m: &VolumeManager<InProcess>| {
        m.csi_volumes_in_use().contains(&key.as_str().to_owned())
            && m.csi_holders()
                .contains_key(&("ol.csi".to_owned(), "h-ol".to_owned()))
    };
    // No complete pod list yet.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "unstaged unconfirmed");
    assert!(reserved(&mgr2), "the ownerless stage lost its reservation");
    // Confirmed unowned, but a live mount of unknown owner holds it.
    assert!(!mgr2.confirm_unowned_stages(&none()).is_empty());
    wait_until("the unstage held by the live mount", || {
        last_error_contains(&mgr2, &key, "NodeUnstageVolume held")
    })
    .await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(reserved(&mgr2));
    // The stray mount goes: every gate is met.
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&target, "h-ol"))
        .await
        .unwrap();
    wait_until("the ownerless stage unstaged", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1 && !reserved(&mgr2)
    })
    .await;
    assert!(d.staged().is_empty());
    assert!(!recorded(&paths, "ol.csi", "h-ol"));
}

/// [RC16FC-05-R9-10] rc17 audit2 r10 (E): an rc16 interrupted republish
/// (live mount, `pending`, no `rkOwnershipOwed`, no `rkFormat`) of a
/// running pod is a foreign record: held. Nothing is published over it or
/// re-owned (a private `0600` child included), nothing is torn down, its
/// bytes stay, and the volume carries the operator hint (formerly adopted
/// as the running pod's own: r9 `a_failed_legacy_republish_keeps_...`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_rc16_interrupted_republish_is_held_not_adopted() {
    use rk_volume_manager::RuntimeUse;
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let root = tmp.path().join("kubelet");
    let targets = interrupted_publications(
        &root,
        &in_process(&[&d]),
        &mounts,
        gid,
        &[("a", "h-pc", true)],
    )
    .await;
    let ta = &targets[0];
    let journal = ta.parent().unwrap().join("vol_data.json");
    let bytes = std::fs::read(&journal).unwrap();
    let mut c = csi_spec("own.csi", "h-pc", "pv-h-pc");
    c.fs_group_policy = FsGroupPolicy::File;
    let mut p = pod("a").with_volume("data", VolumeSpec::Csi(Box::new(c)));
    p.fs_group = Some(gid);
    p.runtime_use = RuntimeUse::InUse;
    let publishes = d.call_count(NODE_PUBLISH_VOLUME);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.foreign_records.len(), 1, "{report:?}");
    mgr.add_pod(&p).unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&uid("a"), Duration::from_millis(800))
            .await
            .is_err(),
        "a held volume is never handed out"
    );
    mgr.remove_pod(&uid("a"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let key = UniqueVolumeName::csi("own.csi", "h-pc");
    let held = mgr
        .volume_status(&key)
        .and_then(|s| s.held)
        .unwrap_or_default();
    assert!(held.contains("record format 0"), "{held}");
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), publishes);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(
        (mode_of(&ta.join("child")), mode_of(&ta.join("private"))),
        (0o600, 0o600),
        "nothing re-owned"
    );
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
    assert!(mounts.0.mount_points().contains(ta));
}

/// rc17 audit2 RC16FC-05-retry-state: on a volume a permanent sibling keeps
/// alive, short-lived pods whose publish preflight holds are added and
/// removed. Their retry state goes with them; the sibling stays published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn departed_held_targets_leave_no_retry_state() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ch.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(&root, faults.clone(), &mounts);
    let on = |p: &str| pod(p).with_volume("data", pv("ch.csi", "vol-ch"));
    mgr.add_pod(&on("keep")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("keep"), T)
        .await
        .unwrap();
    for i in 0..12 {
        let name = format!("churn-{i}");
        let p = uid(&name);
        faults.hold_pod(&p, Some(Duration::ZERO));
        let holds = faults.holds();
        mgr.add_pod(&on(&name)).unwrap();
        wait_until("the churned pod's publish held", || faults.holds() > holds).await;
        mgr.remove_pod(&p);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        faults.hold_pod(&p, None);
    }
    wait_until("retry state of departed targets dropped", || {
        mgr.target_retry_entries() <= 1
    })
    .await;
    assert_eq!(mgr.mount_state(&uid("keep"), "data"), MountState::Published);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
}

/// rc17 audit2 RC16FC-05-rate: 40 volumes, each with one target its driver
/// keeps refusing. Retries of every actor share one budget
/// ([`VolumeManagerConfig::retry_rate`], burst
/// [`VolumeManagerConfig::retry_burst`]), so the aggregate attempt count in
/// a window stays within first attempts + burst + rate × window (instead
/// of growing with each target's own back-off schedule), and every target
/// mounts promptly once the driver accepts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retries_of_every_volume_share_one_budget() {
    const N: usize = 40;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rate.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(&root, faults.clone(), &mounts);
    let name = |i: usize| format!("r{i}");
    let targets: Vec<PathBuf> = (0..N)
        .map(|i| {
            mgr.paths()
                .csi_publish_target(&uid(&name(i)), &format!("pv-h{i}"))
        })
        .collect();
    for t in &targets {
        faults.refuse(t, true);
    }
    let start = Instant::now();
    for i in 0..N {
        mgr.add_pod(&pod(&name(i)).with_volume("data", pv("rate.csi", &format!("h{i}"))))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let attempts = faults.total_attempts();
    let window = start.elapsed().as_secs_f64();
    // First attempts are free; 40 burst + 20/s.
    #[allow(
        clippy::cast_sign_loss,
        reason = "elapsed Duration::as_secs_f64 is non-negative"
    )]
    let bound = N + 40 + (20.0 * window).ceil() as usize + 10;
    assert!(
        attempts <= bound,
        "{attempts} publish attempts in {window:.1} s exceed the shared retry budget ({bound})"
    );
    assert!(attempts >= N, "{attempts}: a target was never tried");
    for t in &targets {
        faults.refuse(t, false);
    }
    for i in 0..N {
        mgr.wait_for_pod_volumes_mounted(&uid(&name(i)), T)
            .await
            .unwrap();
    }
}

/// Deterministic `xorshift64*` for the seeded invariant tests.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    }
}

/// Watches the S1 stage record (rc17 audit2 r8 S1: the global record is
/// stage state only) while `f` runs: whenever the driver holds `handle`
/// staged before and after a read of the global record, with no stage or
/// unstage call in between, the record exists. Returns the number of
/// violations seen.
async fn watch_stage_record<F: Future<Output = ()>>(
    d: &MockCsiDriver,
    paths: &KubeletPaths,
    handle: &str,
    f: F,
) -> usize {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (d, paths, handle, done) = (d.clone(), paths.clone(), handle.to_owned(), done.clone());
        tokio::spawn(async move {
            let mut violations = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                let calls = |d: &MockCsiDriver| {
                    (
                        d.call_count(NODE_STAGE_VOLUME),
                        d.call_count(NODE_UNSTAGE_VOLUME),
                    )
                };
                let c1 = calls(&d);
                let s1 = d.staged().contains_key(&handle);
                let j = VolData::load(&paths.csi_global_dir(d.name(), &handle))
                    .ok()
                    .flatten();
                let s2 = d.staged().contains_key(&handle);
                if c1 == calls(&d) && s1 && s2 && j.is_none() {
                    violations += 1;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            violations
        })
    };
    f.await;
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    watcher.await.unwrap()
}

/// S1 invariant (rc17 audit2 RC16FC-05-D, r8 S1): a seeded sequence of
/// pod adds (some with a held preflight), removals, restarts and synced
/// unowned-stage confirmations on one shared stage. A mounted stage always
/// has its global record, at any point and across every restart, and no
/// publication ever outlives its stage; once every pod is gone the stage
/// is unstaged and its record removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeded_stage_record_invariant() {
    for seed in [0x5EED_0001_u64, 0x5EED_0002, 0x5EED_0003] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kubelet");
        let mounts = FakeMounts::default();
        let d = driver("s1.csi", true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let paths = manager(&root, faults.clone(), &mounts).paths().clone();
        let on = |i: u64| pod(&format!("p{i}")).with_volume("data", pv("s1.csi", "vol-s1"));
        let violations = watch_stage_record(&d, &paths, "vol-s1", async {
            let mut rng = Rng(seed);
            let mut mgr = manager(&root, faults.clone(), &mounts);
            let mut live = std::collections::BTreeSet::new();
            for _ in 0..40 {
                let i = rng.below(4);
                let p = uid(&format!("p{i}"));
                match rng.below(5) {
                    0 | 1 => {
                        let held = rng.below(3) == 0;
                        faults.hold_pod(&p, held.then_some(Duration::ZERO));
                        mgr.add_pod(&on(i)).unwrap();
                        live.insert(p);
                    }
                    2 => {
                        mgr.remove_pod(&p);
                        live.remove(&p);
                    }
                    3 => {
                        drop(mgr);
                        mgr = manager(&root, faults.clone(), &mounts);
                        mgr.reconstruct().await.unwrap();
                        for p in &live {
                            let i = p.as_str()[1..].parse().unwrap();
                            mgr.add_pod(&on(i)).unwrap();
                        }
                        // The kubelet's populator has processed every pod.
                        mgr.mark_desired_state_populated();
                    }
                    // The server confirms only with a synced desired state:
                    // every live pod is added again (the restart arm).
                    _ => drop(mgr.confirm_unowned_stages(&none())),
                }
                tokio::time::sleep(Duration::from_millis(rng.below(40))).await;
            }
            // The kubelet's orphan sweep removes every pod not running.
            for i in 0..4 {
                mgr.remove_pod(&uid(&format!("p{i}")));
            }
            wait_until("every pod gone, the stage unstaged", || {
                // The server confirms on every pass (level-triggered).
                drop(mgr.confirm_unowned_stages(&none()));
                !d.staged().contains_key("vol-s1")
            })
            .await;
            wait_until("the stage record removed", || {
                !recorded(&paths, "s1.csi", "vol-s1")
            })
            .await;
        })
        .await;
        assert_eq!(
            violations, 0,
            "seed {seed:#x}: a mounted stage had no global record"
        );
        assert!(d.published().is_empty(), "seed {seed:#x}");
    }
}

/// What a target does in the seeded S2 / S3 runs.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Behaviour {
    Ok,
    Refused,
    SlowFailure,
    SlowHold,
    Precondition,
}

/// Arms `faults` for `behaviour` of `pod` publishing at `target`.
fn arm(faults: &TargetFaults, behaviour: Behaviour, pod: &PodUid, target: &Path, slow: Duration) {
    match behaviour {
        Behaviour::Ok => {}
        Behaviour::Refused => faults.refuse(target, true),
        Behaviour::SlowFailure => faults.slow_failure(target, Some(slow)),
        Behaviour::SlowHold => faults.hold_pod(pod, Some(slow)),
        Behaviour::Precondition => faults.precondition(target, true),
    }
}

/// S2 invariant (rc17 audit2 RC16FC-05-K): six fresh targets of one volume
/// with seeded behaviours (fast refusal, failure or preflight hold slower
/// than the back-off cap, success). Every succeeding target mounts within
/// a bound set by the number of targets, every failing one keeps being
/// retried, and nothing is torn down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeded_fair_turns_invariant() {
    const SLOW: Duration = Duration::from_millis(300);
    let choices = [
        Behaviour::Ok,
        Behaviour::Refused,
        Behaviour::SlowFailure,
        Behaviour::SlowHold,
    ];
    for seed in [0xFA1E_0001_u64, 0xFA1E_0002, 0xFA1E_0003] {
        let mut rng = Rng(seed);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kubelet");
        let mounts = FakeMounts::default();
        let d = driver("s2.csi", false, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let mgr = manager_with(
            target_capped(&root, Duration::from_millis(100)),
            faults.clone(),
            &mounts,
        );
        let mut plan: Vec<(PodUid, PathBuf, Behaviour)> = (0..6)
            .map(|i| {
                let p = uid(&format!("t{i}"));
                let t = mgr.paths().csi_publish_target(&p, "pv-vol-s2");
                (p, t, choices[rng.below(4) as usize])
            })
            .collect();
        plan[rng.below(6) as usize].2 = Behaviour::Ok;
        for (p, t, b) in &plan {
            arm(&faults, *b, p, t, SLOW);
        }
        for (p, ..) in &plan {
            mgr.add_pod(&pod(p.as_str()).with_volume("data", pv("s2.csi", "vol-s2")))
                .unwrap();
        }
        // Each turn of a failing target costs at most SLOW + scheduling.
        let bound = Duration::from_secs(4);
        for (p, _, b) in &plan {
            if *b == Behaviour::Ok {
                mgr.wait_for_pod_volumes_mounted(p, bound)
                    .await
                    .unwrap_or_else(|e| panic!("seed {seed:#x} {plan:?}: {p} starved: {e}"));
            }
        }
        wait_until("every failing target retried", || {
            plan.iter().all(|(_, t, b)| match b {
                Behaviour::Ok | Behaviour::SlowHold => true,
                _ => faults.attempts_at(t) >= 2,
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0, "seed {seed:#x}");
        mgr.shutdown();
    }
}

/// S3 invariant (rc17 audit2 RC16FC-05-L): six publications of an intact
/// recovered stage whose stage-only Secret is gone, each target's
/// republish failing with a seeded target-scoped error (`FAILED_PRECONDITION`,
/// a refusal, a slow failure) or succeeding. Every succeeding target
/// verifies; no error demotes, re-stages, unpublishes or unstages anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeded_error_scope_invariant() {
    let choices = [
        Behaviour::Ok,
        Behaviour::Precondition,
        Behaviour::Refused,
        Behaviour::SlowFailure,
    ];
    for seed in [0x5C0E_0001_u64, 0x5C0E_0002, 0x5C0E_0003] {
        let mut rng = Rng(seed);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kubelet");
        let mounts = FakeMounts::default();
        let d = driver("s3.csi", true, &mounts);
        let on = |p: &PodUid| pod(p.as_str()).with_volume("data", pv("s3.csi", "vol-s3"));
        let pods: Vec<PodUid> = (0..6).map(|i| uid(&format!("t{i}"))).collect();
        let mgr1 = manager(&root, in_process(&[&d]), &mounts);
        for p in &pods {
            mgr1.add_pod(&on(p)).unwrap();
        }
        for p in &pods {
            mgr1.wait_for_pod_volumes_mounted(p, T).await.unwrap();
        }
        let paths = mgr1.paths().clone();
        drop(mgr1);
        let stages = d.call_count(NODE_STAGE_VOLUME);

        let faults = TargetFaults::new(in_process(&[&d]));
        faults.hold_stage(true);
        let mut plan: Vec<Behaviour> = (0..6).map(|_| choices[rng.below(4) as usize]).collect();
        plan[rng.below(6) as usize] = Behaviour::Ok;
        for (p, b) in pods.iter().zip(&plan) {
            let t = paths.csi_publish_target(p, "pv-vol-s3");
            arm(&faults, *b, p, &t, Duration::from_millis(300));
        }
        let mgr2 = manager_with(
            target_capped(&root, Duration::from_millis(100)),
            faults.clone(),
            &mounts,
        );
        mgr2.reconstruct().await.unwrap();
        for p in &pods {
            mgr2.add_pod(&on(p)).unwrap();
        }
        for (p, b) in pods.iter().zip(&plan) {
            if *b == Behaviour::Ok {
                mgr2.wait_for_pod_volumes_mounted(p, Duration::from_secs(6))
                    .await
                    .unwrap_or_else(|e| panic!("seed {seed:#x} {plan:?}: {p} blocked: {e}"));
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let key = UniqueVolumeName::csi("s3.csi", "vol-s3");
        assert_eq!(
            mgr2.volume_status(&key).unwrap().global,
            GlobalMountState::Staged,
            "seed {seed:#x} {plan:?}: demoted"
        );
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), stages, "seed {seed:#x}");
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0, "seed {seed:#x}");
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "seed {seed:#x}");
        assert_eq!(d.published().len(), 6, "seed {seed:#x}");
        mgr2.shutdown();
    }
}

// ------------------------------------------------------------------ rc17 audit2 round 7

/// `(dev, ino)` of what `p` resolves to now.
fn dev_ino(p: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).unwrap();
    (m.dev(), m.ino())
}

/// `(dev, ino)` of an open (`O_PATH`) descriptor.
fn fd_dev_ino(fd: &std::os::fd::OwnedFd) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::File::from(fd.try_clone().unwrap())
        .metadata()
        .unwrap();
    (m.dev(), m.ino())
}

/// rc17 audit2 RC16FC-05-J (r7 R2): a publication root is handed over only
/// as the descriptor that was verified against the generation its last
/// setup recorded. On three volumes whose republish the driver refuses
/// (nothing can repair them meanwhile), the target is removed while the
/// mount table still lists it, replaced by a symlink to another directory,
/// or replaced by another directory. None of them is pinned: each answer is
/// a `NotPublished` verification failure, never a descriptor of what is
/// there now, and the descriptors pinned before still name the original
/// roots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_a_vanished_or_replaced_target_is_never_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("pin.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(&root, faults.clone(), &mounts);
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let cases = ["gone", "symlink", "other-dir"];
    let mut pinned = Vec::new();
    for case in cases {
        let p = uid(case);
        mgr.add_pod(&pod(case).with_volume("data", pv("pin.csi", &format!("h-{case}"))))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let target = mgr.paths().csi_publish_target(&p, &format!("pv-h-{case}"));
        let (path, fd) = mgr.pin_published(&p, "data").expect("the verified root");
        assert_eq!(path, target);
        assert_eq!(
            fd_dev_ino(&fd),
            dev_ino(&target),
            "{case}: not the target's root"
        );
        faults.refuse(&target, true);
        pinned.push((p, target, fd));
    }
    for (case, (p, target, fd)) in cases.iter().zip(&pinned) {
        let original = fd_dev_ino(fd);
        match *case {
            "gone" => std::fs::remove_dir(target).unwrap(),
            "symlink" => {
                std::fs::remove_dir(target).unwrap();
                std::os::unix::fs::symlink(&elsewhere, target).unwrap();
            }
            _ => {
                std::fs::remove_dir(target).unwrap();
                std::fs::create_dir(target).unwrap();
            }
        }
        assert!(
            mounts.0.mount_points().contains(target),
            "{case}: the mount table must still list the target"
        );
        match mgr.pin_published(p, "data") {
            Ok((_, fd)) => panic!(
                "{case}: an unverified root was pinned ({:?}, the recorded root was {original:?})",
                fd_dev_ino(&fd)
            ),
            Err(e) => assert_eq!(e.kind(), ErrorKind::NotPublished, "{case}: {e}"),
        }
        assert_eq!(fd_dev_ino(fd), original, "{case}: the pinned root changed");
    }
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// A pod of `own.csi` volume `handle` with `fsGroup` `gid` whose sandbox
/// runtime use is `runtime_use`.
fn owned_pod(name: &str, handle: &str, gid: u32, runtime_use: RuntimeUse) -> PodVolumes {
    let mut c = csi_spec("own.csi", handle, &format!("pv-{handle}"));
    c.fs_type = "ext4".into();
    let mut p = pod(name).with_volume("data", VolumeSpec::Csi(Box::new(c)));
    p.fs_group = Some(gid);
    p.runtime_use = runtime_use;
    p
}

/// rc17 audit2 RC16FC-05-J-repair (r7 R1, I5): a target whose mount is lost
/// (its bare directory left behind), `requiresRepublish` off, the driver
/// healthy. The handoff fails and the identical retry gets another
/// `NodePublishVolume` and a verified root: the confirmed loss is set up
/// again as a first setup. Since rc17 audit2 r8 S2 it never walks again
/// (the publication completed before), whatever the pod's runtime use: a
/// pod whose sandbox runs, or one with none, keeps its files' ownership.
/// Nothing is unpublished or unstaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_a_lost_target_is_set_up_again_without_requires_republish() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    for (name, runtime_use, walked) in [
        ("running", RuntimeUse::InUse, false),
        ("stopped", RuntimeUse::NotInUse, false),
        ("unknown", RuntimeUse::Unknown, false),
    ] {
        let handle = format!("h-{name}");
        let p = uid(name);
        let spec = owned_pod(name, &handle, gid, runtime_use);
        mgr.add_pod(&spec).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let target = mgr.paths().csi_publish_target(&p, &format!("pv-{handle}"));
        mgr.pin_published(&p, "data").expect("the first root");
        // Undo the first setup's walk to see whether the re-setup walks.
        set_mode(&target.join("child"), 0o600);
        let publishes = d.call_count(NODE_PUBLISH_VOLUME);
        mounts.0.apply(&MountEvent::Unpublished {
            volume_id: handle.clone(),
            path: target.to_string_lossy().into_owned(),
        });
        let err = mgr
            .pin_published(&p, "data")
            .expect_err("a lost target was handed over");
        assert_eq!(err.kind(), ErrorKind::NotPublished, "{err}");
        wait_until(
            &format!("{name}: another NodePublishVolume and a verified root"),
            || {
                mgr.add_pod(&spec).unwrap();
                d.call_count(NODE_PUBLISH_VOLUME) > publishes
                    && mgr.pin_published(&p, "data").is_ok()
            },
        )
        .await;
        assert!(mounts.0.mount_points().contains(&target));
        let (_, fd) = mgr.pin_published(&p, "data").unwrap();
        assert_eq!(fd_dev_ino(&fd), dev_ino(&target));
        assert_eq!(
            mode_of(&target.join("child")) != 0o600,
            walked,
            "{name}: the re-setup's ownership walk"
        );
        let journal =
            std::fs::read_to_string(target.parent().unwrap().join("vol_data.json")).unwrap();
        assert!(journal.contains("\"rkState\":\"complete\""), "{journal}");
    }
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// rc17 audit2 RC16FC-05-D-record (r8 S1: owners are derived, never
/// journaled): `a` is recovered as the sole user of a live stage and the
/// desired state is synced. With every durable directory sync paused, `b`
/// (same PV, publish held) is added and removed: no write of the global
/// record is owed for either, so `b`'s teardown is acknowledged at once and
/// the record never names an owner. Removing `a` then unstages the stage
/// without another removal or pod list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // the held trace lock *is* the pause
async fn r8_a_successor_never_writes_the_global_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dr.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str| pod(p).with_volume("data", pv("dr.csi", "h-dr"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&on("a")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    let record = paths.csi_global_dir("dr.csi", "h-dr").join("vol_data.json");

    let faults = TargetFaults::new(in_process(&[&d]));
    faults.hold_pod(&b, Some(Duration::ZERO));
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&on("a")).unwrap();
    mgr.mark_desired_state_populated();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let bytes = std::fs::read(&record).unwrap();

    let trace: SyncTrace = Arc::default();
    mgr.durable_dirs().trace_into(Arc::clone(&trace));
    let pause = trace.lock().unwrap();
    let holds = faults.holds();
    mgr.add_pod(&on("b")).unwrap();
    wait_until("b's publish held", || faults.holds() > holds).await;
    assert_eq!(
        mgr.csi_holders()
            .get(&("dr.csi".to_owned(), "h-dr".to_owned())),
        Some(&std::collections::BTreeSet::from([a.clone(), b.clone()])),
        "b's desire is a derived owner"
    );
    mgr.remove_pod(&b);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&b, T).await,
        "b's teardown waited on a durable write"
    );
    assert_eq!(
        std::fs::read(&record).unwrap(),
        bytes,
        "the record was rewritten"
    );
    drop(pause);
    mgr.remove_pod(&a);
    assert!(mgr.wait_for_pod_volumes_torn_down(&a, T).await);
    wait_until(
        "the stage unstaged without another removal or pod list",
        || !d.staged().contains_key("h-dr"),
    )
    .await;
    wait_until("its record and reservation gone", || {
        !recorded(&paths, "dr.csi", "h-dr") && mgr.csi_holders().is_empty()
    })
    .await;
}

/// rc17 audit2 RC16FC-05-D-reconcile (r7 R3, level-triggered; r8 S1
/// derived owners): an ownerless `TearingDown` global record with no publication (a failed
/// unstage, then a restart). `b` is added through the same PV while its
/// stage preflight is held, and one complete pod list lists `b`. Removing
/// `b` signals the caller to reconcile again
/// ([`VolumeManager::reconcile_signal`]); the pod list that follows
/// confirms the stage unowned and it is unstaged and released. The
/// server's periodic and signalled passes are proven by the CSI bridge
/// suite.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_an_ownerless_stage_is_reconciled_again_when_its_last_desire_goes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rc.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str| pod(p).with_volume("data", pv("rc.csi", "h-rc"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&on("a")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "unstage refused", 1000);
    mgr1.remove_pod(&a);
    wait_until("a unpublished and the unstage refused", || {
        d.published().is_empty() && d.call_count(NODE_UNSTAGE_VOLUME) >= 1
    })
    .await;
    drop(mgr1);
    d.clear_faults();
    let global = paths.csi_global_dir("rc.csi", "h-rc");
    let mut j = VolData::load(&global).unwrap().unwrap();
    j.state = JournalState::TearingDown;
    j.store(&global).unwrap();

    let faults = TargetFaults::new(in_process(&[&d]));
    faults.hold_stage(true);
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.reconstruct().await.unwrap();
    let mut signal = mgr.reconcile_signal();
    drop(signal.borrow_and_update());
    mgr.add_pod(&on("b")).unwrap();
    wait_until("b's stage held", || faults.stage_holds() >= 1).await;
    assert!(
        mgr.confirm_unowned_stages(&none()).is_empty(),
        "b desires it"
    );
    let unstages = d.call_count(NODE_UNSTAGE_VOLUME);
    mgr.remove_pod(&b);
    faults.hold_stage(false);
    tokio::time::timeout(T, signal.changed())
        .await
        .expect("no reconcile signal once the stage's last desire went")
        .unwrap();
    assert!(!mgr.confirm_unowned_stages(&none()).is_empty());
    wait_until("the ownerless stage unstaged and released", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages
            && !d.staged().contains_key("h-rc")
            && mgr.csi_holders().is_empty()
    })
    .await;
    assert!(!recorded(&paths, "rc.csi", "h-rc"));
}

/// rc17 audit2 RC16FC-05-D-recreate (r8 S1): `a` uses a live stage and a
/// held successor `b` (same PV) desires it when the global record is lost.
/// No owner set has to be recreated: owners are `a`'s pod journal and `b`'s
/// desire. After a restart before `b` publishes, the surviving pod journal
/// adopts the unrecorded stage (no `NodeStageVolume`), the record is
/// recreated from intact proof and the verified identity alone (no
/// `rkConsumers`), and once both pods are re-added the node holds the
/// stage for both (`csi_holders`, `volumesInUse`), never unstaging it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_lost_record_is_recreated_without_an_owner_set() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dj.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str| pod(p).with_volume("data", pv("dj.csi", "h-dj"));
    let key = UniqueVolumeName::csi("dj.csi", "h-dj");
    let id = ("dj.csi".to_owned(), "h-dj".to_owned());
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&on("a")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    let global = paths.csi_global_dir("dj.csi", "h-dj");
    let faults = TargetFaults::new(in_process(&[&d]));
    faults.hold_pod(&b, Some(Duration::ZERO));
    drop(mgr1);
    let mgr2 = manager(&root, faults.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&on("a")).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let holds = faults.holds();
    mgr2.add_pod(&on("b")).unwrap();
    wait_until("b's publish held", || faults.holds() > holds).await;
    std::fs::remove_file(global.join("vol_data.json")).unwrap();
    drop(mgr2);

    let stages = d.call_count(NODE_STAGE_VOLUME);
    let mgr3 = manager(&root, faults.clone(), &mounts);
    let report = mgr3.reconstruct().await.unwrap();
    assert_eq!(report.unrecorded_stages, std::slice::from_ref(&global));
    assert!(report.leaked_mounts.is_empty(), "{report:?}");
    mgr3.add_pod(&on("a")).unwrap();
    mgr3.add_pod(&on("b")).unwrap();
    mgr3.mark_desired_state_populated();
    mgr3.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    wait_until("the record recreated", || {
        recorded(&paths, "dj.csi", "h-dj")
    })
    .await;
    let g = VolData::load(&global).unwrap().unwrap();
    assert_eq!(
        (g.driver_name.as_str(), g.volume_handle.as_str()),
        ("dj.csi", "h-dj")
    );
    assert!(g.is_current());
    assert!(g.stage_mounted && g.stage_mount_required, "{g:?}");
    assert_eq!(
        mgr3.csi_holders().get(&id),
        Some(&std::collections::BTreeSet::from([a.clone(), b.clone()])),
    );
    assert!(mgr3.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), stages, "re-staged");
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(d.staged().contains_key("h-dj"));
}

/// rc17 r7 I3 (RC16FC-05-D-journal recovery): a mounted global stage with
/// no record and no publication is never unstaged or removed; it is
/// reported and held. A pod naming the same driver and volume handle (its
/// `sha256` names the directory) proves its identity: the stage is adopted
/// without a new `NodeStageVolume`, its record recreated from intact proof
/// (stage state only, r8 S1), and its normal teardown unstages it once the pod goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_an_unrecorded_mounted_stage_is_held_until_its_volume_adopts_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ur.csi", true, &mounts);
    let (a, b) = (uid("a"), uid("b"));
    let on = |p: &str| pod(p).with_volume("data", pv("ur.csi", "h-ur"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&on("a")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    // Only the mounted stage is left: no global record, no publication.
    let target = paths.csi_publish_target(&a, "pv-h-ur");
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&target, "h-ur"))
        .await
        .unwrap();
    std::fs::remove_dir_all(paths.pod_volumes_dir(&a)).unwrap();
    let global = paths.csi_global_dir("ur.csi", "h-ur");
    std::fs::remove_file(global.join("vol_data.json")).unwrap();

    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(
        report.unrecorded_stages,
        std::slice::from_ref(&global),
        "{report:?}"
    );
    assert_eq!(mgr.unrecorded_stages(), std::slice::from_ref(&global));
    mgr.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "an unrecorded stage was unstaged"
    );
    assert!(global.join("globalmount").is_dir());
    let stages = d.call_count(NODE_STAGE_VOLUME);
    mgr.add_pod(&on("b")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    assert!(mgr.unrecorded_stages().is_empty());
    assert_eq!(
        d.call_count(NODE_STAGE_VOLUME),
        stages,
        "re-staged instead of adopted"
    );
    let g = VolData::load(&global).unwrap().expect("record recreated");
    assert!(g.is_current() && g.stage_mounted, "{g:?}");
    mgr.remove_pod(&b);
    assert!(mgr.wait_for_pod_volumes_torn_down(&b, T).await);
    wait_until("the adopted stage unstaged", || d.staged().is_empty()).await;
}

/// rc17 audit2 RC16FC-05-L-loss (r7 R1): the stage's mount is gone (the
/// driver still records it staged), its stage-only Secret is missing, and
/// `a`'s `requiresRepublish` refresh would be refused with
/// `FAILED_PRECONDITION`. The local observation runs first: the loss is
/// confirmed without the Secret, and `b`, added meanwhile, never publishes
/// against the lost stage. Once the Secret is back the stage is re-staged
/// before `b`'s first publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_a_lost_stage_gates_every_staged_publish_until_restaged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ll.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let (a, b) = (uid("a"), uid("b"));
    let spec = |p: &str| {
        let mut c = csi_spec("ll.csi", "vol-ll", "pv-ll");
        c.requires_republish = true;
        pod(p).with_volume("data", VolumeSpec::Csi(Box::new(c)))
    };
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.add_pod(&spec("a")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr.paths().csi_publish_target(&a, "pv-ll");
    let tb = mgr.paths().csi_publish_target(&b, "pv-ll");
    let staging = mgr.paths().csi_staging_path("ll.csi", "vol-ll");

    faults.remount_stages(&mounts);
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "vol-ll".into(),
        path: staging.to_string_lossy().into_owned(),
    });
    assert!(d.staged().contains_key("vol-ll"));
    faults.hold_stage(true);
    faults.precondition(&ta, true);
    mgr.add_pod(&spec("a")).unwrap();
    wait_until("the re-stage held by the missing Secret", || {
        faults.stage_holds() >= 1
    })
    .await;
    mgr.add_pod(&spec("b")).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        faults.attempts_at(&tb),
        0,
        "b published against the lost stage"
    );
    assert_ne!(mgr.mount_state(&b, "data"), MountState::Published);

    let released = Instant::now();
    faults.hold_stage(false);
    faults.precondition(&ta, false);
    mgr.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let restaged = faults.stage_times();
    let first_b = faults.first_attempt_at(&tb).expect("b's publish");
    assert!(
        restaged.iter().any(|t| *t >= released && *t <= first_b),
        "b's first publish ({first_b:?}) did not wait for the re-stage ({restaged:?})"
    );
    assert!(mounts.0.mount_points().contains(&staging));
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// rc17 audit2 RC16FC-05-rate-fairness: under sustained saturation of the
/// shared retry budget (40 targets refused persistently), one formerly
/// failing target that the driver accepts again mounts within a bound
/// (its next retry is reserved in the budget's order, never raced away),
/// while healthy siblings' first publishes and `requiresRepublish`
/// refreshes keep going.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_one_recovering_target_progresses_under_sustained_saturation() {
    const N: usize = 40;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("fair.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(&root, faults.clone(), &mounts);
    let target = |p: &str, h: &str| mgr.paths().csi_publish_target(&uid(p), &format!("pv-{h}"));
    // A healthy, published `requiresRepublish` sibling.
    let mut c = csi_spec("fair.csi", "h-hs", "pv-h-hs");
    c.requires_republish = true;
    let hs = pod("hs").with_volume("data", VolumeSpec::Csi(Box::new(c)));
    mgr.add_pod(&hs).unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("hs"), T)
        .await
        .unwrap();
    for i in 0..N {
        let (p, h) = (format!("s{i}"), format!("s{i}"));
        faults.refuse(&target(&p, &h), true);
        mgr.add_pod(&pod(&p).with_volume("data", pv("fair.csi", &h)))
            .unwrap();
    }
    let rec = target("rec", "rec");
    faults.refuse(&rec, true);
    mgr.add_pod(&pod("rec").with_volume("data", pv("fair.csi", "rec")))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        faults.attempts_at(&rec) >= 2,
        "the recovering target never retried"
    );

    let start = Instant::now();
    faults.refuse(&rec, false);
    let refreshes = faults.attempts_at(&target("hs", "h-hs"));
    mgr.add_pod(&hs).unwrap();
    mgr.add_pod(&pod("fresh").with_volume("data", pv("fair.csi", "fresh")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("fresh"), Duration::from_secs(2))
        .await
        .expect("a healthy first publish waited on the saturated budget");
    wait_until("the healthy sibling's refresh", || {
        faults.attempts_at(&target("hs", "h-hs")) > refreshes
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&uid("rec"), Duration::from_secs(8))
        .await
        .expect("the recovering target starved under saturation");
    let took = start.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
    assert!(
        faults.attempts_at(&target("s0", "s0")) >= 2,
        "the saturation stopped"
    );
}

// ------------------------------------------------------------------ rc17 audit2 round 8

/// rc17 audit2 RC16FC-05-I-restart (r8 S2): a publication's target is lost
/// while the kubelet is down (its `complete` journal survives, its mount
/// does not). After the restart it is set up again, and since it completed
/// before it never walks ownership again, whatever the pod's runtime use:
/// a running container's private files keep their mode. The re-setup's
/// journal carries `rkEverCompleted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_target_lost_before_a_restart_is_set_up_again_without_a_walk() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    for (name, runtime_use) in [
        ("running", RuntimeUse::InUse),
        ("stopped", RuntimeUse::NotInUse),
        ("unknown", RuntimeUse::Unknown),
    ] {
        let root = tmp.path().join(format!("kubelet-{name}"));
        let mounts = FakeMounts::default();
        let d = owning_driver("own.csi", &mounts);
        let handle = format!("h-ir-{name}");
        let p = uid(name);
        let spec = owned_pod(name, &handle, gid, runtime_use);
        let mgr1 = manager(&root, in_process(&[&d]), &mounts);
        mgr1.add_pod(&spec).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let target = mgr1.paths().csi_publish_target(&p, &format!("pv-{handle}"));
        let child = target.join("child");
        assert_ne!(mode_of(&child), 0o600, "{name}: the first completion walks");
        set_mode(&child, 0o600);
        drop(mgr1);
        mounts.0.apply(&MountEvent::Unpublished {
            volume_id: handle.clone(),
            path: target.to_string_lossy().into_owned(),
        });
        let publishes = d.call_count(NODE_PUBLISH_VOLUME);

        let mgr2 = manager(&root, in_process(&[&d]), &mounts);
        mgr2.reconstruct().await.unwrap();
        mgr2.add_pod(&spec).unwrap();
        mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert!(d.call_count(NODE_PUBLISH_VOLUME) > publishes, "{name}");
        assert!(mounts.0.mount_points().contains(&target), "{name}");
        assert_eq!(mode_of(&child), 0o600, "{name}: the re-setup walked");
        let journal =
            std::fs::read_to_string(target.parent().unwrap().join("vol_data.json")).unwrap();
        assert!(journal.contains("\"rkState\":\"complete\""), "{journal}");
        assert!(journal.contains("\"rkEverCompleted\":true"), "{journal}");
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0, "{name}");
    }
}

/// rc17 audit2 RC16FC-05-L-preflight (r8 S3): `a` uses an intact stage;
/// `b`'s publish preflight (the API reads) succeeds but is paused, and the
/// stage's mount is lost meanwhile (the driver still records it staged)
/// while its re-stage is held. Once `b`'s preflight returns, the stage is
/// observed against its generation right before the dispatch: `b` never
/// publishes against the lost stage, and its first publish follows the
/// re-stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_stage_lost_during_the_preflight_never_feeds_a_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("lp.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let (a, b) = (uid("a"), uid("b"));
    let spec = |p: &str| pod(p).with_volume("data", pv("lp.csi", "vol-lp"));
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.add_pod(&spec("a")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let tb = mgr.paths().csi_publish_target(&b, "pv-vol-lp");
    let staging = mgr.paths().csi_staging_path("lp.csi", "vol-lp");
    faults.remount_stages(&mounts);
    faults.pause_preflight(&b, true);
    mgr.add_pod(&spec("b")).unwrap();
    wait_until("b's successful preflight paused", || faults.pauses() >= 1).await;
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "vol-lp".into(),
        path: staging.to_string_lossy().into_owned(),
    });
    assert!(d.staged().contains_key("vol-lp"));
    faults.hold_stage(true);
    faults.pause_preflight(&b, false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        faults.attempts_at(&tb),
        0,
        "b published against a stage lost during its preflight"
    );
    assert_ne!(mgr.mount_state(&b, "data"), MountState::Published);

    let released = Instant::now();
    faults.hold_stage(false);
    mgr.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    let first_b = faults.first_attempt_at(&tb).expect("b's publish");
    let restaged = faults.stage_times();
    assert!(
        restaged.iter().any(|t| *t >= released && *t <= first_b),
        "b's first publish ({first_b:?}) did not follow the re-stage ({restaged:?})"
    );
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// rc17 audit2 RC16FC-05-L-restage (r8 S3): a stage proven a mount point
/// is lost; the driver's idempotent `NodeStageVolume` then answers OK
/// without mounting anything. That re-stage never completes: `b` is held
/// with no publish while the staging path is bare, and the global record
/// keeps its proven mount requirement. Once a re-stage mounts again, `b`
/// publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_bare_restage_never_completes_a_proven_mounted_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("lr.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let (a, b) = (uid("a"), uid("b"));
    let spec = |p: &str| pod(p).with_volume("data", pv("lr.csi", "vol-lr"));
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.add_pod(&spec("a")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let tb = mgr.paths().csi_publish_target(&b, "pv-vol-lr");
    let staging = mgr.paths().csi_staging_path("lr.csi", "vol-lr");
    let gdir = mgr.paths().csi_global_dir("lr.csi", "vol-lr");
    let key = UniqueVolumeName::csi("lr.csi", "vol-lr");
    let stages = d.call_count(NODE_STAGE_VOLUME);
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "vol-lr".into(),
        path: staging.to_string_lossy().into_owned(),
    });
    mgr.add_pod(&spec("b")).unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        faults.attempts_at(&tb),
        0,
        "b published after a bare re-stage"
    );
    assert!(d.call_count(NODE_STAGE_VOLUME) > stages, "never re-staged");
    assert!(
        last_error_contains(&mgr, &key, "no verifiable mount"),
        "{:?}",
        mgr.volume_status(&key)
    );
    let g = VolData::load(&gdir).unwrap().unwrap();
    assert!(
        g.stage_mount_required,
        "the proven requirement was erased: {g:?}"
    );
    assert!(g.stage_mounted, "recorded mountless: {g:?}");

    faults.remount_stages(&mounts);
    mgr.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
    assert!(mounts.0.mount_points().contains(&staging));
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// rc17 audit2 RC16FC-05-J-capture (r8 S4): right after a successful
/// `NodePublishVolume`, before control returns to the kubelet, the target
/// is replaced by a symlink to another directory of the kubelet tree and
/// its mount is gone. The driver never reported a symlink publication, so
/// the capture refuses it: nothing is handed over, the other directory is
/// never walked and the journal stays `pending`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_symlink_swapped_in_after_the_publish_is_never_captured() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(&root, faults.clone(), &mounts);
    let p = uid("x");
    let key = UniqueVolumeName::csi("own.csi", "h-jc");
    let target = mgr.paths().csi_publish_target(&p, "pv-h-jc");
    let sibling = mgr.paths().root().join("sibling");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(sibling.join("child"), b"other").unwrap();
    set_mode(&sibling.join("child"), 0o600);
    // A relative link that stays inside the kubelet tree.
    let depth = target
        .parent()
        .unwrap()
        .strip_prefix(mgr.paths().root())
        .unwrap()
        .components()
        .count();
    let text = PathBuf::from(format!("{}sibling", "../".repeat(depth)));
    faults.swap_to_link(&target, &text, &mounts);
    mgr.add_pod(&owned_pod("x", "h-jc", gid, RuntimeUse::NotInUse))
        .unwrap();
    wait_until("the publish ran", || d.call_count(NODE_PUBLISH_VOLUME) >= 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        mode_of(&sibling.join("child")),
        0o600,
        "the swapped-in directory was walked"
    );
    assert!(
        mgr.pin_published(&p, "data").is_err(),
        "a swapped-in symlink was handed over"
    );
    assert_ne!(mgr.mount_state(&p, "data"), MountState::Published);
    assert!(
        last_error_contains(&mgr, &key, "does not report"),
        "{:?}",
        mgr.volume_status(&key)
    );
    let journal = VolData::load(target.parent().unwrap()).unwrap().unwrap();
    assert_eq!(journal.state, JournalState::Pending);
}

/// rc17 audit2 RC16FC-05-D-unstage (r8 S1): the last pod is gone and the
/// unstage fails; its global record is deleted during the back-off. The
/// retry's `NodeUnstageVolume` runs only behind a recreated record (intact
/// stage, verified identity) holding the teardown intent. A stage whose
/// mount is lost too gets no RPC at all: its directory is cleaned up only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_an_unstage_runs_only_behind_a_teardown_record() {
    let tmp = tempfile::tempdir().unwrap();
    for lost in [false, true] {
        let root = tmp.path().join(format!("kubelet-{lost}"));
        let mounts = FakeMounts::default();
        let name = if lost { "dl.csi" } else { "du.csi" };
        let d = driver(name, true, &mounts);
        let a = uid("a");
        // A back-off long enough to change the files before the retry.
        let mut cfg = config(&root);
        cfg.initial_backoff = Duration::from_secs(1);
        cfg.max_backoff = Duration::from_secs(1);
        let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
        mgr.add_pod(&pod("a").with_volume("data", pv(name, "vol-du")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
        let gdir = mgr.paths().csi_global_dir(name, "vol-du");
        let staging = mgr.paths().csi_staging_path(name, "vol-du");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let (mirror, seen, gdir, staging) = (
                mounts.0.clone(),
                Arc::clone(&seen),
                gdir.clone(),
                staging.clone(),
            );
            d.set_mount_hook(move |e| {
                if let MountEvent::Unstaged { path, .. } = e {
                    if Path::new(path) == staging {
                        let record = VolData::load(&gdir).unwrap();
                        seen.lock().unwrap().push(record.map(|r| r.state));
                    }
                }
                mirror.apply(e);
            });
        }
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "unstage down", 100_000);
        mgr.remove_pod(&a);
        wait_until("the unstage failed", || {
            d.call_count(NODE_UNSTAGE_VOLUME) >= 1
        })
        .await;
        // The mount goes first: no retry can recreate the record from an
        // intact stage after the record is deleted.
        if lost {
            mounts.0.apply(&MountEvent::Unstaged {
                volume_id: "vol-du".into(),
                path: staging.to_string_lossy().into_owned(),
            });
        }
        std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
        let calls = d.call_count(NODE_UNSTAGE_VOLUME);
        d.clear_faults();
        let key = UniqueVolumeName::csi(name, "vol-du");
        wait_until("the stage released", || mgr.volume_status(&key).is_none()).await;
        assert!(!gdir.exists(), "lost={lost}: the global dir is left");
        if lost {
            assert_eq!(
                d.call_count(NODE_UNSTAGE_VOLUME),
                calls,
                "an RPC for a lost stage without its record"
            );
        } else {
            assert_eq!(
                seen.lock().unwrap().as_slice(),
                [Some(JournalState::TearingDown)],
                "NodeUnstageVolume ran without a teardown record"
            );
        }
    }
}

/// rc17 audit2 RC16FC-05-D-adopt (r8 S1): `a`'s live publication and its
/// pod journal survive, only the global record is lost. After a restart,
/// with the stage's Secret missing (its preflight would hold), the
/// surviving journal adopts the unrecorded stage: no `NodeStageVolume`,
/// the record recreated from intact proof and the journal's identity, and
/// `a`'s publication republished and verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_surviving_pod_journal_adopts_its_unrecorded_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("da.csi", true, &mounts);
    let a = uid("a");
    let spec = pod("a").with_volume("data", pv("da.csi", "vol-da"));
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&spec).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    let gdir = paths.csi_global_dir("da.csi", "vol-da");
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();

    let faults = TargetFaults::new(in_process(&[&d]));
    faults.hold_stage(true);
    let stages = d.call_count(NODE_STAGE_VOLUME);
    let mgr2 = manager(&root, faults.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.unrecorded_stages, std::slice::from_ref(&gdir));
    assert!(report.leaked_mounts.is_empty(), "{report:?}");
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        faults.stage_holds(),
        0,
        "the adopted stage was staged again (its preflight held)"
    );
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), stages, "re-staged");
    let g = VolData::load(&gdir).unwrap().expect("record recreated");
    assert_eq!(
        (g.driver_name.as_str(), g.volume_handle.as_str()),
        ("da.csi", "vol-da")
    );
    assert!(g.stage_mounted && g.is_current(), "{g:?}");
    assert!(mgr2.unrecorded_stages().is_empty());
    mgr2.pin_published(&a, "data")
        .expect("a verified republish");
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

/// rc17 audit2 r8 S1 (RC16FC-05-D-recreate, mismatched record): a global
/// record that names another volume than its stage is refused, never
/// rewritten: the last pod's unstage is held and reported, with no
/// `NodeUnstageVolume`, and the record is left as found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_mismatched_stage_record_is_held_and_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dm.csi", true, &mounts);
    let a = uid("a");
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    mgr.add_pod(&pod("a").with_volume("data", pv("dm.csi", "vol-dm")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let gdir = mgr.paths().csi_global_dir("dm.csi", "vol-dm");
    let mut g = VolData::load(&gdir).unwrap().unwrap();
    g.volume_handle = "vol-other".into();
    g.store(&gdir).unwrap();
    let bytes = std::fs::read(gdir.join("vol_data.json")).unwrap();
    let key = UniqueVolumeName::csi("dm.csi", "vol-dm");
    mgr.remove_pod(&a);
    wait_until("the unstage held and reported", || {
        last_error_contains(&mgr, &key, "names dm.csi^vol-other")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(d.staged().contains_key("vol-dm"));
    assert_eq!(std::fs::read(gdir.join("vol_data.json")).unwrap(), bytes);
    assert!(mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
}

/// rc17 audit2 RC16FC-05-rate-fairness: at one retry a second (burst 1),
/// two targets the driver keeps refusing hold reserved retry times. A
/// kubelet resync of both pods every 50 ms never spends a reservation
/// early: the retries in the window stay within the budget's rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_resync_never_spends_a_reserved_retry_early() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rf.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mut cfg = config(&root);
    cfg.retry_rate = 1;
    cfg.retry_burst = 1;
    let mgr = manager_with(cfg, faults.clone(), &mounts);
    let spec = |i: usize| pod(&format!("f{i}")).with_volume("data", pv("rf.csi", &format!("h{i}")));
    for i in 0..2 {
        let target = mgr
            .paths()
            .csi_publish_target(&uid(&format!("f{i}")), &format!("pv-h{i}"));
        faults.refuse(&target, true);
        mgr.add_pod(&spec(i)).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = faults.total_attempts();
    let start = Instant::now();
    for _ in 0..60 {
        for i in 0..2 {
            mgr.add_pod(&spec(i)).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let n = faults.total_attempts() - before;
    let window = start.elapsed().as_secs_f64();
    #[allow(
        clippy::cast_sign_loss,
        reason = "elapsed Duration::as_secs_f64 is non-negative"
    )]
    let bound = window.ceil() as usize + 2;
    assert!(
        n <= bound,
        "{n} retries in {window:.1} s at one a second: a resync spent reserved retries early"
    );
    assert!(n >= 1, "the refused targets stopped retrying");
}

// ------------------------------------------------------------------ rc17 audit2 round 9

/// rc17 audit2 r9 R9-1 (RC16FC-05-D-before-intent): the first stage's
/// intent record cannot be created (a directory occupies its temp file),
/// so nothing was renamed into place and no `NodeStageVolume` was sent.
/// Removing the pod during the long back-off releases it at once: no
/// unstage RPC, nothing left in `volumesInUse`, the empty intent
/// directories removed, and no pod pinned to a stage that never existed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_a_first_stage_failing_before_any_dispatch_never_pins_its_pod() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("bi.csi", true, &mounts);
    let p = uid("p");
    let mut cfg = config(&root);
    cfg.initial_backoff = Duration::from_secs(2);
    cfg.max_backoff = Duration::from_secs(2);
    let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
    let gdir = mgr.paths().csi_global_dir("bi.csi", "vol-bi");
    let obstruction = gdir.join(".vol_data.json.tmp");
    std::fs::create_dir_all(&obstruction).unwrap();
    let key = UniqueVolumeName::csi("bi.csi", "vol-bi");
    mgr.add_pod(&pod("p").with_volume("data", pv("bi.csi", "vol-bi")))
        .unwrap();
    wait_until("the intent failed", || {
        mgr.volume_status(&key).is_some_and(|s| s.failures >= 1)
    })
    .await;
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
    std::fs::remove_dir(&obstruction).unwrap();
    mgr.remove_pod(&p);
    assert!(
        mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_secs(1))
            .await,
        "a pre-dispatch failure pinned the pod"
    );
    wait_volume_gone(&mgr, &key).await;
    assert!(!mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert!(!gdir.exists(), "the empty intent directories are left");
}

/// rc17 audit2 r9 R9-8 (RC16FC-05-D-recreate): `a` is reconstructed with
/// both journals; then its global record is deleted at runtime and `a` is
/// removed before any confirmation. Its unpublish erases its pod journal
/// only after the record is durably back (intact stage, known identity),
/// so after a crash the stage is attributable and its cleanup finishes on
/// the next sync, never left as an unrecorded stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_an_unpublish_never_erases_the_last_attribution_of_a_live_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rc.csi", true, &mounts);
    let a = uid("a");
    let key = UniqueVolumeName::csi("rc.csi", "vol-rc");
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&pod("a").with_volume("data", pv("rc.csi", "vol-rc")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);

    let mgr2 = manager(&root, in_process(&[&d]), &mounts);
    mgr2.reconstruct().await.unwrap();
    let _signal = mgr2.reconcile_signal();
    let gdir = paths.csi_global_dir("rc.csi", "vol-rc");
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
    let target = paths.csi_publish_target(&a, "pv-vol-rc");
    mgr2.remove_pod(&a);
    wait_until("a's target directory removed", || {
        !target.parent().unwrap().exists()
    })
    .await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    let g = VolData::load(&gdir).unwrap();
    assert!(
        g.as_ref().is_some_and(|g| g.volume_handle == "vol-rc"),
        "the unpublish erased the last attribution of a live stage: {g:?}"
    );
    drop(mgr2);

    let mgr3 = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr3.reconstruct().await.unwrap();
    assert!(report.unrecorded_stages.is_empty(), "{report:?}");
    assert_eq!(report.staged, 1, "{report:?}");
    assert!(!mgr3.confirm_unowned_stages(&none()).is_empty());
    wait_volume_gone(&mgr3, &key).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(!gdir.exists());
}

/// rc17 audit2 r9 R9-3 (RC16FC-05-D-durability): the last pod is gone and
/// the unstage fails; during the back-off the global record is deleted
/// (stage intact) and the record directory's next two `fsync`s fail. The
/// recreated `tearingDown` record is visible after the first failure, yet
/// `NodeUnstageVolume` runs only after both failures were consumed and a
/// sync of the record directory succeeded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_an_unstage_runs_only_after_its_record_is_durable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dr.csi", true, &mounts);
    let a = uid("a");
    let mut cfg = config(&root);
    cfg.initial_backoff = Duration::from_secs(1);
    cfg.max_backoff = Duration::from_secs(1);
    let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
    mgr.add_pod(&pod("a").with_volume("data", pv("dr.csi", "vol-dr")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let gdir = mgr.paths().csi_global_dir("dr.csi", "vol-dr");
    let staging = mgr.paths().csi_staging_path("dr.csi", "vol-dr");
    let trace = SyncTrace::default();
    mgr.durable_dirs().trace_into(Arc::clone(&trace));
    let synced = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let (mirror, synced, trace, gdir, staging) = (
            mounts.0.clone(),
            Arc::clone(&synced),
            Arc::clone(&trace),
            gdir.clone(),
            staging.clone(),
        );
        d.set_mount_hook(move |e| {
            if let MountEvent::Unstaged { path, .. } = e {
                if Path::new(path) == staging {
                    let ok = trace.lock().unwrap().iter().any(|r| r.dir == gdir);
                    synced.lock().unwrap().push(ok);
                }
            }
            mirror.apply(e);
        });
    }
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "unstage down", 100_000);
    mgr.remove_pod(&a);
    wait_until("the unstage failed", || {
        d.call_count(NODE_UNSTAGE_VOLUME) >= 1
    })
    .await;
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
    trace.lock().unwrap().clear();
    mgr.durable_dirs().inject_failure(&gdir, 2);
    d.clear_faults();
    let key = UniqueVolumeName::csi("dr.csi", "vol-dr");
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(
        mgr.durable_dirs().pending_failures(),
        0,
        "an injected record sync failure was skipped"
    );
    assert_eq!(
        synced.lock().unwrap().as_slice(),
        [true],
        "NodeUnstageVolume ran before the record's directory sync succeeded"
    );
}

/// rc17 audit2 r9 R9-5 (RC16FC-05-L-restage): a stage once proven a mount
/// point never completes bare. (1) After a restart on a complete r7 record
/// (`rkStageMounted` only: no `rkStageMountRequired`, no generation), and
/// (2) in a running actor whose record is lost together with the mount, an
/// idempotent `NodeStageVolume` that leaves the staging path bare never
/// feeds `b`'s publish; `b` publishes once the stage is mounted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_a_proven_mount_stays_required_across_old_records_and_lost_records() {
    let tmp = tempfile::tempdir().unwrap();
    for round in ["r7-record", "record-lost"] {
        let root = tmp.path().join(round);
        let mounts = FakeMounts::default();
        let name = format!("lr-{round}.csi");
        let d = driver(&name, true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let (a, b) = (uid("a"), uid("b"));
        let spec = |p: &str| pod(p).with_volume("data", pv(&name, "vol-lr"));
        let key = UniqueVolumeName::csi(&name, "vol-lr");
        let mgr1 = manager(&root, faults.clone(), &mounts);
        mgr1.add_pod(&spec("a")).unwrap();
        mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
        let paths = mgr1.paths().clone();
        let gdir = paths.csi_global_dir(&name, "vol-lr");
        let mgr = if round == "r7-record" {
            drop(mgr1);
            let mut g = VolData::load(&gdir).unwrap().unwrap();
            assert!(g.stage_mounted, "{g:?}");
            g.stage_mount_required = false;
            g.stage_generation = None;
            g.store(&gdir).unwrap();
            let mgr2 = manager(&root, faults.clone(), &mounts);
            mgr2.reconstruct().await.unwrap();
            mgr2.add_pod(&spec("a")).unwrap();
            mgr2.mark_desired_state_populated();
            mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
            mgr2
        } else {
            std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
            mgr1
        };
        let staging = paths.csi_staging_path(&name, "vol-lr");
        let tb = paths.csi_publish_target(&b, "pv-vol-lr");
        let stages = d.call_count(NODE_STAGE_VOLUME);
        mounts.0.apply(&MountEvent::Unstaged {
            volume_id: "vol-lr".into(),
            path: staging.to_string_lossy().into_owned(),
        });
        mgr.add_pod(&spec("b")).unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            faults.attempts_at(&tb),
            0,
            "{round}: b published after a bare re-stage"
        );
        assert!(d.call_count(NODE_STAGE_VOLUME) > stages, "{round}");
        assert!(
            last_error_contains(&mgr, &key, "no verifiable mount"),
            "{round}: {:?}",
            mgr.volume_status(&key)
        );
        faults.remount_stages(&mounts);
        mgr.wait_for_pod_volumes_mounted(&b, T).await.unwrap();
        assert!(mounts.0.mount_points().contains(&staging), "{round}");
        let g = VolData::load(&gdir).unwrap().unwrap();
        assert!(g.stage_mount_required && g.stage_mounted, "{round}: {g:?}");
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "{round}");
    }
}

/// rc17 audit2 r9 R9-6 (RC16FC-05-I-complete): the pod journal vanishes
/// once, right after the first successful `NodePublishVolume`. The first
/// handoff waits for a durable completion record (`complete`,
/// `rkEverCompleted`). After a restart with the live target and a running
/// sandbox, the publication is never walked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_a_first_handoff_needs_its_durable_completion_record() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let p = uid("ic");
    let spec = owned_pod("ic", "h-ic", gid, RuntimeUse::InUse);
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    let target = mgr1.paths().csi_publish_target(&p, "pv-h-ic");
    let journal = target.parent().unwrap().join("vol_data.json");
    {
        let (mirror, target, journal) = (mounts.0.clone(), target.clone(), journal.clone());
        let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        d.set_mount_hook(move |ev| {
            if let MountEvent::Published { path, .. } = ev {
                let at = Path::new(path);
                std::fs::create_dir_all(at).unwrap();
                let child = at.join("child");
                if !child.exists() {
                    std::fs::write(&child, b"data").unwrap();
                    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
                if at == target && !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    std::fs::remove_file(&journal).unwrap();
                }
            }
            mirror.apply(ev);
        });
    }
    mgr1.add_pod(&spec).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let j = VolData::load(target.parent().unwrap()).unwrap();
    assert!(
        j.as_ref()
            .is_some_and(|j| j.state == JournalState::Complete && j.ever_completed),
        "a handoff without a durable completion record: {j:?}"
    );
    let child = target.join("child");
    set_mode(&child, 0o600);
    drop(mgr1);

    let mgr2 = manager(&root, in_process(&[&d]), &mounts);
    mgr2.reconstruct().await.unwrap();
    mgr2.add_pod(&spec).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        mode_of(&child),
        0o600,
        "the live publication was walked again"
    );
}

/// rc17 audit2 r9 R9-4 (RC16FC-05-D-identity): during the first stage the
/// global record is replaced by a pending record of another volume. The
/// completion refuses it unchanged, reports the mismatch and publishes
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_a_stage_completion_never_adopts_another_volumes_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("di.csi", true, &mounts);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let gdir = mgr.paths().csi_global_dir("di.csi", "vol-di");
    let key = UniqueVolumeName::csi("di.csi", "vol-di");
    let saved = Arc::new(std::sync::Mutex::new(None));
    {
        let (mirror, saved, gdir) = (mounts.0.clone(), Arc::clone(&saved), gdir.clone());
        d.set_mount_hook(move |ev| {
            mirror.apply(ev);
            let mut saved = saved.lock().unwrap();
            if matches!(ev, MountEvent::Staged { .. }) && saved.is_none() {
                let other = VolData {
                    driver_name: "di.csi".into(),
                    volume_handle: "vol-other".into(),
                    pv_name: "pv-vol-other".into(),
                    ..VolData::default()
                };
                other.store(&gdir).unwrap();
                *saved = Some(std::fs::read(gdir.join("vol_data.json")).unwrap());
            }
        });
    }
    mgr.add_pod(&pod("a").with_volume("data", pv("di.csi", "vol-di")))
        .unwrap();
    wait_until("the stage ran", || d.call_count(NODE_STAGE_VOLUME) >= 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        d.call_count(NODE_PUBLISH_VOLUME),
        0,
        "published through another volume's record"
    );
    let bytes = saved.lock().unwrap().clone().expect("the record replaced");
    assert_eq!(
        std::fs::read(gdir.join("vol_data.json")).unwrap(),
        bytes,
        "another volume's record was rewritten"
    );
    assert!(
        last_error_contains(&mgr, &key, "names di.csi^vol-other"),
        "{:?}",
        mgr.volume_status(&key)
    );
}

/// [RC16FC-05-R9-03] rc17 audit2 r10 (B): an ownerless recovered stage is
/// confirmed unowned by one complete pass while a live mount of unknown
/// owner holds its unstage; a newer complete pass names it (an assigned
/// successor whose worker has not registered yet). Once the stray mount
/// goes, the earlier permission no longer authorizes the retry: zero
/// unstages until a later pass without it confirms it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_newer_pass_that_wants_the_stage_revokes_an_earlier_unowned_decision() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rv.csi", true, &mounts);
    let p = uid("p");
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&pod("p").with_volume("v", pv("rv.csi", "h-rv")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    let target = paths.csi_publish_target(&p, "pv-h-rv");
    std::fs::write(target.parent().unwrap().join("vol_data.json"), b"{corrupt").unwrap();
    let key = UniqueVolumeName::csi("rv.csi", "h-rv");
    let mgr2 = manager(&root, in_process(&[&d]), &mounts);
    mgr2.reconstruct().await.unwrap();
    assert!(!mgr2.confirm_unowned_stages(&none()).is_empty());
    wait_until("the unstage held by the live mount", || {
        last_error_contains(&mgr2, &key, "NodeUnstageVolume held")
    })
    .await;
    // The newer pass wants it through its verified PV.
    let wanted = std::collections::BTreeSet::from([("h-rv".to_owned(), "pv-h-rv".to_owned())]);
    assert!(mgr2.confirm_unowned_stages(&wanted).is_empty());
    d.call(NODE_UNPUBLISH_VOLUME, operator_unpublish(&target, "h-rv"))
        .await
        .unwrap();
    wait_until("the stray mount's hold resolved", || {
        mgr2.unresolved_mounts().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "the earlier unowned decision authorized the retry after a pass wanted the stage"
    );
    assert!(mgr2.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    // A later pass without it releases the stage.
    assert!(!mgr2.confirm_unowned_stages(&none()).is_empty());
    wait_until("unstaged", || d.call_count(NODE_UNSTAGE_VOLUME) == 1).await;
}

/// [RC16FC-05-R9-03] A retry after startup population still needs the
/// latest pass's permission, even before the new pod registers locally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_a_new_wanted_pass_revokes_an_unstage_retry_after_population() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("retry.csi", true, &mounts);
    let key = UniqueVolumeName::csi("retry.csi", "h");
    let p = uid("p");
    let first = manager(&root, in_process(&[&d]), &mounts);
    first
        .add_pod(&pod("p").with_volume("data", pv("retry.csi", "h")))
        .unwrap();
    first.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    d.inject(NODE_UNSTAGE_VOLUME, Fault::Hang);
    first.remove_pod(&p);
    wait_until("interrupted unstage", || {
        d.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
    drop(first);

    let mut cfg = config(&root);
    cfg.initial_backoff = Duration::from_millis(500);
    cfg.max_backoff = cfg.initial_backoff;
    let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
    assert_eq!(mgr.reconstruct().await.unwrap().uncertain_stages, 1);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "busy", 100);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    assert_eq!(mgr.complete_population(&none()), Ok(true));
    wait_until("failed unstage before the new pass", || {
        mgr.volume_status(&key).is_some_and(|s| s.failures > 0)
    })
    .await;
    let wanted = std::collections::BTreeSet::from([("h".to_owned(), "pv-h".to_owned())]);
    assert!(mgr.confirm_unowned_stages(&wanted).is_empty());
    assert_eq!(mgr.complete_population(&wanted), Ok(false));
    let calls = d.call_count(NODE_UNSTAGE_VOLUME);
    d.clear_faults();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        calls,
        "population bypassed the newer pass and retried a wanted stage"
    );
    assert!(mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    assert!(mgr.volume_status(&key).unwrap().held.is_some());
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), calls + 1);
}

/// [RC16FC-05-R9-07] rc17 audit2 r10 (D): `a` is reconstructed with both
/// journals and removed before any confirmation; the global record
/// vanishes WHILE `NodeUnpublishVolume` runs. The final pod journal is
/// erased only after the record is durably back (revalidated after the
/// RPC), so a crash leaves an attributable stage, never an unrecorded one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_record_lost_during_the_unpublish_is_restored_before_the_last_pod_journal_goes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("ru.csi", true, &mounts);
    let a = uid("a");
    let mgr1 = manager(&root, in_process(&[&d]), &mounts);
    mgr1.add_pod(&pod("a").with_volume("data", pv("ru.csi", "vol-ru")))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    let gdir = paths.csi_global_dir("ru.csi", "vol-ru");
    {
        let (mirror, gdir) = (mounts.0.clone(), gdir.clone());
        d.set_mount_hook(move |ev| {
            if matches!(ev, MountEvent::Unpublished { .. }) {
                std::fs::remove_file(gdir.join("vol_data.json")).ok();
            }
            mirror.apply(ev);
        });
    }
    let mgr2 = manager(&root, in_process(&[&d]), &mounts);
    mgr2.reconstruct().await.unwrap();
    let _signal = mgr2.reconcile_signal();
    let target = paths.csi_publish_target(&a, "pv-vol-ru");
    mgr2.remove_pod(&a);
    wait_until("a's target directory removed", || {
        !target.parent().unwrap().exists()
    })
    .await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    let g = VolData::load(&gdir).unwrap();
    assert!(
        g.as_ref().is_some_and(|g| g.volume_handle == "vol-ru"),
        "the last pod journal went while the record lost during the RPC was absent: {g:?}"
    );
    drop(mgr2);
    let mgr3 = manager(&root, in_process(&[&d]), &mounts);
    let report = mgr3.reconstruct().await.unwrap();
    assert!(report.unrecorded_stages.is_empty(), "{report:?}");
    assert_eq!(report.staged, 1, "{report:?}");
}

/// [RC16FC-05-R9-08] rc17 audit2 r10 (D): while the first
/// `NodePublishVolume` runs, the pod journal is replaced by one of another
/// volume (same pod and directory, `volumeHandle: h-other`). Completion
/// validates the record before mutating it: the conflicting bytes stay,
/// nothing is handed off, the mismatch is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_completion_never_certifies_another_volumes_pod_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("pc.csi", true, &mounts);
    let p = uid("pc");
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let target = mgr.paths().csi_publish_target(&p, "pv-h-pc");
    let journal_dir = target.parent().unwrap().to_path_buf();
    let saved = Arc::new(std::sync::Mutex::new(None));
    {
        let (mirror, saved, dir, t) = (
            mounts.0.clone(),
            Arc::clone(&saved),
            journal_dir.clone(),
            target.clone(),
        );
        d.set_mount_hook(move |ev| {
            mirror.apply(ev);
            if let MountEvent::Published { path, .. } = ev {
                let mut saved = saved.lock().unwrap();
                if Path::new(path) == t && saved.is_none() {
                    let mut j = VolData::load(&dir).unwrap().expect("pending journal");
                    j.volume_handle = "h-other".into();
                    j.store(&dir).unwrap();
                    *saved = Some(std::fs::read(dir.join("vol_data.json")).unwrap());
                }
            }
        });
    }
    mgr.add_pod(&pod("pc").with_volume("data", pv("pc.csi", "h-pc")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(1500))
            .await
            .is_err(),
        "handed off through another volume's pod journal"
    );
    let bytes = saved.lock().unwrap().clone().expect("journal replaced");
    assert_eq!(
        std::fs::read(journal_dir.join("vol_data.json")).unwrap(),
        bytes,
        "the conflicting pod journal was rewritten"
    );
    let key = UniqueVolumeName::csi("pc.csi", "h-pc");
    assert!(
        last_error_contains(&mgr, &key, "h-other"),
        "{:?}",
        mgr.volume_status(&key)
    );
}

/// [RC16FC-05-R9-09] rc17 audit2 r10 (D): during the first stage the
/// global record is replaced by one of the same handle through another PV
/// (`pv-other`). Completion refuses it; the requested PV was the stage's
/// before dispatch, so removing the pod then never treats the refusal as
/// authority: the record's bytes stay and nothing is unstaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_refused_first_stage_keeps_its_pv_and_never_tears_down_the_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("dp.csi", true, &mounts);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let gdir = mgr.paths().csi_global_dir("dp.csi", "vol-dp");
    let key = UniqueVolumeName::csi("dp.csi", "vol-dp");
    let saved = Arc::new(std::sync::Mutex::new(None));
    {
        let (mirror, saved, gdir) = (mounts.0.clone(), Arc::clone(&saved), gdir.clone());
        d.set_mount_hook(move |ev| {
            mirror.apply(ev);
            let mut saved = saved.lock().unwrap();
            if matches!(ev, MountEvent::Staged { .. }) && saved.is_none() {
                let other = VolData {
                    driver_name: "dp.csi".into(),
                    volume_handle: "vol-dp".into(),
                    pv_name: "pv-other".into(),
                    ..VolData::default()
                };
                other.store(&gdir).unwrap();
                *saved = Some(std::fs::read(gdir.join("vol_data.json")).unwrap());
            }
        });
    }
    let a = uid("a");
    mgr.add_pod(&pod("a").with_volume("data", pv("dp.csi", "vol-dp")))
        .unwrap();
    wait_until("the mismatch reported", || {
        last_error_contains(&mgr, &key, "pv-other")
    })
    .await;
    mgr.remove_pod(&a);
    tokio::time::sleep(Duration::from_millis(800)).await;
    let bytes = saved.lock().unwrap().clone().expect("the record replaced");
    assert_eq!(
        std::fs::read(gdir.join("vol_data.json")).ok(),
        Some(bytes),
        "the record refused as another PV's was rewritten or removed"
    );
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "an identity refusal authorized the teardown of the conflicting record"
    );
}

/// [RC16FC-05-R9-10] rc17 audit2 r10 (E), the audit's scenario: an old
/// complete global record with neither mount bit, no generation and no
/// current format, its mount present at the restart, then lost, then a
/// restart with the mount absent. Held throughout: `b` is never published
/// (no in-memory or durable promotion of the old record), nothing staged
/// again or unstaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_an_old_record_never_promotes_a_mount_it_does_not_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("op.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let (a, b) = (uid("a"), uid("b"));
    let spec = |p: &str| pod(p).with_volume("data", pv("op.csi", "vol-op"));
    let mgr1 = manager(&root, faults.clone(), &mounts);
    mgr1.add_pod(&spec("a")).unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr1.paths().clone();
    drop(mgr1);
    let gdir = paths.csi_global_dir("op.csi", "vol-op");
    let raw = std::fs::read_to_string(gdir.join("vol_data.json")).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for k in [
        "rkFormat",
        "rkStageMounted",
        "rkStageMountRequired",
        "rkStageGeneration",
    ] {
        v.as_object_mut().unwrap().remove(k);
    }
    std::fs::write(gdir.join("vol_data.json"), v.to_string()).unwrap();
    let staging = paths.csi_staging_path("op.csi", "vol-op");
    let tb = paths.csi_publish_target(&b, "pv-vol-op");
    let stages = d.call_count(NODE_STAGE_VOLUME);
    for round in 0..2 {
        let mgr = manager(&root, faults.clone(), &mounts);
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&spec("a")).unwrap();
        mgr.add_pod(&spec("b")).unwrap();
        if round == 0 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            mounts.0.apply(&MountEvent::Unstaged {
                volume_id: "vol-op".into(),
                path: staging.to_string_lossy().into_owned(),
            });
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(faults.attempts_at(&tb), 0, "round {round}: b published");
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), stages, "round {round}");
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "round {round}");
        let key = UniqueVolumeName::csi("op.csi", "vol-op");
        assert!(
            mgr.volume_status(&key)
                .and_then(|s| s.held)
                .is_some_and(|h| h.contains("record format 0")),
            "round {round}: {:?}",
            mgr.volume_status(&key)
        );
    }
}

/// [RC16FC-05-R9-11] rc17 audit2 r10 (E): the stage stays listed as a
/// mount, but its directory is moved aside and replaced by another
/// directory (another inode, a sentinel of another volume). Observation
/// rejects that root; the idempotent `NodeStageVolume` that would leave the
/// replacement unchanged is never dispatched onto it, nothing records it
/// as the stage's generation, and `b` is never published through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_rejected_replacement_root_is_held_never_blessed_by_a_restage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rr.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let (a, b) = (uid("a"), uid("b"));
    let spec = |p: &str| pod(p).with_volume("data", pv("rr.csi", "vol-rr"));
    let mgr = manager(&root, faults.clone(), &mounts);
    mgr.add_pod(&spec("a")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let paths = mgr.paths().clone();
    let staging = paths.csi_staging_path("rr.csi", "vol-rr");
    let gdir = paths.csi_global_dir("rr.csi", "vol-rr");
    let recorded_gen = VolData::load(&gdir).unwrap().unwrap().stage_generation;
    assert!(recorded_gen.is_some());
    std::fs::rename(&staging, gdir.join("aside")).unwrap();
    std::fs::create_dir(&staging).unwrap();
    std::fs::write(staging.join("sentinel"), b"another volume").unwrap();
    let tb = paths.csi_publish_target(&b, "pv-vol-rr");
    mgr.add_pod(&spec("b")).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        faults.attempts_at(&tb),
        0,
        "b published through the rejected replacement root"
    );
    assert_eq!(
        VolData::load(&gdir).unwrap().unwrap().stage_generation,
        recorded_gen,
        "the replacement was recorded as the stage's generation"
    );
    assert_eq!(
        std::fs::read(staging.join("sentinel")).unwrap(),
        b"another volume"
    );
    let key = UniqueVolumeName::csi("rr.csi", "vol-rr");
    assert!(
        last_error_contains(&mgr, &key, "rejected"),
        "{:?}",
        mgr.volume_status(&key)
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
}

// ---- rc17 audit2 r10, restacked onto PR #52 (coordinator rulings 1-3)

const TOKENS_ATTR: &str = "csi.storage.k8s.io/serviceAccount.tokens";

/// rc17 r10 restack ruling 1: `requiresRepublish` is one path with two
/// triggers. A re-processed pod (upstream `MarkRemountRequired`) whose
/// desired publish spec changed in the same pass (a new refresh generation
/// with a freshly minted token) gets exactly one `NodePublishVolume`,
/// carrying the fresh token; a later re-process alone gets exactly one
/// more. Never a re-stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_both_republish_triggers_in_one_pass_issue_one_node_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("rp2.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("rp");
    let mut c = csi_spec("rp2.csi", "vol-rp2", "pv-rp2");
    c.requires_republish = true;
    c.publish_attributes
        .insert(TOKENS_ATTR.to_owned(), "tok-1".to_owned());
    let spec =
        |c: &CsiVolumeSpec| pod("rp").with_volume("data", VolumeSpec::Csi(Box::new(c.clone())));
    mgr.add_pod(&spec(&c)).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    // Both triggers at once: re-processed, and a new generation and token.
    c.republish_generation = 1;
    c.publish_attributes
        .insert(TOKENS_ATTR.to_owned(), "tok-2".to_owned());
    mgr.add_pod(&spec(&c)).unwrap();
    wait_until("republished", || d.call_count(NODE_PUBLISH_VOLUME) >= 2).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        d.call_count(NODE_PUBLISH_VOLUME),
        2,
        "both triggers of one pass issued more than one NodePublishVolume"
    );
    let last = d.publish_requests().last().cloned().unwrap();
    assert_eq!(
        last.volume_context.get(TOKENS_ATTR).map(String::as_str),
        Some("tok-2"),
        "republished without the fresh token"
    );
    // A re-process alone (same spec): exactly one more.
    mgr.add_pod(&spec(&c)).unwrap();
    wait_until("republished again", || {
        d.call_count(NODE_PUBLISH_VOLUME) >= 3
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 3);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
}

/// rc17 r10 restack ruling 2: no secret or token bytes in a spec's `Debug`
/// output nor in the status of a failed `NodeStageVolume` /
/// `NodePublishVolume` whose driver message echoes them; the per-pod
/// publish attributes never reach `NodeStageVolume`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_secrets_and_tokens_never_reach_debug_output_or_errors() {
    const SECRETS: [&str; 3] = ["STAGE-SECRET-1", "PUB-SECRET-1", "TOKEN-BYTES-1"];
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("rd.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("rd");
    let mut c = csi_spec("rd.csi", "vol-rd", "pv-rd");
    c.stage_secrets
        .insert("s".to_owned(), "STAGE-SECRET-1".to_owned());
    c.publish_secrets
        .insert("p".to_owned(), "PUB-SECRET-1".to_owned());
    c.publish_attributes
        .insert(TOKENS_ATTR.to_owned(), "TOKEN-BYTES-1".to_owned());
    let dbg = format!("{c:?}");
    for s in SECRETS {
        assert!(!dbg.contains(s), "{s} in Debug: {dbg}");
    }
    let key = UniqueVolumeName::csi("rd.csi", "vol-rd");
    let clean = |what: &str| {
        let st = format!("{:?}", mgr.volume_status(&key));
        for s in SECRETS {
            assert!(!st.contains(s), "{what}: {s} in the status: {st}");
        }
    };
    let echo = "driver says: STAGE-SECRET-1 PUB-SECRET-1 TOKEN-BYTES-1";
    for _ in 0..4 {
        d.inject(
            NODE_STAGE_VOLUME,
            Fault::Fail(Code::InvalidArgument, echo.to_owned()),
        );
        d.inject(
            NODE_PUBLISH_VOLUME,
            Fault::Fail(Code::InvalidArgument, echo.to_owned()),
        );
    }
    mgr.add_pod(&pod("rd").with_volume("data", VolumeSpec::Csi(Box::new(c))))
        .unwrap();
    wait_until("the stage failure reported", || {
        last_error_contains(&mgr, &key, "NodeStageVolume")
    })
    .await;
    clean("stage");
    wait_until("the publish failure reported", || {
        last_error_contains(&mgr, &key, "NodePublishVolume")
    })
    .await;
    clean("publish");
    d.clear_faults();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    for r in d.stage_requests() {
        assert!(
            !r.volume_context.contains_key(TOKENS_ATTR),
            "a publish attribute reached NodeStageVolume"
        );
    }
}

/// rc17 r10 restack ruling 3 with (A): a `requiresRepublish` republish of an
/// attachable volume never waits on the reportedInUse stage gate (it never
/// stages); only a stage does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_a_republish_of_an_attachable_volume_never_waits_on_the_report_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("ra.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let p = uid("ra");
    let key = UniqueVolumeName::csi("ra.csi", "vol-ra");
    let mut c = csi_spec("ra.csi", "vol-ra", "pv-ra");
    c.requires_republish = true;
    c.attachable = Some(true);
    mgr.mark_volumes_reported_in_use(&[key.as_str().to_owned()]);
    mgr.add_pod(&pod("ra").with_volume("data", VolumeSpec::Csi(Box::new(c.clone()))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    // The latest node status update did not list it (say, a stale writer).
    mgr.mark_volumes_reported_in_use(&[]);
    c.republish_generation = 1;
    mgr.add_pod(&pod("ra").with_volume("data", VolumeSpec::Csi(Box::new(c))))
        .unwrap();
    wait_until("republished without a report", || {
        d.call_count(NODE_PUBLISH_VOLUME) == 2
    })
    .await;
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
}

/// RC16FC-05-R10-03. The same actor first discovers the publication,
/// then the global journal. The second pass must retain both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_03_repaired_global_journal_joins_the_recovered_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("rescan.csi", true, &mounts);
    let p = uid("a");
    let first = manager(&root, in_process(&[&d]), &mounts);
    first
        .add_pod(&pod("a").with_volume("data", pv("rescan.csi", "h")))
        .unwrap();
    first.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let dir = first.paths().csi_global_dir("rescan.csi", "h");
    drop(first);
    let file = dir.join("vol_data.json");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"{bad").unwrap();
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    assert_eq!(mgr.reconstruct().await.unwrap().published, 1);
    assert!(mgr.reconstruction_synced().is_err());
    std::fs::write(&file, bytes).unwrap();
    assert_eq!(mgr.reconstruct().await.unwrap().staged, 1);
    mgr.reconstruction_synced().unwrap();
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    let key = UniqueVolumeName::csi("rescan.csi", "h");
    assert!(
        mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()),
        "clean rescan forgot the stage after unpublish"
    );
    assert!(
        mgr.csi_holders()
            .contains_key(&("rescan.csi".into(), "h".into()))
    );
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(d.staged().is_empty());
}

/// RC16FC-05-R10-05. Suspend the successor's lookup across the last
/// unpublish. An unresolved claim cannot match a PV omitted from the pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_05_a_stage_becoming_ownerless_mid_lookup_waits_for_a_fresh_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("pass.csi", true, &mounts);
    let p = uid("a");
    let first = manager(&root, in_process(&[&d]), &mounts);
    first
        .add_pod(&pod("a").with_volume("data", pv("pass.csi", "h")))
        .unwrap();
    first.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    drop(first);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    assert_eq!(mgr.reconstruct().await.unwrap().published, 1);
    assert!(mgr.unowned_stage_candidates().is_empty());
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert!(
        mgr.confirm_unowned_stages(&none()).is_empty(),
        "stale pass authorized a newly ownerless stage"
    );
    assert!(mgr.complete_population(&none()).is_err());
    assert_eq!(
        mgr.unowned_stage_candidates(),
        vec![("h".to_owned(), "pv-h".to_owned())]
    );
    let wanted = [("h".to_owned(), "pv-h".to_owned())].into_iter().collect();
    assert!(mgr.confirm_unowned_stages(&wanted).is_empty());
    assert!(mgr.complete_population(&wanted).is_err());
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(mgr.unowned_stage_candidates().len(), 1);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_volume_gone(&mgr, &UniqueVolumeName::csi("pass.csi", "h")).await;
}

async fn teardown_replacement(during: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("conflict.csi", true, &mounts);
    let p = uid("a");
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    let dir = target.parent().unwrap().to_owned();
    let mirror = mounts.0.clone();
    let saved = Arc::new(std::sync::Mutex::new(None));
    let hold = Arc::clone(&saved);
    d.set_mount_hook(move |ev| {
        mirror.apply(ev);
        if matches!(
            (during, ev),
            (false, MountEvent::Published { .. }) | (true, MountEvent::Unpublished { .. })
        ) {
            let mut j = VolData::load(&dir).unwrap().unwrap();
            if during {
                j.pv_name = "other-pv".into();
            } else {
                j.volume_handle = "h-other".into();
            }
            j.store(&dir).unwrap();
            *hold.lock().unwrap() = Some(std::fs::read(dir.join("vol_data.json")).unwrap());
        }
    });
    mgr.add_pod(&pod("a").with_volume("data", pv("conflict.csi", "h")))
        .unwrap();
    let key = UniqueVolumeName::csi("conflict.csi", "h");
    if during {
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    } else {
        wait_until("completion refused the conflicting handle", || {
            last_error_contains(&mgr, &key, "h-other")
        })
        .await;
    }
    mgr.remove_pod(&p);
    assert!(
        !mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_millis(1250))
            .await,
        "cleanup acknowledged a conflicting journal"
    );
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), usize::from(during));
    assert_eq!(
        std::fs::read(target.parent().unwrap().join("vol_data.json")).unwrap(),
        saved.lock().unwrap().clone().unwrap()
    );
    assert!(last_error_contains(
        &mgr,
        &key,
        if during { "other-pv" } else { "h-other" }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_06_a_refused_journal_is_preserved_on_removal() {
    teardown_replacement(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_06_a_replacement_during_unpublish_is_preserved() {
    teardown_replacement(true).await;
}

/// RC16FC-05-R10-07. The first replacement does not make a second
/// replacement safe, even after a restart with a durable teardown intent.
async fn conflicting_stage(replace_again: bool, restart: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("guard.csi", true, &mounts);
    let spec = |p: &str| pod(p).with_volume("data", pv("guard.csi", "h"));
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    mgr.add_pod(&spec("a")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("a"), T)
        .await
        .unwrap();
    let dir = mgr.paths().csi_global_dir("guard.csi", "h");
    let at = mgr.paths().csi_staging_path("guard.csi", "h");
    let key = UniqueVolumeName::csi("guard.csi", "h");
    let mut record = VolData::load(&dir).unwrap().unwrap();
    let replace = |name: &str| {
        std::fs::rename(&at, dir.join(name)).unwrap();
        std::fs::create_dir(&at).unwrap();
        std::fs::write(at.join("sentinel"), b"other").unwrap();
    };
    replace("original");
    mgr.add_pod(&spec("b")).unwrap();
    wait_until("initial root rejected", || {
        last_error_contains(&mgr, &key, "rejected")
    })
    .await;
    if replace_again {
        replace("x");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            d.call_count(NODE_STAGE_VOLUME),
            1,
            "restaged onto a second conflicting root"
        );
        assert_eq!(
            VolData::load(&dir).unwrap().unwrap().stage_generation,
            record.stage_generation
        );
    }
    let mgr = if restart {
        drop(mgr);
        record.state = JournalState::TearingDown;
        record.store(&dir).unwrap();
        let mgr = manager(&root, in_process(&[&d]), &mounts);
        mgr.reconstruct().await.unwrap();
        mgr
    } else {
        mgr
    };
    mgr.remove_pod(&uid("b"));
    mgr.remove_pod(&uid("a"));
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("a"), T).await);
    drop(mgr.confirm_unowned_stages(&none()));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        d.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "unstaged a foreign mounted root"
    );
    assert_eq!(std::fs::read(at.join("sentinel")).unwrap(), b"other");
    assert!(last_error_contains(&mgr, &key, "rejected"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_07_unstage_never_uses_a_rejected_root() {
    conflicting_stage(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_07_a_second_replacement_is_still_foreign() {
    conflicting_stage(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_07_teardown_intent_cannot_bless_a_replacement_on_restart() {
    conflicting_stage(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_11_an_unreadable_pending_record_preserves_the_owed_walk() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let backend = in_process(&[&d]);
    let a = uid("a");
    let mgr1 = manager(&root, backend.clone(), &mounts);
    mgr1.add_pod(&local_policy_pod_of("a", "h-int", gid))
        .unwrap();
    mgr1.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    let ta = mgr1.paths().csi_publish_target(&a, "pv-h-int");
    drop(mgr1);

    // The crash: the bind is live, the walk owed (not started, or only
    // part done: `child` owned, `private` not yet).
    interrupt_publication(ta.parent().unwrap());
    let private = ta.join("private");
    std::fs::write(&private, b"x").unwrap();
    set_mode(&private, 0o600);
    set_mode(&ta.join("child"), 0o600);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    mgr2.reconstruct().await.unwrap();
    let file = ta.parent().unwrap().join("vol_data.json");
    let saved = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"{malformed").unwrap();
    mgr2.add_pod(&local_policy_pod_of("a", "h-int", gid))
        .unwrap();
    assert!(
        mgr2.wait_for_pod_volumes_mounted(&a, Duration::from_millis(1250))
            .await
            .is_err(),
        "handed off despite unreadable pending ownership"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"{malformed");
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    std::fs::write(&file, saved).unwrap();
    mgr2.wait_for_pod_volumes_mounted(&a, T).await.unwrap();
    assert_eq!(
        (mode_of(&ta.join("child")), mode_of(&private)),
        (0o660, 0o660),
        "the owed walk was skipped (its own pending bind counted as sharing)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_01_partial_refresh_keeps_the_other_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("mixed.csi", true, &mounts);
    let start = || manager(tmp.path(), in_process(&[&d]), &mounts);
    let partial = pod("p").with_volume("a", pv(d.name(), "a"));
    let full = partial.clone().with_volume("b", pv(d.name(), "b"));
    let p = uid("p");
    let mgr = start();
    mgr.add_pod(&full).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let file = mgr
        .paths()
        .csi_publish_target(&p, "pv-b")
        .parent()
        .unwrap()
        .join("vol_data.json");
    let bytes = std::fs::read(&file).unwrap();
    drop(mgr);
    for _ in 0..2 {
        let mgr = start();
        assert_eq!(mgr.reconstruct().await.unwrap().published, 2);
        mgr.update_pod_volumes(&partial).unwrap();
        let wanted = [("a".into(), "pv-a".into()), ("b".into(), "pv-b".into())].into();
        assert_eq!(mgr.complete_population(&wanted), Ok(true));
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            d.call_count(NODE_UNPUBLISH_VOLUME),
            0,
            "partial refresh released B"
        );
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&full).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_02_failed_first_intent_does_not_pin_teardown() {
    for staging in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("intent.csi", staging, &mounts);
        let mut cfg = config(tmp.path());
        cfg.initial_backoff = Duration::from_secs(4);
        cfg.max_backoff = cfg.initial_backoff;
        cfg.max_target_backoff = cfg.initial_backoff;
        let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
        let p = uid("p");
        let target = mgr.paths().csi_publish_target(&p, "pv-h");
        let dir = target.parent().unwrap();
        let obstruction = dir.join(".vol_data.json.tmp");
        std::fs::create_dir_all(&obstruction).unwrap();
        let key = UniqueVolumeName::csi(d.name(), "h");
        mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        wait_until("intent failure", || {
            mgr.volume_status(&key).is_some_and(|s| s.failures > 0)
        })
        .await;
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 0);
        std::fs::remove_dir(obstruction).unwrap();
        mgr.remove_pod(&p);
        assert!(
            mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_secs(1))
                .await,
            "undispatched publish pinned pod"
        );
        wait_volume_gone(&mgr, &key).await;
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), usize::from(staging));
        assert!(!dir.exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_05_late_loss_requires_fresh_attachment_preflight() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("late.csi", false, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let mgr = manager(tmp.path(), faults.clone(), &mounts);
    let p = uid("p");
    let key = UniqueVolumeName::csi(d.name(), "h");
    let mut c = csi_spec(d.name(), "h", "pv-h");
    c.requires_republish = true;
    c.attachable = Some(true);
    let report = [key.as_str().to_owned()];
    mgr.mark_volumes_reported_in_use(&report);
    mgr.add_pod(&pod("p").with_volume("v", VolumeSpec::Csi(Box::new(c.clone()))))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    mgr.mark_volumes_reported_in_use(&[]);
    faults.pause_preflight(&p, true);
    c.republish_generation = 1;
    mgr.add_pod(&pod("p").with_volume("v", VolumeSpec::Csi(Box::new(c))))
        .unwrap();
    wait_until("live refresh paused", || faults.pauses() > 0).await;
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    mounts.0.apply(&MountEvent::Unpublished {
        volume_id: "h".into(),
        path: target.to_string_lossy().into_owned(),
    });
    faults.pause_preflight(&p, false);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        d.call_count(NODE_PUBLISH_VOLUME),
        1,
        "live exemption survived target loss"
    );
    mgr.mark_volumes_reported_in_use(&report);
    wait_until("new setup after report", || {
        d.call_count(NODE_PUBLISH_VOLUME) >= 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_06_unstage_preserves_replaced_intent() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("swap.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    let key = UniqueVolumeName::csi(d.name(), "h");
    let dir = mgr.paths().csi_global_dir(d.name(), "h");
    let file = dir.join("vol_data.json");
    let mirror = mounts.0.clone();
    let saved = Arc::new(std::sync::Mutex::new(None));
    let hold = Arc::clone(&saved);
    d.set_mount_hook(move |ev| {
        mirror.apply(ev);
        if matches!(ev, MountEvent::Unstaged { .. }) {
            let mut j = VolData::load(&dir).unwrap().unwrap();
            assert_eq!(j.state, JournalState::TearingDown);
            *hold.lock().unwrap() = Some(j.clone());
            j.pv_name = "replacement".into();
            j.store(&dir).unwrap();
        }
    });
    mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    mgr.remove_pod(&p);
    wait_until("replacement written", || saved.lock().unwrap().is_some()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(file.exists(), "unstage erased replacement journal");
    assert!(mgr.csi_volumes_in_use().iter().any(|n| n == key.as_str()));
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    saved
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .store(file.parent().unwrap())
        .unwrap();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_07_mountless_stage_refuses_a_new_mount_after_failed_unstage() {
    for restart in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("bare.csi", true, &mounts);
        let mirror = mounts.0.clone();
        d.set_mount_hook(move |ev| {
            if !matches!(ev, MountEvent::Staged { .. }) {
                mirror.apply(ev);
            }
        });
        let start = || {
            let mut cfg = config(tmp.path());
            cfg.initial_backoff = Duration::from_millis(300);
            cfg.max_backoff = cfg.initial_backoff;
            manager_with(cfg, in_process(&[&d]), &mounts)
        };
        let mut mgr = start();
        let p = uid("p");
        let key = UniqueVolumeName::csi(d.name(), "h");
        mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let at = mgr.paths().csi_staging_path(d.name(), "h");
        let path = at.to_string_lossy().into_owned();
        d.inject(
            NODE_UNSTAGE_VOLUME,
            Fault::Fail(Code::Unavailable, "busy".into()),
        );
        mgr.remove_pod(&p);
        wait_until("first unstage failed", || {
            last_error_contains(&mgr, &key, "busy")
        })
        .await;
        mounts.0.apply(&MountEvent::Staged {
            volume_id: "other".into(),
            path: path.clone(),
        });
        if restart {
            drop(mgr);
            mgr = start();
            mgr.reconstruct().await.unwrap();
            mgr.complete_population(&none()).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            d.call_count(NODE_UNSTAGE_VOLUME),
            1,
            "retried against a replacement mount"
        );
        mounts.0.apply(&MountEvent::Unstaged {
            volume_id: "other".into(),
            path,
        });
        wait_volume_gone(&mgr, &key).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_08_conflicting_pod_journal_cannot_be_handed_off() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("uid.csi", false, &mounts);
    let start = || manager(tmp.path(), in_process(&[&d]), &mounts);
    let mgr = start();
    let p = uid("p");
    let full = pod("p").with_volume("v", pv(d.name(), "h"));
    mgr.add_pod(&full).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    let dir = target.parent().unwrap();
    drop(mgr);
    let old = VolData::load(dir).unwrap().unwrap();
    let mut wrong = old.clone();
    wrong.pod_uid = "different".into();
    wrong.store(dir).unwrap();
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&full).unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(400))
            .await
            .is_err(),
        "wrong UID handed off"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    assert_eq!(VolData::load(dir).unwrap(), Some(wrong));
    old.store(dir).unwrap();
    mgr.reconstruct().await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_09_repeat_scan_leaves_setup_directories_to_guarded_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("scan.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let bad = mgr.paths().csi_global_dir(d.name(), "bad");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join("vol_data.json"), b"{").unwrap();
    assert!(!mgr.reconstruct().await.unwrap().errors.is_empty());
    let p = uid("p");
    let at = mgr.paths().csi_staging_path(d.name(), "h");
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    for path in [&at, &target] {
        std::fs::create_dir_all(path).unwrap();
    }
    let scan = mgr.reconstruct().await.unwrap();
    assert!(
        scan.removed_stale_dirs.is_empty() && at.exists() && target.exists(),
        "repeat scan removed setup directories"
    );
    std::fs::remove_dir_all(bad).unwrap();
    mgr.reconstruct().await.unwrap();
    mgr.complete_population(&none()).unwrap();
    wait_until("stale directories reclaimed", || {
        !at.exists() && !target.exists()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_11_transient_root_capture_is_retryable() {
    for stage in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("capture.csi", true, &mounts);
        let start = || manager(tmp.path(), in_process(&[&d]), &mounts);
        let mgr = start();
        let p = uid("p");
        let full = pod("p").with_volume("v", pv(d.name(), "h"));
        mgr.add_pod(&full).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let at = if stage {
            mgr.paths().csi_staging_path(d.name(), "h")
        } else {
            mgr.paths().csi_publish_target(&p, "pv-h")
        };
        drop(mgr);
        let saved = tmp.path().join("saved");
        std::fs::rename(&at, &saved).unwrap();
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        std::fs::rename(&saved, &at).unwrap();
        assert!(
            mgr.reconstruction_synced().is_err(),
            "unreadable mounted root counted as synced"
        );
        mgr.reconstruct().await.unwrap();
        mgr.reconstruction_synced().unwrap();
        mgr.add_pod(&full).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_12_reflection_preserves_stage_retry_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("pace.csi", true, &mounts);
    let mut cfg = config(tmp.path());
    cfg.retry_rate = 1;
    cfg.retry_burst = 1;
    let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
    for _ in 0..20 {
        d.inject(
            NODE_STAGE_VOLUME,
            Fault::Fail(Code::Unavailable, "busy".into()),
        );
    }
    let mut names = Vec::new();
    for i in 0..4 {
        let h = format!("h{i}");
        names.push(UniqueVolumeName::csi(d.name(), &h).as_str().to_owned());
        mgr.add_pod(&pod(&h).with_volume("v", pv(d.name(), &h)))
            .unwrap();
    }
    wait_until("first stage retry", || d.call_count(NODE_STAGE_VOLUME) >= 5).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    mgr.mark_volumes_reported_in_use(&names);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        d.call_count(NODE_STAGE_VOLUME),
        5,
        "reflection discarded stage grants"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_08_inline_full_setup_rejects_a_different_recovered_handle() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("inline.csi", false, &mounts);
    let start = || manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("p");
    let inline = CsiVolumeSpec::from_inline(
        &rk_api_core::CSIVolumeSource {
            driver: d.name().to_owned(),
            ..Default::default()
        },
        &p,
        "v",
    );
    let full = pod("p").with_volume("v", VolumeSpec::Csi(Box::new(inline)));
    let mgr = start();
    mgr.add_pod(&full).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let target = mgr.paths().csi_publish_target(&p, "v");
    let dir = target.parent().unwrap();
    drop(mgr);
    let good = VolData::load(dir).unwrap().unwrap();
    let mut changed = good.clone();
    changed.volume_handle.push_str("-other");
    changed.store(dir).unwrap();
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&full).unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(350))
            .await
            .is_err()
    );
    assert!(mgr.pin_published(&p, "v").is_err());
    assert_eq!(VolData::load(dir).unwrap(), Some(changed));
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    good.store(dir).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    mgr.pin_published(&p, "v").unwrap();
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_05_deleted_inline_waits_for_derived_handle() {
    for setup in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("inline.csi", false, &mounts);
        let start = || manager(tmp.path(), in_process(&[&d]), &mounts);
        let p = uid("p");
        let inline = CsiVolumeSpec::from_inline(
            &rk_api_core::CSIVolumeSource {
                driver: d.name().to_owned(),
                ..Default::default()
            },
            &p,
            "v",
        );
        let full = pod("p").with_volume("v", VolumeSpec::Csi(Box::new(inline)));
        let mgr = start();
        mgr.add_pod(&full).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let target = mgr.paths().csi_publish_target(&p, "v");
        let dir = target.parent().unwrap();
        drop(mgr);
        let good = VolData::load(dir).unwrap().unwrap();
        let mut changed = good.clone();
        changed.volume_handle.push_str("-other");
        changed.store(dir).unwrap();
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        if setup {
            mgr.add_pod(&full).unwrap();
            assert!(
                mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(350))
                    .await
                    .is_err()
            );
        }
        mgr.remove_pod(&p);
        assert!(
            !mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_millis(350))
                .await
        );
        assert_eq!(
            d.call_count(NODE_UNPUBLISH_VOLUME),
            0,
            "wrong inline ID dispatched"
        );
        assert_eq!(VolData::load(dir).unwrap(), Some(changed));
        good.store(dir).unwrap();
        assert!(
            mgr.wait_for_pod_volumes_torn_down(&p, T).await,
            "inline repair pinned a deleted pod"
        );
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
        assert!(!dir.exists());
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_06_partial_temp_file_does_not_pin_teardown() {
    for staging in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("intent.csi", staging, &mounts);
        let mut cfg = config(tmp.path());
        cfg.initial_backoff = Duration::from_millis(400);
        cfg.max_backoff = cfg.initial_backoff;
        cfg.max_target_backoff = cfg.initial_backoff;
        let mgr = manager_with(cfg, in_process(&[&d]), &mounts);
        let p = uid("p");
        let target = mgr.paths().csi_publish_target(&p, "pv-h");
        let dir = target.parent().unwrap();
        let obstruction = dir.join(".vol_data.json.tmp");
        std::fs::create_dir_all(&obstruction).unwrap();
        let key = UniqueVolumeName::csi(d.name(), "h");
        mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        wait_until("intent failure", || {
            mgr.volume_status(&key).is_some_and(|s| s.failures > 0)
        })
        .await;
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 0);
        std::fs::remove_dir(&obstruction).unwrap();
        // Reproduce the partial layout left after create and a short write.
        std::fs::write(&obstruction, b"{").unwrap();
        let foreign = dir.join("unknown");
        std::fs::write(&foreign, b"keep").unwrap();
        mgr.remove_pod(&p);
        assert!(
            !mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_millis(150))
                .await
        );
        assert_eq!(std::fs::read(&foreign).unwrap(), b"keep");
        std::fs::remove_file(foreign).unwrap();
        assert!(
            mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_secs(2))
                .await,
            "partial temporary file pinned pod"
        );
        wait_volume_gone(&mgr, &key).await;
        assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), usize::from(staging));
        assert!(!dir.exists());
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_10_capture_then_loss_converges() {
    for stage in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("capture.csi", true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let start = || manager(tmp.path(), faults.clone(), &mounts);
        let mgr = start();
        let p = uid("p");
        let full = pod("p").with_volume("v", pv(d.name(), "h"));
        mgr.add_pod(&full).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        let at = if stage {
            mgr.paths().csi_staging_path(d.name(), "h")
        } else {
            mgr.paths().csi_publish_target(&p, "pv-h")
        };
        drop(mgr);
        let saved = tmp.path().join("saved");
        std::fs::rename(&at, &saved).unwrap();
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        faults.remount_stages(&mounts);
        mounts.0.apply(&MountEvent::Unpublished {
            volume_id: "h".into(),
            path: at.to_string_lossy().into_owned(),
        });
        std::fs::create_dir_all(&at).unwrap();
        assert!(
            mgr.reconstruction_synced().is_err(),
            "unreadable mounted root counted as synced"
        );
        mgr.reconstruct().await.unwrap();
        mgr.reconstruction_synced().unwrap();
        mgr.add_pod(&full).unwrap();
        assert!(
            mgr.wait_for_pod_volumes_mounted(&p, Duration::from_secs(2))
                .await
                .is_ok(),
            "lost root still unknown stage={stage}"
        );
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1 + usize::from(stage));
    }
}

fn r14_config(path: &Path) -> VolumeManagerConfig {
    let mut cfg = config(path);
    cfg.initial_backoff = Duration::from_millis(350);
    cfg.max_backoff = cfg.initial_backoff;
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_07_failed_restage_supersedes_old_teardown() {
    for sync in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("again.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let key = UniqueVolumeName::csi(d.name(), "h");
        let dir = mgr.paths().csi_global_dir(d.name(), "h");
        mgr.add_pod(&pod("one").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid("one"), T)
            .await
            .unwrap();
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "busy", 100);
        mgr.remove_pod(&uid("one"));
        wait_until("failed unstage", || d.call_count(NODE_UNSTAGE_VOLUME) > 0).await;
        if sync {
            mgr.durable_dirs().inject_failure(&dir, 1);
        }
        d.fail_next(NODE_STAGE_VOLUME, Code::Internal, "down", 100);
        mgr.add_pod(&pod("two").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        wait_until("new stage intent", || {
            VolData::load(&dir)
                .unwrap()
                .is_some_and(|j| j.state == JournalState::Pending)
        })
        .await;
        mgr.remove_pod(&uid("two"));
        d.clear_faults();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), wait_volume_gone(&mgr, &key))
                .await
                .is_ok(),
            "pending restage rejected as replacement"
        );
        assert!(!dir.exists());
        assert!(d.call_count(NODE_UNSTAGE_VOLUME) >= 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_08_lost_stage_cleanup_preserves_late_record() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = HookedMounts::default();
    let d = driver("late.csi", true, &mounts.inner);
    let mgr = VolumeManager::new(
        r14_config(tmp.path()),
        in_process(&[&d]),
        Arc::new(mounts.clone()),
    )
    .unwrap();
    let key = UniqueVolumeName::csi(d.name(), "h");
    let dir = mgr.paths().csi_global_dir(d.name(), "h");
    let file = dir.join("vol_data.json");
    mgr.add_pod(&pod("one").with_volume("v", pv(d.name(), "h")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("one"), T)
        .await
        .unwrap();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "busy", 100);
    mgr.remove_pod(&uid("one"));
    wait_until("failed unstage", || d.call_count(NODE_UNSTAGE_VOLUME) > 0).await;
    reboot(&mounts.inner);
    std::fs::remove_file(&file).unwrap();
    let changed = file.clone();
    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = ran.clone();
    mounts.arm(2, move || {
        std::fs::write(&changed, b"new record").unwrap();
        done.store(true, std::sync::atomic::Ordering::Release);
    });
    d.clear_faults();
    wait_until("last mount read", || {
        ran.load(std::sync::atomic::Ordering::Acquire)
    })
    .await;
    wait_until("cleanup attempted", || {
        mgr.volume_status(&key).is_none_or(|s| s.failures >= 2)
    })
    .await;
    assert!(file.exists(), "lost-stage cleanup erased late record");
    assert_eq!(std::fs::read(&file).unwrap(), b"new record");
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(mgr.csi_volumes_in_use().contains(&key.as_str().to_owned()));
    std::fs::remove_file(&file).unwrap();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_11_first_stage_requires_a_captured_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("first.csi", true, &mounts);
    let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "h");
    let dir = mgr.paths().csi_global_dir(d.name(), "h");
    let path = mgr.paths().csi_staging_path(d.name(), "h");
    let saved = tmp.path().join("saved");
    let (from, to, mirror) = (path.clone(), saved.clone(), mounts.0.clone());
    d.set_mount_hook(move |ev| {
        mirror.apply(ev);
        if matches!(ev, MountEvent::Staged { .. }) && !to.exists() {
            std::fs::rename(&from, &to).unwrap();
        }
    });
    mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
        .unwrap();
    wait_until("capture attempted", || {
        mgr.volume_status(&key)
            .is_some_and(|s| s.failures > 0 || s.global == GlobalMountState::Staged)
    })
    .await;
    assert_ne!(
        VolData::load(&dir).unwrap().unwrap().state,
        JournalState::Complete,
        "unstamped mount completed"
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 0);
    let mirror = mounts.0.clone();
    d.set_mount_hook(move |ev| mirror.apply(ev));
    std::fs::rename(saved, path).unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("p"), T)
        .await
        .unwrap();
    assert!(
        VolData::load(&dir)
            .unwrap()
            .unwrap()
            .stage_generation
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_12_restarted_unstage_recovers_lost_intent() {
    for lost in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("retry.csi", true, &mounts);
        let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let mgr = start();
        let key = UniqueVolumeName::csi(d.name(), "h");
        let dir = mgr.paths().csi_global_dir(d.name(), "h");
        mgr.add_pod(&pod("one").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid("one"), T)
            .await
            .unwrap();
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "busy", 100);
        mgr.remove_pod(&uid("one"));
        wait_until("failed unstage", || d.call_count(NODE_UNSTAGE_VOLUME) > 0).await;
        drop(mgr);
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
        assert_eq!(mgr.complete_population(&none()), Ok(true));
        wait_until("failed retry", || d.call_count(NODE_UNSTAGE_VOLUME) > 1).await;
        if lost {
            reboot(&mounts);
        } else {
            mgr.durable_dirs().inject_failure(&dir, 1);
        }
        std::fs::remove_file(dir.join("vol_data.json")).unwrap();
        d.clear_faults();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), wait_volume_gone(&mgr, &key))
                .await
                .is_ok(),
            "restarted teardown stranded after journal loss"
        );
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), if lost { 2 } else { 3 });
        assert!(!dir.exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_13_first_completion_rechecks_full_identity() {
    for lifecycle in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("id.csi", false, &mounts);
        let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
        let target = mgr.paths().csi_publish_target(&uid("p"), "pv-h");
        let dir = target.parent().unwrap().to_owned();
        let (mirror, at) = (mounts.0.clone(), dir.clone());
        let saved = Arc::new(std::sync::Mutex::new(None));
        let hold = saved.clone();
        d.set_mount_hook(move |ev| {
            mirror.apply(ev);
            if matches!(ev, MountEvent::Published { .. }) && hold.lock().unwrap().is_none() {
                let mut j = VolData::load(&at).unwrap().unwrap();
                let original = j.clone();
                if lifecycle {
                    j.volume_lifecycle_mode = "Ephemeral".into();
                } else {
                    j.spec_vol_id = "wrong".into();
                }
                j.store(&at).unwrap();
                *hold.lock().unwrap() = Some((original, j));
            }
        });
        mgr.add_pod(&pod("p").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        wait_until("record changed", || saved.lock().unwrap().is_some()).await;
        assert!(
            mgr.wait_for_pod_volumes_mounted(&uid("p"), Duration::from_millis(300))
                .await
                .is_err(),
            "contradictory first journal completed"
        );
        assert!(mgr.pin_published(&uid("p"), "v").is_err());
        let (original, changed) = saved.lock().unwrap().clone().unwrap();
        assert_eq!(VolData::load(&dir).unwrap(), Some(changed));
        original.store(&dir).unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid("p"), T)
            .await
            .unwrap();
        mgr.pin_published(&uid("p"), "v").unwrap();
        mgr.remove_pod(&uid("p"));
        assert!(mgr.wait_for_pod_volumes_torn_down(&uid("p"), T).await);
    }
}

fn pv_with_uid(driver: &str, handle: &str, pv_uid: &str) -> VolumeSpec {
    let mut spec = pv(driver, handle);
    if let VolumeSpec::Csi(c) = &mut spec {
        c.pv_uid = (!pv_uid.is_empty()).then(|| pv_uid.to_owned());
    }
    spec
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_01_pv_uid_persists_across_stage_restart_and_lost_intent() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("uid.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let mgr = start();
    let key = UniqueVolumeName::csi(d.name(), "h");
    let gdir = mgr.paths().csi_global_dir(d.name(), "h");
    let pdir = mgr
        .paths()
        .pod_volume_dir(&uid("one"), VolumePlugin::Csi, "pv-h");

    // New journal carries rkPvUID while keeping rkFormat = 1.
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("one"), T)
        .await
        .unwrap();
    let g = VolData::load(&gdir).unwrap().unwrap();
    let p = VolData::load(&pdir).unwrap().unwrap();
    assert_eq!(g.format, 1);
    assert_eq!(g.pv_uid, "uid-1");
    assert_eq!(p.pv_uid, "uid-1");

    // Failed unstage + cold restart preserves pv_uid in RecoveredVolume and stage state.
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "busy", 100);
    mgr.remove_pod(&uid("one"));
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("one"), T).await);
    wait_until("failed unstage", || d.call_count(NODE_UNSTAGE_VOLUME) > 0).await;
    drop(mgr);

    let mgr = start();
    let report = mgr.reconstruct().await.unwrap();
    let rec = report
        .volumes
        .iter()
        .find(|v| v.driver == d.name() && v.volume_handle == "h")
        .expect("recovered volume");
    assert_eq!(rec.pv_names, BTreeSet::from(["pv-h".to_owned()]));
    assert_eq!(rec.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
    assert!(!rec.unnamed);

    // Lost intent after cold restart recreates TearingDown with rkPvUID intact.
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    assert_eq!(mgr.complete_population(&none()), Ok(true));
    wait_until("failed retry", || d.call_count(NODE_UNSTAGE_VOLUME) > 1).await;
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
    wait_until("recreated intent", || {
        VolData::load(&gdir).unwrap().is_some()
    })
    .await;
    let recreated = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(recreated.state, JournalState::TearingDown);
    assert_eq!(recreated.pv_uid, "uid-1");

    // Incompatible PV UID cannot overwrite or reuse the held stage journal.
    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h", "uid-2")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
            .await
            .is_err(),
        "incompatible PV UID reused held stage"
    );
    assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "uid-1");
    mgr.remove_pod(&uid("two"));
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);

    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_01_old_format1_without_uid_loads_and_foreign_stays_held() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("compat.csi", false, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let p = uid("old");
    let target = mgr.paths().csi_publish_target(&p, "pv-h");
    let dir = target.parent().unwrap().to_owned();
    std::fs::create_dir_all(&target).unwrap();
    let legacy_json = serde_json::json!({
        "driverName": d.name(),
        "volumeHandle": "h",
        "specVolID": "pv-h",
        "podUID": "old",
        "nodeName": "node-a",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": "pv-h",
        "rkState": "complete",
        "rkFormat": 1,
        "rkEverCompleted": true
    });
    std::fs::write(dir.join("vol_data.json"), legacy_json.to_string()).unwrap();

    // Also place a foreign format (rkFormat = 0) sibling record to verify it stays held.
    let foreign_p = uid("foreign");
    let ftarget = mgr.paths().csi_publish_target(&foreign_p, "pv-f");
    let fdir = ftarget.parent().unwrap().to_owned();
    std::fs::create_dir_all(&ftarget).unwrap();
    let foreign_json = serde_json::json!({
        "driverName": d.name(),
        "volumeHandle": "hf",
        "specVolID": "pv-f",
        "podUID": "foreign",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": "pv-f",
        "rkState": "complete",
        "rkFormat": 0
    });
    std::fs::write(fdir.join("vol_data.json"), foreign_json.to_string()).unwrap();

    let report = mgr.reconstruct().await.unwrap();
    let rec = report
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h")
        .expect("old format1 recovered");
    assert_eq!(rec.pv_names, BTreeSet::from(["pv-h".to_owned()]));
    assert!(rec.pv_uids.is_empty(), "absent UID must not be invented");
    assert_eq!(report.foreign_records, vec![fdir.clone()]);

    // Empty pv_uid is omitted on serialization.
    let loaded = VolData::load(&dir).unwrap().unwrap();
    assert!(loaded.pv_uid.is_empty());
    let serialized = serde_json::to_string(&loaded).unwrap();
    assert!(!serialized.contains("rkPvUID"));

    // Live setup with known UID succeeds on the old rkFormat=1 record and records rkPvUID.
    mgr.add_pod(&pod("old").with_volume("v", pv_with_uid(d.name(), "h", "uid-compat")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(VolData::load(&dir).unwrap().unwrap().pv_uid, "uid-compat");
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_02_reconstruct_tracks_unnamed_pods_and_stage_independently() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("mix.csi", false, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    let named_p = uid("named");
    let unnamed_p = uid("unnamed");
    let n_dir = mgr
        .paths()
        .pod_volume_dir(&named_p, VolumePlugin::Csi, "pv-a");
    let u_dir = mgr
        .paths()
        .pod_volume_dir(&unnamed_p, VolumePlugin::Csi, "pv-b");
    std::fs::create_dir_all(n_dir.join("mount")).unwrap();
    std::fs::create_dir_all(u_dir.join("mount")).unwrap();
    VolData {
        driver_name: d.name().into(),
        volume_handle: "shared".into(),
        spec_vol_id: "pv-a".into(),
        pod_uid: "named".into(),
        pv_name: "pv-a".into(),
        pv_uid: "uid-a".into(),
        volume_lifecycle_mode: "Persistent".into(),
        state: JournalState::Complete,
        ..VolData::default()
    }
    .store(&n_dir)
    .unwrap();
    VolData {
        driver_name: d.name().into(),
        volume_handle: "shared".into(),
        spec_vol_id: "pv-b".into(),
        pod_uid: "unnamed".into(),
        pv_name: String::new(),
        pv_uid: String::new(),
        volume_lifecycle_mode: "Persistent".into(),
        state: JournalState::Pending,
        ..VolData::default()
    }
    .store(&u_dir)
    .unwrap();

    let report = mgr.reconstruct().await.unwrap();
    let rec = report
        .volumes
        .iter()
        .find(|v| v.volume_handle == "shared")
        .expect("mixed recovered");
    assert_eq!(rec.pv_names, BTreeSet::from(["pv-a".to_owned()]));
    assert_eq!(rec.pv_uids, BTreeSet::from(["uid-a".to_owned()]));
    assert!(rec.unnamed);
    assert!(!rec.unnamed_stage);
    assert_eq!(rec.unnamed_pods, BTreeSet::from([unnamed_p.clone()]));
    assert_eq!(rec.pods, BTreeSet::from([named_p, unnamed_p]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_03_stale_global_retries_after_transient_error() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("stale.csi", true, &mounts);
    let mgr = manager(tmp.path(), in_process(&[&d]), &mounts);
    mgr.reconstruct().await.unwrap();

    // Seed two journal-less global directories on a second (runtime) scan:
    // one manager-owned layout that suffers a transient unreadable error, and
    // one with an unexpected foreign file that must be preserved untouched.
    let stale_dir = mgr.paths().csi_global_dir(d.name(), "stale-retry");
    let foreign_dir = mgr.paths().csi_global_dir(d.name(), "stale-foreign");
    std::fs::create_dir_all(stale_dir.join("globalmount")).unwrap();
    std::fs::write(stale_dir.join(".vol_data.json.tmp"), b"{").unwrap();
    std::fs::create_dir_all(foreign_dir.join("globalmount")).unwrap();
    let keep = foreign_dir.join("keep.txt");
    std::fs::write(&keep, b"preserve").unwrap();

    mgr.reconstruct().await.unwrap();

    // Inject both a transient mount obstruction (works under any UID) and a
    // transient permission error when non-root before population completes.
    let stale_mount = stale_dir.join("globalmount");
    mounts.0.apply(&MountEvent::Staged {
        volume_id: "stale-retry".into(),
        path: stale_mount.to_string_lossy().into_owned(),
    });
    let root_user =
        std::fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0);
    if !root_user {
        std::fs::set_permissions(&stale_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    mgr.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(stale_dir.exists(), "obstructed dir should still exist");
    if !root_user {
        std::fs::set_permissions(&stale_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "stale-retry".into(),
        path: stale_mount.to_string_lossy().into_owned(),
    });

    // Without another full reconstruct(), the deferred cleanup queue retries
    // and removes the stale manager layout while preserving the foreign file.
    wait_until("stale global removed after retry", || !stale_dir.exists()).await;
    assert_eq!(std::fs::read(&keep).unwrap(), b"preserve");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_01_live_republish_promotes_legacy_journals_with_known_uid() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16a.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);

    // 1. Mount with legacy empty-UID spec (rkFormat = 1, no rkPvUID).
    let mgr = start();
    let p = uid("one");
    let gdir = mgr.paths().csi_global_dir(d.name(), "h");
    let pdir = mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, "pv-h");
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h", "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let orig_g = VolData::load(&gdir).unwrap().unwrap();
    let orig_p = VolData::load(&pdir).unwrap().unwrap();
    assert_eq!(orig_g.format, 1);
    assert!(orig_g.pv_uid.is_empty());
    assert!(orig_p.pv_uid.is_empty());
    assert!(orig_p.ever_completed);
    drop(mgr);

    // 2. Cold restart and live republish carrying proven pv_uid = "uid-1".
    // Inject a transient durable sync failure on gdir first to verify failed
    // writes hold conservatively and retry cleanly without losing fields.
    let mgr = start();
    let report = mgr.reconstruct().await.unwrap();
    let rec = report
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h")
        .expect("legacy volume recovered");
    assert!(rec.pv_uids.is_empty());
    mgr.durable_dirs().inject_failure(&gdir, 1);
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();

    let prom_g = VolData::load(&gdir).unwrap().unwrap();
    let prom_p = VolData::load(&pdir).unwrap().unwrap();
    assert_eq!(prom_g.format, 1);
    assert_eq!(prom_g.pv_uid, "uid-1");
    assert_eq!(prom_g.state, JournalState::Complete);
    assert_eq!(prom_g.stage_mounted, orig_g.stage_mounted);
    assert_eq!(prom_g.stage_mount_required, orig_g.stage_mount_required);
    assert_eq!(prom_g.stage_generation, orig_g.stage_generation);
    assert_eq!(prom_p.format, 1);
    assert_eq!(prom_p.pv_uid, "uid-1");
    assert_eq!(prom_p.state, JournalState::Complete);
    assert!(prom_p.ever_completed);
    assert_eq!(prom_p.staging_path, orig_p.staging_path);
    drop(mgr);

    // 3. Conflicting stale spec UID is refused without rewriting either journal.
    let mgr = start();
    let report2 = mgr.reconstruct().await.unwrap();
    let rec2 = report2
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h")
        .expect("promoted volume recovered");
    assert_eq!(rec2.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h", "uid-2")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&p, Duration::from_millis(350))
            .await
            .is_err(),
        "conflicting spec UID succeeded on promoted live record"
    );
    assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "uid-1");
    assert_eq!(VolData::load(&pdir).unwrap().unwrap().pv_uid, "uid-1");
    drop(mgr);

    // 4. Unnamed legacy holder (empty pv_name) is never promoted with a UID.
    let mgr = start();
    let u = uid("unnamed-live");
    let ugdir = mgr.paths().csi_global_dir(d.name(), "h-un");
    let updir = mgr.paths().pod_volume_dir(&u, VolumePlugin::Csi, "pv-h-un");
    mgr.add_pod(&pod("unnamed-live").with_volume("v", pv_with_uid(d.name(), "h-un", "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&u, T).await.unwrap();
    drop(mgr);
    let mut ug = VolData::load(&ugdir).unwrap().unwrap();
    ug.pv_name.clear();
    ug.pv_uid.clear();
    ug.store(&ugdir).unwrap();
    let mut up = VolData::load(&updir).unwrap().unwrap();
    up.pv_name.clear();
    up.pv_uid.clear();
    up.store(&updir).unwrap();

    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&pod("unnamed-live").with_volume("v", pv_with_uid(d.name(), "h-un", "uid-u")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&u, T).await.unwrap();
    assert!(
        VolData::load(&ugdir).unwrap().unwrap().pv_uid.is_empty(),
        "unnamed global record must not be promoted"
    );
    assert!(
        VolData::load(&updir).unwrap().unwrap().pv_uid.is_empty(),
        "unnamed pod record must not be promoted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_01_legacy_global_learns_known_pod_uid_before_last_unpublish() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16b.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "h");

    // Arm B: legacy global stage (no rkPvUID) + known pod journal (uid-1).
    let mgr = start();
    let p1 = uid("one");
    let gdir = mgr.paths().csi_global_dir(d.name(), "h");
    let pdir = mgr.paths().pod_volume_dir(&p1, VolumePlugin::Csi, "pv-h");
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    drop(mgr);

    // Clear ONLY global rkPvUID, preserving pod journal's uid-1.
    let mut g = VolData::load(&gdir).unwrap().unwrap();
    let orig_gen = g.stage_generation;
    let orig_req = g.stage_mount_required;
    g.pv_uid.clear();
    g.store(&gdir).unwrap();
    assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());
    assert_eq!(VolData::load(&pdir).unwrap().unwrap().pv_uid, "uid-1");

    // Cold restart #1 with unstage withheld; inject 1 sync failure on gdir
    // before last unpublish to ensure pod journal stays until global promotion succeeds.
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    let report1 = mgr.reconstruct().await.unwrap();
    let rec1 = report1
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h")
        .expect("mixed recovered");
    assert_eq!(rec1.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
    mgr.durable_dirs().inject_failure(&gdir, 1);
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_until("failed unstage", || d.call_count(NODE_UNSTAGE_VOLUME) > 0).await;
    drop(mgr);

    // Global TearingDown journal must have conserved uid-1 before pod journal vanished.
    let settled = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(settled.format, 1);
    assert_eq!(settled.state, JournalState::TearingDown);
    assert_eq!(settled.pv_uid, "uid-1");
    assert_eq!(settled.stage_generation, orig_gen);
    assert!(settled.stage_mount_required || !orig_req);
    assert!(!pdir.exists());

    // Cold restart #2: only the global TearingDown journal remains.
    let mgr = start();
    let report2 = mgr.reconstruct().await.unwrap();
    let rec2 = report2
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h")
        .expect("held stage recovered after 2nd cold restart");
    assert_eq!(rec2.pv_names, BTreeSet::from(["pv-h".to_owned()]));
    assert_eq!(rec2.pv_uids, BTreeSet::from(["uid-1".to_owned()]));

    // Incompatible uid-2 is refused without overwriting global journal.
    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h", "uid-2")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
            .await
            .is_err(),
        "recreated uid-2 admitted onto legacy-promoted held stage"
    );
    assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "uid-1");
    mgr.remove_pod(&uid("two"));

    // Same uid-1 successor succeeds, then clears cleanly once faults lift.
    mgr.add_pod(&pod("three").with_volume("v", pv_with_uid(d.name(), "h", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&uid("three"), T)
        .await
        .unwrap();
    d.clear_faults();
    mgr.remove_pod(&uid("three"));
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("three"), T).await);
    mgr.confirm_unowned_stages(&none());
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_02_disagreeing_pod_uids_do_not_promote_legacy_global() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16dis.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);

    // Disagreement guard: two pods with conflicting UIDs on a legacy global stage
    // must NOT promote either UID when the last pod unpublishes.
    let mgr = start();
    let pa = uid("dis-a");
    let pb = uid("dis-b");
    let dgdir = mgr.paths().csi_global_dir(d.name(), "h-dis");
    let padir = mgr
        .paths()
        .pod_volume_dir(&pa, VolumePlugin::Csi, "pv-h-dis");
    let pbdir = mgr
        .paths()
        .pod_volume_dir(&pb, VolumePlugin::Csi, "pv-h-dis");
    mgr.add_pod(&pod("dis-a").with_volume("v", pv_with_uid(d.name(), "h-dis", "uid-1")))
        .unwrap();
    mgr.add_pod(&pod("dis-b").with_volume("v", pv_with_uid(d.name(), "h-dis", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);

    let mut dg = VolData::load(&dgdir).unwrap().unwrap();
    dg.pv_uid.clear();
    dg.store(&dgdir).unwrap();
    let mut dp = VolData::load(&pbdir).unwrap().unwrap();
    dp.pv_uid = "uid-2".into();
    dp.store(&pbdir).unwrap();
    assert_eq!(VolData::load(&padir).unwrap().unwrap().pv_uid, "uid-1");

    let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    let rep_dis = mgr.reconstruct().await.unwrap();
    let rec_dis = rep_dis
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h-dis")
        .expect("disagreeing recovered");
    assert_eq!(
        rec_dis.pv_uids,
        BTreeSet::from(["uid-1".to_owned(), "uid-2".to_owned()])
    );
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_until("disagreement unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
    })
    .await;
    assert!(
        VolData::load(&dgdir).unwrap().unwrap().pv_uid.is_empty(),
        "conflicting pod UIDs must not promote either UID into legacy global stage"
    );
    d.clear_faults();
    wait_volume_gone(&mgr, &UniqueVolumeName::csi(d.name(), "h-dis")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_03_failed_publish_conserves_known_uid_across_teardown_and_restart() {
    for live_variant in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16fp.csi", true, &mounts);
        let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let handle = if live_variant { "h-lv" } else { "h-nl" };
        let pv_name = format!("pv-{handle}");
        let key = UniqueVolumeName::csi(d.name(), handle);

        let mgr = start();
        let p = uid("one");
        let gdir = mgr.paths().csi_global_dir(d.name(), handle);
        let pdir = mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, &pv_name);
        let target = mgr.paths().csi_publish_target(&p, &pv_name);
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), handle, "")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());
        assert!(VolData::load(&pdir).unwrap().unwrap().pv_uid.is_empty());
        drop(mgr);

        if !live_variant {
            // Leave staging mounted while removing only the pod target so
            // restart takes the non-live prepare_publish path.
            mounts.0.apply(&MountEvent::Unpublished {
                volume_id: handle.into(),
                path: target.to_string_lossy().into_owned(),
            });
        }

        let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
        d.fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "pub-down", 100);
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), handle, "uid-1")))
            .unwrap();
        wait_until("failed publish attempted", || {
            d.call_count(NODE_PUBLISH_VOLUME) > pubs_before
        })
        .await;
        assert_eq!(
            VolData::load(&pdir).unwrap().unwrap().pv_uid,
            "uid-1",
            "pod journal must conserve uid-1 before failed NodePublishVolume (live={live_variant})"
        );

        let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        mgr.remove_pod(&p);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        mgr.mark_desired_state_populated();
        assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
        wait_until("failed unstage", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
        })
        .await;
        drop(mgr);

        let settled = VolData::load(&gdir).unwrap().unwrap();
        assert_eq!(settled.state, JournalState::TearingDown);
        assert_eq!(
            settled.pv_uid, "uid-1",
            "global journal lost uid-1 after failed publish + teardown (live={live_variant})"
        );
        assert!(!pdir.exists());

        // Second cold restart: reject uid-2, admit uid-1, release cleanly.
        d.clear_faults();
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        let mgr = start();
        let report = mgr.reconstruct().await.unwrap();
        let rec = report
            .volumes
            .iter()
            .find(|v| v.volume_handle == handle)
            .expect("held stage after 2nd restart");
        assert_eq!(rec.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
        mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), handle, "uid-2")))
            .unwrap();
        assert!(
            mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
                .await
                .is_err()
        );
        mgr.remove_pod(&uid("two"));
        mgr.add_pod(&pod("three").with_volume("v", pv_with_uid(d.name(), handle, "uid-1")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid("three"), T)
            .await
            .unwrap();
        d.clear_faults();
        mgr.remove_pod(&uid("three"));
        assert!(mgr.wait_for_pod_volumes_torn_down(&uid("three"), T).await);
        mgr.confirm_unowned_stages(&none());
        wait_volume_gone(&mgr, &key).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_04_conflicting_uid_on_rescan_or_second_reconstruct_clears_inferred_stage_uid() {
    for via_rescan in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16cm.csi", true, &mounts);
        let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let handle = if via_rescan { "h-rs" } else { "h-rr" };
        let pv_name = format!("pv-{handle}");
        let key = UniqueVolumeName::csi(d.name(), handle);

        let mgr = start();
        let pa = uid("pa");
        let pb = uid("pb");
        let gdir = mgr.paths().csi_global_dir(d.name(), handle);
        let pbdir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, &pv_name);
        mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), handle, "uid-1")))
            .unwrap();
        mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), handle, "uid-1")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
        mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
        drop(mgr);

        // Clear global rkPvUID, save pod B journal with conflicting uid-2, and
        // replace pod B's vol_data.json with a directory (deterministic EISDIR).
        let mut g = VolData::load(&gdir).unwrap().unwrap();
        g.pv_uid.clear();
        g.store(&gdir).unwrap();
        let mut pb_j = VolData::load(&pbdir).unwrap().unwrap();
        pb_j.pv_uid = "uid-2".into();
        let pb_file = pbdir.join("vol_data.json");
        std::fs::remove_file(&pb_file).unwrap();
        std::fs::create_dir(&pb_file).unwrap();

        let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        let mgr = start();
        let rep1 = mgr.reconstruct().await.unwrap();
        assert!(!rep1.unreadable_dirs.is_empty());
        let rec1 = rep1
            .volumes
            .iter()
            .find(|v| v.volume_handle == handle)
            .expect("pass 1 volume");
        assert_eq!(rec1.pv_uids, BTreeSet::from(["uid-1".to_owned()]));

        // In the via_rescan arm, populate while pod B is STILL unreadable so
        // pod A tries to unpublish first and must stay held until rescan sees pod B.
        if via_rescan {
            mgr.mark_desired_state_populated();
            tokio::time::sleep(Duration::from_millis(250)).await;
            let padir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, &pv_name);
            assert!(
                padir.exists(),
                "final known pod journal erased while unreadable hold still existed"
            );
            assert!(
                VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty(),
                "legacy global journal promoted while unreadable hold still existed"
            );
        }

        // Restore pod B's conflicting uid-2 journal.
        std::fs::remove_dir(&pb_file).unwrap();
        pb_j.store(&pbdir).unwrap();

        if !via_rescan {
            let rep2 = mgr.reconstruct().await.unwrap();
            let rec2 = rep2
                .volumes
                .iter()
                .find(|v| v.volume_handle == handle)
                .expect("pass 2 volume");
            assert_eq!(
                rec2.pv_uids,
                BTreeSet::from(["uid-1".to_owned(), "uid-2".to_owned()])
            );
            mgr.mark_desired_state_populated();
        }
        assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
        assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
        if via_rescan {
            let rescanned = mgr.take_rescanned_volumes();
            assert!(
                rescanned
                    .iter()
                    .any(|v| v.volume_handle == handle && v.pv_uids.contains("uid-2")),
                "rescanned conflicting pod UID must be surfaced for Gate: {rescanned:?}"
            );
        }
        assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
        wait_until("conflict unstage attempted", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
        })
        .await;
        assert!(
            VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty(),
            "conflicting UID on pass 2 / rescan promoted stale inferred UID (via_rescan={via_rescan})"
        );
        d.clear_faults();
        wait_volume_gone(&mgr, &key).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_05_unrelated_unreadable_hold_retains_pod_uid_then_promotes_on_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16uh.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let k1 = UniqueVolumeName::csi(d.name(), "h1");

    // Volume 1: legacy global (empty rkPvUID) + pod A (uid-1).
    // Volume 2 (unrelated): pod U whose vol_data.json is unreadable on startup.
    let mgr = start();
    let pa = uid("pa");
    let pu = uid("pu");
    let g1 = mgr.paths().csi_global_dir(d.name(), "h1");
    let pa_dir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, "pv-h1");
    let pu_dir = mgr.paths().pod_volume_dir(&pu, VolumePlugin::Csi, "pv-h2");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
        .unwrap();
    mgr.add_pod(&pod("pu").with_volume("v", pv_with_uid(d.name(), "h2", "uid-u")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pu, T).await.unwrap();
    drop(mgr);

    let mut g = VolData::load(&g1).unwrap().unwrap();
    g.pv_uid.clear();
    g.store(&g1).unwrap();
    let pu_j = VolData::load(&pu_dir).unwrap().unwrap();
    let pu_file = pu_dir.join("vol_data.json");
    std::fs::remove_file(&pu_file).unwrap();
    std::fs::create_dir(&pu_file).unwrap();

    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    let rep = mgr.reconstruct().await.unwrap();
    assert!(!rep.unreadable_dirs.is_empty());
    mgr.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        pa_dir.exists(),
        "sole pod evidence for h1 erased while unrelated unreadable hold active"
    );
    assert!(VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty());

    // Clear the unrelated unreadable hold; no conflict on h1 -> pod A tears
    // down and durably promotes uid-1 into h1's global journal.
    std::fs::remove_dir(&pu_file).unwrap();
    pu_j.store(&pu_dir).unwrap();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pu, T).await);
    mgr.confirm_unowned_stages(&none());
    wait_until("h1 unstage attempted", || {
        VolData::load(&g1)
            .unwrap()
            .is_some_and(|j| j.state == JournalState::TearingDown)
    })
    .await;
    assert_eq!(VolData::load(&g1).unwrap().unwrap().pv_uid, "uid-1");
    drop(mgr);

    // Cold restart #2 sees uid-1 on h1, rejects uid-2, admits uid-1.
    let mgr = start();
    let rep2 = mgr.reconstruct().await.unwrap();
    let rec1 = rep2
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h1")
        .expect("h1 recovered");
    assert_eq!(rec1.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h1", "uid-2")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
            .await
            .is_err()
    );
    mgr.remove_pod(&uid("two"));
    d.clear_faults();
    mgr.mark_desired_state_populated();
    mgr.confirm_unowned_stages(&none());
    wait_volume_gone(&mgr, &k1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_05_empty_uid_restage_does_not_mark_inferred_uid_durable() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16es.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    faults.remount_stages(&mounts);
    let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "hs");

    let mgr = start();
    let pa = uid("pa");
    let pb = uid("pb");
    let gdir = mgr.paths().csi_global_dir(d.name(), "hs");
    let staging = mgr.paths().csi_staging_path(d.name(), "hs");
    let pbdir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hs");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hs", "uid-1")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), "hs", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);

    let mut g = VolData::load(&gdir).unwrap().unwrap();
    g.pv_uid.clear();
    g.store(&gdir).unwrap();
    let mut pb_j = VolData::load(&pbdir).unwrap().unwrap();
    pb_j.pv_uid = "uid-2".into();
    let pb_file = pbdir.join("vol_data.json");
    std::fs::remove_file(&pb_file).unwrap();
    std::fs::create_dir(&pb_file).unwrap();
    // Drop staging mount so Op::Stage runs with empty spec.pv_uid.
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "hs".into(),
        path: staging.to_string_lossy().into_owned(),
    });

    let stages_before = d.call_count(NODE_STAGE_VOLUME);
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hs", "")))
        .unwrap();
    wait_until("empty-uid restage completed", || {
        d.call_count(NODE_STAGE_VOLUME) > stages_before
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());

    // Now reveal conflicting pod B (uid-2) and tear down both with withheld unstage.
    std::fs::remove_dir(&pb_file).unwrap();
    pb_j.store(&pbdir).unwrap();
    mgr.reconstruct().await.unwrap();
    let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    mgr.remove_pod(&pa);
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    mgr.confirm_unowned_stages(&none());
    wait_until("empty-uid restage unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
    })
    .await;
    assert!(
        VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty(),
        "empty-UID Op::Stage wrongly marked inferred uid-1 durable"
    );
    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_06_pre_prepare_hold_and_cancel_conserves_legacy_named_uid() {
    for mode in ["preflight_hold", "cancel_immediate", "unnamed_guard"] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16pp.csi", true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
        let handle = format!("h-{mode}");
        let pv_name = format!("pv-{handle}");
        let key = UniqueVolumeName::csi(d.name(), &handle);
        let p = uid("one");

        let mgr = start();
        let gdir = mgr.paths().csi_global_dir(d.name(), &handle);
        let pdir = mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, &pv_name);
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), &handle, "")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        drop(mgr);

        if mode == "unnamed_guard" {
            let mut g = VolData::load(&gdir).unwrap().unwrap();
            g.pv_name.clear();
            g.pv_uid.clear();
            g.store(&gdir).unwrap();
            let mut pj = VolData::load(&pdir).unwrap().unwrap();
            pj.pv_name.clear();
            pj.pv_uid.clear();
            pj.store(&pdir).unwrap();
        }
        if mode == "preflight_hold" {
            faults
                .held_pods
                .lock()
                .unwrap()
                .insert("one".into(), Duration::ZERO);
        } else if mode == "cancel_immediate" {
            faults.paused.lock().unwrap().insert("one".into());
        }

        let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
        let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), &handle, "uid-1")))
            .unwrap();
        if mode == "preflight_hold" {
            wait_until("preflight held", || faults.holds() > 0).await;
            assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
            wait_until("pod journal promoted on hold", || {
                VolData::load(&pdir).unwrap().unwrap().pv_uid == "uid-1"
            })
            .await;
        } else if mode == "cancel_immediate" {
            wait_until("preflight paused", || {
                faults.pauses.load(std::sync::atomic::Ordering::SeqCst) > 0
            })
            .await;
            assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
        }
        mgr.remove_pod(&p);
        faults.paused.lock().unwrap().clear();
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        if mode != "unnamed_guard" {
            assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
        }
        mgr.mark_desired_state_populated();
        assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
        wait_until("unstage attempted", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
        })
        .await;
        drop(mgr);

        let settled = VolData::load(&gdir).unwrap().unwrap();
        assert_eq!(settled.state, JournalState::TearingDown);
        if mode == "unnamed_guard" {
            assert!(
                settled.pv_uid.is_empty(),
                "unnamed legacy holder must never adopt spec UID"
            );
        } else {
            assert_eq!(
                settled.pv_uid, "uid-1",
                "global journal lost uid-1 on pre-prepare hold/cancel ({mode})"
            );
            faults.held_pods.lock().unwrap().clear();
            let mgr = start();
            let rep = mgr.reconstruct().await.unwrap();
            let rec = rep
                .volumes
                .iter()
                .find(|v| v.volume_handle == handle)
                .expect("held stage after 2nd restart");
            assert_eq!(rec.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
            mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), &handle, "uid-2")))
                .unwrap();
            assert!(
                mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
                    .await
                    .is_err()
            );
            mgr.remove_pod(&uid("two"));
            d.clear_faults();
            mgr.mark_desired_state_populated();
            mgr.confirm_unowned_stages(&none());
            wait_volume_gone(&mgr, &key).await;
        }
    }
}

#[derive(Clone)]
struct ReplacedPreflight {
    inner: InProcess,
    refusals: Arc<std::sync::atomic::AtomicUsize>,
    msg: Arc<str>,
}

impl VolumeBackend for ReplacedPreflight {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.inner.node_capabilities(driver).await
    }
    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        self.inner.publication_link(driver, volume_id, target)
    }
    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_stage_volume(driver, req).await
    }
    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }
    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_publish_volume(driver, req).await
    }
    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
    async fn refresh_spec(
        &self,
        op: CsiOperation,
        _spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        if matches!(op, CsiOperation::Publish { .. }) {
            self.refusals
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Err(Status::new(Code::FailedPrecondition, self.msg.as_ref()));
        }
        Ok(None)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_06_preflight_replaced_pv_conserves_known_uid_and_rejects_other_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16rp.csi", true, &mounts);
    let handle = "h-rp";
    let pv_name = "pv-h-rp";
    let key = UniqueVolumeName::csi(d.name(), handle);
    let p = uid("one");

    let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let gdir = mgr.paths().csi_global_dir(d.name(), handle);
    let pdir = mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, pv_name);
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), handle, "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    drop(mgr);

    let backend = ReplacedPreflight {
        inner: in_process(&[&d]),
        refusals: Arc::default(),
        msg: Arc::from("persistentvolume pv-h-rp was replaced (uid uid-2 is not uid-1)"),
    };
    let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = manager_with(r14_config(tmp.path()), backend.clone(), &mounts);
    mgr.reconstruct().await.unwrap();

    // A different PV owner hitting preflight hold must NOT write its UID onto pv-h-rp.
    let mut other_spec = pv_with_uid(d.name(), handle, "uid-other");
    if let VolumeSpec::Csi(c) = &mut other_spec {
        c.pv_name = Some("pv-other".into());
    }
    mgr.add_pod(&pod("intruder").with_volume("v", other_spec))
        .unwrap();
    wait_until("intruder preflight held", || {
        backend.refusals.load(std::sync::atomic::Ordering::SeqCst) > 0
    })
    .await;
    assert!(VolData::load(&pdir).unwrap().unwrap().pv_uid.is_empty());
    assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());
    mgr.remove_pod(&uid("intruder"));

    // The legitimate returning holder's previously known uid-1 IS conserved
    // even when preflight reports the API PV was replaced by uid-2.
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), handle, "uid-1")))
        .unwrap();
    wait_until(
        "known old uid conserved despite replaced-PV preflight",
        || VolData::load(&pdir).unwrap().unwrap().pv_uid == "uid-1",
    )
    .await;
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    mgr.mark_desired_state_populated();
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    wait_until("unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
    })
    .await;
    let settled = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(settled.state, JournalState::TearingDown);
    assert_eq!(settled.pv_uid, "uid-1");
    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_07_stage_only_legacy_global_pre_prepare_hold_and_cancel_conserves_uid() {
    for mode in [
        "complete_preflight_hold",
        "tearing_down_stage_hold",
        "cancel_before_worker",
        "unnamed_stage_only",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16so.csi", true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
        let handle = format!("h-{mode}");
        let key = UniqueVolumeName::csi(d.name(), &handle);
        let p = uid("one");

        let mgr = start();
        let gdir = mgr.paths().csi_global_dir(d.name(), &handle);
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), &handle, "")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        // Cleanly unpublish the pod while withholding unstage so the mock driver
        // has no dangling target and disk retains ONLY the legacy global stage.
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        mgr.remove_pod(&p);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        wait_until("initial unstage attempted", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > 0
        })
        .await;
        drop(mgr);

        let mut g = VolData::load(&gdir).unwrap().unwrap();
        g.pv_uid.clear();
        g.state = if mode == "tearing_down_stage_hold" {
            JournalState::TearingDown
        } else {
            JournalState::Complete
        };
        if mode == "unnamed_stage_only" {
            g.pv_name.clear();
        }
        g.store(&gdir).unwrap();

        let hold_pod = mode == "complete_preflight_hold" || mode == "unnamed_stage_only";
        if hold_pod {
            faults
                .held_pods
                .lock()
                .unwrap()
                .insert("one".into(), Duration::ZERO);
        }
        faults.hold_stage.store(
            mode == "tearing_down_stage_hold",
            std::sync::atomic::Ordering::SeqCst,
        );

        let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
        let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
        d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
        let mgr = start();
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), &handle, "uid-1")))
            .unwrap();
        if hold_pod {
            wait_until("stage-only preflight held", || faults.holds() > 0).await;
            assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
        } else if mode == "tearing_down_stage_hold" {
            wait_until("stage hold", || faults.stage_holds() > 0).await;
        }
        if mode != "unnamed_stage_only" {
            assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "uid-1");
        }
        // In cancel_before_worker, remove_pod runs immediately with zero yield.
        mgr.remove_pod(&p);
        mgr.mark_desired_state_populated();
        // If the worker entered `begin()` for `p` during the disk read above,
        // wait for the cancelled/removed publication to clear before confirming
        // the stage unowned.
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
        wait_until("stage-only unstage attempted", || {
            d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
        })
        .await;
        drop(mgr);

        let settled = VolData::load(&gdir).unwrap().unwrap();
        assert_eq!(settled.state, JournalState::TearingDown);
        if mode == "unnamed_stage_only" {
            assert!(settled.pv_uid.is_empty(), "unnamed stage-only adopted UID");
            continue;
        }
        assert_eq!(settled.pv_uid, "uid-1", "stage-only lost uid-1 ({mode})");
        faults.held_pods.lock().unwrap().clear();
        faults
            .hold_stage
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mgr = start();
        let rep = mgr.reconstruct().await.unwrap();
        let rec = rep
            .volumes
            .iter()
            .find(|v| v.volume_handle == handle)
            .unwrap();
        assert_eq!(rec.pv_uids, BTreeSet::from(["uid-1".to_owned()]));
        mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), &handle, "uid-2")))
            .unwrap();
        assert!(
            mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
                .await
                .is_err(),
            "recreated uid-2 reused stage-only held stage ({mode})"
        );
        mgr.remove_pod(&uid("two"));
        d.clear_faults();
        mgr.mark_desired_state_populated();
        mgr.confirm_unowned_stages(&none());
        wait_volume_gone(&mgr, &key).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_08_unrelated_hold_conserves_pod_uid_across_mid_hold_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16mr.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
    let k1 = UniqueVolumeName::csi(d.name(), "h1");

    let mgr = start();
    let pa = uid("pa");
    let pu = uid("pu");
    let g1 = mgr.paths().csi_global_dir(d.name(), "h1");
    let pa_dir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, "pv-h1");
    let pu_dir = mgr.paths().pod_volume_dir(&pu, VolumePlugin::Csi, "pv-h2");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "h1", "")))
        .unwrap();
    mgr.add_pod(&pod("pu").with_volume("v", pv_with_uid(d.name(), "h2", "uid-u")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pu, T).await.unwrap();
    drop(mgr);

    let pu_j = VolData::load(&pu_dir).unwrap().unwrap();
    let pu_file = pu_dir.join("vol_data.json");
    std::fs::remove_file(&pu_file).unwrap();
    std::fs::create_dir(&pu_file).unwrap();

    // Restart #1 during unrelated unreadable hold on pu: pa returns with uid-1
    // under preflight hold, then is removed. Pod journal must conserve uid-1
    // while global stays empty until the unrelated hold clears.
    faults
        .held_pods
        .lock()
        .unwrap()
        .insert("pa".into(), Duration::ZERO);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
        .unwrap();
    wait_until("pa pod journal promoted during unrelated hold", || {
        VolData::load(&pa_dir).unwrap().unwrap().pv_uid == "uid-1"
    })
    .await;
    assert!(VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty());
    mgr.remove_pod(&pa);
    mgr.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(pa_dir.exists());
    assert!(VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty());
    drop(mgr);

    // Cold restart #2 while pu is STILL unreadable, then clear pu's hold.
    faults.held_pods.lock().unwrap().clear();
    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    std::fs::remove_dir(&pu_file).unwrap();
    pu_j.store(&pu_dir).unwrap();
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pu, T).await);
    mgr.confirm_unowned_stages(&none());
    wait_until("h1 settled after mid-hold restart", || {
        VolData::load(&g1)
            .unwrap()
            .is_some_and(|j| j.state == JournalState::TearingDown)
    })
    .await;
    assert_eq!(VolData::load(&g1).unwrap().unwrap().pv_uid, "uid-1");
    drop(mgr);

    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h1", "uid-2")))
        .unwrap();
    assert!(
        mgr.wait_for_pod_volumes_mounted(&uid("two"), Duration::from_millis(350))
            .await
            .is_err()
    );
    mgr.remove_pod(&uid("two"));
    d.clear_faults();
    mgr.mark_desired_state_populated();
    mgr.confirm_unowned_stages(&none());
    wait_volume_gone(&mgr, &k1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_08_conflicting_hold_does_not_promote_global_across_mid_hold_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16mc.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "hc");

    let mgr = start();
    let pa = uid("pa");
    let pb = uid("pb");
    let gdir = mgr.paths().csi_global_dir(d.name(), "hc");
    let pa_dir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, "pv-hc");
    let pb_dir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hc");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hc", "")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), "hc", "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);

    let mut pb_j = VolData::load(&pb_dir).unwrap().unwrap();
    pb_j.pv_uid = "uid-2".into();
    let pb_file = pb_dir.join("vol_data.json");
    std::fs::remove_file(&pb_file).unwrap();
    std::fs::create_dir(&pb_file).unwrap();

    faults
        .held_pods
        .lock()
        .unwrap()
        .insert("pa".into(), Duration::ZERO);
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hc", "uid-1")))
        .unwrap();
    wait_until("pa pod journal promoted while pb hidden", || {
        VolData::load(&pa_dir).unwrap().unwrap().pv_uid == "uid-1"
    })
    .await;
    assert!(
        VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty(),
        "global journal must NOT promote while unreadable hold could hide conflict"
    );
    mgr.remove_pod(&pa);
    mgr.mark_desired_state_populated();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());
    drop(mgr);

    // Cold restart #2, reveal conflicting pb (uid-2), tear down both -> global stays empty.
    faults.held_pods.lock().unwrap().clear();
    std::fs::remove_dir(&pb_file).unwrap();
    pb_j.store(&pb_dir).unwrap();
    let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
    let mgr = start();
    let rep = mgr.reconstruct().await.unwrap();
    let rec = rep
        .volumes
        .iter()
        .find(|v| v.volume_handle == "hc")
        .expect("conflicting volume recovered");
    assert_eq!(
        rec.pv_uids,
        BTreeSet::from(["uid-1".to_owned(), "uid-2".to_owned()])
    );
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    mgr.confirm_unowned_stages(&none());
    wait_until("conflicting unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
    })
    .await;
    assert!(
        VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty(),
        "conflicting hidden pod UID must keep global journal empty"
    );
    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_09_replaced_pod_journal_leaves_both_records_unchanged() {
    for with_hold in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16rj.csi", true, &mounts);
        let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let k1 = UniqueVolumeName::csi(d.name(), "h1");
        let pa = uid("pa");
        let pu = uid("pu");

        let mgr = start();
        let g1 = mgr.paths().csi_global_dir(d.name(), "h1");
        let pa_dir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, "pv-h1");
        let pu_dir = mgr.paths().pod_volume_dir(&pu, VolumePlugin::Csi, "pv-h2");
        let init_uid = if with_hold { "uid-1" } else { "" };
        mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "h1", init_uid)))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
        if with_hold {
            mgr.add_pod(&pod("pu").with_volume("v", pv_with_uid(d.name(), "h2", "uid-u")))
                .unwrap();
            mgr.wait_for_pod_volumes_mounted(&pu, T).await.unwrap();
        }
        drop(mgr);

        // Global stays legacy empty; with_hold leaves pa's initial uid-1 only on
        // the pod journal so reconstruct() sets non-durable stage_pv_uid=uid-1
        // with zero add_pod/publish race before unpublish runs.
        let mut g = VolData::load(&g1).unwrap().unwrap();
        g.pv_uid.clear();
        g.store(&g1).unwrap();
        if with_hold {
            let pu_file = pu_dir.join("vol_data.json");
            std::fs::remove_file(&pu_file).unwrap();
            std::fs::create_dir(&pu_file).unwrap();
        }

        let mgr = start();
        mgr.reconstruct().await.unwrap();
        let mut alien = VolData::load(&pa_dir).unwrap().unwrap();
        alien.volume_handle = "h-alien".into();
        alien.pod_uid = "alien-pod".into();
        alien.pv_uid = if with_hold {
            String::new()
        } else {
            "uid-alien".into()
        };
        alien.store(&pa_dir).unwrap();

        mgr.mark_desired_state_populated();
        wait_until("replaced pod journal rejected in unpublish", || {
            mgr.volume_status(&k1).is_some_and(|v| {
                v.failures > 0
                    && v.last_error
                        .as_deref()
                        .is_some_and(|e| e.contains("names "))
            })
        })
        .await;

        assert_eq!(
            VolData::load(&pa_dir).unwrap().unwrap(),
            alien,
            "replaced alien pod journal was modified (with_hold={with_hold})"
        );
        assert!(
            VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty(),
            "global journal adopted UID from replaced pod journal (with_hold={with_hold})"
        );
    }
}

async fn prepare_stage_only_and_unreadable_pu<B: VolumeBackend>(
    mgr: VolumeManager<B>,
    d: &MockCsiDriver,
) -> (PathBuf, PathBuf, VolData) {
    let p = uid("one");
    let pu = uid("pu");
    let g1 = mgr.paths().csi_global_dir(d.name(), "h1");
    let pu_dir = mgr.paths().pod_volume_dir(&pu, VolumePlugin::Csi, "pv-h2");
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h1", "")))
        .unwrap();
    mgr.add_pod(&pod("pu").with_volume("v", pv_with_uid(d.name(), "h2", "uid-u")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pu, T).await.unwrap();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_until("initial unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > 0
    })
    .await;
    drop(mgr);
    let mut g = VolData::load(&g1).unwrap().unwrap();
    g.pv_uid.clear();
    g.state = JournalState::Complete;
    g.store(&g1).unwrap();
    let pu_j = VolData::load(&pu_dir).unwrap().unwrap();
    let pu_file = pu_dir.join("vol_data.json");
    std::fs::remove_file(&pu_file).unwrap();
    std::fs::create_dir(&pu_file).unwrap();
    (g1, pu_dir, pu_j)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_10_stage_only_unrelated_hold_persists_pending_uid_across_restart() {
    for mode in ["preflight_hold", "cancel_crash_before_unstage"] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("r16sp.csi", true, &mounts);
        let faults = TargetFaults::new(in_process(&[&d]));
        let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
        let k1 = UniqueVolumeName::csi(d.name(), "h1");
        let p = uid("one");
        let pu = uid("pu");
        let (g1, pu_dir, pu_j) = prepare_stage_only_and_unreadable_pu(start(), &d).await;
        let pu_file = pu_dir.join("vol_data.json");

        if mode == "preflight_hold" {
            faults
                .held_pods
                .lock()
                .unwrap()
                .insert("one".into(), Duration::ZERO);
        }
        let mgr = start();
        assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
        // Invalid multi-volume pod spec must leave legacy global untouched on disk.
        let bad = pod("bad")
            .with_volume("v1", pv_with_uid(d.name(), "h1", "uid-bad"))
            .with_volume("v2", pv_with_uid(d.name(), "", "uid-bad"));
        assert!(mgr.add_pod(&bad).is_err());
        let g_after_bad = VolData::load(&g1).unwrap().unwrap();
        assert!(g_after_bad.pv_uid.is_empty() && g_after_bad.pending_pv_uid.is_empty());

        mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
            .unwrap();
        // Durable pending proof MUST exist on disk before add_pod returns,
        // while established rkPvUID stays empty during the active hold.
        let g_mid = VolData::load(&g1).unwrap().unwrap();
        assert_eq!(g_mid.format, 1);
        assert!(g_mid.pv_uid.is_empty());
        assert_eq!(g_mid.pending_pv_uid, "uid-1");
        if mode == "preflight_hold" {
            wait_until("stage-only preflight held", || faults.holds() > 0).await;
        }
        mgr.remove_pod(&p);
        drop(mgr);

        // Cold restart #2 while pu is still unreadable; then repair pu.
        faults.held_pods.lock().unwrap().clear();
        let mgr = start();
        let rep = mgr.reconstruct().await.unwrap();
        assert!(!rep.unreadable_dirs.is_empty());
        let rec = rep
            .volumes
            .iter()
            .find(|v| v.volume_handle == "h1")
            .unwrap();
        assert!(rec.pv_uids.is_empty());
        assert_eq!(rec.pending_pv_uids, BTreeSet::from(["uid-1".to_owned()]));

        // While pu is STILL unreadable (only pending_pv_uid on disk, rkPvUID empty),
        // distinct uid-2 must already be refused explicitly with zero new publishes.
        let pubs_held = d.call_count(NODE_PUBLISH_VOLUME);
        mgr.add_pod(&pod("two_held").with_volume("v", pv_with_uid(d.name(), "h1", "uid-2")))
            .unwrap();
        wait_until("distinct uid-2 refused while hold still active", || {
            mgr.volume_status(&k1).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("stage PV UID mismatch") || e.contains("names "))
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_held);
        let g_still_pending = VolData::load(&g1).unwrap().unwrap();
        assert!(g_still_pending.pv_uid.is_empty());
        assert_eq!(g_still_pending.pending_pv_uid, "uid-1");
        mgr.remove_pod(&uid("two_held"));

        std::fs::remove_dir(&pu_file).unwrap();
        pu_j.store(&pu_dir).unwrap();
        mgr.mark_desired_state_populated();
        assert!(mgr.wait_for_pod_volumes_torn_down(&pu, T).await);

        // Distinct UID uid-2 must hit an explicit identity refusal with zero
        // new publishes; same UID uid-1 promotes and mounts.
        let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
        mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h1", "uid-2")))
            .unwrap();
        wait_until("distinct uid-2 explicitly refused", || {
            mgr.volume_status(&k1).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("stage PV UID mismatch") || e.contains("names "))
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
        let g_rej = VolData::load(&g1).unwrap().unwrap();
        assert_ne!(g_rej.pv_uid, "uid-2");
        assert_ne!(g_rej.pending_pv_uid, "uid-2");
        mgr.remove_pod(&uid("two"));
        let same_pod = pod("same").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1"));
        wait_until("same-UID add_pod succeeds", || {
            match mgr.add_pod(&same_pod) {
                Ok(()) => true,
                Err(e) if e.kind() == ErrorKind::NotPublished => false,
                Err(e) => panic!("unexpected add_pod error: {e}"),
            }
        })
        .await;
        mgr.wait_for_pod_volumes_mounted(&uid("same"), T)
            .await
            .unwrap();
        let g_est = VolData::load(&g1).unwrap().unwrap();
        assert_eq!(g_est.pv_uid, "uid-1");
        assert!(g_est.pending_pv_uid.is_empty());
        mgr.remove_pod(&uid("same"));
        d.clear_faults();
        wait_volume_gone(&mgr, &k1).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_10_stage_only_conflicting_hold_and_malformed_pending_stay_unpromoted() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16sc.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "hc");
    let pa = uid("pa");
    let pb = uid("pb");

    // Stage-only legacy global + hidden conflicting pod pb under a non-PV alias dir.
    let mgr = start();
    let gdir = mgr.paths().csi_global_dir(d.name(), "hc");
    let pb_dir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hc");
    mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), "hc", "uid-2")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);

    let mut g = VolData::load(&gdir).unwrap().unwrap();
    g.pv_uid.clear();
    g.store(&gdir).unwrap();
    let pb_j = VolData::load(&pb_dir).unwrap().unwrap();
    let pb_file = pb_dir.join("vol_data.json");
    std::fs::remove_file(&pb_file).unwrap();
    std::fs::create_dir(&pb_file).unwrap();

    // Restart #1: pb hidden -> add_pod(pa, uid-1) writes pending_pv_uid only.
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hc", "uid-1")))
        .unwrap();
    let g_mid = VolData::load(&gdir).unwrap().unwrap();
    assert!(g_mid.pv_uid.is_empty());
    assert_eq!(g_mid.pending_pv_uid, "uid-1");
    mgr.remove_pod(&pa);
    drop(mgr);

    // Reveal conflicting pb (uid-2), restart #2 -> conflict clears pending_pv_uid
    // on teardown and keeps rkPvUID empty.
    std::fs::remove_dir(&pb_file).unwrap();
    pb_j.store(&pb_dir).unwrap();
    let unstages_before = d.call_count(NODE_UNSTAGE_VOLUME);
    let mgr = start();
    let rep = mgr.reconstruct().await.unwrap();
    let rec = rep
        .volumes
        .iter()
        .find(|v| v.volume_handle == "hc")
        .unwrap();
    assert_eq!(rec.pv_uids, BTreeSet::from(["uid-2".to_owned()]));
    assert_eq!(rec.pending_pv_uids, BTreeSet::from(["uid-1".to_owned()]));
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    mgr.confirm_unowned_stages(&none());
    wait_until("conflicting pending unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > unstages_before
    })
    .await;
    let settled = VolData::load(&gdir).unwrap().unwrap();
    assert!(settled.pv_uid.is_empty());
    assert!(settled.pending_pv_uid.is_empty());
    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;

    // Compatibility & malformed/contradictory VolData checks:
    // 1) Legacy record omitting both rkPvUID and rkPendingPvUID loads cleanly.
    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_json = r#"{"driverName":"d","volumeHandle":"h","specVolumeName":"pv-h","rkState":"complete","rkFormat":1}"#;
    std::fs::write(legacy_dir.path().join("vol_data.json"), legacy_json).unwrap();
    let loaded = VolData::load(legacy_dir.path()).unwrap().unwrap();
    assert!(loaded.pv_uid.is_empty() && loaded.pending_pv_uid.is_empty());
    // 2) Contradictory rkPvUID + rkPendingPvUID is refused unchanged.
    let mut bad = loaded.clone();
    bad.pv_uid = "uid-1".into();
    bad.pending_pv_uid = "uid-2".into();
    bad.store(legacy_dir.path()).unwrap();
    let dirs = rk_volume_manager::DurableDirs::default();
    let mut want = loaded;
    want.pv_uid = "uid-1".into();
    assert!(
        VolData::record_pending_pv_uid(legacy_dir.path(), &want, legacy_dir.path(), &dirs).is_err()
    );
    assert_eq!(VolData::load(legacy_dir.path()).unwrap().unwrap(), bad);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_11_manager_conflict_unnamed_defense_and_update_conservation() {
    // 1) Conflicting pod journals + non-gated in-process backend never promote new UID.
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16df.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let pa = uid("pa");
    let pb = uid("pb");
    let mgr = start();
    let gdir = mgr.paths().csi_global_dir(d.name(), "hc");
    let pb_dir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hc");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hc", "uid-1")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), "hc", "uid-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);

    let mut g = VolData::load(&gdir).unwrap().unwrap();
    g.pv_uid.clear();
    g.store(&gdir).unwrap();
    let mut pb_j = VolData::load(&pb_dir).unwrap().unwrap();
    pb_j.pv_uid = "uid-2".into();
    pb_j.store(&pb_dir).unwrap();

    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    let k_hc = UniqueVolumeName::csi(d.name(), "hc");
    let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
    mgr.add_pod(&pod("new").with_volume("v", pv_with_uid(d.name(), "hc", "uid-2")))
        .unwrap();
    wait_until(
        "manager-only conflict stage explicitly refuses new pod",
        || {
            mgr.volume_status(&k_hc).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("conflicting stage PV UID"))
            })
        },
    )
    .await;
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
    assert!(
        !mgr.paths()
            .pod_volume_dir(&uid("new"), VolumePlugin::Csi, "pv-hc")
            .exists()
    );
    assert!(VolData::load(&gdir).unwrap().unwrap().pv_uid.is_empty());
    mgr.remove_pod(&uid("new"));
    d.clear_faults();
    wait_volume_gone(&mgr, &k_hc).await;

    // 2) update_pod_volumes durably conserves legacy pod UID during an unrelated hold
    // BEFORE returning Ok(()), while keeping global rkPvUID empty.
    let tmp2 = tempfile::tempdir().unwrap();
    let mounts2 = FakeMounts::default();
    let d2 = driver("r16up.csi", true, &mounts2);
    let start2 = || manager_with(r14_config(tmp2.path()), in_process(&[&d2]), &mounts2);
    let p1 = uid("p1");
    let pu = uid("pu");
    let mgr2 = start2();
    let g1 = mgr2.paths().csi_global_dir(d2.name(), "h1");
    let p1_dir = mgr2.paths().pod_volume_dir(&p1, VolumePlugin::Csi, "pv-h1");
    let pu_dir = mgr2.paths().pod_volume_dir(&pu, VolumePlugin::Csi, "pv-h2");
    mgr2.add_pod(&pod("p1").with_volume("v", pv_with_uid(d2.name(), "h1", "")))
        .unwrap();
    mgr2.add_pod(&pod("pu").with_volume("v", pv_with_uid(d2.name(), "h2", "uid-u")))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    mgr2.wait_for_pod_volumes_mounted(&pu, T).await.unwrap();
    drop(mgr2);
    let pu_file = pu_dir.join("vol_data.json");
    std::fs::remove_file(&pu_file).unwrap();
    std::fs::create_dir(&pu_file).unwrap();

    let mgr2 = start2();
    assert!(!mgr2.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr2.update_pod_volumes(&pod("p1").with_volume("v", pv_with_uid(d2.name(), "h1", "uid-1")))
        .unwrap();
    assert_eq!(VolData::load(&p1_dir).unwrap().unwrap().pv_uid, "uid-1");
    assert!(VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty());

    // 3) Unnamed legacy TearingDown stage cannot be restaged by a named PV pod.
    let tmp3 = tempfile::tempdir().unwrap();
    let mounts3 = FakeMounts::default();
    let d3 = driver("r16un.csi", true, &mounts3);
    let start3 = || manager_with(r14_config(tmp3.path()), in_process(&[&d3]), &mounts3);
    let k3 = UniqueVolumeName::csi(d3.name(), "hu");
    let mgr3 = start3();
    let g3 = mgr3.paths().csi_global_dir(d3.name(), "hu");
    mgr3.add_pod(&pod("p1").with_volume("v", pv_with_uid(d3.name(), "hu", "")))
        .unwrap();
    mgr3.wait_for_pod_volumes_mounted(&uid("p1"), T)
        .await
        .unwrap();
    d3.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    mgr3.remove_pod(&uid("p1"));
    assert!(mgr3.wait_for_pod_volumes_torn_down(&uid("p1"), T).await);
    wait_until("unnamed unstage attempted", || {
        d3.call_count(NODE_UNSTAGE_VOLUME) > 0
    })
    .await;
    drop(mgr3);
    let mut gu = VolData::load(&g3).unwrap().unwrap();
    gu.pv_name.clear();
    gu.pv_uid.clear();
    gu.state = JournalState::TearingDown;
    gu.store(&g3).unwrap();
    let stages_before = d3.call_count(NODE_STAGE_VOLUME);
    let mgr3 = start3();
    mgr3.reconstruct().await.unwrap();
    mgr3.add_pod(&pod("p2").with_volume("v", pv_with_uid(d3.name(), "hu", "uid-1")))
        .unwrap();
    wait_until("unnamed legacy stage restage refused", || {
        mgr3.volume_status(&k3).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("unnamed legacy stage cannot be restaged"))
        })
    })
    .await;
    assert_eq!(d3.call_count(NODE_STAGE_VOLUME), stages_before);
    let gu_after = VolData::load(&g3).unwrap().unwrap();
    assert!(gu_after.pv_name.is_empty() && gu_after.pv_uid.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_12_stalled_refresh_does_not_block_new_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16sr.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
    let p1 = uid("p1");
    let mgr = start();
    let gdir = mgr.paths().csi_global_dir(d.name(), "hsr");
    mgr.add_pod(&pod("p1").with_volume("v", pv_with_uid(d.name(), "hsr", "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    mgr.remove_pod(&p1);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
    wait_until("initial unstage attempted", || {
        d.call_count(NODE_UNSTAGE_VOLUME) > 0
    })
    .await;
    drop(mgr);

    let mut g = VolData::load(&gdir).unwrap().unwrap();
    g.pv_uid.clear();
    g.state = JournalState::Complete;
    g.store(&gdir).unwrap();

    // Pause p1's remote refresh_spec; a newer add_pod registration for p2 on
    // the same legacy volume must complete immediately without blocking on p1.
    faults.paused.lock().unwrap().insert("p1".into());
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&pod("p1").with_volume("v", pv_with_uid(d.name(), "hsr", "")))
        .unwrap();
    wait_until("p1 refresh stalled", || {
        faults.pauses.load(std::sync::atomic::Ordering::SeqCst) > 0
    })
    .await;
    mgr.add_pod(&pod("p2").with_volume("v", pv_with_uid(d.name(), "hsr", "uid-1")))
        .unwrap();
    assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "uid-1");
    faults.paused.lock().unwrap().clear();
    mgr.remove_pod(&p1);
    mgr.remove_pod(&uid("p2"));
    d.clear_faults();
    mgr.mark_desired_state_populated();
    mgr.confirm_unowned_stages(&none());
    wait_volume_gone(&mgr, &UniqueVolumeName::csi(d.name(), "hsr")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_13_refused_conflict_and_mismatch_publish_leave_no_pod_journal_or_publication() {
    // 1) Stage UID conflict refuses publish before creating pod journal or Publishing entry.
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16cf.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "hc");
    let (pa, pb, pnew) = (uid("pa"), uid("pb"), uid("pnew"));
    let mgr = start();
    let pa_dir = mgr.paths().pod_volume_dir(&pa, VolumePlugin::Csi, "pv-hc");
    let pb_dir = mgr.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hc");
    mgr.add_pod(&pod("pa").with_volume("v", pv_with_uid(d.name(), "hc", "")))
        .unwrap();
    mgr.add_pod(&pod("pb").with_volume("v", pv_with_uid(d.name(), "hc", "")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&pa, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr);
    for (dir, id) in [(&pa_dir, "uid-1"), (&pb_dir, "uid-2")] {
        let mut j = VolData::load(dir).unwrap().unwrap();
        j.pv_uid = id.into();
        j.store(dir).unwrap();
    }
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&pa, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pb, T).await);
    let pubs_before = d.call_count(NODE_PUBLISH_VOLUME);
    mgr.add_pod(&pod("pnew").with_volume("v", pv_with_uid(d.name(), "hc", "uid-2")))
        .unwrap();
    wait_until("conflict publish refused", || {
        mgr.volume_status(&key).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("conflicting stage PV UID"))
        })
    })
    .await;
    let pnew_dir = mgr
        .paths()
        .pod_volume_dir(&pnew, VolumePlugin::Csi, "pv-hc");
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), pubs_before);
    assert!(
        !pnew_dir.exists(),
        "refused conflict publish created pod dir"
    );
    assert!(!mgr.pod_has_actual_volumes(&pnew));
    mgr.remove_pod(&pnew);
    d.clear_faults();
    wait_volume_gone(&mgr, &key).await;

    // 2) Established UID mismatch AND on-disk global replacement refuse before pod journal write.
    let tmp2 = tempfile::tempdir().unwrap();
    let mounts2 = FakeMounts::default();
    let d2 = driver("r16mm.csi", true, &mounts2);
    let mgr2 = manager_with(r14_config(tmp2.path()), in_process(&[&d2]), &mounts2);
    let key2 = UniqueVolumeName::csi(d2.name(), "hm");
    let g2 = mgr2.paths().csi_global_dir(d2.name(), "hm");
    let (p1, pmis, pdisk) = (uid("p1"), uid("pmis"), uid("pdisk"));
    mgr2.add_pod(&pod("p1").with_volume("v", pv_with_uid(d2.name(), "hm", "uid-1")))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    let pubs2 = d2.call_count(NODE_PUBLISH_VOLUME);
    mgr2.add_pod(&pod("pmis").with_volume("v", pv_with_uid(d2.name(), "hm", "uid-2")))
        .unwrap();
    wait_until("uid mismatch refused", || {
        mgr2.volume_status(&key2).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("stage PV UID mismatch"))
        })
    })
    .await;
    let pmis_dir = mgr2
        .paths()
        .pod_volume_dir(&pmis, VolumePlugin::Csi, "pv-hm");
    assert_eq!(d2.call_count(NODE_PUBLISH_VOLUME), pubs2);
    assert!(
        !pmis_dir.exists(),
        "refused mismatch publish created pod dir"
    );
    assert!(!mgr2.pod_has_actual_volumes(&pmis));
    mgr2.remove_pod(&pmis);

    let mut replaced = VolData::load(&g2).unwrap().unwrap();
    replaced.pv_name = "pv-other".into();
    replaced.pv_uid = "uid-other".into();
    replaced.store(&g2).unwrap();
    mgr2.add_pod(&pod("pdisk").with_volume("v", pv_with_uid(d2.name(), "hm", "uid-1")))
        .unwrap();
    wait_until("disk replacement refused", || {
        mgr2.volume_status(&key2).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("names "))
        })
    })
    .await;
    let pdisk_dir = mgr2
        .paths()
        .pod_volume_dir(&pdisk, VolumePlugin::Csi, "pv-hm");
    assert_eq!(d2.call_count(NODE_PUBLISH_VOLUME), pubs2);
    assert!(
        !pdisk_dir.join("vol_data.json").exists(),
        "disk-mismatched stage wrote pod journal before identity check"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_14_pending_stage_promotes_on_hold_clear_and_unstages_for_recreated_pv() {
    // 1) Unrelated hold clears -> pending rkPendingPvUID promotes durably to rkPvUID
    // automatically, reports established UID via take_rescanned_volumes(), and unstages
    // cleanly so a recreated PV uid-2 can mount.
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16pc.csi", true, &mounts);
    let start = || manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let k1 = UniqueVolumeName::csi(d.name(), "h1");
    let (p1, pu, p2) = (uid("one"), uid("pu"), uid("two"));
    let (g1, pu_dir, pu_j) = prepare_stage_only_and_unreadable_pu(start(), &d).await;
    let pu_file = pu_dir.join("vol_data.json");

    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
        .unwrap();
    assert_eq!(VolData::load(&g1).unwrap().unwrap().pending_pv_uid, "uid-1");
    mgr.remove_pod(&p1);
    drop(mgr);

    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    std::fs::remove_dir(&pu_file).unwrap();
    pu_j.store(&pu_dir).unwrap();
    let mut rescanned = Vec::new();
    wait_until("hold cleared and pending global promoted", || {
        rescanned.extend(mgr.take_rescanned_volumes());
        mgr.unresolved_mounts().is_empty()
            && VolData::load(&g1)
                .ok()
                .flatten()
                .is_some_and(|g| g.pv_uid == "uid-1" && g.pending_pv_uid.is_empty())
            && rescanned.iter().any(|v| {
                v.volume_handle == "h1"
                    && v.pv_uids == BTreeSet::from(["uid-1".to_owned()])
                    && v.pending_pv_uids.is_empty()
            })
    })
    .await;
    // Server run_recovery re-runs reconstruct() cleanly once holds clear,
    // then reconcile_departed drops recreated uid-2 via filter_wanted_for_unstage,
    // confirming the old ownerless stage unowned so it unstages cleanly.
    mgr.remove_pod(&pu);
    assert!(mgr.wait_for_pod_volumes_torn_down(&pu, T).await);
    assert!(mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    let confirmed = mgr.confirm_unowned_stages(&none());
    assert!(
        confirmed.iter().any(|(_, h)| h == "h1"),
        "old stage h1 was not confirmed unowned: {confirmed:?}"
    );
    assert!(mgr.complete_population(&none()).unwrap());
    d.clear_faults();
    wait_volume_gone(&mgr, &k1).await;

    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h1", "uid-2")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    assert_eq!(VolData::load(&g1).unwrap().unwrap().pv_uid, "uid-2");

    // 2) Conflicting hold clears -> hidden uid-2 pod prevents promoting pending uid-1.
    let tmp2 = tempfile::tempdir().unwrap();
    let mounts2 = FakeMounts::default();
    let d2 = driver("r16pcc.csi", true, &mounts2);
    let start2 = || manager_with(r14_config(tmp2.path()), in_process(&[&d2]), &mounts2);
    let pb = uid("pb");
    let mgr2 = start2();
    let g2 = mgr2.paths().csi_global_dir(d2.name(), "hc");
    let pb_dir = mgr2.paths().pod_volume_dir(&pb, VolumePlugin::Csi, "pv-hc");
    mgr2.add_pod(&pod("pb").with_volume("v", pv_with_uid(d2.name(), "hc", "uid-2")))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&pb, T).await.unwrap();
    drop(mgr2);
    let mut gj = VolData::load(&g2).unwrap().unwrap();
    gj.pv_uid.clear();
    gj.pending_pv_uid = "uid-1".into();
    gj.store(&g2).unwrap();
    let pb_j = VolData::load(&pb_dir).unwrap().unwrap();
    let pb_file = pb_dir.join("vol_data.json");
    std::fs::remove_file(&pb_file).unwrap();
    std::fs::create_dir(&pb_file).unwrap();

    let mgr2 = start2();
    assert!(!mgr2.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    std::fs::remove_dir(&pb_file).unwrap();
    pb_j.store(&pb_dir).unwrap();
    wait_until("conflicting hold cleared", || {
        mgr2.unresolved_mounts().is_empty()
    })
    .await;
    let g2_after = VolData::load(&g2).unwrap().unwrap();
    assert!(
        g2_after.pv_uid.is_empty(),
        "conflicting hold clear promoted pending uid-1: {g2_after:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_15_stage_and_verify_during_hold_preserve_pending_uid() {
    // 1) Legacy named TearingDown stage-only global + unrelated unreadable hold:
    // restaging (prepare_stage_record + NodeStageVolume + set_stage_complete)
    // must keep rkPvUID empty and preserve rkPendingPvUID="uid-1" while hold is active.
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("r16sh.csi", true, &mounts);
    let faults = TargetFaults::new(in_process(&[&d]));
    let start = || manager_with(r14_config(tmp.path()), faults.clone(), &mounts);
    let k1 = UniqueVolumeName::csi(d.name(), "h1");
    let (g1, pu_dir, pu_j) = prepare_stage_only_and_unreadable_pu(start(), &d).await;
    let pu_file = pu_dir.join("vol_data.json");
    let mut g = VolData::load(&g1).unwrap().unwrap();
    g.pv_uid.clear();
    g.state = JournalState::TearingDown;
    g.store(&g1).unwrap();

    // Hold publish in preflight so only Op::Stage runs (first failing after
    // prepare_stage_record writes Pending intent, then completing via set_stage_complete).
    d.clear_faults();
    d.fail_next(NODE_STAGE_VOLUME, Code::Unavailable, "transient", 1);
    faults
        .held_pods
        .lock()
        .unwrap()
        .insert("one".into(), Duration::ZERO);
    let stages_before = d.call_count(NODE_STAGE_VOLUME);
    let mgr = start();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr.add_pod(&pod("one").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
        .unwrap();
    wait_until("restage completed while publish held", || {
        d.call_count(NODE_STAGE_VOLUME) >= stages_before + 2
            && VolData::load(&g1)
                .ok()
                .flatten()
                .is_some_and(|j| j.state == JournalState::Complete)
    })
    .await;
    let g_staged = VolData::load(&g1).unwrap().unwrap();
    assert!(
        g_staged.pv_uid.is_empty(),
        "restage during active hold prematurely promoted rkPvUID: {g_staged:?}"
    );
    assert_eq!(g_staged.pending_pv_uid, "uid-1");
    mgr.remove_pod(&uid("one"));
    drop(mgr);

    // Cold restart while pu is still unreadable: stage-only h1 must remain pending-only.
    faults.held_pods.lock().unwrap().clear();
    let mgr = start();
    let rep = mgr.reconstruct().await.unwrap();
    assert!(!rep.unreadable_dirs.is_empty());
    let rec = rep
        .volumes
        .iter()
        .find(|v| v.volume_handle == "h1")
        .unwrap();
    assert!(
        rec.pv_uids.is_empty(),
        "reconstruct classified held restage as established: {rec:?}"
    );
    assert_eq!(rec.pending_pv_uids, BTreeSet::from(["uid-1".to_owned()]));

    // 2) Stage verify path (FailedPrecondition on NodePublishVolume -> Op::Stage { verify: true })
    // on Complete pending stage while hold is still active must also preserve pending only.
    d.fail_next(NODE_PUBLISH_VOLUME, Code::FailedPrecondition, "verify", 1);
    let stages_pre_verify = d.call_count(NODE_STAGE_VOLUME);
    mgr.add_pod(&pod("two").with_volume("v", pv_with_uid(d.name(), "h1", "uid-1")))
        .unwrap();
    wait_until("stage verify ran during hold", || {
        d.call_count(NODE_STAGE_VOLUME) > stages_pre_verify
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&uid("two"), T)
        .await
        .unwrap();
    let g_verified = VolData::load(&g1).unwrap().unwrap();
    assert!(
        g_verified.pv_uid.is_empty(),
        "stage verify during active hold prematurely promoted rkPvUID: {g_verified:?}"
    );
    assert_eq!(g_verified.pending_pv_uid, "uid-1");

    // Repair pu to clear hold, then pod two leaves and promotes pending -> established.
    std::fs::remove_dir(&pu_file).unwrap();
    pu_j.store(&pu_dir).unwrap();
    wait_until("unrelated hold cleared", || {
        mgr.unresolved_mounts().is_empty()
    })
    .await;
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    mgr.remove_pod(&uid("two"));
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("two"), T).await);
    let g_promoted = VolData::load(&g1).unwrap().unwrap();
    assert_eq!(g_promoted.pv_uid, "uid-1");
    assert!(g_promoted.pending_pv_uid.is_empty());
    mgr.remove_pod(&uid("pu"));
    assert!(mgr.wait_for_pod_volumes_torn_down(&uid("pu"), T).await);
    mgr.mark_desired_state_populated();
    d.clear_faults();
    wait_volume_gone(&mgr, &k1).await;
}

#[derive(Clone)]
struct PauseFirstUnstage {
    inner: InProcess,
    first: Arc<std::sync::atomic::AtomicBool>,
    started: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}

impl VolumeBackend for PauseFirstUnstage {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.inner.node_capabilities(driver).await
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        self.inner.publication_link(driver, volume_id, target)
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_stage_volume(driver, req).await
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.started.notify_one();
            self.resume.notified().await;
        }
        self.inner.node_unstage_volume(driver, req).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_publish_volume(driver, req).await
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
}

/// A recovered named stage whose unstage RPC completes cleanly while a new pod
/// arrives in DSW must clear its stale `reconstructed` marker so the arriving
/// pod can stage fresh instead of being refused as an unnamed legacy stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r16_16_recovered_stage_reacquired_while_unstage_rpc_is_in_flight() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("rejoin.csi", true, &mounts);
    let backend = PauseFirstUnstage {
        inner: in_process(&[&d]),
        first: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        started: Arc::default(),
        resume: Arc::default(),
    };
    let start = || manager_with(r14_config(tmp.path()), backend.clone(), &mounts);
    let p = uid("old");
    let q = uid("new");
    let make = |n| pod(n).with_volume("data", pv_with_uid(d.name(), "h1", "uid-1"));
    let mgr = start();
    let dir = mgr.paths().csi_global_dir(d.name(), "h1");
    mgr.add_pod(&make("old")).unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(VolData::load(&dir).unwrap().unwrap().pv_uid, "uid-1");
    drop(mgr);

    let mgr = start();
    mgr.reconstruct().await.unwrap();
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(mgr.confirm_unowned_stages(&none()).len(), 1);
    tokio::time::timeout(T, backend.started.notified())
        .await
        .expect("unstage RPC started");
    let prior = VolData::load(&dir).unwrap().unwrap();
    assert_eq!(prior.state, JournalState::TearingDown);
    assert_eq!(prior.pv_uid, "uid-1");
    let arriving = mgr.add_pod(&make("new"));
    backend.resume.notify_one();
    arriving.expect("registration during unstage");
    mgr.wait_for_pod_volumes_mounted(&q, T)
        .await
        .expect("fresh stage for the returning owner");
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 2);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let now = VolData::load(&dir).unwrap().unwrap();
    assert_eq!(now.pv_uid, "uid-1");
    assert_eq!(now.pv_name, "pv-h1");
    assert_eq!(now.state, JournalState::Complete);
}

/// A valid, named pod record remains after a reboot that loses all mounts and
/// the global record: matching same PV+UID cleanly rebuilds the absent stage,
/// while a different UID, unnamed/conflicting pod, or unreadable hold cannot
/// assert stage ownership.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r16_17_named_pod_reconstructs_after_global_record_and_mounts_lost() {
    // 1) Positive: matching named pod (pv-h1, uid-1) rebuilds absent stage cleanly.
    let tmp = tempfile::tempdir().unwrap();
    let p = uid("keep");
    let spec = pod("keep").with_volume("data", pv_with_uid("reboot.csi", "h1", "uid-1"));
    let roots = {
        let mounts = FakeMounts::default();
        let d = driver("reboot.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        mgr.add_pod(&spec).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        mgr.paths().clone()
    };
    let dir = roots.csi_global_dir("reboot.csi", "h1");
    let pdir = roots.pod_volume_dir(&p, VolumePlugin::Csi, "pv-h1");
    let j = VolData::load(&pdir).unwrap().unwrap();
    assert_eq!(j.pv_name, "pv-h1");
    assert_eq!(j.pv_uid, "uid-1");
    assert!(!j.staging_path.is_empty());
    std::fs::remove_file(dir.join("vol_data.json")).unwrap();

    // 2) Negative A: different UID (uid-2) cannot assert stage ownership over uid-1 pod.
    let key = UniqueVolumeName::csi("reboot.csi", "h1");
    {
        let mounts = FakeMounts::default();
        let d = driver("reboot.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&pod("other").with_volume("data", pv_with_uid("reboot.csi", "h1", "uid-2")))
            .unwrap();
        wait_until("different UID refused on absent stage", || {
            mgr.volume_status(&key).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("stage PV UID mismatch"))
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
        assert!(VolData::load(&dir).unwrap().is_none());
    }

    // 3) Negative B: active unreadable hold blocks asserting stage ownership until clear.
    let pu_dir = roots.pod_volume_dir(&uid("pu"), VolumePlugin::Csi, "pv-u");
    std::fs::create_dir_all(pu_dir.join("vol_data.json")).unwrap();
    {
        let mounts = FakeMounts::default();
        let d = driver("reboot.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
        mgr.add_pod(&spec).unwrap();
        wait_until("unreadable hold blocks absent-stage rebuild", || {
            mgr.volume_status(&key).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("unreadable recovery holds block staging"))
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
        assert!(VolData::load(&dir).unwrap().is_none());
    }
    std::fs::remove_dir_all(roots.pods_dir().join("pu")).unwrap();

    // 4) Positive after clean reboot: matching named pod rebuilds lost stage cleanly.
    {
        let mounts = FakeMounts::default();
        let d = driver("reboot.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        let report = mgr.reconstruct().await.unwrap();
        assert!(report.unreadable_dirs.is_empty(), "{report:?}");
        assert!(report.unrecorded_stages.is_empty(), "{report:?}");
        assert!(report.leaked_mounts.is_empty(), "{report:?}");
        mgr.add_pod(&spec).unwrap();
        mgr.mark_desired_state_populated();
        mgr.wait_for_pod_volumes_mounted(&p, T)
            .await
            .expect("matching named pod may rebuild its lost stage");
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
        assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
        let now = VolData::load(&dir).unwrap().unwrap();
        assert_eq!(now.pv_uid, "uid-1");
        assert_eq!(now.pv_name, "pv-h1");
        assert_eq!(now.state, JournalState::Complete);
    }

    // 5) Negative C: unnamed surviving pod publication blocks asserting stage ownership.
    std::fs::remove_file(dir.join("vol_data.json")).unwrap();
    let mut unnamed = VolData::load(&pdir).unwrap().unwrap();
    unnamed.pv_name.clear();
    unnamed.pv_uid.clear();
    unnamed.store(&pdir).unwrap();
    {
        let mounts = FakeMounts::default();
        let d = driver("reboot.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        mgr.reconstruct().await.unwrap();
        mgr.add_pod(&spec).unwrap();
        wait_until("unnamed surviving pod blocks absent-stage rebuild", || {
            mgr.volume_status(&key).is_some_and(|v| {
                v.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("unnamed surviving pod publication blocks staging"))
            })
        })
        .await;
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
        assert!(VolData::load(&dir).unwrap().is_none());
    }
}

/// A conflicting pod-only journal left after reboot (no global stage/mounts)
/// must refuse early staging while it survives, then clear the stale conflict
/// once the last conflicting publication is durably unpublished so an already-
/// desired clean pod can stage and mount.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r16_18_absent_stage_conflict_clears_after_last_pod_unpublish_and_rebuilds() {
    let tmp = tempfile::tempdir().unwrap();
    let old = uid("old");
    let new = uid("new");
    let old_spec = pod("old").with_volume("data", pv_with_uid("rebc.csi", "h1", "uid-1"));
    let new_spec = pod("new").with_volume("data", pv_with_uid("rebc.csi", "h1", "uid-1"));
    let roots = {
        let mounts = FakeMounts::default();
        let d = driver("rebc.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        mgr.add_pod(&old_spec).unwrap();
        mgr.wait_for_pod_volumes_mounted(&old, T).await.unwrap();
        mgr.paths().clone()
    };
    let gdir = roots.csi_global_dir("rebc.csi", "h1");
    let old_dir = roots.pod_volume_dir(&old, VolumePlugin::Csi, "pv-h1");
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();
    // Corrupt pod journal with stray rkPendingPvUID -> conflicting_pod_record sets
    // stage_uid_conflict=true while global=NotStaged, stage_dispatched=false.
    let mut pj = VolData::load(&old_dir).unwrap().unwrap();
    pj.pending_pv_uid = "uid-1".into();
    pj.store(&old_dir).unwrap();

    let mounts = FakeMounts::default();
    let d = driver("rebc.csi", true, &mounts);
    let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi("rebc.csi", "h1");
    mgr.reconstruct().await.unwrap();

    // While old conflicting publication survives (population still Pending),
    // new pod must be refused before NodeStageVolume with no global record created.
    mgr.add_pod(&new_spec).unwrap();
    wait_until("conflicting pod-only journal blocks early stage", || {
        mgr.volume_status(&key).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("conflicting stage PV UID"))
        })
    })
    .await;
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 0);
    assert!(VolData::load(&gdir).unwrap().is_none());
    assert!(!mgr.pod_has_actual_volumes(&new));

    // Releasing old while new is already desired unpublishes and cleans old,
    // clearing the stale absent-stage conflict so new cleanly stages and mounts.
    mgr.remove_pod(&old);
    assert!(mgr.wait_for_pod_volumes_torn_down(&old, T).await);
    mgr.wait_for_pod_volumes_mounted(&new, T)
        .await
        .expect("new pod must stage and mount after conflicting pod-only journal is cleaned");
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    let now = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(now.pv_name, "pv-h1");
    assert_eq!(now.pv_uid, "uid-1");
    assert_eq!(now.state, JournalState::Complete);

    // Arm 2: last conflicting pod unpublishes while an unrelated unreadable hold
    // is active -> conflict MUST stay held until the hold clears, then rebuilds.
    let tmp2 = tempfile::tempdir().unwrap();
    let roots2 = {
        let mounts = FakeMounts::default();
        let d = driver("rebc2.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp2.path()), in_process(&[&d]), &mounts);
        mgr.add_pod(&pod("old").with_volume("data", pv_with_uid("rebc2.csi", "h1", "uid-1")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&old, T).await.unwrap();
        mgr.paths().clone()
    };
    let gdir2 = roots2.csi_global_dir("rebc2.csi", "h1");
    let old_dir2 = roots2.pod_volume_dir(&old, VolumePlugin::Csi, "pv-h1");
    std::fs::remove_file(gdir2.join("vol_data.json")).unwrap();
    let mut pj2 = VolData::load(&old_dir2).unwrap().unwrap();
    pj2.pending_pv_uid = "uid-1".into();
    pj2.store(&old_dir2).unwrap();
    let pu_dir2 = roots2.pod_volume_dir(&uid("pu"), VolumePlugin::Csi, "pv-u");
    std::fs::create_dir_all(pu_dir2.join("vol_data.json")).unwrap();

    let mounts2 = FakeMounts::default();
    let d2 = driver("rebc2.csi", true, &mounts2);
    let mgr2 = manager_with(r14_config(tmp2.path()), in_process(&[&d2]), &mounts2);
    let key2 = UniqueVolumeName::csi("rebc2.csi", "h1");
    assert!(!mgr2.reconstruct().await.unwrap().unreadable_dirs.is_empty());
    mgr2.add_pod(&pod("new").with_volume("data", pv_with_uid("rebc2.csi", "h1", "uid-1")))
        .unwrap();
    mgr2.remove_pod(&old);
    assert!(mgr2.wait_for_pod_volumes_torn_down(&old, T).await);
    wait_until("deferred hold keeps absent-stage conflict refused", || {
        mgr2.volume_status(&key2).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("unreadable recovery holds block staging"))
        })
    })
    .await;
    assert_eq!(d2.call_count(NODE_STAGE_VOLUME), 0);
    assert!(VolData::load(&gdir2).unwrap().is_none());
    // Clearing the unreadable hold lets apply_hold_rescan clear the stale conflict
    // so the already-desired new pod cleanly stages and mounts.
    std::fs::remove_dir_all(roots2.pods_dir().join("pu")).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&new, T)
        .await
        .expect("new pod must stage after deferred hold clears");
    assert_eq!(d2.call_count(NODE_STAGE_VOLUME), 1);
    let now2 = VolData::load(&gdir2).unwrap().unwrap();
    assert_eq!(now2.pv_uid, "uid-1");
    assert_eq!(now2.state, JournalState::Complete);
}

#[derive(Clone)]
struct PauseFirstStage {
    inner: InProcess,
    first: Arc<std::sync::atomic::AtomicBool>,
    started: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}

impl VolumeBackend for PauseFirstStage {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.inner.node_capabilities(driver).await
    }

    fn publication_link(&self, driver: &str, volume_id: &str, target: &Path) -> Option<PathBuf> {
        self.inner.publication_link(driver, volume_id, target)
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.started.notify_one();
            self.resume.notified().await;
        }
        self.inner.node_stage_volume(driver, req).await
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_publish_volume(driver, req).await
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
}

/// If a concurrent reconstruct() discovers an unrelated unreadable hold while an
/// absent-stage rebuild is in flight, the completed global journal must stay
/// pending-only (`rkPvUID=""`, `rkPendingPvUID="uid-1"`) until the hold clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r16_19_absent_stage_rebuild_honors_concurrent_hold_race() {
    let tmp = tempfile::tempdir().unwrap();
    let p = uid("keep");
    let spec = pod("keep").with_volume("data", pv_with_uid("raceh.csi", "h1", "uid-1"));
    let roots = {
        let mounts = FakeMounts::default();
        let d = driver("raceh.csi", true, &mounts);
        let mgr = manager_with(r14_config(tmp.path()), in_process(&[&d]), &mounts);
        mgr.add_pod(&spec).unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        mgr.paths().clone()
    };
    let gdir = roots.csi_global_dir("raceh.csi", "h1");
    std::fs::remove_file(gdir.join("vol_data.json")).unwrap();

    let mounts = FakeMounts::default();
    let d = driver("raceh.csi", true, &mounts);
    let backend = PauseFirstStage {
        inner: in_process(&[&d]),
        first: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        started: Arc::default(),
        resume: Arc::default(),
    };
    let mgr = manager_with(r14_config(tmp.path()), backend.clone(), &mounts);
    mgr.reconstruct().await.unwrap();
    mgr.add_pod(&spec).unwrap();
    tokio::time::timeout(T, backend.started.notified())
        .await
        .expect("absent-stage NodeStageVolume started");

    // Concurrent reconstruct() discovers an unrelated unreadable pod dir hold
    // while NodeStageVolume is in flight.
    let pu_dir = roots.pod_volume_dir(&uid("pu"), VolumePlugin::Csi, "pv-u");
    std::fs::create_dir_all(pu_dir.join("vol_data.json")).unwrap();
    assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());

    backend.resume.notify_one();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let g_after = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_after.state, JournalState::Complete);
    assert!(
        g_after.pv_uid.is_empty(),
        "concurrent hold during absent-stage rebuild prematurely established rkPvUID: {g_after:?}"
    );
    assert_eq!(g_after.pending_pv_uid, "uid-1");

    // Removing the sole pod while pu is still unreadable must NOT promote pending_pv_uid
    // (unpublish stays held by resolve_last_stage_identity while stage_pv_uid_durable=false).
    let key = UniqueVolumeName::csi("raceh.csi", "h1");
    mgr.remove_pod(&p);
    wait_until("sole pod unpublish held while hold active", || {
        mgr.volume_status(&key).is_some_and(|v| {
            v.last_error
                .as_deref()
                .is_some_and(|e| e.contains("unresolved holds remain"))
        })
    })
    .await;
    let g_held = VolData::load(&gdir).unwrap().unwrap();
    assert!(g_held.pv_uid.is_empty());
    assert_eq!(g_held.pending_pv_uid, "uid-1");

    // Clearing pu allows unpublish to promote pending_pv_uid -> established rkPvUID.
    d.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    std::fs::remove_dir_all(roots.pods_dir().join("pu")).unwrap();
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    let g_promoted = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_promoted.pv_uid, "uid-1");
    assert!(g_promoted.pending_pv_uid.is_empty());
}

/// [PR52-A2-01] When a CSI driver echoes an individual bound service-account
/// token (extracted from the audience JSON map) in its gRPC Status message,
/// neither `volume_status().last_error` nor `wait_for_pod_volumes_mounted`
/// timeout errors may leak the token — in either `volume_context` or `secrets`
/// token delivery mode — while retaining the gRPC status code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_01_driver_error_does_not_leak_individual_pod_token() {
    #[derive(Clone)]
    struct EchoBackend {
        inner: InProcess,
        echo_msg: Arc<str>,
    }

    impl VolumeBackend for EchoBackend {
        async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
            self.inner.node_capabilities(driver).await
        }
        async fn node_stage_volume(
            &self,
            driver: &str,
            req: NodeStageVolumeRequest,
        ) -> Result<(), Status> {
            self.inner.node_stage_volume(driver, req).await
        }
        async fn node_unstage_volume(
            &self,
            driver: &str,
            req: NodeUnstageVolumeRequest,
        ) -> Result<(), Status> {
            self.inner.node_unstage_volume(driver, req).await
        }
        async fn node_publish_volume(
            &self,
            _driver: &str,
            _req: NodePublishVolumeRequest,
        ) -> Result<(), Status> {
            Err(Status::new(Code::Unavailable, (*self.echo_msg).to_owned()))
        }
        async fn node_unpublish_volume(
            &self,
            driver: &str,
            req: NodeUnpublishVolumeRequest,
        ) -> Result<(), Status> {
            self.inner.node_unpublish_volume(driver, req).await
        }
        async fn node_expand_volume(
            &self,
            driver: &str,
            req: NodeExpandVolumeRequest,
        ) -> Result<i64, Status> {
            self.inner.node_expand_volume(driver, req).await
        }
    }

    const SENTINEL: &str = "rk-a2-01-jwt-sentinel-9f336568";
    let tokens_json = format!(
        "{{\"api\":{{\"token\":\"{SENTINEL}\",\"expirationTimestamp\":\"2099-01-01T00:00:00Z\"}}}}"
    );

    for (mode, use_secrets) in [("context", false), ("secrets", true)] {
        let dir = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let drv = driver("leak.csi.example.com", false, &mounts);
        let backend = EchoBackend {
            inner: in_process(&[&drv]),
            echo_msg: Arc::from(format!("driver rejected jwt {SENTINEL} for audience api")),
        };
        let mgr = manager(dir.path(), backend, &mounts);

        let p = uid(&format!("pod-a2-01-{mode}"));
        let mut spec = csi_spec("leak.csi.example.com", "vol-tok", "pv-tok");
        if use_secrets {
            spec.publish_secrets.insert(
                "csi.storage.k8s.io/serviceAccount.tokens".to_owned(),
                tokens_json.clone(),
            );
        } else {
            spec.publish_attributes.insert(
                "csi.storage.k8s.io/serviceAccount.tokens".to_owned(),
                tokens_json.clone(),
            );
        }
        mgr.add_pod(
            &pod(&format!("pod-a2-01-{mode}")).with_volume("data", VolumeSpec::Csi(Box::new(spec))),
        )
        .unwrap();

        let key = UniqueVolumeName::csi("leak.csi.example.com", "vol-tok");
        wait_until("publish error recorded", || {
            mgr.volume_status(&key).and_then(|s| s.last_error).is_some()
        })
        .await;

        let status_err = mgr.volume_status(&key).and_then(|s| s.last_error).unwrap();
        assert!(
            !status_err.contains(SENTINEL),
            "mode={mode}: individual pod token leaked in volume_status.last_error: {status_err}"
        );
        assert!(
            status_err.contains("UNAVAILABLE"),
            "mode={mode}: gRPC code must be preserved: {status_err}"
        );

        let timeout_err = mgr
            .wait_for_pod_volumes_mounted(&p, Duration::from_millis(200))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !timeout_err.contains(SENTINEL),
            "mode={mode}: individual pod token leaked in timeout error: {timeout_err}"
        );
        assert!(
            timeout_err.contains("UNAVAILABLE"),
            "mode={mode}: gRPC code must be preserved in timeout error: {timeout_err}"
        );
    }
}

#[derive(Clone)]
struct SelectiveFailBackend {
    inner: InProcess,
    fail_pod_a: Arc<std::sync::atomic::AtomicBool>,
    pod_a_failures: Arc<std::sync::atomic::AtomicUsize>,
    pod_b_publishes: Arc<std::sync::atomic::AtomicUsize>,
}

impl VolumeBackend for SelectiveFailBackend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        self.inner.node_capabilities(driver).await
    }
    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_stage_volume(driver, req).await
    }
    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }
    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        use std::sync::atomic::Ordering;
        if req.target_path.contains("/pod-a/") && self.fail_pod_a.load(Ordering::SeqCst) {
            self.pod_a_failures.fetch_add(1, Ordering::SeqCst);
            return Err(Status::new(Code::Unavailable, "transient pod-a failure"));
        }
        let res = self.inner.node_publish_volume(driver, req.clone()).await;
        if res.is_ok() && req.target_path.contains("/pod-b/") {
            self.pod_b_publishes.fetch_add(1, Ordering::SeqCst);
        }
        res
    }
    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.inner.node_expand_volume(driver, req).await
    }
}

/// [PR52-A2-03] When two pods share an RWX CSI volume handle and the first pod's
/// `requiresRepublish` refresh fails with `Unavailable`, the second pod's refresh
/// must still proceed promptly without unstaging, and the failing pod must stay
/// `Published` while retrying with per-consumer backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_03_shared_volume_republish_failure_does_not_starve_other_pod() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let drv = driver("shared.csi.example.com", true, &mounts);
    let fail_pod_a = Arc::new(AtomicBool::new(false));
    let pod_a_failures = Arc::new(AtomicUsize::new(0));
    let pod_b_publishes = Arc::new(AtomicUsize::new(0));
    let backend = SelectiveFailBackend {
        inner: in_process(&[&drv]),
        fail_pod_a: Arc::clone(&fail_pod_a),
        pod_a_failures: Arc::clone(&pod_a_failures),
        pod_b_publishes: Arc::clone(&pod_b_publishes),
    };
    let mut cfg = config(dir.path());
    cfg.initial_backoff = Duration::from_millis(80);
    cfg.max_backoff = Duration::from_millis(250);
    let mgr = manager_with(cfg, backend, &mounts);

    let make_spec = |pod_name: &str, generation: u64| {
        let mut s = csi_spec("shared.csi.example.com", "vol-rwx", "pv-rwx");
        s.requires_republish = true;
        s.republish_generation = generation;
        s.publish_attributes.insert(
            "csi.storage.k8s.io/pod.name".to_owned(),
            pod_name.to_owned(),
        );
        s
    };

    let p_a = uid("pod-a");
    let p_b = uid("pod-b");
    mgr.add_pod(
        &pod("pod-a").with_volume("data", VolumeSpec::Csi(Box::new(make_spec("pod-a", 0)))),
    )
    .unwrap();
    mgr.add_pod(
        &pod("pod-b").with_volume("data", VolumeSpec::Csi(Box::new(make_spec("pod-b", 0)))),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p_a, T).await.unwrap();
    mgr.wait_for_pod_volumes_mounted(&p_b, T).await.unwrap();
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(pod_b_publishes.load(Ordering::SeqCst), 1);

    // Inject persistent Unavailable errors for pod-a, advance pod-a first,
    // then advance pod-b: pod-b must complete its refresh promptly while pod-a
    // stays Published and keeps retrying.
    fail_pod_a.store(true, Ordering::SeqCst);
    mgr.add_pod(
        &pod("pod-a").with_volume("data", VolumeSpec::Csi(Box::new(make_spec("pod-a", 1)))),
    )
    .unwrap();
    wait_until("pod-a failed at least once", || {
        pod_a_failures.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(
        mgr.mount_state(&p_a, "data"),
        MountState::Published,
        "failing refresh must not downgrade pod-a's live mount from Published"
    );

    mgr.add_pod(
        &pod("pod-b").with_volume("data", VolumeSpec::Csi(Box::new(make_spec("pod-b", 1)))),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p_b, Duration::from_secs(3))
        .await
        .expect("pod-b refresh must not be starved by pod-a failures");
    assert_eq!(pod_b_publishes.load(Ordering::SeqCst), 2);
    assert_eq!(
        drv.call_count(NODE_UNSTAGE_VOLUME),
        0,
        "shared volume must not be unstaged during per-pod refresh failures"
    );
    assert_eq!(
        mgr.mount_state(&p_a, "data"),
        MountState::Published,
        "pod-a must still remain Published after pod-b refreshes"
    );

    // Confirm pod-a continues retrying under per-pod backoff.
    let seen = pod_a_failures.load(Ordering::SeqCst);
    wait_until("pod-a retries refresh", || {
        pod_a_failures.load(Ordering::SeqCst) > seen
    })
    .await;

    // Once pod-a's fault clears, its refresh converges cleanly.
    fail_pod_a.store(false, Ordering::SeqCst);
    mgr.wait_for_pod_volumes_mounted(&p_a, T).await.unwrap();

    mgr.remove_pod(&p_a);
    mgr.remove_pod(&p_b);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p_a, T).await);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p_b, T).await);
    wait_until("shared volume unstaged", || {
        drv.call_count(NODE_UNSTAGE_VOLUME) == 1
    })
    .await;
}

type HoldPublications = Arc<std::sync::Mutex<Vec<(String, BTreeMap<String, String>)>>>;
type HoldStages = Arc<std::sync::Mutex<Vec<(String, Option<String>, String)>>>;

#[derive(Clone)]
struct RecordingHoldBackend {
    inner: InProcess,
    publishes: HoldPublications,
    succeeded: HoldPublications,
    stages: HoldStages,
    fail_publish: Arc<std::sync::atomic::AtomicBool>,
    fail_publish_precondition_once: Arc<std::sync::atomic::AtomicBool>,
    pause_preflight: Arc<std::sync::atomic::AtomicBool>,
    pause_preflight_stage: Arc<std::sync::atomic::AtomicBool>,
    preflight_entered: Arc<tokio::sync::Notify>,
    preflight_release: Arc<tokio::sync::Notify>,
    pause_caps: Arc<std::sync::atomic::AtomicBool>,
    caps_entered: Arc<tokio::sync::Notify>,
    caps_release: Arc<tokio::sync::Notify>,
    seen_ops: Arc<std::sync::Mutex<Vec<CsiOperation>>>,
}

impl RecordingHoldBackend {
    fn new(inner: InProcess) -> Self {
        Self {
            inner,
            publishes: Arc::new(std::sync::Mutex::new(Vec::new())),
            succeeded: Arc::new(std::sync::Mutex::new(Vec::new())),
            stages: Arc::new(std::sync::Mutex::new(Vec::new())),
            fail_publish: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fail_publish_precondition_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pause_preflight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pause_preflight_stage: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            preflight_entered: Arc::new(tokio::sync::Notify::new()),
            preflight_release: Arc::new(tokio::sync::Notify::new()),
            pause_caps: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            caps_entered: Arc::new(tokio::sync::Notify::new()),
            caps_release: Arc::new(tokio::sync::Notify::new()),
            seen_ops: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn secret_history_for(&self, needle: &str) -> Vec<Option<String>> {
        self.publishes
            .lock()
            .unwrap()
            .iter()
            .filter(|(target, _)| target.contains(needle))
            .map(|(_, secrets)| secrets.get("secret").cloned())
            .collect()
    }

    fn succeeded_secrets_for(&self, needle: &str) -> Vec<Option<String>> {
        self.succeeded
            .lock()
            .unwrap()
            .iter()
            .filter(|(target, _)| target.contains(needle))
            .map(|(_, secrets)| secrets.get("secret").cloned())
            .collect()
    }

    fn stage_records_for(&self, volume_id: &str) -> Vec<(Option<String>, String)> {
        self.stages
            .lock()
            .unwrap()
            .iter()
            .filter(|(vid, _, _)| vid == volume_id)
            .map(|(_, secret, group)| (secret.clone(), group.clone()))
            .collect()
    }
}

impl VolumeBackend for RecordingHoldBackend {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        use std::sync::atomic::Ordering;
        if self.pause_caps.swap(false, Ordering::SeqCst) {
            self.caps_entered.notify_one();
            self.caps_release.notified().await;
        }
        self.inner.node_capabilities(driver).await
    }
    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        let mount_group = req
            .volume_capability
            .as_ref()
            .and_then(rk_csi_node::csi::VolumeCapability::as_mount)
            .map_or_else(String::new, |m| m.volume_mount_group.clone());
        self.stages.lock().unwrap().push((
            req.volume_id.clone(),
            req.secrets.get("stage").cloned(),
            mount_group,
        ));
        self.inner.node_stage_volume(driver, req).await
    }
    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unstage_volume(driver, req).await
    }
    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        use std::sync::atomic::Ordering;
        let target = req.target_path.clone();
        let secrets = req.secrets.clone();
        self.publishes
            .lock()
            .unwrap()
            .push((target.clone(), secrets.clone()));
        if self
            .fail_publish_precondition_once
            .swap(false, Ordering::SeqCst)
        {
            return Err(Status::new(
                Code::FailedPrecondition,
                "injected stage verify trigger",
            ));
        }
        if self.fail_publish.load(Ordering::SeqCst) {
            return Err(Status::new(Code::Unavailable, "injected publish failure"));
        }
        let res = self.inner.node_publish_volume(driver, req).await;
        if res.is_ok() {
            self.succeeded.lock().unwrap().push((target, secrets));
        }
        res
    }
    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        self.inner.node_unpublish_volume(driver, req).await
    }
    async fn refresh_spec(
        &self,
        op: CsiOperation,
        _spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        use std::sync::atomic::Ordering;
        let is_stage = matches!(op, CsiOperation::Stage { .. });
        self.seen_ops.lock().unwrap().push(op);
        if (is_stage && self.pause_preflight_stage.swap(false, Ordering::SeqCst))
            || self.pause_preflight.swap(false, Ordering::SeqCst)
        {
            self.preflight_entered.notify_one();
            self.preflight_release.notified().await;
        }
        Ok(None)
    }
    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        self.inner.node_expand_volume(driver, req).await
    }
}

fn arm_mounts_pause(
    mounts: &HookedMounts,
    skip: usize,
) -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::SyncSender<()>,
) {
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    mounts.arm(skip, move || {
        entered_tx.send(()).expect("deliver post-begin pause");
        release_rx.recv().expect("receive post-begin release");
    });
    (entered_rx, release_tx)
}

fn inline_hold_spec(
    driver_name: &str,
    pod_uid: &PodUid,
    vol_name: &str,
    secret: &str,
    requires_republish: bool,
    generation: u64,
) -> VolumeSpec {
    let mut s = CsiVolumeSpec::from_inline(
        &rk_api_core::CSIVolumeSource {
            driver: driver_name.to_owned(),
            ..Default::default()
        },
        pod_uid,
        vol_name,
    );
    s.requires_republish = requires_republish;
    s.republish_generation = generation;
    s.publish_secrets
        .insert("secret".to_owned(), secret.to_owned());
    VolumeSpec::Csi(Box::new(s))
}

fn staged_hold_pv(
    driver_name: &str,
    handle: &str,
    stage_secret: &str,
    publish_secret: &str,
    generation: u64,
) -> VolumeSpec {
    let src = CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: handle.to_owned(),
        ..CSIPersistentVolumeSource::default()
    };
    let mut s = CsiVolumeSpec::from_persistent_volume(
        &format!("pv-{handle}"),
        &src,
        AccessModeKind::MultiNodeMultiWriter,
        &[],
        false,
    );
    s.requires_republish = true;
    s.republish_generation = generation;
    s.stage_secrets
        .insert("stage".to_owned(), stage_secret.to_owned());
    s.publish_secrets
        .insert("secret".to_owned(), publish_secret.to_owned());
    VolumeSpec::Csi(Box::new(s))
}

/// [PR52-A2-04-R4-01] Holding an established `requiresRepublish` inline CSI
/// target suppresses further `NodePublishVolume` calls across both full
/// (`add_pod_with_holds`) and partial (`hold_pod_targets` +
/// `update_pod_volumes_with_holds`) refreshes, keeps the mount `Published`
/// without unpublishing, lets healthy siblings refresh, and resumes only when
/// fresh inputs clear the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_04_r4_01_held_published_target_skips_republish_and_resumes_with_fresh_spec() {
    let dir = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let drv_name = "inline-hold.csi.example.com";
    let drv = driver(drv_name, false, &mounts);
    let backend = RecordingHoldBackend::new(in_process(&[&drv]));
    let mut cfg = config(dir.path());
    cfg.initial_backoff = Duration::from_millis(40);
    cfg.max_backoff = Duration::from_millis(80);
    let mgr = manager_with(cfg, backend.clone(), &mounts);

    let p = uid("pod-r4-01");
    mgr.add_pod(
        &pod("pod-r4-01")
            .with_volume(
                "held-vol",
                inline_hold_spec(drv_name, &p, "held-vol", "v1", true, 0),
            )
            .with_volume(
                "sib-vol",
                inline_hold_spec(drv_name, &p, "sib-vol", "s1", true, 0),
            ),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.secret_history_for("/held-vol/"),
        vec![Some("v1".to_owned())]
    );
    assert_eq!(
        backend.secret_history_for("/sib-vol/"),
        vec![Some("s1".to_owned())]
    );

    // Full refresh path: held-vol retains stale v1 and is explicitly held;
    // sib-vol advances to s2. held-vol must NOT republish v1 and must NOT unpublish.
    let held: BTreeSet<String> = ["held-vol".to_owned()].into_iter().collect();
    mgr.add_pod_with_holds(
        &pod("pod-r4-01")
            .with_volume(
                "held-vol",
                inline_hold_spec(drv_name, &p, "held-vol", "v1", true, 0),
            )
            .with_volume(
                "sib-vol",
                inline_hold_spec(drv_name, &p, "sib-vol", "s2", true, 1),
            ),
        &held,
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        backend.secret_history_for("/held-vol/"),
        vec![Some("v1".to_owned())],
        "held inline target must not republish cached v1 on full refresh"
    );
    assert_eq!(
        backend.secret_history_for("/sib-vol/"),
        vec![Some("s1".to_owned()), Some("s2".to_owned())]
    );
    assert_eq!(drv.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(mgr.mount_state(&p, "held-vol"), MountState::Published);

    // Partial refresh path: hold_pod_targets + update_pod_volumes_with_holds for
    // sib-vol (s3) must keep held-vol quiet and pinned.
    mgr.hold_pod_targets(&p, &held);
    mgr.update_pod_volumes_with_holds(
        &pod("pod-r4-01").with_volume(
            "sib-vol",
            inline_hold_spec(drv_name, &p, "sib-vol", "s3", true, 2),
        ),
        &held,
    )
    .unwrap();
    wait_until("sibling publishes s3", || {
        backend.secret_history_for("/sib-vol/").len() == 3
    })
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        backend.secret_history_for("/held-vol/"),
        vec![Some("v1".to_owned())],
        "held inline target must not republish cached v1 on partial refresh"
    );
    assert_eq!(drv.call_count(NODE_UNPUBLISH_VOLUME), 0);

    // Restore fresh v2 with empty holds: held-vol resumes and publishes v2 once.
    mgr.add_pod_with_holds(
        &pod("pod-r4-01")
            .with_volume(
                "held-vol",
                inline_hold_spec(drv_name, &p, "held-vol", "v2", true, 1),
            )
            .with_volume(
                "sib-vol",
                inline_hold_spec(drv_name, &p, "sib-vol", "s3", true, 2),
            ),
        &BTreeSet::new(),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.secret_history_for("/held-vol/"),
        vec![Some("v1".to_owned()), Some("v2".to_owned())]
    );

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

/// [PR52-A2-04-R4-02] Holding a pending first inline publish after an initial
/// `Unavailable` failure blocks queued retries AND aborts an in-flight async
/// `refresh_spec` preflight (`Publish { pod, live: false }`) before
/// `NodePublishVolume`, preserves uncertain state until teardown or fresh
/// resolution, and succeeds only once fresh v2 clears the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr52_a2_04_r4_02_held_pending_first_publish_blocks_retry_and_in_flight_preflight() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let drv_name = "inline-pending.csi.example.com";
    let drv = driver(drv_name, false, &mounts);
    let backend = RecordingHoldBackend::new(in_process(&[&drv]));
    backend.fail_publish.store(true, Ordering::SeqCst);
    let mut cfg = config(dir.path());
    cfg.initial_backoff = Duration::from_millis(40);
    cfg.max_backoff = Duration::from_millis(80);
    let mgr = manager_with(cfg, backend.clone(), &mounts);

    let p = uid("pod-r4-02");
    let key = UniqueVolumeName::pod_scoped(VolumePlugin::Csi, &p, "dbg-csi");
    mgr.add_pod(&pod("pod-r4-02").with_volume(
        "dbg-csi",
        inline_hold_spec(drv_name, &p, "dbg-csi", "v1", false, 0),
    ))
    .unwrap();
    wait_until("initial v1 publish failure recorded in backoff", || {
        mgr.volume_status(&key).is_some_and(|s| s.failures >= 1)
    })
    .await;

    // Apply explicit hold (no healthy sibling) while target is parked in
    // backoff, then unblock the driver and wait well past max_backoff:
    // queued v1 retry must NOT run or succeed.
    let held: BTreeSet<String> = ["dbg-csi".to_owned()].into_iter().collect();
    mgr.hold_pod_targets(&p, &held);
    backend.fail_publish.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        backend.succeeded_secrets_for("/dbg-csi/").is_empty(),
        "held pending first publish must not succeed with invalidated v1 after driver recovers"
    );
    assert_ne!(mgr.mount_state(&p, "dbg-csi"), MountState::Published);
    assert!(
        mgr.pod_has_actual_volumes(&p),
        "uncertain publication record must remain intact for teardown while held"
    );

    // Async preflight race: release hold with v1b while pausing inside
    // refresh_spec(Publish { pod, live: false }), re-apply hold mid-preflight,
    // then release preflight: must abort before NodePublishVolume.
    backend.pause_preflight.store(true, Ordering::SeqCst);
    mgr.add_pod_with_holds(
        &pod("pod-r4-02").with_volume(
            "dbg-csi",
            inline_hold_spec(drv_name, &p, "dbg-csi", "v1b", false, 0),
        ),
        &BTreeSet::new(),
    )
    .unwrap();
    tokio::time::timeout(T, backend.preflight_entered.notified())
        .await
        .expect("preflight entered");
    assert!(
        backend
            .seen_ops
            .lock()
            .unwrap()
            .iter()
            .any(|op| matches!(op, CsiOperation::Publish { pod, live: false } if *pod == p)),
        "expected S53 CsiOperation::Publish {{ pod, live: false }} in preflight"
    );
    mgr.hold_pod_targets(&p, &held);
    backend.preflight_release.notify_one();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !backend
            .secret_history_for("/dbg-csi/")
            .contains(&Some("v1b".to_owned())),
        "hold applied during async preflight must block NodePublishVolume before begin()"
    );
    assert!(backend.succeeded_secrets_for("/dbg-csi/").is_empty());
    assert_ne!(mgr.mount_state(&p, "dbg-csi"), MountState::Published);

    // Fresh v2 clears hold and performs the first successful publish.
    mgr.add_pod_with_holds(
        &pod("pod-r4-02").with_volume(
            "dbg-csi",
            inline_hold_spec(drv_name, &p, "dbg-csi", "v2", false, 0),
        ),
        &BTreeSet::new(),
    )
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.succeeded_secrets_for("/dbg-csi/"),
        vec![Some("v2".to_owned())]
    );
    assert_eq!(mgr.mount_state(&p, "dbg-csi"), MountState::Published);

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
}

/// [REFRESH-MGR-19FC-01] Post-`begin()` pauses inside `prepare_publish_journal`
/// (`Live::No`) and `settle_live` / `prepare_publish_journal` (`Live::Yes`)
/// cancel stale dispatch synchronously before `NodePublishVolume` on hold,
/// hold-then-release with fresh v2, newer spec replacement, and pod removal,
/// rolling back brand-new undispatched journals while preserving established
/// pins, newer intents, and zero failure/backoff charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_mgr_19fc_01_post_begin_publish_hold_replace_and_remove_cancel_before_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let hooked = HookedMounts::default();
    let drv_name = "postbegin-pub.csi.example.com";
    let drv = driver(drv_name, false, &hooked.inner);
    let backend = RecordingHoldBackend::new(in_process(&[&drv]));
    let mgr = VolumeManager::new(
        config(dir.path()),
        backend.clone(),
        Arc::new(hooked.clone()),
    )
    .unwrap();

    let p = uid("pod-19fc-01");
    let key = UniqueVolumeName::pod_scoped(VolumePlugin::Csi, &p, "vol-a");
    let vol_dir = mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, "vol-a");
    let held: BTreeSet<String> = ["vol-a".to_owned()].into_iter().collect();
    let pod_vol = |secret: &str, generation: u64| {
        pod("pod-19fc-01").with_volume(
            "vol-a",
            inline_hold_spec(drv_name, &p, "vol-a", secret, true, generation),
        )
    };

    // 1. First publish paused post-begin() inside prepare_publish_journal -> hold cancels cleanly.
    let (entered, release) = arm_mounts_pause(&hooked, 0);
    mgr.add_pod(&pod_vol("v1", 0)).unwrap();
    entered
        .recv_timeout(T)
        .expect("paused in prepare_publish_journal");
    mgr.hold_pod_targets(&p, &held);
    release.send(()).expect("release paused mount inspection");
    wait_until("undispatched publish rolled back", || {
        !mgr.pod_has_actual_volumes(&p)
    })
    .await;
    assert!(backend.secret_history_for("/vol-a/").is_empty());
    assert_eq!(mgr.mount_state(&p, "vol-a"), MountState::Unmounted);
    assert!(VolData::load(&vol_dir).unwrap().is_none());
    assert!(mgr.volume_status(&key).is_none_or(|s| s.failures == 0));

    // 2. First publish paused post-begin() -> hold then release with fresh v2 cancels v1b, dispatches v2.
    let (entered, release) = arm_mounts_pause(&hooked, 0);
    mgr.add_pod_with_holds(&pod_vol("v1b", 0), &BTreeSet::new())
        .unwrap();
    entered
        .recv_timeout(T)
        .expect("paused in v1b prepare_publish_journal");
    mgr.hold_pod_targets(&p, &held);
    mgr.add_pod_with_holds(&pod_vol("v2", 1), &BTreeSet::new())
        .unwrap();
    release.send(()).expect("release paused mount inspection");
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.secret_history_for("/vol-a/"),
        vec![Some("v2".to_owned())]
    );

    // 3. Live republish paused post-begin() in settle_live (skip=1) -> hold preserves pin, zero RPC.
    let (entered, release) = arm_mounts_pause(&hooked, 1);
    mgr.add_pod_with_holds(&pod_vol("v3", 2), &BTreeSet::new())
        .unwrap();
    entered.recv_timeout(T).expect("paused in live settle_live");
    mgr.hold_pod_targets(&p, &held);
    release.send(()).expect("release paused mount inspection");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        backend.secret_history_for("/vol-a/"),
        vec![Some("v2".to_owned())]
    );
    assert_eq!(mgr.mount_state(&p, "vol-a"), MountState::Published);
    assert_eq!(drv.call_count(NODE_UNPUBLISH_VOLUME), 0);

    // 4. For a live inline target the third snapshot belongs to
    // capture_publication, *after* dispatch. Stop at the second snapshot and
    // witness the RPC count before changing the desired version.
    let (entered, release) = arm_mounts_pause(&hooked, 1);
    mgr.add_pod_with_holds(&pod_vol("v4", 3), &BTreeSet::new())
        .unwrap();
    entered
        .recv_timeout(T)
        .expect("paused before live dispatch");
    assert_eq!(
        backend.secret_history_for("/vol-a/"),
        vec![Some("v2".to_owned())]
    );
    mgr.add_pod_with_holds(&pod_vol("v5", 4), &BTreeSet::new())
        .unwrap();
    release.send(()).expect("release paused mount inspection");
    wait_until("fresh v5 live republish completes", || {
        backend.secret_history_for("/vol-a/").len() == 2
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.secret_history_for("/vol-a/"),
        vec![Some("v2".to_owned()), Some("v5".to_owned())]
    );

    // 5. Live republish paused post-begin() in settle_live (skip=1) -> remove_pod cancels & tears down.
    let (entered, release) = arm_mounts_pause(&hooked, 1);
    mgr.add_pod_with_holds(&pod_vol("v6", 5), &BTreeSet::new())
        .unwrap();
    entered.recv_timeout(T).expect("paused in v6 settle_live");
    mgr.remove_pod(&p);
    release.send(()).expect("release paused mount inspection");
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    assert_eq!(
        backend.secret_history_for("/vol-a/"),
        vec![Some("v2".to_owned()), Some("v5".to_owned())]
    );
    assert_eq!(drv.call_count(NODE_UNPUBLISH_VOLUME), 1);
}

/// [REFRESH-MGR-19FC-01] A stage verification (`Op::Stage { verify: true }`)
/// paused after `begin()` inside `observe_stage` cancels synchronously when
/// held, keeps `Staged` + `stage_verify` without charging the 6x `Slot::Verify`
/// cooldown, and immediately verifies with fresh `s2` once resumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_mgr_19fc_01_post_begin_stage_verify_cancel_preserves_obligation_and_resumes_fresh()
{
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let hooked = HookedMounts::default();
    let drv_name = "postbegin-verify.csi.example.com";
    let drv = driver(drv_name, true, &hooked.inner);
    let backend = RecordingHoldBackend::new(in_process(&[&drv]));
    let mut cfg = config(dir.path());
    // Large `max_target_backoff` proves a cancelled verify does not charge the
    // 6x `Slot::Verify` cooldown (60s would time out the `T = 15s` wait below).
    cfg.max_target_backoff = Duration::from_secs(10);
    let mgr = VolumeManager::new(cfg, backend.clone(), Arc::new(hooked.clone())).unwrap();

    let p = uid("pod-19fc-verify");
    let key = UniqueVolumeName::csi(drv_name, "vol-verify");
    mgr.add_pod(&pod("pod-19fc-verify").with_volume(
        "data",
        staged_hold_pv(drv_name, "vol-verify", "s1", "p1", 0),
    ))
    .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);

    // Trigger `stage_verify = true` via `FailedPrecondition` on live publish,
    // pause inside verify preflight, then arm a post-`begin()` mount-snapshot
    // pause inside `observe_stage` right before `stage()`.
    backend
        .fail_publish_precondition_once
        .store(true, Ordering::SeqCst);
    backend.pause_preflight_stage.store(true, Ordering::SeqCst);
    mgr.add_pod_with_holds(
        &pod("pod-19fc-verify").with_volume(
            "data",
            staged_hold_pv(drv_name, "vol-verify", "s1", "p2", 1),
        ),
        &BTreeSet::new(),
    )
    .unwrap();
    tokio::time::timeout(T, backend.preflight_entered.notified())
        .await
        .expect("entered verify preflight");
    let (entered, release) = arm_mounts_pause(&hooked, 0);
    backend.preflight_release.notify_one();
    entered
        .recv_timeout(T)
        .expect("paused post-begin inside verify observe_stage");

    // Hold target after `begin()` and release: verify RPC must NOT dispatch.
    let held: BTreeSet<String> = ["data".to_owned()].into_iter().collect();
    mgr.hold_pod_targets(&p, &held);
    release.send(()).expect("release paused mount inspection");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(drv.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(
        mgr.volume_status(&key).unwrap().global,
        GlobalMountState::Staged
    );
    assert_eq!(mgr.mount_state(&p, "data"), MountState::Published);

    // Resume with fresh stage secret `s2`: preserved `stage_verify` runs
    // immediately without 6x cooldown and dispatches `s2`.
    mgr.add_pod_with_holds(
        &pod("pod-19fc-verify").with_volume(
            "data",
            staged_hold_pv(drv_name, "vol-verify", "s2", "p3", 2),
        ),
        &BTreeSet::new(),
    )
    .unwrap();
    wait_until("fresh s2 stage verify completes", || {
        drv.call_count(NODE_STAGE_VOLUME) == 2
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(
        backend.stage_records_for("vol-verify"),
        vec![
            (Some("s1".to_owned()), String::new()),
            (Some("s2".to_owned()), String::new()),
        ]
    );

    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(drv.call_count(NODE_UNSTAGE_VOLUME), 1);
}

/// [REFRESH-MGR-19FC-02] When held pod A (stale `v1`, `fsGroup 1000`, sorted
/// first) is added after unheld pod B (`v2`, `fsGroup 2000`) sharing the same
/// non-ephemeral volume key and overwrites `DesiredVolume.spec`, both first
/// `NodeStageVolume` and `verify: true` stage derive their spec and
/// `volume_mount_group` from unheld pod B, while shared unstage safety holds
/// until both pods are removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_mgr_19fc_02_shared_key_stage_and_verify_ignore_held_sibling_stale_spec() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let drv_name = "shared-19fc02.csi.example.com";
    let mut dcfg = MockCsiConfig::new(drv_name);
    dcfg.real_targets = true;
    dcfg.capabilities = vec![
        NodeRpcType::StageUnstageVolume,
        NodeRpcType::VolumeMountGroup,
    ];
    let drv = MockCsiDriver::new(dcfg);
    let mirror = mounts.0.clone();
    drv.set_mount_hook(move |ev| mirror.apply(ev));

    let backend = RecordingHoldBackend::new(in_process(&[&drv]));
    backend.pause_caps.store(true, Ordering::SeqCst);
    let mgr = manager_with(config(dir.path()), backend.clone(), &mounts);

    let p_a = uid("pod-19fc02-a");
    let p_b = uid("pod-19fc02-b");
    let key = UniqueVolumeName::csi(drv_name, "vol-shared");
    let held: BTreeSet<String> = ["data".to_owned()].into_iter().collect();

    let mut pod_b = pod("pod-19fc02-b").with_volume(
        "data",
        staged_hold_pv(drv_name, "vol-shared", "v2", "pb", 0),
    );
    pod_b.fs_group = Some(2000);
    mgr.add_pod(&pod_b).unwrap();
    tokio::time::timeout(T, backend.caps_entered.notified())
        .await
        .expect("paused in node_capabilities");

    // Held pod A added AFTER unheld pod B overwrites `d.spec` with stale `v1`
    // and sorts first in `d.pods` with `fs_group = 1000`.
    let mut pod_a_held = pod("pod-19fc02-a").with_volume(
        "data",
        staged_hold_pv(drv_name, "vol-shared", "v1", "pa", 0),
    );
    pod_a_held.fs_group = Some(1000);
    mgr.add_pod_with_holds(&pod_a_held, &held).unwrap();
    backend.caps_release.notify_one();

    mgr.wait_for_pod_volumes_mounted(&p_b, T).await.unwrap();
    assert_eq!(
        backend.stage_records_for("vol-shared"),
        vec![(Some("v2".to_owned()), "2000".to_owned())],
        "first stage must use unheld pod B spec and mount_group, never held pod A"
    );
    // Both pods see the shared global stage, but only B owns a publication.
    assert_eq!(mgr.mount_state(&p_a, "data"), MountState::Staged);
    assert!(!mgr.pod_has_actual_volumes(&p_a));
    assert_eq!(drv.call_count(NODE_PUBLISH_VOLUME), 1);
    assert_eq!(mgr.mount_state(&p_b, "data"), MountState::Published);

    // Trigger `stage_verify = true` while held pod A overwrites `d.spec` back
    // to stale `v1`: verify must still derive unheld pod B's fresh `v3` and
    // `mount_group 2000`, never held pod A.
    backend
        .fail_publish_precondition_once
        .store(true, Ordering::SeqCst);
    backend.pause_preflight.store(true, Ordering::SeqCst);
    let mut pod_b_v3 = pod("pod-19fc02-b").with_volume(
        "data",
        staged_hold_pv(drv_name, "vol-shared", "v3", "pb2", 1),
    );
    pod_b_v3.fs_group = Some(2000);
    mgr.add_pod_with_holds(&pod_b_v3, &BTreeSet::new()).unwrap();
    tokio::time::timeout(T, backend.preflight_entered.notified())
        .await
        .expect("paused in pod B publish preflight");
    mgr.add_pod_with_holds(&pod_a_held, &held).unwrap();
    backend.preflight_release.notify_one();
    wait_until("shared stage verify completes with unheld pod B", || {
        drv.call_count(NODE_STAGE_VOLUME) == 2
    })
    .await;
    mgr.wait_for_pod_volumes_mounted(&p_b, T).await.unwrap();
    assert_eq!(
        backend.stage_records_for("vol-shared"),
        vec![
            (Some("v2".to_owned()), "2000".to_owned()),
            (Some("v3".to_owned()), "2000".to_owned()),
        ]
    );

    // Publish pod A, then re-hold pod A and remove pod B: shared stage must
    // stay staged until held pod A is also removed.
    let mut pod_a_live = pod("pod-19fc02-a").with_volume(
        "data",
        staged_hold_pv(drv_name, "vol-shared", "v3", "pa2", 1),
    );
    pod_a_live.fs_group = Some(1000);
    mgr.add_pod_with_holds(&pod_a_live, &BTreeSet::new())
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p_a, T).await.unwrap();
    mgr.hold_pod_targets(&p_a, &held);

    mgr.remove_pod(&p_b);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p_b, T).await);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(drv.call_count(NODE_UNSTAGE_VOLUME), 0);
    assert_eq!(mgr.mount_state(&p_a, "data"), MountState::Published);

    mgr.remove_pod(&p_a);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p_a, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(drv.call_count(NODE_UNSTAGE_VOLUME), 1);
}

/// Repairing an unreadable journal can span several scans. Losing the
/// filename for a pass must neither authorize teardown nor end re-reading
/// while the original publication is still mounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_journal_is_adopted_after_a_mounted_gap_between_scans() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let hooked = HookedMounts::default();
    let d = driver("gap.csi", true, &hooked.inner);
    let backend = in_process(&[&d]);
    let o = uid("owner");
    {
        let mgr = manager(&root, backend.clone(), &hooked.inner);
        mgr.add_pod(&pod("owner").with_volume("v", pv(d.name(), "h")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&o, T).await.unwrap();
    }

    let paths = canonical_paths(&root);
    let dir = paths.pod_volume_dir(&o, VolumePlugin::Csi, "pv-h");
    let target = paths.csi_publish_target(&o, "pv-h");
    let stash = tmp.path().join("saved");
    make_journal_unreadable(&dir, &stash);
    let mgr = VolumeManager::new(config(&root), backend, Arc::new(hooked.clone())).unwrap();
    let report = mgr.reconstruct().await.unwrap();
    assert_eq!(report.unreadable_dirs, vec![dir.clone()]);
    assert!(report.unresolved_mounts.contains(&target));

    // With population still pending and no desired mounts, the only
    // mount-table reader is the serialized hold scanner. Wait for a
    // second snapshot after the gap so the first pass has committed.
    let journal = dir.join("vol_data.json");
    std::fs::remove_dir(&journal).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    hooked.arm(1, move || tx.send(()).unwrap());
    tokio::time::timeout(T, rx).await.unwrap().unwrap();
    assert!(mgr.unresolved_mounts().contains(&dir));
    assert!(!mgr.is_pod_unmounted(&o));
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 0);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);
    std::fs::rename(stash, journal).unwrap();
    wait_until("adoption of the restored journal", || {
        mgr.unresolved_mounts().is_empty()
    })
    .await;
    assert!(
        mgr.take_rescanned_volumes()
            .iter()
            .any(|v| v.volume_handle == "h")
    );
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 1);
    mgr.mark_desired_state_populated();
    assert!(mgr.wait_for_pod_volumes_torn_down(&o, T).await);
    wait_volume_gone(&mgr, &UniqueVolumeName::csi(d.name(), "h")).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(hooked.inner.0.mount_points().is_empty());
}

/// Homelab Finding #2: pre-RC17 (`bfe1f084d`) wrote `local.csi.rustkube.io`
/// stage (`rkConsumers`, no `rkFormat`, no stage mount bits/generation) and
/// pod (`rkState: "complete"`, `rkStagingPath`, `rkVolumeAlias`, no `rkFormat`)
/// journals. Upgrading `rk-agent` to `rkFormat = 1` must durably upgrade both
/// records in place, verify the live mounts without `no verified root recorded`
/// or `foreign_record_held`, conserve `rkPvUID`, and allow pod deletion +
/// replacement pod creation without manual intervention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_rc17_bfe1f084d_stage_and_pod_upgrade_live_teardown_and_recreate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("local.csi.rustkube.io", true, &mounts);
    let backend = in_process(&[&d]);
    let pv_name = "pvc-79b10182-b6f4-460e-bf72-d20596332aaa";
    let pod1_id = "a37bf5c4-837a-4cea-b1b7-ca16366f2b66";
    let p1 = uid(pod1_id);
    let make_spec = |pv_uid: Option<&str>| {
        let mut c = csi_spec("local.csi.rustkube.io", pv_name, pv_name);
        c.pv_uid = pv_uid.map(str::to_owned);
        VolumeSpec::Csi(Box::new(c))
    };
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&pod(pod1_id).with_volume("site", make_spec(None)))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    }

    let paths = canonical_paths(&root);
    let gdir = paths.csi_global_dir("local.csi.rustkube.io", pv_name);
    let staging = paths.csi_staging_path("local.csi.rustkube.io", pv_name);
    let pdir = paths.pod_volume_dir(&p1, VolumePlugin::Csi, pv_name);
    let target = paths.csi_publish_target(&p1, pv_name);
    assert!(mounts.0.mount_points().contains(&staging));
    assert!(mounts.0.mount_points().contains(&target));

    // Overwrite both journals with the exact pre-RC17 (`bfe1f084d`) JSON layout.
    let legacy_stage = serde_json::json!({
        "driverName": "local.csi.rustkube.io",
        "volumeHandle": pv_name,
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": pv_name,
        "rkState": "complete",
        "rkConsumers": [pod1_id],
    });
    let legacy_pod = serde_json::json!({
        "driverName": "local.csi.rustkube.io",
        "volumeHandle": pv_name,
        "specVolID": pv_name,
        "podUID": pod1_id,
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": pv_name,
        "rkState": "complete",
        "rkStagingPath": staging.to_string_lossy(),
        "rkVolumeAlias": "site",
    });
    std::fs::write(gdir.join("vol_data.json"), legacy_stage.to_string()).unwrap();
    std::fs::write(pdir.join("vol_data.json"), legacy_pod.to_string()).unwrap();

    // Upgrade restart: reconstruction upgrades both records durably to rkFormat = 1.
    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert!(report.foreign_records.is_empty(), "{report:?}");
    assert!(report.leaked_mounts.is_empty(), "{report:?}");
    assert!(report.unresolved_mounts.is_empty(), "{report:?}");
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(report.staged, 1, "{report:?}");
    assert_eq!(report.uncertain_stages, 0, "{report:?}");
    assert_eq!(report.published, 1, "{report:?}");
    assert_eq!(report.uncertain_publications, 0, "{report:?}");
    assert_eq!(report.upgraded_records, vec![gdir.clone(), pdir.clone()]);

    // Verify upgraded journals on disk carry rkFormat=1 and RC17 metadata.
    let g_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(gdir.join("vol_data.json")).unwrap())
            .unwrap();
    assert_eq!(g_after["rkFormat"], 1, "{g_after}");
    assert_eq!(g_after["rkState"], "complete", "{g_after}");
    assert_eq!(g_after["rkStageMounted"], true, "{g_after}");
    assert_eq!(g_after["rkStageMountRequired"], true, "{g_after}");
    assert!(g_after.get("rkStageGeneration").is_some(), "{g_after}");
    assert!(g_after.get("rkConsumers").is_none(), "{g_after}");

    let p_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(pdir.join("vol_data.json")).unwrap())
            .unwrap();
    assert_eq!(p_after["rkFormat"], 1, "{p_after}");
    assert_eq!(p_after["rkState"], "complete", "{p_after}");
    assert_eq!(p_after["rkEverCompleted"], true, "{p_after}");
    assert!(p_after.get("rkOwnershipOwed").is_none(), "{p_after}");

    // Existing pod reconciles cleanly with verified root and conserves PV UID.
    let mut live_p1 = pod(pod1_id).with_volume("site", make_spec(Some("pv-uid-live")));
    live_p1.runtime_use = RuntimeUse::InUse;
    mgr2.add_pod(&live_p1).unwrap();
    mgr2.mark_desired_state_populated();
    mgr2.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    assert_eq!(VolData::load(&gdir).unwrap().unwrap().pv_uid, "pv-uid-live");
    assert_eq!(VolData::load(&pdir).unwrap().unwrap().pv_uid, "pv-uid-live");

    // Deleting the pod tears down and unstages cleanly (no FailedUnmount wedge).
    let key = UniqueVolumeName::csi("local.csi.rustkube.io", pv_name);
    mgr2.remove_pod(&p1);
    assert!(mgr2.wait_for_pod_volumes_torn_down(&p1, T).await);
    wait_volume_gone(&mgr2, &key).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(!pdir.exists());
    assert!(!gdir.exists());

    // Replacement pod mounts the same PV cleanly with rkFormat = 1.
    let p2 = uid("replacement-pod");
    mgr2.add_pod(&pod("replacement-pod").with_volume("site", make_spec(Some("pv-uid-live"))))
        .unwrap();
    mgr2.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    let p2_dir = paths.pod_volume_dir(&p2, VolumePlugin::Csi, pv_name);
    assert!(VolData::load(&p2_dir).unwrap().unwrap().is_current());
    assert!(VolData::load(&gdir).unwrap().unwrap().is_current());
}

/// Homelab Finding #2 (reboot + upgrade): pre-RC17 (`bfe1f084d`) stage and
/// pod journals whose mounts are absent after a reboot upgrade cleanly without
/// misclassifying the unmounted stage as a mountless driver, re-stage and
/// re-publish when the pod starts, and tear down cleanly when deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_rc17_bfe1f084d_reboot_upgrade_unmounted_recovers_and_tears_down() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("local.csi.rustkube.io", true, &mounts);
    let backend = in_process(&[&d]);
    let pv_name = "pvc-reboot-upgrade";
    let pod_id = "pod-reboot-upgrade";
    let p = uid(pod_id);
    let spec = VolumeSpec::Csi(Box::new(csi_spec(
        "local.csi.rustkube.io",
        pv_name,
        pv_name,
    )));

    let paths = {
        let mgr0 = manager(&root, backend.clone(), &mounts);
        mgr0.paths().clone()
    };
    let gdir = paths.csi_global_dir("local.csi.rustkube.io", pv_name);
    let staging = paths.csi_staging_path("local.csi.rustkube.io", pv_name);
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, pv_name);
    let target = paths.csi_publish_target(&p, pv_name);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&target).unwrap();

    // Pre-RC17 journals on disk, empty mount table (simulated reboot during upgrade).
    std::fs::write(
        gdir.join("vol_data.json"),
        serde_json::json!({
            "driverName": "local.csi.rustkube.io",
            "volumeHandle": pv_name,
            "nodeName": "wave5-2",
            "volumeLifecycleMode": "Persistent",
            "specVolumeName": pv_name,
            "rkState": "complete",
            "rkConsumers": [pod_id],
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        pdir.join("vol_data.json"),
        serde_json::json!({
            "driverName": "local.csi.rustkube.io",
            "volumeHandle": pv_name,
            "specVolID": pv_name,
            "podUID": pod_id,
            "nodeName": "wave5-2",
            "volumeLifecycleMode": "Persistent",
            "specVolumeName": pv_name,
            "rkState": "complete",
            "rkStagingPath": staging.to_string_lossy(),
            "rkVolumeAlias": "data",
        })
        .to_string(),
    )
    .unwrap();

    let mgr = manager(&root, backend.clone(), &mounts);
    let report = mgr.reconstruct().await.unwrap();
    assert!(report.foreign_records.is_empty(), "{report:?}");
    assert_eq!(report.upgraded_records, vec![gdir.clone(), pdir.clone()]);
    // Unmounted legacy stage was demoted to Pending (never marked mountless Complete).
    let g_rec = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_rec.state, JournalState::Pending);
    assert!(!g_rec.stage_mounted);
    let p_rec = VolData::load(&pdir).unwrap().unwrap();
    assert_eq!(p_rec.state, JournalState::Complete);
    assert!(p_rec.ever_completed);

    // Re-adding the pod re-stages (establishing stage_mounted + generation) and re-publishes.
    mgr.add_pod(&pod(pod_id).with_volume("data", spec)).unwrap();
    mgr.mark_desired_state_populated();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    let g_staged = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_staged.state, JournalState::Complete);
    assert!(g_staged.stage_mounted && g_staged.stage_mount_required);
    assert!(g_staged.stage_generation.is_some());

    // Teardown completes cleanly.
    let key = UniqueVolumeName::csi("local.csi.rustkube.io", pv_name);
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 1);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
}

/// Future `rkFormat > RECORD_FORMAT` records and pre-RC17 pod journals whose
/// `rkStagingPath` does not match the volume's real staging path stay strictly
/// fail-closed (`foreign_records`), untouched on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn future_format_and_mismatched_legacy_staging_path_stay_foreign_held() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = driver("strict.csi", true, &mounts);
    let mgr = manager(&root, in_process(&[&d]), &mounts);
    let paths = mgr.paths().clone();

    // 1. Future format (rkFormat = 2) pod journal.
    let p_future = uid("future-pod");
    let fdir = paths.pod_volume_dir(&p_future, VolumePlugin::Csi, "pv-future");
    std::fs::create_dir_all(paths.csi_publish_target(&p_future, "pv-future")).unwrap();
    let future_bytes = serde_json::json!({
        "driverName": "strict.csi",
        "volumeHandle": "h-future",
        "specVolID": "pv-future",
        "podUID": "future-pod",
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": "pv-future",
        "rkState": "complete",
        "rkVolumeAlias": "data",
        "rkFormat": 2,
    })
    .to_string();
    std::fs::write(fdir.join("vol_data.json"), &future_bytes).unwrap();

    // 2. Pre-RC17 pod journal with forged/mismatched rkStagingPath.
    let p_bad = uid("bad-stage-pod");
    let bdir = paths.pod_volume_dir(&p_bad, VolumePlugin::Csi, "pv-bad");
    std::fs::create_dir_all(paths.csi_publish_target(&p_bad, "pv-bad")).unwrap();
    let bad_bytes = serde_json::json!({
        "driverName": "strict.csi",
        "volumeHandle": "h-bad",
        "specVolID": "pv-bad",
        "podUID": "bad-stage-pod",
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": "pv-bad",
        "rkState": "complete",
        "rkStagingPath": "/some/other/path/globalmount",
        "rkVolumeAlias": "data",
    })
    .to_string();
    std::fs::write(bdir.join("vol_data.json"), &bad_bytes).unwrap();

    let report = mgr.reconstruct().await.unwrap();
    assert!(report.upgraded_records.is_empty(), "{report:?}");
    assert!(report.foreign_records.contains(&fdir), "{report:?}");
    assert!(report.foreign_records.contains(&bdir), "{report:?}");
    assert_eq!(
        std::fs::read_to_string(fdir.join("vol_data.json")).unwrap(),
        future_bytes
    );
    assert_eq!(
        std::fs::read_to_string(bdir.join("vol_data.json")).unwrap(),
        bad_bytes
    );
}

/// Security invariants on pre-RC17 upgrade:
/// 1. A directory-sync fault during legacy upgrade fails closed (volume held
///    as foreign, never promoted in memory).
/// 2. A live `complete` pre-RC17 pod journal upgraded to `rkFormat = 1` sets
///    `rkEverCompleted = true` and never re-walks `fsGroup` over a running
///    container's private `0600` files.
/// 3. Once a mounted pre-RC17 global stage upgrades to `rkFormat = 1`, its
///    `rkStageMountRequired = true` and `rkStageGeneration` survive a
///    subsequent mount loss + restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_rc17_upgrade_durability_fault_and_no_fsgroup_rewalk() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let gid = std::fs::metadata(tmp.path()).unwrap().gid();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let d = owning_driver("own.csi", &mounts);
    let backend = in_process(&[&d]);
    let p = uid("live-owner");
    let pv_name = "pv-h-own";
    {
        let mgr1 = manager(&root, backend.clone(), &mounts);
        mgr1.add_pod(&local_policy_pod_of("live-owner", "h-own", gid))
            .unwrap();
        mgr1.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    }

    let paths = canonical_paths(&root);
    let gdir = paths.csi_global_dir("own.csi", "h-own");
    let staging = paths.csi_staging_path("own.csi", "h-own");
    let pdir = paths.pod_volume_dir(&p, VolumePlugin::Csi, pv_name);
    let target = paths.csi_publish_target(&p, pv_name);

    // Private 0600 file created by the running container must stay 0600.
    let private = target.join("private");
    std::fs::write(&private, b"secret").unwrap();
    set_mode(&private, 0o600);

    // Rewrite both journals to pre-RC17 (bfe1f084d) layout.
    let legacy_stage = serde_json::json!({
        "driverName": "own.csi",
        "volumeHandle": "h-own",
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": pv_name,
        "rkState": "complete",
        "rkConsumers": ["live-owner"],
    });
    let legacy_pod = serde_json::json!({
        "driverName": "own.csi",
        "volumeHandle": "h-own",
        "specVolID": pv_name,
        "podUID": "live-owner",
        "nodeName": "wave5-2",
        "volumeLifecycleMode": "Persistent",
        "specVolumeName": pv_name,
        "rkState": "complete",
        "rkStagingPath": staging.to_string_lossy(),
        "rkVolumeAlias": "data",
    });
    std::fs::write(gdir.join("vol_data.json"), legacy_stage.to_string()).unwrap();
    std::fs::write(pdir.join("vol_data.json"), legacy_pod.to_string()).unwrap();

    // 1. Inject a directory fsync fault on gdir: upgrade must fail closed.
    {
        let mgr_fault = manager(&root, backend.clone(), &mounts);
        mgr_fault.durable_dirs().inject_failure(&gdir, 1);
        let rep = mgr_fault.reconstruct().await.unwrap();
        assert!(rep.foreign_records.contains(&gdir), "{rep:?}");
        assert!(
            rep.foreign_records.contains(&pdir),
            "pod journal must not upgrade while its global stage is held as foreign: {rep:?}"
        );
        assert!(rep.upgraded_records.is_empty(), "{rep:?}");
        // Pod journal remained untouched on disk while global stage was held.
        assert_eq!(
            std::fs::read_to_string(pdir.join("vol_data.json")).unwrap(),
            legacy_pod.to_string()
        );
    }

    // Restore legacy stage bytes for a clean fault-free upgrade pass.
    std::fs::write(gdir.join("vol_data.json"), legacy_stage.to_string()).unwrap();

    // 2. Clean upgrade: live pod reconciles without re-walking fsGroup.
    {
        let mgr2 = manager(&root, backend.clone(), &mounts);
        let rep = mgr2.reconstruct().await.unwrap();
        assert!(rep.foreign_records.is_empty(), "{rep:?}");
        assert_eq!(rep.upgraded_records, vec![gdir.clone(), pdir.clone()]);
        let mut live = local_policy_pod_of("live-owner", "h-own", gid);
        live.runtime_use = RuntimeUse::InUse;
        mgr2.add_pod(&live).unwrap();
        mgr2.mark_desired_state_populated();
        mgr2.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert_eq!(
            mode_of(&private),
            0o600,
            "upgraded complete publication must never re-walk fsGroup"
        );
    }

    // 3. Stage mount is lost and agent restarts: rkStageMountRequired persists.
    mounts.0.apply(&MountEvent::Unstaged {
        volume_id: "h-own".into(),
        path: staging.to_string_lossy().into_owned(),
    });
    let mgr3 = manager(&root, backend.clone(), &mounts);
    let rep3 = mgr3.reconstruct().await.unwrap();
    assert!(rep3.foreign_records.is_empty(), "{rep3:?}");
    assert_eq!(rep3.uncertain_stages, 1, "{rep3:?}");
    let g_rec = VolData::load(&gdir).unwrap().unwrap();
    assert!(g_rec.stage_mount_required);
    assert!(g_rec.stage_generation.is_some());
}

/// External CSI drivers (such as Kubernetes's upstream CSI mock driver) may
/// create an ordinary directory at `target_path` in `NodePublishVolume`
/// without calling `mount(2)`. When `allows_directory_publication` is true,
/// the publication completes, pins by `(dev, ino, mnt_id)`, and unpublishes
/// cleanly on pod removal while still rejecting unreported symlinks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_directory_only_driver_publishes_pins_and_unpublishes() {
    #[derive(Clone)]
    struct MockDirBackend {
        publishes: Arc<std::sync::atomic::AtomicUsize>,
        unpublishes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl VolumeBackend for MockDirBackend {
        async fn node_capabilities(&self, _driver: &str) -> Result<NodeCapabilities, Status> {
            Ok(NodeCapabilities::default())
        }

        fn allows_directory_publication(&self, _driver: &str) -> bool {
            true
        }

        async fn node_stage_volume(
            &self,
            _driver: &str,
            _req: NodeStageVolumeRequest,
        ) -> Result<(), Status> {
            Ok(())
        }

        async fn node_unstage_volume(
            &self,
            _driver: &str,
            _req: NodeUnstageVolumeRequest,
        ) -> Result<(), Status> {
            Ok(())
        }

        async fn node_publish_volume(
            &self,
            _driver: &str,
            req: NodePublishVolumeRequest,
        ) -> Result<(), Status> {
            std::fs::create_dir_all(&req.target_path).unwrap();
            self.publishes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        async fn node_unpublish_volume(
            &self,
            _driver: &str,
            req: NodeUnpublishVolumeRequest,
        ) -> Result<(), Status> {
            drop(std::fs::remove_dir_all(&req.target_path));
            self.unpublishes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kubelet");
    let mounts = FakeMounts::default();
    let backend = MockDirBackend {
        publishes: Arc::default(),
        unpublishes: Arc::default(),
    };
    let mgr = manager(&root, backend.clone(), &mounts);
    let p = uid("mock-pod");
    let key = UniqueVolumeName::csi("mock.csi.k8s.io", "vol-mock");
    mgr.add_pod(&pod("mock-pod").with_volume("data", pv("mock.csi.k8s.io", "vol-mock")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert_eq!(mgr.mount_state(&p, "data"), MountState::Published);
    assert_eq!(
        backend.publishes.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // Pinning succeeds even though the mount table has no mount entry there.
    assert!(mounts.0.mount_points().is_empty());
    let (pinned_path, _fd) = mgr
        .pin_published(&p, "data")
        .expect("pin plain-dir publish");
    assert!(pinned_path.is_dir());

    // Replacing the directory with another inode invalidates the pin.
    let target = mgr.paths().csi_publish_target(&p, "pv-vol-mock");
    std::fs::remove_dir(&target).unwrap();
    std::fs::create_dir(&target).unwrap();
    assert!(mgr.pin_published(&p, "data").is_err());

    // Pod teardown still invokes NodeUnpublishVolume and removes the volume.
    mgr.remove_pod(&p);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(
        backend
            .unpublishes
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

/// Upstream `CSI NodeStage error cases`: a final error (`InvalidArgument`) on a
/// first `NodeStageVolume` rolls back the pending stage record so deleting the
/// pod never calls `NodeUnstageVolume`, while an ephemeral error
/// (`DeadlineExceeded`) keeps the stage uncertain and DOES call
/// `NodeUnstageVolume`. Both retry while the pod remains desired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_stage_final_error_skips_unstage_and_ephemeral_calls_unstage() {
    for (code, expect_unstage) in [(Code::InvalidArgument, 0), (Code::DeadlineExceeded, 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("stage-err.csi", true, &mounts);
        let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
        let p = uid("pod-stage-err");
        let key = UniqueVolumeName::csi(d.name(), "h-err");
        let gdir = mgr.paths().csi_global_dir(d.name(), "h-err");
        d.fail_next(NODE_STAGE_VOLUME, code, "fake error", 100);
        mgr.add_pod(&pod("pod-stage-err").with_volume("data", pv(d.name(), "h-err")))
            .unwrap();
        wait_until("NodeStageVolume attempted at least twice", || {
            d.call_count(NODE_STAGE_VOLUME) >= 2
        })
        .await;
        mgr.remove_pod(&p);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        wait_volume_gone(&mgr, &key).await;
        assert_eq!(
            d.call_count(NODE_UNSTAGE_VOLUME),
            expect_unstage,
            "code={code:?}"
        );
        assert!(!gdir.exists(), "global dir cleaned up for {code:?}");
        assert!(mgr.csi_volumes_in_use().is_empty(), "code={code:?}");
    }
}

/// Upstream `CSI NodeStage error cases`: `NodeStageVolume` retries after 3
/// final (`InvalidArgument`) or ephemeral (`DeadlineExceeded`) errors, succeeds
/// on the 4th, mounts the pod, and calls `NodeUnstageVolume` once on removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_stage_retries_after_final_and_ephemeral_errors_then_unstages() {
    for code in [Code::InvalidArgument, Code::DeadlineExceeded] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("stage-retry.csi", true, &mounts);
        let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
        let p = uid("pod-retry");
        let key = UniqueVolumeName::csi(d.name(), "h-retry");
        d.fail_next(NODE_STAGE_VOLUME, code, "fake error", 3);
        mgr.add_pod(&pod("pod-retry").with_volume("data", pv(d.name(), "h-retry")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 4, "code={code:?}");
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0, "code={code:?}");
        mgr.remove_pod(&p);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p, T).await);
        wait_volume_gone(&mgr, &key).await;
        assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1, "code={code:?}");
    }
}

/// Upstream `CSI NodeUnstage error cases`: when pod 1's `NodeUnstageVolume`
/// fails with a final (`InvalidArgument`) or transient (`DeadlineExceeded`)
/// error, pod 2 using the same volume calls `NodeStageVolume` again, mounts,
/// and cleanly unstages once deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_stage_called_for_second_pod_after_unstage_error() {
    for code in [Code::InvalidArgument, Code::DeadlineExceeded] {
        let tmp = tempfile::tempdir().unwrap();
        let mounts = FakeMounts::default();
        let d = driver("unstage-err.csi", true, &mounts);
        let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
        let key = UniqueVolumeName::csi(d.name(), "h-u");
        let p1 = uid("pod-1");
        let p2 = uid("pod-2");
        mgr.add_pod(&pod("pod-1").with_volume("data", pv(d.name(), "h-u")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
        d.fail_next(NODE_UNSTAGE_VOLUME, code, "fake unstage error", 100);
        mgr.remove_pod(&p1);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
        wait_until("NodeUnstageVolume failed at least once", || {
            d.call_count(NODE_UNSTAGE_VOLUME) >= 1
        })
        .await;
        let failed_unstages = d.call_count(NODE_UNSTAGE_VOLUME);
        mgr.add_pod(&pod("pod-2").with_volume("data", pv(d.name(), "h-u")))
            .unwrap();
        mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
        assert_eq!(d.call_count(NODE_STAGE_VOLUME), 2, "code={code:?}");
        d.clear_faults();
        mgr.remove_pod(&p2);
        assert!(mgr.wait_for_pod_volumes_torn_down(&p2, T).await);
        wait_volume_gone(&mgr, &key).await;
        assert!(
            d.call_count(NODE_UNSTAGE_VOLUME) > failed_unstages,
            "code={code:?}"
        );
    }
}

/// When `CSIDriver.spec.attachRequired` flips from `true` to `false` on a
/// mounted CSI volume, `csi_volumes_in_use` stops reporting the volume so the
/// attach/detach controller can delete the stale `VolumeAttachment`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachable_transition_to_false_drops_volume_from_in_use() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("flip.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "h-flip");
    let p = uid("pod-flip");
    let make_spec = |attachable: bool| {
        VolumeSpec::Csi(Box::new(CsiVolumeSpec {
            driver: d.name().to_owned(),
            volume_handle: "h-flip".to_owned(),
            pv_name: Some("pv-flip".to_owned()),
            attachable: Some(attachable),
            ..CsiVolumeSpec::default()
        }))
    };
    mgr.add_pod(&pod("pod-flip").with_volume("data", make_spec(true)))
        .unwrap();
    assert!(mgr.csi_volumes_in_use().iter().any(|k| k == key.as_str()));
    mgr.mark_volumes_reported_in_use(&[key.as_str().to_owned()]);
    mgr.wait_for_pod_volumes_mounted(&p, T).await.unwrap();
    assert!(mgr.csi_volumes_in_use().iter().any(|k| k == key.as_str()));

    mgr.add_pod(&pod("pod-flip").with_volume("data", make_spec(false)))
        .unwrap();
    assert!(
        !mgr.csi_volumes_in_use().iter().any(|k| k == key.as_str()),
        "non-attachable volume must leave volumesInUse"
    );
}

/// Two pods referencing distinct PV names pointing to the same live staged
/// `(driver, volumeHandle)` publish simultaneously through the single stage
/// without overwriting the stage's `pv_name`, and unstage cleanly once both
/// pods depart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distinct_alias_pv_publishes_through_live_stage_and_unstages_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let mounts = FakeMounts::default();
    let d = driver("alias.csi", true, &mounts);
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[&d]), &mounts);
    let key = UniqueVolumeName::csi(d.name(), "h-alias");
    let gdir = mgr.paths().csi_global_dir(d.name(), "h-alias");
    let make_pv = |name: &str, uid_str: &str| {
        VolumeSpec::Csi(Box::new(CsiVolumeSpec {
            driver: d.name().to_owned(),
            volume_handle: "h-alias".to_owned(),
            pv_name: Some(name.to_owned()),
            pv_uid: Some(uid_str.to_owned()),
            ..CsiVolumeSpec::default()
        }))
    };
    let (p1, p2) = (uid("pod-a"), uid("pod-b"));
    mgr.add_pod(&pod("pod-a").with_volume("data", make_pv("pv-1", "u-1")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p1, T).await.unwrap();
    mgr.add_pod(&pod("pod-b").with_volume("data", make_pv("pv-2", "u-2")))
        .unwrap();
    mgr.wait_for_pod_volumes_mounted(&p2, T).await.unwrap();
    assert_eq!(d.call_count(NODE_STAGE_VOLUME), 1);
    assert_eq!(d.call_count(NODE_PUBLISH_VOLUME), 2);
    let g_rec = VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_rec.pv_name, "pv-1");
    assert_eq!(g_rec.pv_uid, "u-1");

    // Removing pod 1 (the staging PV's pod) first keeps the stage alive for pod 2.
    mgr.remove_pod(&p1);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p1, T).await);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 0);

    mgr.remove_pod(&p2);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p2, T).await);
    wait_volume_gone(&mgr, &key).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
}
