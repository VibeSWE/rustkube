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

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_api_core::CSIPersistentVolumeSource;
use rk_csi_node::csi::{
    AccessModeKind, NODE_GET_CAPABILITIES, NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME,
    NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME, NodeGetCapabilitiesRequest,
    NodeGetCapabilitiesResponse, NodePublishVolumeRequest, NodeRpcType, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::mock::{
    Fault, GrpcHandler, GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar, MountMirror,
};
use rk_csi_node::proto::Message;
use rk_csi_node::{
    Code, CsiPluginRegistry, NodeCapabilities, PluginWatcher, PluginWatcherConfig,
    PluginWatcherHandle, Status,
};
use rk_projected::{EmptyDirMedium, FileProjection, HostPathType};
use rk_volume_manager::{
    CsiRegistryBackend, CsiVolumeSpec, ErrorKind, GlobalMountState, JournalState, MountInfoSource,
    MountState, MountTable, PayloadSpec, PodUid, PodVolumes, UniqueVolumeName, VolData,
    VolumeBackend, VolumeManager, VolumeManagerConfig, VolumeSpec,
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
}

// ------------------------------------------------------------------ helpers

fn driver(name: &str, staging: bool, mounts: &FakeMounts) -> MockCsiDriver {
    let mut cfg = MockCsiConfig::new(name);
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
    VolumeSpec::Csi(CsiVolumeSpec::from_persistent_volume(
        &format!("pv-{handle}"),
        &src,
        AccessModeKind::MultiNodeMultiWriter,
        &["noatime".to_owned()],
        false,
    ))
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
    let target = paths.csi_publish_target(&p, "data");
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
    assert_eq!(pj.spec_vol_id, "data");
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
        "v",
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
    let csi = tmp.path().join("late.sock");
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
    let mgr = manager(&tmp.path().join("kubelet"), in_process(&[]), &mounts);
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
                    memory_backed: true, // falls back to disk: memory_backed_volumes is off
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
    wait_until("publish to be in flight after stage", || {
        mgr1.mount_state(&p, "data") == MountState::Publishing
    })
    .await;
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
    let target = mgr2.paths().csi_publish_target(&p, "data");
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
    assert!(
        !mgr1.is_pod_unmounted(&p),
        "last consumer waits for the unstage"
    );
    assert_eq!(mgr1.mount_state(&p, "v"), MountState::Unstaging);
    drop(mgr1);

    let mgr2 = manager(&root, backend.clone(), &mounts);
    let report = mgr2.reconstruct().await.unwrap();
    assert_eq!(report.uncertain_stages, 1, "{report:?}");
    assert_eq!(
        report.published + report.uncertain_publications,
        0,
        "{report:?}"
    );
    let key = UniqueVolumeName::csi("td.csi", "h");
    assert_eq!(
        mgr2.volume_status(&key).unwrap().global,
        GlobalMountState::Unstaging
    );
    // Nothing is torn down until the DSW is populated (the pod is gone).
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    mgr2.mark_desired_state_populated();
    wait_until("unstage to finish", || mgr2.volume_status(&key).is_none()).await;
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 2);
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

    // Pod 2 (last consumer) leaves: unpublish, then unstage; pod 2 stays
    // "mounted" until the unstage has completed.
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
    assert!(
        !mgr.is_pod_unmounted(&p2),
        "last consumer blocks until NodeUnstageVolume"
    );
    assert_eq!(mgr.mount_state(&p2, "shared"), MountState::Unstaging);
    assert!(mgr.wait_for_pod_volumes_torn_down(&p2, T).await);
    assert_eq!(d.call_count(NODE_UNPUBLISH_VOLUME), 2);
    assert_eq!(d.call_count(NODE_UNSTAGE_VOLUME), 1);
    assert!(d.staged().is_empty());
    assert!(!gdir.exists());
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
        .pod_volume_dir(&p, rk_volume_manager::VolumePlugin::Csi, "v");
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
    let target = mgr.paths().csi_publish_target(&p, "v");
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
