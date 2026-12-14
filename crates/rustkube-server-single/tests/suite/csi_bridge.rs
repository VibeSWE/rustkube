//! The production CSI bridge for PVC-backed volumes through the shipped
//! server (rc16 shard C RC16FC-02, -03, -05, -06): `SingleNodeServer`
//! (real apiserver, admission, PV controller) → the shipped kubelet path
//! (`fetch_volume_sources` → `plan_volumes` → `HostVolumeManager`) → the
//! production [`NodeCsi`] host (`start_with_driver_synced`, as the `rt` /
//! `cri` kubelets wire it) → a recording external CSI driver registered
//! through `plugins_registry` like a stock `node-driver-registrar`:
//!
//! * RC16FC-02: a PV whose required `nodeAffinity` does not admit this
//!   node (a prebound pod, explicit `nodeName`, never scheduled) is held:
//!   no RPC, and an adopted `rancher.io/local-path` directory is never
//!   published; a matching PV mounts; an unknown Node holds too.
//! * RC16FC-03: a `volumeMode: Block` claim is refused before any node RPC
//!   (raw block mapping is not available), a `Filesystem` claim listed in
//!   `volumeDevices` is refused, and a block spec reaching the host is
//!   staged / published with a `Block` capability, never a filesystem one.
//! * RC16FC-05: the pod's `fsGroup` reaches publication: kubelet-applied
//!   ownership (`fsGroupPolicy: File`) with `Always` and `OnRootMismatch`,
//!   and the driver-delegated `volume_mount_group` (`VOLUME_MOUNT_GROUP`).
//! * RC16FC-06: `nodeStageSecretRef` / `nodePublishSecretRef` are resolved
//!   and passed to `NodeStageVolume` / `NodePublishVolume`; a missing
//!   Secret holds the pod with no RPC; values never appear in `Debug`
//!   output or in the volume manager's on-disk journals.

use super::*;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::pin::Pin;

use rk_api_core::{
    CSIPersistentVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    ObjectReference, PersistentVolume, PersistentVolumeSource, PersistentVolumeSpec,
    PodSecurityContext, SecretReference, VolumeDevice, VolumeMount, VolumeNodeAffinity,
};
use rk_api_storage::{CSIDriver, CSIDriverSpec};
use rk_controller_manager::Kube;
use rk_csi_node::csi::NodeRpcType;
use rk_csi_node::mock::{
    GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent,
};
use rk_kubelet::downward::PodRuntimeFacts;
use rk_kubelet::volumes::{
    ClaimSource, CsiVolumeHost, HostVolumeManager, VolumeManager, VolumePlan, VolumeSources,
    fetch_volume_sources, plan_volumes,
};
use rustkube_server_single::csi::{NodeCsi, csi_root, plugins_registry_dir};

const NODE: &str = "csi-bridge-node";
const NS: &str = "default";
/// Recording driver: kubelet-applied ownership (`fsGroupPolicy: File`).
const REC: &str = "rec.csi.example.com";
/// Recording driver advertising `VOLUME_MOUNT_GROUP` (delegated fsGroup).
const VMG: &str = "vmg.csi.example.com";
const WAIT: Duration = Duration::from_secs(30);
const STAGE_PASSWORD: &str = "stage-pass-0a1b2c3d";
const PUBLISH_TOKEN: &str = "publish-token-4e5f6a7b";

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

async fn eventually<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An installed external driver: its CSI socket, its registrar socket.
struct Plugin {
    mock: MockCsiDriver,
    _csi: GrpcServerHandle,
    _reg: GrpcServerHandle,
}

/// A driver whose `NodePublishVolume` creates the target like a real one:
/// a `setgid` `0o2775` directory (already carrying the test's group) with a
/// `0o600` `child` file, so ownership changes are observable.
async fn install(data: &Path, reg_dir: &Path, name: &str, caps: &[NodeRpcType]) -> Plugin {
    let dir = data.join("plugins").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = dir.join("csi.sock");
    let mut cfg = MockCsiConfig::new(name);
    cfg.node_id = NODE.to_owned();
    cfg.capabilities.extend_from_slice(caps);
    let mock = MockCsiDriver::new(cfg);
    mock.set_mount_hook(|ev| match ev {
        MountEvent::Published { path, .. } => {
            let p = Path::new(path);
            std::fs::create_dir_all(p).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o2775)).unwrap();
            let child = p.join("child");
            std::fs::write(&child, b"data").unwrap();
            std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        MountEvent::Unpublished { path, .. } => {
            let p = Path::new(path);
            std::fs::remove_file(p.join("child")).ok();
            std::fs::remove_dir(p).ok();
        }
        _ => {}
    });
    let csi = mock.serve(&endpoint).unwrap();
    let registrar = MockRegistrar::csi(name, &endpoint);
    let reg = registrar
        .serve(&reg_dir.join(format!("{name}-reg.sock")))
        .unwrap();
    let st = registrar
        .wait_for_status(WAIT)
        .await
        .expect("NotifyRegistrationStatus");
    assert!(st.plugin_registered, "{st:?}");
    Plugin {
        mock,
        _csi: csi,
        _reg: reg,
    }
}

struct Bridge {
    _dir: TempDir,
    data: PathBuf,
    handle: ServerHandle,
    remote: RemoteClient,
    node_csi: Arc<NodeCsi>,
    mgr: Arc<HostVolumeManager>,
    rec: Plugin,
    vmg: Plugin,
}

impl Bridge {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let data = dir.path().to_path_buf();
        let mut cfg = ServerConfig::for_tests(&data);
        cfg.storage = StorageMode::Ephemeral;
        cfg.node_name = NODE.to_owned();
        cfg.enable_controllers = true;
        let handle = SingleNodeServer::start(cfg).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
        let r = &remote;
        eventually("Node registered", move || async move {
            r.get_typed::<NodeObj>(
                &admin(),
                NamespaceScope::Cluster,
                NODE,
                &GetOptions::default(),
            )
            .await
            .ok()
        })
        .await;
        for name in [REC, VMG] {
            let d = Kube::new(CSIDriver {
                metadata: ObjectMeta {
                    name: name.to_owned(),
                    ..ObjectMeta::default()
                },
                spec: CSIDriverSpec {
                    attach_required: Some(false),
                    fs_group_policy: Some("File".to_owned()),
                    ..CSIDriverSpec::default()
                },
                ..CSIDriver::default()
            });
            remote
                .create_typed(&admin(), &d, &CreateOptions::default())
                .await
                .expect("create CSIDriver");
        }
        let driver = handle
            .local_csi_driver()
            .expect("built-in driver open")
            .clone();
        let kubelet_root = data.join("kubelet");
        let reg_dir = plugins_registry_dir(&kubelet_root);
        let node_csi = Arc::new(
            NodeCsi::start_with_driver_synced(
                driver,
                &csi_root(&kubelet_root),
                &reg_dir,
                NODE,
                handle.loopback(),
            )
            .expect("node CSI stack")
            .with_timeout(Duration::from_secs(10)),
        );
        let rec = install(&data, &reg_dir, REC, &[]).await;
        let vmg = install(&data, &reg_dir, VMG, &[NodeRpcType::VolumeMountGroup]).await;
        let host = Arc::clone(&node_csi) as Arc<dyn CsiVolumeHost>;
        let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
        Self {
            _dir: dir,
            data,
            handle,
            remote,
            node_csi,
            mgr,
            rec,
            vmg,
        }
    }

    /// Boxed: the server shutdown future exceeds `large_futures`.
    fn stop(self) -> Pin<Box<impl Future<Output = ()>>> {
        Box::pin(async move {
            self.node_csi.shutdown();
            self.handle.shutdown().await.unwrap();
        })
    }

    /// Creates claim `claim` pre-bound to `pv` (built by `f` around a CSI
    /// source of `driver` / `handle`) and waits until both are `Bound`.
    /// Boxed: the create / poll futures exceed `large_futures`.
    fn bind<'a>(
        &'a self,
        claim: &'a str,
        pv: &'a str,
        driver: &'a str,
        handle: &'a str,
        f: impl FnOnce(&mut PersistentVolume) + 'a,
    ) -> Pin<Box<impl Future<Output = ()> + 'a>> {
        Box::pin(async move {
            let mut requests = BTreeMap::new();
            requests.insert(
                "storage".to_owned(),
                Quantity::new(16 << 20, Format::BinarySI),
            );
            let mut pvc = PvcObj(PersistentVolumeClaim {
                type_meta: PersistentVolumeClaim::type_meta(),
                metadata: ObjectMeta {
                    name: claim.to_owned(),
                    namespace: NS.to_owned(),
                    ..ObjectMeta::default()
                },
                spec: PersistentVolumeClaimSpec {
                    access_modes: vec!["ReadWriteOnce".to_owned()],
                    storage_class_name: Some(String::new()),
                    volume_name: pv.to_owned(),
                    resources: VolumeResourceRequirements {
                        requests: Some(requests.clone()),
                        ..VolumeResourceRequirements::default()
                    },
                    ..PersistentVolumeClaimSpec::default()
                },
                ..PersistentVolumeClaim::default()
            });
            let mut obj = PersistentVolume {
                type_meta: PersistentVolume::type_meta(),
                metadata: ObjectMeta {
                    name: pv.to_owned(),
                    ..ObjectMeta::default()
                },
                spec: PersistentVolumeSpec {
                    capacity: Some(requests),
                    persistent_volume_source: PersistentVolumeSource {
                        csi: Some(Box::new(CSIPersistentVolumeSource {
                            driver: driver.to_owned(),
                            volume_handle: handle.to_owned(),
                            ..CSIPersistentVolumeSource::default()
                        })),
                        ..PersistentVolumeSource::default()
                    },
                    access_modes: vec!["ReadWriteOnce".to_owned()],
                    persistent_volume_reclaim_policy: "Retain".to_owned(),
                    ..PersistentVolumeSpec::default()
                },
                ..PersistentVolume::default()
            };
            f(&mut obj);
            pvc.0.spec.volume_mode.clone_from(&obj.spec.volume_mode);
            pvc.0.spec.storage_class_name = Some(obj.spec.storage_class_name.clone());
            let created = self
                .remote
                .create_typed(&admin(), &pvc, &CreateOptions::default())
                .await
                .expect("create claim");
            obj.spec.claim_ref = Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                api_version: "v1".to_owned(),
                namespace: NS.to_owned(),
                name: claim.to_owned(),
                uid: created.0.metadata.uid.clone(),
                ..ObjectReference::default()
            }));
            self.remote
                .create_typed(&admin(), &Kube::new(obj), &CreateOptions::default())
                .await
                .expect("create persistentvolume");
            let r = &self.remote;
            eventually(&format!("{claim} Bound"), move || async move {
                r.get_typed::<PvcObj>(
                    &admin(),
                    NamespaceScope::namespaced(NS),
                    claim,
                    &GetOptions::default(),
                )
                .await
                .ok()
                .filter(|c| c.0.status.phase == "Bound")
            })
            .await;
        })
    }

    async fn sources(&self, pod: &Pod) -> VolumeSources {
        Box::pin(fetch_volume_sources(
            &self.remote,
            &admin(),
            pod,
            None,
            std::time::SystemTime::now(),
        ))
        .await
        .expect("fetch_volume_sources")
    }

    async fn setup(&self, uid: &str, plans: Vec<VolumePlan>) -> rk_kubelet::volumes::PodVolumes {
        let (m, uid) = (Arc::clone(&self.mgr), uid.to_owned());
        tokio::task::spawn_blocking(move || m.setup(&uid, &plans))
            .await
            .unwrap()
            .expect("stage + publish")
    }

    async fn teardown(&self, uid: &str) {
        let (m, uid) = (Arc::clone(&self.mgr), uid.to_owned());
        tokio::task::spawn_blocking(move || m.teardown(&uid))
            .await
            .unwrap()
            .expect("unpublish + unstage");
    }
}

/// A pod already bound to `node` (explicit `nodeName`: never scheduled)
/// mounting claim `claim` as volume `data` (`device`: through
/// `volumeDevices` instead of `volumeMounts`).
fn pod(name: &str, node: &str, claim: &str, device: bool) -> Pod {
    let mut pod = sample_pod(NS, name).0;
    pod.metadata.uid = format!("uid-{name}");
    pod.spec.node_name = node.to_owned();
    pod.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    let c = &mut pod.spec.containers.as_mut().unwrap()[0];
    if device {
        c.volume_devices = vec![VolumeDevice {
            name: "data".to_owned(),
            device_path: "/dev/xvda".to_owned(),
        }];
    } else {
        c.volume_mounts = vec![VolumeMount {
            name: "data".to_owned(),
            mount_path: "/data".to_owned(),
            ..VolumeMount::default()
        }];
    }
    pod
}

fn with_fs_group(mut pod: Pod, gid: u32, change_policy: Option<&str>) -> Pod {
    pod.spec.security_context = Some(Box::new(PodSecurityContext {
        fs_group: Some(i64::from(gid)),
        fs_group_change_policy: change_policy.map(str::to_owned),
        ..PodSecurityContext::default()
    }));
    pod
}

fn affinity(host: &str) -> Option<Box<VolumeNodeAffinity>> {
    Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(NodeSelector {
            node_selector_terms: Some(vec![NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: "kubernetes.io/hostname".to_owned(),
                    operator: "In".to_owned(),
                    values: vec![host.to_owned()],
                }],
                match_fields: Vec::new(),
            }]),
        })),
    }))
}

/// Node RPCs `mock` received for `volume_id` (stage + publish).
fn node_rpcs(mock: &MockCsiDriver, volume_id: &str) -> usize {
    mock.calls()
        .iter()
        .filter(|c| c.volume_id == volume_id)
        .filter(|c| {
            c.method.ends_with("NodeStageVolume") || c.method.ends_with("NodePublishVolume")
        })
        .count()
}

fn pending(sources: &VolumeSources, claim: &str) -> String {
    match sources.claims.get(claim) {
        Some(ClaimSource::Pending(why)) => why.clone(),
        other => panic!("claim {claim} must be held, got {other:?}"),
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().mode() & 0o7777
}

/// RC16FC-02: PV nodeAffinity is re-checked against the current Node at
/// mount time, for CSI PVs and adopted local-path PVs alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_holds_a_pv_whose_node_affinity_rejects_this_node() {
    let b = Box::pin(Bridge::start()).await;

    // A prebound pod (explicit nodeName) on a PV pinned to another node.
    b.bind("far", "pv-far", REC, "h-far", |pv| {
        pv.spec.node_affinity = affinity("some-other-node");
    })
    .await;
    let far = pod("far-reader", NODE, "far", false);
    let sources = b.sources(&far).await;
    let why = pending(&sources, "far");
    assert!(why.contains("node affinity check failed"), "{why}");
    let refused = plan_volumes(&far, &sources, &PodRuntimeFacts::default())
        .expect_err("a PV pinned to another node must not be planned");
    assert!(refused.to_string().contains("pv-far"), "{refused}");
    assert_eq!(node_rpcs(&b.rec.mock, "h-far"), 0, "no node RPC");

    // An adopted local-path directory pinned to another node: a matching
    // directory on this host is never published.
    let lp_dir = b.data.join("local-path-provisioner").join("pvc-lp-far");
    std::fs::create_dir_all(&lp_dir).unwrap();
    std::fs::write(lp_dir.join("sentinel"), b"other node's data").unwrap();
    let lp_path = lp_dir.to_string_lossy().into_owned();
    b.bind("lp-far", "pvc-lp-far", REC, "unused", move |pv| {
        let ann = pv.metadata.annotations.get_or_insert_with(BTreeMap::new);
        ann.insert(
            "pv.kubernetes.io/provisioned-by".to_owned(),
            "rancher.io/local-path".to_owned(),
        );
        ann.insert(
            rk_csi_local::local_path::OWNERSHIP_HANDOFF_ANNOTATION.to_owned(),
            "true".to_owned(),
        );
        pv.spec.storage_class_name = "local-path".to_owned();
        pv.spec.persistent_volume_source = PersistentVolumeSource {
            host_path: Some(Box::new(rk_api_core::HostPathVolumeSource {
                path: lp_path,
                type_: Some("DirectoryOrCreate".to_owned()),
            })),
            ..PersistentVolumeSource::default()
        };
        pv.spec.node_affinity = affinity("some-other-node");
    })
    .await;
    let lp = pod("lp-reader", NODE, "lp-far", false);
    let sources = b.sources(&lp).await;
    assert!(
        pending(&sources, "lp-far").contains("node affinity check failed"),
        "adopted local-path PV must be held"
    );
    plan_volumes(&lp, &sources, &PodRuntimeFacts::default())
        .expect_err("adopted local-path PV pinned elsewhere must not be planned");
    assert!(b.node_csi.driver().publications().is_empty());
    assert_eq!(
        std::fs::read(lp_dir.join("sentinel")).unwrap(),
        b"other node's data"
    );

    // An unknown node holds too (labels cannot be checked).
    b.bind("near", "pv-near", REC, "h-near", |pv| {
        pv.spec.node_affinity = affinity(NODE);
    })
    .await;
    let ghost = pod("ghost-reader", "ghost-node", "near", false);
    let sources = b.sources(&ghost).await;
    assert!(pending(&sources, "near").contains("not found"));

    // The matching PV mounts on this node.
    let near = pod("near-reader", NODE, "near", false);
    let sources = b.sources(&near).await;
    let plans = plan_volumes(&near, &sources, &PodRuntimeFacts::default()).expect("planned");
    let vols = b.setup(&near.metadata.uid, plans).await;
    assert!(
        vols.paths
            .get("data")
            .is_some_and(|p| p.join("child").exists())
    );
    assert_eq!(node_rpcs(&b.rec.mock, "h-near"), 2, "stage + publish");
    b.teardown(&near.metadata.uid).await;
    b.stop().await;
}

/// RC16FC-03: raw block claims never become filesystem requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_refuses_block_claims_and_never_sends_a_filesystem_capability() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("raw", "pv-raw", REC, "h-raw", |pv| {
        pv.spec.volume_mode = Some("Block".to_owned());
    })
    .await;
    let dev = pod("raw-dev", NODE, "raw", true);
    let sources = b.sources(&dev).await;
    let csi = match sources.claims.get("raw") {
        Some(ClaimSource::Csi(c)) => c.clone(),
        other => panic!("block CSI claim resolves: {other:?}"),
    };
    assert!(csi.block);
    let refused = plan_volumes(&dev, &sources, &PodRuntimeFacts::default())
        .expect_err("raw block claims are refused before any node RPC");
    assert!(
        refused.to_string().contains("volumeMode Block"),
        "{refused}"
    );
    let mounted = pod("raw-mount", NODE, "raw", false);
    let refused = plan_volumes(
        &mounted,
        &b.sources(&mounted).await,
        &PodRuntimeFacts::default(),
    )
    .expect_err("a Block PV in volumeMounts is refused");
    assert!(
        refused.to_string().contains("specified in volumeMounts"),
        "{refused}"
    );
    assert_eq!(node_rpcs(&b.rec.mock, "h-raw"), 0, "no node RPC");

    // A filesystem claim used through volumeDevices is refused as well.
    b.bind("fs", "pv-fs", REC, "h-fs", |_| {}).await;
    let fs_dev = pod("fs-dev", NODE, "fs", true);
    let refused = plan_volumes(
        &fs_dev,
        &b.sources(&fs_dev).await,
        &PodRuntimeFacts::default(),
    )
    .expect_err("a Filesystem PV in volumeDevices is refused");
    assert!(
        refused.to_string().contains("specified in volumeDevices"),
        "{refused}"
    );

    // Defence in depth: a block spec that does reach the production host is
    // staged and published with a Block capability, never a Mount.
    let host = Arc::clone(&b.node_csi);
    tokio::task::spawn_blocking(move || {
        host.publish("uid-raw-direct", &[("data", &csi)])
            .expect("block publication");
        host.unpublish("uid-raw-direct").expect("unpublish");
    })
    .await
    .unwrap();
    let stages: Vec<_> = b
        .rec
        .mock
        .stage_requests()
        .into_iter()
        .filter(|r| r.volume_id == "h-raw")
        .collect();
    let publishes: Vec<_> = b
        .rec
        .mock
        .publish_requests()
        .into_iter()
        .filter(|r| r.volume_id == "h-raw")
        .collect();
    assert!(!stages.is_empty() && !publishes.is_empty());
    for cap in stages
        .iter()
        .map(|r| r.volume_capability.as_ref())
        .chain(publishes.iter().map(|r| r.volume_capability.as_ref()))
    {
        let cap = cap.expect("capability");
        assert!(cap.is_block() && cap.as_mount().is_none(), "{cap:?}");
    }
    b.stop().await;
}

/// RC16FC-05: the pod's fsGroup and fsGroupChangePolicy reach publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_applies_fs_group_locally_or_through_the_driver() {
    let b = Box::pin(Bridge::start()).await;
    let gid = rustix::process::getegid().as_raw();

    // Kubelet-applied ownership (`fsGroupPolicy: File`), `Always`.
    b.bind("own", "pv-own", REC, "h-own", |_| {}).await;
    let p = with_fs_group(pod("own-writer", NODE, "own", false), gid, None);
    let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
    let vols = b.setup(&p.metadata.uid, plans).await;
    let root = vols.paths.get("data").cloned().expect("published");
    assert_eq!(std::fs::metadata(&root).unwrap().gid(), gid);
    assert_eq!(
        mode(&root.join("child")),
        0o660,
        "fsGroup Always walks the volume (group rw)"
    );
    b.teardown(&p.metadata.uid).await;

    // `OnRootMismatch`: the root already matches, so nothing is walked.
    b.bind("orm", "pv-orm", REC, "h-orm", |_| {}).await;
    let p = with_fs_group(
        pod("orm-writer", NODE, "orm", false),
        gid,
        Some("OnRootMismatch"),
    );
    let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
    let vols = b.setup(&p.metadata.uid, plans).await;
    let root = vols.paths.get("data").cloned().expect("published");
    assert_eq!(
        mode(&root.join("child")),
        0o600,
        "OnRootMismatch skips the walk"
    );
    b.teardown(&p.metadata.uid).await;

    // Driver-delegated: `VOLUME_MOUNT_GROUP` gets the group, no local walk.
    b.bind("vmg", "pv-vmg", VMG, "h-vmg", |_| {}).await;
    let p = with_fs_group(pod("vmg-writer", NODE, "vmg", false), gid, None);
    let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
    let vols = b.setup(&p.metadata.uid, plans).await;
    let root = vols.paths.get("data").cloned().expect("published");
    assert_eq!(
        mode(&root.join("child")),
        0o600,
        "the driver owns the change"
    );
    let group = gid.to_string();
    let stage = b.vmg.mock.stage_requests();
    let publish = b.vmg.mock.publish_requests();
    for cap in stage
        .iter()
        .map(|r| r.volume_capability.as_ref())
        .chain(publish.iter().map(|r| r.volume_capability.as_ref()))
    {
        let m = cap.and_then(|c| c.as_mount()).expect("mount capability");
        assert_eq!(m.volume_mount_group, group, "{cap:?}");
    }
    assert!(!publish.is_empty());
    b.teardown(&p.metadata.uid).await;
    b.stop().await;
}

/// RC16FC-06: node stage / publish secrets are resolved and passed through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_passes_node_stage_and_publish_secrets_to_the_driver() {
    let b = Box::pin(Bridge::start()).await;
    let sref = |name: &str| {
        Some(Box::new(SecretReference {
            name: name.to_owned(),
            namespace: NS.to_owned(),
        }))
    };
    b.bind("sec", "pv-sec", REC, "h-sec", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_stage_secret_ref = sref("stage-creds");
        csi.node_publish_secret_ref = sref("publish-creds");
    })
    .await;
    let p = pod("sec-reader", NODE, "sec", false);

    // Missing Secret: held, no RPC.
    let sources = b.sources(&p).await;
    let why = pending(&sources, "sec");
    assert!(
        why.contains("nodeStageSecretRef default/stage-creds"),
        "{why}"
    );
    plan_volumes(&p, &sources, &PodRuntimeFacts::default())
        .expect_err("no stage without its secret");
    assert_eq!(node_rpcs(&b.rec.mock, "h-sec"), 0, "no node RPC");

    let secret = |name: &str, pairs: &[(&str, &str)]| {
        Typed(Secret {
            type_meta: Secret::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: NS.to_owned(),
                ..ObjectMeta::default()
            },
            data: Some(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), Some(v.as_bytes().to_vec())))
                    .collect(),
            ),
            ..Secret::default()
        })
    };
    for s in [
        secret(
            "stage-creds",
            &[("username", "stage-user"), ("password", STAGE_PASSWORD)],
        ),
        secret("publish-creds", &[("token", PUBLISH_TOKEN)]),
    ] {
        b.remote
            .create_typed(&admin(), &s, &CreateOptions::default())
            .await
            .expect("create secret");
    }
    let sources = b.sources(&p).await;
    let shown = format!("{sources:?}");
    assert!(
        !shown.contains(STAGE_PASSWORD) && !shown.contains(PUBLISH_TOKEN),
        "secret values must never reach Debug output"
    );
    let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default()).expect("planned");
    b.setup(&p.metadata.uid, plans).await;

    let stage: Vec<_> = b
        .rec
        .mock
        .stage_requests()
        .into_iter()
        .filter(|r| r.volume_id == "h-sec")
        .collect();
    let publish: Vec<_> = b
        .rec
        .mock
        .publish_requests()
        .into_iter()
        .filter(|r| r.volume_id == "h-sec")
        .collect();
    assert_eq!((stage.len(), publish.len()), (1, 1));
    assert_eq!(
        stage[0].secrets,
        BTreeMap::from([
            ("password".to_owned(), STAGE_PASSWORD.to_owned()),
            ("username".to_owned(), "stage-user".to_owned()),
        ])
    );
    assert_eq!(
        publish[0].secrets,
        BTreeMap::from([("token".to_owned(), PUBLISH_TOKEN.to_owned())])
    );

    // No value is ever written to the volume manager's journals.
    let mut stack = vec![b.data.join("kubelet")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = e.path();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let bytes = std::fs::read(&path).unwrap_or_default();
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(STAGE_PASSWORD) && !text.contains(PUBLISH_TOKEN),
                    "secret value persisted in {}",
                    path.display()
                );
            }
        }
    }
    b.teardown(&p.metadata.uid).await;
    b.stop().await;
}
