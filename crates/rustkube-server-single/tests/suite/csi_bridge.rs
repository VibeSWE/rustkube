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
//!   published; a matching PV mounts.
//! * RC16FC-03: a `volumeMode: Block` claim is refused before any node RPC
//!   (raw block mapping is not available), a `Filesystem` claim listed in
//!   `volumeDevices` is refused, and a block spec reaching the host is
//!   staged / published with a `Block` capability, never a filesystem one.
//! * RC16FC-05: the pod's `fsGroup` reaches publication: kubelet-applied
//!   ownership (`fsGroupPolicy: File`) with `Always` and `OnRootMismatch`,
//!   and the driver-delegated `volume_mount_group` (`VOLUME_MOUNT_GROUP`).
//! * RC16FC-06: `nodeStageSecretRef` / `nodePublishSecretRef` are resolved
//!   and passed to `NodeStageVolume` / `NodePublishVolume`; a missing
//!   Secret holds the operation with no RPC; values never appear in
//!   `Debug` output or in the volume manager's on-disk journals.
//!
//! audit2 round 2 (every pod is a real API object bound to this node, so
//! the CSI gate reads PVs, Nodes and Secrets as `system:node:<node>`):
//!
//! * RC16FC-02-A: a label change while the driver is unavailable suspends
//!   the pending setup: no stage / publish after the driver registers,
//!   until the labels match again.
//! * RC16FC-05-A: an adopted `local` volume (upstream `pkg/volume/local`
//!   policy) gets ownership on its first unshared writable mount only:
//!   never while another pod (live, or from before a restart) uses it,
//!   never read-only, and again once the last user is gone.
//! * RC16FC-05-B: volumes no container uses are never resolved or set up.
//! * RC16FC-06-A: Secrets are read per operation attempt: a publish-only
//!   driver and an already staged volume never wait on the stage Secret;
//!   rotation and deletion are honoured across failed attempts.
//! * RC16FC-06-B: a driver message of a secret-bearing request never
//!   reaches the mount error (`FailedMount`) or a journal.
//!
//! audit2 round 3 (the recording drivers report what they "mount" to the
//! stack's mount table, [`NodeCsi::start_with_driver_synced_mounts`], so a
//! restart keeps live mounts and a reboot loses them, as on a real node):
//!
//! * RC16FC-05-A: a restart never sets up or re-owns a running pod's own
//!   publication again (reconstruction from journals + mounts).
//! * RC16FC-05-D: a deleted pod is released while a consumer from before
//!   the restart that the kubelet never re-added still holds the stage; the
//!   stage stays until its last user goes.
//! * RC16FC-02-B: node affinity gates new mounts only: drift never fails
//!   the refresh of a claim that is already mounted.
//! * RC16FC-02-C: a second PV naming a volume handle another pod uses is
//!   refused; the first pod's operations keep its own PV and Secret.
//! * RC16FC-05-E: a delayed publication uses the driver's current
//!   `fsGroupPolicy`, both ways.
//! * RC16FC-05-F: a pending adoption never runs after its ownership
//!   handoff or its `Retain` policy is withdrawn.
//!
//! audit2 round 4 (recovery matches upstream: a live publication found at
//! startup is published again, idempotently, with the current Secrets and
//! context, and never walked):
//!
//! * RC16FC-05-G: the built-in driver re-verifies a recovered publication:
//!   a covered target is held (no teardown, no journal removal) until the
//!   cover goes away.
//! * RC16FC-05-D: a consumer deleted before the restart is retired against
//!   the API's pods of this node: one final unstage, no call for it.
//! * RC16FC-02-C: identities recovered at startup are reserved before any
//!   new registration, whatever the arrival order.
//! * RC16FC-06-C: a restart republishes with the current Secret;
//!   `requiresRepublish` also republishes on every later refresh.
//!
//! audit2 round 5 (per-target independence; nothing that pins or reserves
//! a stage is released before its own unstage and cleanup succeed):
//!
//! * RC16FC-05-D: a stage only departed pods pin (crash after the last
//!   unpublish, or after the stage before the publication) is unstaged by
//!   the background recovery with no caller; a failing unstage keeps it
//!   staged, in `volumesInUse` and reserved across restarts.
//! * RC16FC-02-C: a partial teardown releases only the reservation whose
//!   volume it finished, whatever the arrival order afterwards.
//! * RC16FC-06-C: every publish attempt resolves the current
//!   `VolumeAttachment`: a detached one holds (mount kept), new metadata
//!   is used, both `requiresRepublish` settings.
//! * RC16FC-06-D: an existing publication is refreshed while another claim
//!   of its pod waits, before and after a restart.
//! * RC16FC-05-K: a cover that went away is mounted by the pod's next
//!   sync (held targets back off per target, bounded).

use super::*;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::pin::Pin;

use rk_api_core::{
    CSIPersistentVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    ObjectReference, PersistentVolume, PersistentVolumeSource, PersistentVolumeSpec,
    PodSecurityContext, SecretReference, VolumeDevice, VolumeMount, VolumeNodeAffinity,
};
use rk_api_storage::{CSIDriver, CSIDriverSpec};
use rk_controller_manager::Kube;
use rk_csi_node::Code;
use rk_csi_node::csi::{
    NODE_PUBLISH_VOLUME, NODE_STAGE_VOLUME, NODE_UNPUBLISH_VOLUME, NODE_UNSTAGE_VOLUME, NodeRpcType,
};
use rk_csi_node::mock::{
    GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar, MountEvent, MountMirror,
};
use rk_kubelet::api::VolumeAttachmentObj;
use rk_kubelet::downward::PodRuntimeFacts;
use rk_kubelet::volumes::{
    ClaimSource, CsiVolume, CsiVolumeHost, HostVolumeManager, PodVolumes, VolumeManager,
    VolumePlan, VolumeSources, fetch_volume_sources, plan_volumes,
};
use rustkube_server_single::csi::{NodeCsi, csi_root, plugins_registry_dir};

const NODE: &str = "csi-bridge-node";
const NS: &str = "default";
/// Recording driver: kubelet-applied ownership (`fsGroupPolicy: File`).
const REC: &str = "rec.csi.example.com";
/// Recording driver advertising `VOLUME_MOUNT_GROUP` (delegated fsGroup).
const VMG: &str = "vmg.csi.example.com";
const WAIT: Duration = Duration::from_secs(30);
/// Recording driver registered only mid-test (a driver outage).
const LATE: &str = "late.csi.example.com";
/// Publish-only recording driver (no `STAGE_UNSTAGE_VOLUME`).
const PUB: &str = "pub.csi.example.com";
const STAGE_PASSWORD: &str = "stage-pass-0a1b2c3d";
const PUBLISH_TOKEN: &str = "publish-token-4e5f6a7b";
/// Node label the round-2 affinity test pins its PV to.
const ZONE: &str = "topology.example.com/zone";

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
async fn install(
    data: &Path,
    reg_dir: &Path,
    mounts: &MountMirror,
    name: &str,
    caps: &[NodeRpcType],
) -> Plugin {
    let mut all = MockCsiConfig::new(name).capabilities;
    all.extend_from_slice(caps);
    install_with_caps(data, reg_dir, mounts, name, all).await
}

/// [`install`] advertising exactly `caps`.
async fn install_with_caps(
    data: &Path,
    reg_dir: &Path,
    mounts: &MountMirror,
    name: &str,
    caps: Vec<NodeRpcType>,
) -> Plugin {
    let dir = reg_dir.parent().unwrap_or(data).join("plugins").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = dir.join("csi.sock");
    let mut cfg = MockCsiConfig::new(name);
    NODE.clone_into(&mut cfg.node_id);
    cfg.capabilities = caps;
    cfg.real_targets = true;
    let mock = MockCsiDriver::new(cfg);
    let mirror = mounts.clone();
    mock.set_mount_hook(move |ev| {
        match ev {
            MountEvent::Published { path, .. } => {
                let p = Path::new(path);
                let child = p.join("child");
                // A fresh mount brings the volume's content; a re-mount of
                // the same volume keeps what is there.
                if !child.exists() {
                    std::fs::create_dir_all(p).unwrap();
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o2775)).unwrap();
                    std::fs::write(&child, b"data").unwrap();
                    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
            }
            MountEvent::Unpublished { path, .. } => {
                let p = Path::new(path);
                std::fs::remove_file(p.join("child")).ok();
                std::fs::remove_file(p.join("private")).ok();
                std::fs::remove_dir(p).ok();
            }
            _ => {}
        }
        // A real driver's mount is in the node's mount table.
        mirror.apply(ev);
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

/// The production node CSI stack of the test server (as the `rt` / `cri`
/// kubelets start it), whose mount table also lists what the recording
/// drivers "mounted".
fn start_node_csi(
    handle: &ServerHandle,
    data: &Path,
    driver: rk_csi_local::LocalDriver,
    mounts: &MountMirror,
) -> NodeCsi {
    let kubelet_root = data.join("kubelet");
    let mirror = mounts.clone();
    NodeCsi::start_with_driver_synced_mounts(
        driver,
        &csi_root(&kubelet_root),
        &plugins_registry_dir(&kubelet_root),
        NODE,
        handle.loopback(),
        Some(Arc::new(move || {
            mirror.mount_points().into_iter().collect()
        })),
    )
    .expect("node CSI stack")
    .with_timeout(Duration::from_secs(10))
}

struct Bridge {
    _dir: TempDir,
    data: PathBuf,
    reg_dir: PathBuf,
    /// What the recording drivers have "mounted" (survives a restart of
    /// the node CSI stack, cleared by a simulated reboot).
    mounts: MountMirror,
    handle: ServerHandle,
    remote: RemoteClient,
    node_csi: Arc<NodeCsi>,
    mgr: Arc<HostVolumeManager>,
    rec: Plugin,
    vmg: Plugin,
}

impl Bridge {
    async fn start() -> Self {
        Box::pin(Self::start_with(|_| {})).await
    }

    /// [`Self::start`], with `prepare` run on the data directory before the
    /// server (and its built-in driver) starts.
    async fn start_with(prepare: impl FnOnce(&Path)) -> Self {
        Box::pin(Self::configured(prepare, false)).await
    }

    async fn with_worker() -> Self {
        Box::pin(Self::configured(|_| {}, true)).await
    }

    async fn configured(prepare: impl FnOnce(&Path), joined: bool) -> Self {
        let dir = TempDir::new().unwrap();
        let data = dir.path().to_path_buf();
        prepare(&data);
        let mut cfg = ServerConfig::for_tests(&data);
        if joined {
            cfg.agent_join = Some(rustkube_server_single::AgentJoin::default());
        }
        cfg.storage = StorageMode::Ephemeral;
        NODE.clone_into(&mut cfg.node_name);
        cfg.enable_controllers = true;
        // These fake pods model assigned consumers. The build machine's
        // image and node filesystems are unrelated to the mounted fixtures.
        cfg.eviction
            .thresholds
            .retain(|t| t.signal.pressure() != rk_kubelet::eviction::Pressure::Disk);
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
        for name in [REC, VMG, LATE, PUB] {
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
        let mounts = MountMirror::new();
        let node_csi = Arc::new(start_node_csi(&handle, &data, driver, &mounts));
        let rec = install(&data, &reg_dir, &mounts, REC, &[]).await;
        let vmg = install(
            &data,
            &reg_dir,
            &mounts,
            VMG,
            &[NodeRpcType::VolumeMountGroup],
        )
        .await;
        let host = Arc::clone(&node_csi) as Arc<dyn CsiVolumeHost>;
        let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
        Self {
            _dir: dir,
            data,
            reg_dir,
            mounts,
            handle,
            remote,
            node_csi,
            mgr,
            rec,
            vmg,
        }
    }

    /// Installs recording driver `name` (default capabilities + `caps`).
    async fn install(&self, name: &str, caps: &[NodeRpcType]) -> Plugin {
        install(&self.data, &self.reg_dir, &self.mounts, name, caps).await
    }

    /// Installs recording driver `name` with exactly `caps`.
    async fn install_with_caps(&self, name: &str, caps: Vec<NodeRpcType>) -> Plugin {
        install_with_caps(&self.data, &self.reg_dir, &self.mounts, name, caps).await
    }

    /// Stops this node CSI stack and starts a fresh one over the same
    /// directories and driver (a server restart: nothing in memory, the
    /// mounts stay), once the recording driver `wait_for` re-registered.
    async fn restart_node_csi(&self, wait_for: &str) -> Arc<NodeCsi> {
        self.node_csi.shutdown();
        let csi2 = Arc::new(start_node_csi(
            &self.handle,
            &self.data,
            self.node_csi.driver().expect("built-in driver").clone(),
            &self.mounts,
        ));
        let reg = csi2.plugin_registry().clone();
        eventually("driver re-registered", || {
            let reg = reg.clone();
            async move { reg.get(wait_for).map(drop) }
        })
        .await;
        csi2
    }

    /// The kubelet's plan of `pod`'s claim volume `data`.
    async fn planned_csi(&self, pod: &Pod) -> CsiVolume {
        let plans = plan_volumes(pod, &self.sources(pod).await, &PodRuntimeFacts::default())
            .expect("planned");
        match plans.into_iter().find(|p| p.name == "data").map(|p| p.kind) {
            Some(rk_kubelet::volumes::VolumeKind::Csi(v)) => *v,
            other => panic!("a CSI volume: {other:?}"),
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

    async fn setup(&self, uid: &str, plans: Vec<VolumePlan>) -> PodVolumes {
        match self.try_setup(uid, plans).await {
            Ok(v) => v,
            Err(e) => panic!("stage + publish: {e}"),
        }
    }

    async fn try_setup(&self, uid: &str, plans: Vec<VolumePlan>) -> Result<PodVolumes, String> {
        let (m, uid) = (Arc::clone(&self.mgr), uid.to_owned());
        tokio::task::spawn_blocking(move || m.setup(&uid, &plans).map_err(|e| e.to_string()))
            .await
            .unwrap()
    }

    /// Fetches, plans and sets up `pod` (the shipped kubelet path).
    async fn mount(&self, pod: &Pod) -> Result<PodVolumes, String> {
        let plans = plan_volumes(pod, &self.sources(pod).await, &PodRuntimeFacts::default())
            .map_err(|e| e.to_string())?;
        self.try_setup(&pod.metadata.uid, plans).await
    }

    /// Creates `pod` in the API (bound to its `nodeName`, so the node
    /// authorizer admits its PVs and Secrets) and returns the stored object.
    fn create_pod(&self, pod: Pod) -> Pin<Box<impl Future<Output = Pod> + '_>> {
        Box::pin(async move {
            self.remote
                .create_typed(&admin(), &Typed(pod), &CreateOptions::default())
                .await
                .expect("create pod")
                .0
        })
    }

    /// Creates or replaces Secret `name` with `pairs`.
    fn put_secret<'a>(
        &'a self,
        name: &'a str,
        pairs: &'a [(&'a str, &'a str)],
    ) -> Pin<Box<impl Future<Output = ()> + 'a>> {
        Box::pin(async move {
            let mut s = Typed(Secret {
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
            });
            let cur = self
                .remote
                .get_typed::<Typed<Secret>>(
                    &admin(),
                    NamespaceScope::namespaced(NS),
                    name,
                    &GetOptions::default(),
                )
                .await;
            match cur {
                Ok(cur) => {
                    s.0.metadata.resource_version = cur.0.metadata.resource_version;
                    self.remote
                        .update_typed(&admin(), &s, &UpdateOptions::default())
                        .await
                        .expect("update secret");
                }
                Err(_) => {
                    self.remote
                        .create_typed(&admin(), &s, &CreateOptions::default())
                        .await
                        .expect("create secret");
                }
            }
        })
    }

    fn delete_secret<'a>(&'a self, name: &'a str) -> Pin<Box<impl Future<Output = ()> + 'a>> {
        Box::pin(async move {
            self.remote
                .delete_typed::<Typed<Secret>>(
                    &admin(),
                    NamespaceScope::namespaced(NS),
                    name,
                    &DeleteOptions::default(),
                )
                .await
                .expect("delete secret");
        })
    }

    /// Sets this Node's label `key` to `value`.
    fn label_node<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> Pin<Box<impl Future<Output = ()> + 'a>> {
        Box::pin(async move {
            for _ in 0..20 {
                let mut n = self
                    .remote
                    .get_typed::<NodeObj>(
                        &admin(),
                        NamespaceScope::Cluster,
                        NODE,
                        &GetOptions::default(),
                    )
                    .await
                    .expect("get node");
                n.0.metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert(key.to_owned(), value.to_owned());
                if self
                    .remote
                    .update_typed(&admin(), &n, &UpdateOptions::default())
                    .await
                    .is_ok()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("could not label node {NODE}");
        })
    }

    /// Publishes `csi` as volume `data` of pod `uid` directly through `host`.
    async fn publish_direct(
        host: &Arc<NodeCsi>,
        uid: &str,
        csi: &CsiVolume,
    ) -> Result<PathBuf, String> {
        let (host, uid, csi) = (Arc::clone(host), uid.to_owned(), csi.clone());
        tokio::task::spawn_blocking(move || {
            host.publish(&uid, &[("data", &csi)])
                .map_err(|e| e.to_string())
                .and_then(|m| m.get("data").cloned().ok_or_else(|| "no path".to_owned()))
        })
        .await
        .unwrap()
    }

    async fn unpublish_direct(host: &Arc<NodeCsi>, uid: &str) {
        let (host, uid) = (Arc::clone(host), uid.to_owned());
        tokio::task::spawn_blocking(move || host.unpublish(&uid))
            .await
            .unwrap()
            .expect("unpublish");
    }

    async fn teardown(&self, uid: &str) {
        let (m, uid) = (Arc::clone(&self.mgr), uid.to_owned());
        tokio::task::spawn_blocking(move || m.teardown(&uid))
            .await
            .unwrap()
            .expect("unpublish + unstage");
    }

    /// [`Self::teardown`] retried like the kubelet's pod worker does: a pod
    /// whose operations were held tears down once its volumes' back-off
    /// (doubling from 0.5 s) lets the actor run the teardown.
    async fn teardown_eventually(&self, uid: &str) {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let (m, u) = (Arc::clone(&self.mgr), uid.to_owned());
            match tokio::task::spawn_blocking(move || m.teardown(&u))
                .await
                .unwrap()
            {
                Ok(()) => return,
                Err(e) => assert!(Instant::now() < deadline, "never torn down: {e}"),
            }
        }
    }
}

/// A pod already bound to `node` (explicit `nodeName`: never scheduled)
/// mounting claim `claim` as volume `data` (`device`: through
/// `volumeDevices` instead of `volumeMounts`).
fn pod(name: &str, node: &str, claim: &str, device: bool) -> Pod {
    let mut pod = sample_pod(NS, name).0;
    node.clone_into(&mut pod.spec.node_name);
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

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().mode() & 0o7777
}

/// RC16FC-02: PV nodeAffinity is checked against the current Node inside
/// every new stage / publish (never while planning: upstream
/// `checkNodeAffinity` is part of the mount operation), for CSI PVs and
/// adopted local-path PVs alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_holds_a_pv_whose_node_affinity_rejects_this_node() {
    let b = Box::pin(Bridge::start()).await;

    // A prebound pod (explicit nodeName) on a PV pinned to another node.
    b.bind("far", "pv-far", REC, "h-far", |pv| {
        pv.spec.node_affinity = affinity("some-other-node");
    })
    .await;
    let far = b.create_pod(pod("far-reader", NODE, "far", false)).await;
    let refused = b
        .mount(&far)
        .await
        .expect_err("a PV pinned to another node must not be mounted");
    assert!(refused.contains("node affinity check failed"), "{refused}");
    assert_eq!(node_rpcs(&b.rec.mock, "h-far"), 0, "no node RPC");
    b.teardown_eventually(&far.metadata.uid).await;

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
    let lp = b.create_pod(pod("lp-reader", NODE, "lp-far", false)).await;
    let refused = b
        .mount(&lp)
        .await
        .expect_err("adopted local-path PV pinned elsewhere must not be mounted");
    assert!(refused.contains("node affinity check failed"), "{refused}");
    assert!(
        b.node_csi
            .driver()
            .expect("built-in driver")
            .publications()
            .is_empty()
    );
    b.teardown_eventually(&lp.metadata.uid).await;
    assert_eq!(
        std::fs::read(lp_dir.join("sentinel")).unwrap(),
        b"other node's data"
    );

    b.bind("near", "pv-near", REC, "h-near", |pv| {
        pv.spec.node_affinity = affinity(NODE);
    })
    .await;

    // The matching PV mounts on this node.
    let near = b.create_pod(pod("near-reader", NODE, "near", false)).await;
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

/// Creates a block device node at `path` (requires CAP_MKNOD).
fn try_make_block_node(path: &Path) -> bool {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::remove_dir_all(path).ok();
    std::fs::remove_file(path).ok();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::BlockDevice,
        rustix::fs::Mode::from_raw_mode(0o600),
        rustix::fs::makedev(7, 0),
    )
    .is_ok()
}

/// RC16FC-03: raw block claims publish a Block capability and support raw
/// `volumeDevices`; mismatched usage is refused before any node RPC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_refuses_block_claims_and_never_sends_a_filesystem_capability() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("raw", "pv-raw", REC, "h-raw", |pv| {
        pv.spec.volume_mode = Some("Block".to_owned());
    })
    .await;
    let dev = b.create_pod(pod("raw-dev", NODE, "raw", true)).await;
    let sources = b.sources(&dev).await;
    let block = match sources.claims.get("raw") {
        Some(ClaimSource::Csi(c)) => c.block,
        other => panic!("block CSI claim resolves: {other:?}"),
    };
    assert!(block);
    let plans = plan_volumes(&dev, &sources, &PodRuntimeFacts::default())
        .expect("raw block claim plans for volumeDevices");
    assert!(matches!(
        plans.first().map(|p| &p.kind),
        Some(rk_kubelet::volumes::VolumeKind::Csi(v)) if v.block
    ));
    let mounted = pod("raw-mount", NODE, "raw", false);
    let refused = plan_volumes(
        &mounted,
        &b.sources(&mounted).await,
        &PodRuntimeFacts::default(),
    )
    .expect_err("a Block PV in volumeMounts is refused");
    assert!(
        refused.to_string().contains("volumeMode Block"),
        "{refused}"
    );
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
        refused.to_string().contains("volumeMode Filesystem"),
        "{refused}"
    );
    assert!(
        refused.to_string().contains("specified in volumeDevices"),
        "{refused}"
    );

    // Full kubelet -> NodeCsi path for a raw block target: only possible
    // when a block device node can be materialized (CAP_MKNOD).
    let probe = TempDir::new().unwrap();
    if try_make_block_node(&probe.path().join("blk")) {
        let mirror = b.mounts.clone();
        b.rec.mock.set_mount_hook(move |ev| {
            match ev {
                MountEvent::Staged { volume_id, path }
                | MountEvent::Published { volume_id, path }
                    if volume_id == "h-raw" =>
                {
                    let _ = try_make_block_node(Path::new(path));
                }
                _ => {}
            }
            mirror.apply(ev);
        });
        let uid = dev.metadata.uid.clone();
        let vols = b.setup(&uid, plans).await;
        let root = vols.paths.get("data").cloned().expect("block target path");
        assert!(
            std::fs::symlink_metadata(&root)
                .expect("block target")
                .file_type()
                .is_block_device(),
            "block target is a block device: {}",
            root.display()
        );
        let c = &dev.spec.containers.as_ref().unwrap()[0];
        let mappings = rk_kubelet::volumes::container_volume_devices(
            c,
            &vols,
            &std::collections::BTreeSet::new(),
        )
        .expect("volumeDevices mappings");
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].host_path, root.to_string_lossy());
        assert_eq!(mappings[0].container_path, "/dev/xvda");
        assert_eq!(mappings[0].permissions, "rwm");
        b.teardown(&uid).await;
        assert!(!root.exists(), "raw block target removed on unpublish");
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
    let p = b
        .create_pod(with_fs_group(
            pod("own-writer", NODE, "own", false),
            gid,
            None,
        ))
        .await;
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
    let p = b
        .create_pod(with_fs_group(
            pod("orm-writer", NODE, "orm", false),
            gid,
            Some("OnRootMismatch"),
        ))
        .await;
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
    let p = b
        .create_pod(with_fs_group(
            pod("vmg-writer", NODE, "vmg", false),
            gid,
            None,
        ))
        .await;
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

/// `VOLUME_MOUNT_GROUP` still delegates fsGroup to the driver when
/// `CSIDriver.spec.fsGroupPolicy` is `None`; the kubelet never walks locally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_volume_mount_group_works_with_fs_group_policy_none() {
    let b = Box::pin(Bridge::start()).await;
    set_fs_group_policy(&b, VMG, "None").await;
    let gid = rustix::process::getegid().as_raw().wrapping_add(1);
    b.bind("vmg-none", "pv-vmg-none", VMG, "h-vmg-none", |_| {})
        .await;
    let p = b
        .create_pod(with_fs_group(
            pod("vmg-none-writer", NODE, "vmg-none", false),
            gid,
            None,
        ))
        .await;
    let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
    let vols = b.setup(&p.metadata.uid, plans).await;
    let root = vols.paths.get("data").cloned().expect("published");
    assert_ne!(
        std::fs::metadata(&root).unwrap().gid(),
        gid,
        "fsGroupPolicy None must not walk locally"
    );
    assert_eq!(mode(&root.join("child")), 0o600, "driver owns fsGroup");
    let group = gid.to_string();
    let stage = b.vmg.mock.stage_requests();
    let publish = b.vmg.mock.publish_requests();
    assert!(!stage.is_empty() && !publish.is_empty());
    for cap in stage
        .iter()
        .map(|r| r.volume_capability.as_ref())
        .chain(publish.iter().map(|r| r.volume_capability.as_ref()))
    {
        let m = cap.and_then(|c| c.as_mount()).expect("mount capability");
        assert_eq!(m.volume_mount_group, group, "{cap:?}");
    }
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
    let p = b.create_pod(pod("sec-reader", NODE, "sec", false)).await;

    // Missing Secret: the stage is held (no RPC), retried.
    let held = b.mount(&p).await.expect_err("no stage without its secret");
    assert!(
        held.contains("nodeStageSecretRef default/stage-creds") && held.contains("not found"),
        "{held}"
    );
    assert_eq!(node_rpcs(&b.rec.mock, "h-sec"), 0, "no node RPC");

    b.put_secret(
        "stage-creds",
        &[("username", "stage-user"), ("password", STAGE_PASSWORD)],
    )
    .await;
    b.put_secret("publish-creds", &[("token", PUBLISH_TOKEN)])
        .await;
    let sources = b.sources(&p).await;
    let shown = format!("{sources:?}");
    assert!(
        !shown.contains(STAGE_PASSWORD) && !shown.contains(PUBLISH_TOKEN),
        "secret values must never reach Debug output"
    );
    let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default()).expect("planned");
    eventually("secret-bearing stage + publish", || async {
        b.try_setup(&p.metadata.uid, plans.clone()).await.ok()
    })
    .await;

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

fn zone_affinity(zone: &str) -> Option<Box<VolumeNodeAffinity>> {
    Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(NodeSelector {
            node_selector_terms: Some(vec![NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: ZONE.to_owned(),
                    operator: "In".to_owned(),
                    values: vec![zone.to_owned()],
                }],
                match_fields: Vec::new(),
            }]),
        })),
    }))
}

fn secret_ref(name: &str) -> Option<Box<SecretReference>> {
    Some(Box::new(SecretReference {
        name: name.to_owned(),
        namespace: NS.to_owned(),
    }))
}

/// Successful (applied) stage + publish operations of `mock` on `volume_id`.
fn applied(mock: &MockCsiDriver, volume_id: &str) -> (usize, usize) {
    let staged = mock.staged().keys().filter(|v| *v == volume_id).count();
    let published = mock
        .published()
        .values()
        .filter(|v| *v == volume_id)
        .count();
    (staged, published)
}

/// Waits until `volume_id` is neither staged nor published on `mock`: a
/// pod is released after its own unpublish, and the stage it leaves is
/// unstaged independently right after (rc17 audit2 r9 R9-1, upstream
/// `podVolumesExist` / `UnmountDevice`).
async fn unstaged_eventually(mock: &MockCsiDriver, volume_id: &str) {
    eventually(&format!("{volume_id} unstaged"), || async {
        (applied(mock, volume_id) == (0, 0)).then_some(())
    })
    .await;
}

/// Deletes pods from the API before their last teardown, as the kubelet
/// tears a pod down only once it is gone or terminal: after a restart a
/// reconstructed stage is unstaged only once the synced pod list no longer
/// names its volume (rc17 audit2 r9 R9-2), so a pod still assigned keeps
/// it staged.
async fn depart(b: &Bridge, names: &[&str]) {
    for name in names {
        delete_pod_now(b, name).await;
    }
}

/// RC16FC-02-A: the PV's required nodeAffinity is re-checked before every
/// stage / publish attempt of the volume manager, retries included: labels
/// that change while the driver is unavailable suspend the pending setup
/// (nothing staged or published once the driver registers), and it resumes
/// once the labels match again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_rechecks_node_affinity_before_every_stage_and_publish_attempt() {
    let b = Box::pin(Bridge::start()).await;
    b.label_node(ZONE, "a").await;
    b.bind("zoned", "pv-zoned", LATE, "h-zoned", |pv| {
        pv.spec.node_affinity = zone_affinity("a");
    })
    .await;
    let p = b
        .create_pod(pod("zoned-writer", NODE, "zoned", false))
        .await;
    // Labels match: the kubelet plans it; the driver is not registered.
    let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default())
        .expect("affinity matches at planning time");
    let pending = mount_in_background(&b, &p, plans.clone());
    tokio::time::sleep(Duration::from_secs(1)).await;
    // The node leaves zone a, then the driver comes up.
    b.label_node(ZONE, "b").await;
    let late = b.install(LATE, &[]).await;
    let Err(err) = pending.await.unwrap() else {
        panic!("a stale pending setup staged and published after the labels changed");
    };
    assert!(err.contains("node affinity check failed"), "{err}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        node_rpcs(&late.mock, "h-zoned"),
        0,
        "no stage / publish RPC"
    );
    assert_eq!(applied(&late.mock, "h-zoned"), (0, 0));

    // Back in zone a: the held setup resumes.
    b.label_node(ZONE, "a").await;
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match b.try_setup(&p.metadata.uid, plans.clone()).await {
            Ok(_) => break,
            Err(e) => assert!(Instant::now() < deadline, "never resumed: {e}"),
        }
    }
    assert_eq!(applied(&late.mock, "h-zoned"), (1, 1));
    b.teardown(&p.metadata.uid).await;
    drop(late);
    b.stop().await;
}

/// Sets up `pod` through the shipped kubelet path in the background.
fn mount_in_background(
    b: &Bridge,
    pod: &Pod,
    plans: Vec<VolumePlan>,
) -> tokio::task::JoinHandle<Result<PodVolumes, String>> {
    let (m, uid) = (Arc::clone(&b.mgr), pod.metadata.uid.clone());
    tokio::task::spawn_blocking(move || m.setup(&uid, &plans).map_err(|e| e.to_string()))
}

/// RC16FC-06-A: a publish-only driver (no `STAGE_UNSTAGE_VOLUME`) never
/// needs, reads or waits on the stage Secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_publish_only_driver_never_waits_on_the_stage_secret() {
    let b = Box::pin(Bridge::start()).await;
    let publish_only = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("po", "pv-po", PUB, "h-po", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_stage_secret_ref = secret_ref("po-stage-missing");
        csi.node_publish_secret_ref = secret_ref("po-publish");
    })
    .await;
    b.put_secret("po-publish", &[("token", "po-token-1")]).await;
    let p = b.create_pod(pod("po-reader", NODE, "po", false)).await;
    if let Err(e) = b.mount(&p).await {
        panic!("publish-only driver held on the irrelevant stage Secret: {e}");
    }
    let publishes = publish_only.mock.publish_requests();
    assert_eq!(publishes.len(), 1);
    assert_eq!(
        publishes[0].secrets.get("token").map(String::as_str),
        Some("po-token-1")
    );
    assert!(publish_only.mock.stage_requests().is_empty());
    b.teardown(&p.metadata.uid).await;
    b.stop().await;
}

/// RC16FC-06-A: another consumer of an already staged volume publishes
/// without the stage Secret (deleted after the first stage).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_staged_volume_publishes_without_the_stage_secret() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("reuse", "pv-reuse", REC, "h-reuse", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_stage_secret_ref = secret_ref("reuse-stage");
        csi.node_publish_secret_ref = secret_ref("reuse-publish");
    })
    .await;
    b.put_secret("reuse-stage", &[("password", STAGE_PASSWORD)])
        .await;
    b.put_secret("reuse-publish", &[("token", PUBLISH_TOKEN)])
        .await;
    let first = b.create_pod(pod("reuse-a", NODE, "reuse", false)).await;
    if let Err(e) = b.mount(&first).await {
        panic!("first consumer stages: {e}");
    }
    b.delete_secret("reuse-stage").await;
    let second = b.create_pod(pod("reuse-b", NODE, "reuse", false)).await;
    if let Err(e) = b.mount(&second).await {
        panic!("stage reuse held on the stage Secret it no longer needs: {e}");
    }
    let stages = b.rec.mock.stage_requests();
    assert_eq!(
        stages.iter().filter(|r| r.volume_id == "h-reuse").count(),
        1
    );
    b.teardown(&second.metadata.uid).await;
    b.teardown(&first.metadata.uid).await;
    b.stop().await;
}

/// RC16FC-06-A: a publish retry after failed attempts carries the Secret
/// as it is now (rotated in between), never the value of the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_publish_retry_carries_a_rotated_secret() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("rot", "pv-rot", REC, "h-rot", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_publish_secret_ref = secret_ref("rot-publish");
    })
    .await;
    b.put_secret("rot-publish", &[("token", "rot-old")]).await;
    b.rec
        .mock
        .fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "transient", 3);
    let rot = b.create_pod(pod("rot-reader", NODE, "rot", false)).await;
    let plans = plan_volumes(&rot, &b.sources(&rot).await, &PodRuntimeFacts::default()).unwrap();
    let mounting = mount_in_background(&b, &rot, plans);
    let r = &b.rec.mock;
    eventually("first failed publish", || async move {
        r.publish_requests()
            .iter()
            .any(|q| q.volume_id == "h-rot")
            .then_some(())
    })
    .await;
    b.put_secret("rot-publish", &[("token", "rot-new")]).await;
    if let Err(e) = mounting.await.unwrap() {
        panic!("publish succeeds after the faults: {e}");
    }
    let mut rot_requests: Vec<_> = b
        .rec
        .mock
        .publish_requests()
        .into_iter()
        .filter(|q| q.volume_id == "h-rot")
        .collect();
    let last = rot_requests.pop().unwrap();
    assert_eq!(
        last.secrets.get("token").map(String::as_str),
        Some("rot-new"),
        "the retry used the pre-rotation value"
    );
    b.teardown(&rot.metadata.uid).await;
    b.stop().await;
}

/// RC16FC-06-A: a Secret deleted between failed publish attempts holds the
/// retry; no stale value is ever published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_publish_retry_never_uses_a_deleted_secret() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("del", "pv-del", REC, "h-del", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_publish_secret_ref = secret_ref("del-publish");
    })
    .await;
    b.put_secret("del-publish", &[("token", "del-token")]).await;
    b.rec
        .mock
        .fail_next(NODE_PUBLISH_VOLUME, Code::Internal, "transient", 2);
    let del = b.create_pod(pod("del-reader", NODE, "del", false)).await;
    let plans = plan_volumes(&del, &b.sources(&del).await, &PodRuntimeFacts::default()).unwrap();
    let mounting = mount_in_background(&b, &del, plans);
    let r = &b.rec.mock;
    eventually("first failed publish", || async move {
        r.publish_requests()
            .iter()
            .any(|q| q.volume_id == "h-del")
            .then_some(())
    })
    .await;
    b.delete_secret("del-publish").await;
    let Err(err) = mounting.await.unwrap() else {
        panic!("a retry published with the deleted Secret's stale value");
    };
    assert!(
        err.contains("del-publish") && err.contains("not found"),
        "{err}"
    );
    assert_eq!(applied(&b.rec.mock, "h-del").1, 0, "never published");
    b.stop().await;
}

/// RC16FC-06-B: the driver's message of a failed secret-bearing request
/// never reaches the mount error (the kubelet's `FailedMount` event) or a
/// journal; the RPC name and gRPC code do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_withholds_driver_messages_of_secret_bearing_requests() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("leak", "pv-leak", REC, "h-leak", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_stage_secret_ref = secret_ref("leak-stage");
    })
    .await;
    b.put_secret("leak-stage", &[("password", STAGE_PASSWORD)])
        .await;
    b.rec.mock.fail_next(
        NODE_STAGE_VOLUME,
        Code::PermissionDenied,
        &format!("rejected password {STAGE_PASSWORD}"),
        1000,
    );
    let p = b.create_pod(pod("leak-reader", NODE, "leak", false)).await;
    let err = b.mount(&p).await.expect_err("the driver keeps failing");
    assert!(
        b.rec
            .mock
            .stage_requests()
            .iter()
            .any(|r| r.volume_id == "h-leak"),
        "the driver was called"
    );
    assert!(
        !err.contains(STAGE_PASSWORD),
        "secret echoed into the mount error: {err}"
    );
    assert!(err.contains("NodeStageVolume"), "{err}");
    let mut stack = vec![b.data.join("kubelet")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = e.path();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let text =
                    String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default()).into_owned();
                assert!(
                    !text.contains(STAGE_PASSWORD),
                    "secret in {}",
                    path.display()
                );
            }
        }
    }
    b.rec.mock.clear_faults();
    b.stop().await;
}

/// RC16FC-05-B: volumes no container uses are never resolved, planned or
/// set up: an unused Block claim, a missing claim and a writable PV that a
/// publication would chown neither hold the pod nor get any node RPC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_skips_claims_no_container_uses() {
    let b = Box::pin(Bridge::start()).await;
    let gid = rustix::process::getegid().as_raw();
    b.bind("used", "pv-used", REC, "h-used", |_| {}).await;
    b.bind("spare-blk", "pv-spare-blk", REC, "h-spare-blk", |pv| {
        pv.spec.volume_mode = Some("Block".to_owned());
    })
    .await;
    b.bind("spare-own", "pv-spare-own", REC, "h-spare-own", |_| {})
        .await;
    let mut p = with_fs_group(pod("sparse", NODE, "used", false), gid, None);
    for (name, claim) in [
        ("spare-blk", "spare-blk"),
        ("spare-missing", "no-such-claim"),
        ("spare-own", "spare-own"),
    ] {
        p.spec.volumes.push(Volume {
            name: name.to_owned(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: claim.to_owned(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        });
    }
    let p = b.create_pod(p).await;
    let sources = b.sources(&p).await;
    assert_eq!(
        sources
            .claims
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["used"],
        "only claims of used volumes are resolved"
    );
    let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default())
        .expect("unused volumes never hold the pod");
    assert_eq!(
        plans.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
        vec!["data"]
    );
    b.setup(&p.metadata.uid, plans).await;
    for handle in ["h-spare-blk", "h-spare-own"] {
        assert_eq!(node_rpcs(&b.rec.mock, handle), 0, "{handle}");
    }
    b.teardown(&p.metadata.uid).await;
    b.stop().await;
}

/// Binds claim `claim` to an adopted `rancher.io/local-path` `local` PV
/// `pv` (pinned to this node), creates `pods` (fsGroup `gid`) using it and
/// returns them with the kubelet's own plan of the volume, retargeted to
/// the recording driver (whose targets are real directories an
/// unprivileged test can chown; the built-in driver's symlink fallback is
/// not a mount).
async fn adopted_local_volume(
    b: &Bridge,
    claim: &str,
    pv: &str,
    gid: u32,
    pods: &[&'static str],
) -> (BTreeMap<&'static str, Pod>, CsiVolume) {
    let lp_dir = b.data.join("local-path-provisioner").join(pv);
    std::fs::create_dir_all(&lp_dir).unwrap();
    let lp_path = lp_dir.to_string_lossy().into_owned();
    b.bind(claim, pv, REC, "unused", move |pv| {
        let ann = pv.metadata.annotations.get_or_insert_with(BTreeMap::new);
        ann.insert(
            "pv.kubernetes.io/provisioned-by".to_owned(),
            "rancher.io/local-path".to_owned(),
        );
        "local-path".clone_into(&mut pv.spec.storage_class_name);
        pv.spec.persistent_volume_source = PersistentVolumeSource {
            local: Some(Box::new(rk_api_core::LocalVolumeSource {
                path: lp_path,
                ..rk_api_core::LocalVolumeSource::default()
            })),
            ..PersistentVolumeSource::default()
        };
        pv.spec.node_affinity = affinity(NODE);
    })
    .await;
    let mut out = BTreeMap::new();
    for name in pods {
        let p = b
            .create_pod(with_fs_group(
                pod(&format!("{claim}-{name}"), NODE, claim, false),
                gid,
                None,
            ))
            .await;
        out.insert(*name, p);
    }
    let first = out.values().next().expect("a pod");
    let plans = plan_volumes(first, &b.sources(first).await, &PodRuntimeFacts::default())
        .expect("adopted local PV planned");
    let planned = match plans.into_iter().next().map(|v| v.kind) {
        Some(rk_kubelet::volumes::VolumeKind::Csi(v)) => *v,
        other => panic!("adopted local PV is a CSI volume: {other:?}"),
    };
    assert_eq!(planned.fs_group, Some(gid));
    (
        out,
        CsiVolume {
            driver: REC.to_owned(),
            ..planned
        },
    )
}

/// RC16FC-05-A: an adopted `local` volume (upstream `pkg/volume/local`
/// policy) gets ownership on its first writable mount only: never while
/// another pod holds a publication of it, never read-only, and again once
/// the last user is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_applies_local_volume_ownership_on_the_first_unshared_mount_only() {
    let b = Box::pin(Bridge::start()).await;
    let gid = rustix::process::getegid().as_raw();
    let (pods, planned) =
        adopted_local_volume(&b, "loc", "pvc-loc", gid, &["a", "b", "c", "d", "r"]).await;
    let csi = |read_only: bool| CsiVolume {
        read_only,
        ..planned.clone()
    };
    let uid = |name: &str| pods[name].metadata.uid.clone();
    let host = &b.node_csi;
    let child_mode = |root: &Path| mode(&root.join("child"));

    let a = Bridge::publish_direct(host, &uid("a"), &csi(false))
        .await
        .unwrap();
    assert_eq!(
        child_mode(&a),
        0o660,
        "the first writable mount applies ownership"
    );
    let bb = Bridge::publish_direct(host, &uid("b"), &csi(false))
        .await
        .unwrap();
    assert_eq!(
        child_mode(&bb),
        0o600,
        "a second pod walked the volume another pod uses"
    );
    Bridge::unpublish_direct(host, &uid("a")).await;
    let c = Bridge::publish_direct(host, &uid("c"), &csi(false))
        .await
        .unwrap();
    assert_eq!(child_mode(&c), 0o600, "b still uses it");
    Bridge::unpublish_direct(host, &uid("b")).await;
    Bridge::unpublish_direct(host, &uid("c")).await;
    let r = Bridge::publish_direct(host, &uid("r"), &csi(true))
        .await
        .unwrap();
    assert_eq!(child_mode(&r), 0o600, "read-only is never chowned");
    Bridge::unpublish_direct(host, &uid("r")).await;
    let d = Bridge::publish_direct(host, &uid("d"), &csi(false))
        .await
        .unwrap();
    assert_eq!(
        child_mode(&d),
        0o660,
        "the last user left: a first mount again"
    );
    Bridge::unpublish_direct(host, &uid("d")).await;
    b.stop().await;
}

/// RC16FC-05-A / -05-D: after a restart of the node CSI stack (nothing in
/// memory, the mounts stay) a publication reconstructed from its journal
/// and the mount table still marks an adopted `local` volume as in use: a
/// new pod never walks it. Deleting the new pod releases it while the
/// reconstructed one keeps the stage; the last user unstages it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_keeps_local_volume_ownership_across_a_restart() {
    let b = Box::pin(Bridge::start()).await;
    let gid = rustix::process::getegid().as_raw();
    let (pods, csi) = adopted_local_volume(&b, "rst", "pvc-rst", gid, &["d", "e"]).await;
    let uid = |name: &str| pods[name].metadata.uid.clone();
    let d = Bridge::publish_direct(&b.node_csi, &uid("d"), &csi)
        .await
        .unwrap();
    assert_eq!(mode(&d.join("child")), 0o660, "first mount");

    let csi2 = b.restart_node_csi(REC).await;
    let e = Bridge::publish_direct(&csi2, &uid("e"), &csi)
        .await
        .unwrap();
    assert_eq!(
        mode(&e.join("child")),
        0o600,
        "d (reconstructed from its journal and mount) still uses the volume"
    );
    Bridge::unpublish_direct(&csi2, &uid("e")).await;
    assert_eq!(applied(&b.rec.mock, "pvc-rst"), (1, 1), "d keeps the stage");
    depart(&b, &["rst-d", "rst-e"]).await;
    Bridge::unpublish_direct(&csi2, &uid("d")).await;
    unstaged_eventually(&b.rec.mock, "pvc-rst").await;
    csi2.shutdown();
    b.stop().await;
}

/// Publishes of `mock` on `volume_id` (every attempt).
fn publishes(mock: &MockCsiDriver, volume_id: &str) -> usize {
    mock.publish_requests()
        .iter()
        .filter(|r| r.volume_id == volume_id)
        .count()
}

/// rc17 audit2 RC16FC-05-A: a server restart never re-owns a running
/// pod's own adopted `local` publication: still mounted, it is published
/// again (round 4: upstream re-runs `SetUp`, idempotent per the CSI spec)
/// without any ownership change, so a private file created since the
/// first mount keeps its mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_restart_never_reowns_a_running_pods_own_volume() {
    let b = Box::pin(Bridge::start()).await;
    let gid = rustix::process::getegid().as_raw();
    let (pods, csi) = adopted_local_volume(&b, "own", "pvc-own", gid, &["p"]).await;
    let uid = pods["p"].metadata.uid.clone();
    let target = Bridge::publish_direct(&b.node_csi, &uid, &csi)
        .await
        .unwrap();
    assert_eq!(mode(&target.join("child")), 0o660, "first mount");
    let private = target.join("private");
    std::fs::write(&private, b"written by the running pod").unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();

    let csi2 = b.restart_node_csi(REC).await;
    let again = Bridge::publish_direct(&csi2, &uid, &csi).await.unwrap();
    assert_eq!(again, target);
    assert_eq!(
        mode(&private),
        0o600,
        "the restart re-owned the running pod's live files"
    );
    assert_eq!(
        publishes(&b.rec.mock, "pvc-own"),
        2,
        "one idempotent republish"
    );
    depart(&b, &["own-p"]).await;
    Bridge::unpublish_direct(&csi2, &uid).await;
    unstaged_eventually(&b.rec.mock, "pvc-own").await;
    csi2.shutdown();
    b.stop().await;
}

/// rc17 audit2 RC16FC-05-D: a consumer from before the restart that the
/// kubelet does not re-add (an rc16 publication of a claim no container
/// uses is skipped now) still holds the stage: deleting another pod of the
/// volume releases that pod promptly without unstaging under the first
/// one, and the first one's deletion is the last-user unstage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_releases_a_deleted_pod_while_an_unreadded_consumer_holds_the_stage() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("hold", "pv-hold", REC, "h-hold", |_| {}).await;
    let pa = b.create_pod(pod("hold-a", NODE, "hold", false)).await;
    let pb = b.create_pod(pod("hold-b", NODE, "hold", false)).await;
    let csi = b.planned_csi(&pa).await;
    for p in [&pa, &pb] {
        Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &csi)
            .await
            .unwrap();
    }
    assert_eq!(applied(&b.rec.mock, "h-hold"), (1, 2));

    let csi2 = b.restart_node_csi(REC).await;
    // Only b is re-added; a stays a reconstructed consumer.
    Bridge::publish_direct(&csi2, &pb.metadata.uid, &csi)
        .await
        .unwrap();
    depart(&b, &["hold-b"]).await;
    let started = Instant::now();
    Bridge::unpublish_direct(&csi2, &pb.metadata.uid).await;
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "b released late"
    );
    assert_eq!(
        applied(&b.rec.mock, "h-hold"),
        (1, 1),
        "unstaged (or unpublished a) while a still uses the volume"
    );
    depart(&b, &["hold-a"]).await;
    Bridge::unpublish_direct(&csi2, &pa.metadata.uid).await;
    unstaged_eventually(&b.rec.mock, "h-hold").await;
    csi2.shutdown();
    b.stop().await;
}

/// rc17 audit2 RC16FC-02-B: node affinity gates new mounts only. Once a
/// claim is mounted, the node losing the PV's label never fails the pod's
/// next volume refresh (which would stall its projected token, ConfigMap
/// and Secret updates) and never re-runs or tears down the publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_affinity_drift_never_fails_a_mounted_claims_refresh() {
    let b = Box::pin(Bridge::start()).await;
    b.label_node(ZONE, "a").await;
    b.bind("drift", "pv-drift", REC, "h-drift", |pv| {
        pv.spec.node_affinity = zone_affinity("a");
    })
    .await;
    let p = b.create_pod(pod("drift-app", NODE, "drift", false)).await;
    b.mount(&p).await.expect("mounts while the labels match");
    let rpcs = node_rpcs(&b.rec.mock, "h-drift");
    b.label_node(ZONE, "b").await;
    if let Err(e) = b.mount(&p).await {
        panic!("the refresh of a mounted claim failed on the drifted label: {e}");
    }
    assert_eq!(
        node_rpcs(&b.rec.mock, "h-drift"),
        rpcs,
        "no stage / publish re-run"
    );
    assert_eq!(applied(&b.rec.mock, "h-drift"), (1, 1), "nothing torn down");
    // A new pod is still held.
    let q = b.create_pod(pod("drift-new", NODE, "drift", false)).await;
    let err = b.mount(&q).await.expect_err("a new mount is gated");
    assert!(err.contains("node affinity check failed"), "{err}");
    b.teardown_eventually(&q.metadata.uid).await;
    b.teardown(&p.metadata.uid).await;
    b.stop().await;
}

/// rc17 audit2 RC16FC-02-C: the gate is per pod and volume. A second PV
/// naming a volume handle another pod already uses is refused before
/// anything changes, so neither its identity nor its Secret can reach the
/// first pod's operations, and the first pod's retries keep its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_refuses_a_second_pv_for_a_volume_handle_in_use() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv) in [("dup-x", "pv-dup-x"), ("dup-y", "pv-dup-y")] {
        b.bind(claim, pv, REC, "h-dup", move |pv| {
            let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
            csi.node_publish_secret_ref = secret_ref(&format!("{claim}-pub"));
        })
        .await;
    }
    b.put_secret("dup-x-pub", &[("token", "x-token")]).await;
    b.put_secret("dup-y-pub", &[("token", "y-token")]).await;
    let px = b.create_pod(pod("dup-a", NODE, "dup-x", false)).await;
    let py = b.create_pod(pod("dup-b", NODE, "dup-y", false)).await;
    b.mount(&px).await.expect("first PV mounts");
    let Err(err) = b.mount(&py).await else {
        panic!("a second PV of a volume handle in use was published");
    };
    assert!(err.contains("already in use"), "{err}");
    let tokens = || {
        b.rec
            .mock
            .publish_requests()
            .iter()
            .filter(|r| r.volume_id == "h-dup")
            .map(|r| r.secrets.get("token").cloned().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    assert_eq!(tokens(), ["x-token"]);
    // The refused registration changed nothing for the first pod.
    b.teardown(&px.metadata.uid).await;
    b.mount(&px).await.expect("first PV mounts again");
    assert_eq!(tokens(), ["x-token", "x-token"]);
    b.teardown(&px.metadata.uid).await;
    b.teardown(&py.metadata.uid).await;
    b.stop().await;
}

/// Upstream `MultiplePVMountSingleNodeCheck`: two distinct PVs with identical
/// CSI source pointing to the same `(driver, volumeHandle)` may mount
/// simultaneously on the same node, sharing one stage, while teardown of both
/// pods unstages cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_allows_identical_source_alias_pv_on_same_node() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv) in [("alias-x", "pv-alias-x"), ("alias-y", "pv-alias-y")] {
        b.bind(claim, pv, REC, "h-alias-e2e", |_| {}).await;
    }
    let px = b.create_pod(pod("alias-a", NODE, "alias-x", false)).await;
    let py = b.create_pod(pod("alias-b", NODE, "alias-y", false)).await;
    b.mount(&px).await.expect("first PV mounts");
    b.mount(&py)
        .await
        .expect("identical-source alias PV mounts");
    let pubs = b
        .rec
        .mock
        .publish_requests()
        .iter()
        .filter(|r| r.volume_id == "h-alias-e2e")
        .count();
    assert_eq!(pubs, 2);
    b.teardown(&py.metadata.uid).await;
    assert_eq!(called(&b.rec.mock, "NodeUnstageVolume", "h-alias-e2e"), 0);
    b.teardown(&px.metadata.uid).await;
    unstaged_eventually(&b.rec.mock, "h-alias-e2e").await;
    b.stop().await;
}

/// Sets `CSIDriver/<name>.spec.fsGroupPolicy` to `policy`.
async fn set_fs_group_policy(b: &Bridge, name: &str, policy: &str) {
    let mut d = b
        .remote
        .get_typed::<Kube<CSIDriver>>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .expect("get csidriver");
    d.0.spec.fs_group_policy = Some(policy.to_owned());
    b.remote
        .update_typed(&admin(), &d, &UpdateOptions::default())
        .await
        .expect("update csidriver");
}

/// Mounts `pod` through the shipped kubelet path until it succeeds.
async fn mount_eventually(b: &Bridge, pod: &Pod, plans: &[VolumePlan]) -> PathBuf {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match b.try_setup(&pod.metadata.uid, plans.to_vec()).await {
            Ok(v) => return v.paths.get("data").cloned().expect("data path"),
            Err(e) => assert!(Instant::now() < deadline, "never mounted: {e}"),
        }
    }
}

/// rc17 audit2 RC16FC-05-E: a publication delayed by a driver outage uses
/// the driver's `fsGroupPolicy` as it is when it runs (upstream
/// `csiMountMgr.SetUpAt` reads it per attempt), never the planned one:
/// `File` → `None` changes no ownership, `None` → `File` applies it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_delayed_publish_uses_the_current_fs_group_policy() {
    const REV: &str = "rev.csi.example.com";
    let b = Box::pin(Bridge::start()).await;
    let rev = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: REV.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            fs_group_policy: Some("None".to_owned()),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    b.remote
        .create_typed(&admin(), &rev, &CreateOptions::default())
        .await
        .expect("create CSIDriver");
    let gid = rustix::process::getegid().as_raw();
    b.bind("pol-off", "pv-pol-off", LATE, "h-pol-off", |_| {})
        .await;
    b.bind("pol-on", "pv-pol-on", REV, "h-pol-on", |_| {}).await;
    let off = b
        .create_pod(with_fs_group(
            pod("pol-off-app", NODE, "pol-off", false),
            gid,
            None,
        ))
        .await;
    let on = b
        .create_pod(with_fs_group(
            pod("pol-on-app", NODE, "pol-on", false),
            gid,
            None,
        ))
        .await;
    let off_plans =
        plan_volumes(&off, &b.sources(&off).await, &PodRuntimeFacts::default()).expect("planned");
    let on_plans =
        plan_volumes(&on, &b.sources(&on).await, &PodRuntimeFacts::default()).expect("planned");
    let off_bg = mount_in_background(&b, &off, off_plans.clone());
    let on_bg = mount_in_background(&b, &on, on_plans.clone());
    tokio::time::sleep(Duration::from_secs(1)).await;
    set_fs_group_policy(&b, LATE, "None").await;
    set_fs_group_policy(&b, REV, "File").await;
    let late = b.install(LATE, &[]).await;
    let rev_plugin = b.install(REV, &[]).await;
    drop((off_bg.await, on_bg.await));
    let off_path = mount_eventually(&b, &off, &off_plans).await;
    let on_path = mount_eventually(&b, &on, &on_plans).await;
    assert_eq!(
        mode(&off_path.join("child")),
        0o600,
        "a stale File policy changed ownership after the driver moved to None"
    );
    assert_eq!(
        mode(&on_path.join("child")),
        0o660,
        "a stale None policy skipped ownership after the driver moved to File"
    );
    b.teardown(&off.metadata.uid).await;
    b.teardown(&on.metadata.uid).await;
    drop((late, rev_plugin));
    b.stop().await;
}

/// An adopted `rancher.io/local-path` `local` PV over `dir` (this node),
/// with the ownership handoff.
fn adopted_with_handoff(dir: &Path) -> impl FnOnce(&mut PersistentVolume) + '_ {
    move |pv| {
        let ann = pv.metadata.annotations.get_or_insert_with(BTreeMap::new);
        ann.insert(
            "pv.kubernetes.io/provisioned-by".to_owned(),
            "rancher.io/local-path".to_owned(),
        );
        ann.insert(
            rk_csi_local::local_path::OWNERSHIP_HANDOFF_ANNOTATION.to_owned(),
            "true".to_owned(),
        );
        "local-path".clone_into(&mut pv.spec.storage_class_name);
        pv.spec.persistent_volume_source = PersistentVolumeSource {
            local: Some(Box::new(rk_api_core::LocalVolumeSource {
                path: dir.to_string_lossy().into_owned(),
                ..rk_api_core::LocalVolumeSource::default()
            })),
            ..PersistentVolumeSource::default()
        };
        pv.spec.node_affinity = affinity(NODE);
    }
}

/// Applies `f` to persistent volume `name`.
async fn update_pv(b: &Bridge, name: &str, f: impl FnOnce(&mut PersistentVolume)) {
    let mut pv = b
        .remote
        .get_typed::<PvObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .expect("get pv");
    f(&mut pv.0);
    b.remote
        .update_typed(&admin(), &pv, &UpdateOptions::default())
        .await
        .expect("update pv");
}

/// [`Bridge::unpublish_direct`] retried until the held volumes' back-off
/// lets the teardown run.
async fn unpublish_eventually(host: &Arc<NodeCsi>, uid: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (h, u) = (Arc::clone(host), uid.to_owned());
        match tokio::task::spawn_blocking(move || h.unpublish(&u))
            .await
            .unwrap()
        {
            Ok(()) => return,
            Err(e) => assert!(Instant::now() < deadline, "never torn down: {e}"),
        }
    }
}

/// rc17 audit2 RC16FC-05-F: an adoption delayed by a driver outage is
/// re-derived from the PV before every attempt: once the operator
/// withdraws the ownership handoff, no stage / publish carries the stale
/// handoff context (the built-in driver then refuses unless it recorded a
/// durable handoff itself); once the PV leaves `Retain`, nothing is staged
/// or published at all. (The kubelet's own plan of each adopted PV is
/// retargeted to a recording driver so every request is observable.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_pending_adoption_never_runs_after_consent_is_withdrawn() {
    const KEY: &str = rk_csi_local::local_path::OWNERSHIP_HANDOFF_ANNOTATION;
    let b = Box::pin(Bridge::start()).await;
    let base = b.data.join("local-path-provisioner");
    let (wd_dir, rt_dir) = (base.join("pvc-wd"), base.join("pvc-rt"));
    for dir in [&wd_dir, &rt_dir] {
        std::fs::create_dir_all(dir).unwrap();
    }
    b.bind(
        "wd",
        "pvc-wd",
        LATE,
        "unused",
        adopted_with_handoff(&wd_dir),
    )
    .await;
    b.bind(
        "rt",
        "pvc-rt",
        LATE,
        "unused",
        adopted_with_handoff(&rt_dir),
    )
    .await;
    let wd = b.create_pod(pod("wd-app", NODE, "wd", false)).await;
    let rt = b.create_pod(pod("rt-app", NODE, "rt", false)).await;
    let mut planned = Vec::new();
    for p in [&wd, &rt] {
        let v = b.planned_csi(p).await;
        assert_eq!(
            v.volume_attributes.get(KEY).map(String::as_str),
            Some("true")
        );
        planned.push(CsiVolume {
            driver: LATE.to_owned(),
            ..v
        });
    }
    let mut pending = Vec::new();
    for (p, v) in [&wd, &rt].into_iter().zip(&planned) {
        let (host, uid, v) = (Arc::clone(&b.node_csi), p.metadata.uid.clone(), v.clone());
        pending.push(tokio::task::spawn_blocking(move || {
            host.publish(&uid, &[("data", &v)]).map(drop)
        }));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    update_pv(&b, "pvc-wd", |pv| {
        if let Some(a) = pv.metadata.annotations.as_mut() {
            a.remove(KEY);
        }
    })
    .await;
    update_pv(&b, "pvc-rt", |pv| {
        pv.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
    })
    .await;
    let late = b.install(LATE, &[]).await;
    for t in pending {
        drop(t.await);
    }
    let mock = &late.mock;
    eventually("pvc-wd attempted with the current PV", move || async move {
        mock.stage_requests()
            .iter()
            .any(|r| r.volume_id == "pvc-wd")
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let contexts: Vec<_> = mock
        .stage_requests()
        .into_iter()
        .filter(|r| r.volume_id == "pvc-wd")
        .map(|r| r.volume_context)
        .chain(
            mock.publish_requests()
                .into_iter()
                .filter(|r| r.volume_id == "pvc-wd")
                .map(|r| r.volume_context),
        )
        .collect();
    assert!(
        contexts.iter().all(|c| !c.contains_key(KEY)),
        "a stale plan carried the withdrawn ownership handoff: {contexts:?}"
    );
    assert_eq!(
        node_rpcs(mock, "pvc-rt"),
        0,
        "a PV that left Retain was staged or published by its stale plan"
    );
    unpublish_eventually(&b.node_csi, &wd.metadata.uid).await;
    unpublish_eventually(&b.node_csi, &rt.metadata.uid).await;
    drop(late);
    b.stop().await;
}

// ------------------------------------------------------------------ audit2 round 4

/// rc17 audit2 RC16FC-05-G: after a restart the built-in driver re-verifies
/// a recovered publication (volume and target identity, mode, ownership)
/// before the pod is released. A target covered by something foreign (here
/// a foreign symlink over the symlink publication, the unprivileged form
/// of a foreign mount over a bind) is held: an error, nothing torn down,
/// the journal and the driver's record kept, the foreign content intact.
/// Once the cover goes away the publication is verified and released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_holds_a_covered_builtin_publication_after_a_restart() {
    // The built-in driver only adopts beneath a local-path root that
    // exists when it starts.
    let b = Box::pin(Bridge::start_with(|data| {
        let dir = data.join("local-path-provisioner").join("pvc-cov");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sentinel"), b"volume data").unwrap();
    }))
    .await;
    let dir = b.data.join("local-path-provisioner").join("pvc-cov");
    b.bind("cov", "pvc-cov", REC, "unused", adopted_with_handoff(&dir))
        .await;
    let p = b.create_pod(pod("cov-app", NODE, "cov", false)).await;
    let uid = p.metadata.uid.clone();
    let csi = b.planned_csi(&p).await;
    assert_eq!(csi.driver, rk_csi_local::DRIVER_NAME);
    let target = Bridge::publish_direct(&b.node_csi, &uid, &csi)
        .await
        .expect("adopted volume published");
    let ours = std::fs::read_link(&target).expect("a symlink publication");
    let journal = target.parent().unwrap().join("vol_data.json");
    assert!(journal.exists());

    // The cover.
    let foreign = b.data.join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("other"), b"not ours").unwrap();
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(&foreign, &target).unwrap();

    let csi2 = b.restart_node_csi(REC).await;
    let err = Bridge::publish_direct(&csi2, &uid, &csi)
        .await
        .expect_err("a covered publication was released without verification");
    assert!(err.contains("foreign"), "{err}");
    assert_eq!(
        std::fs::read_link(&target).unwrap(),
        foreign,
        "cover touched"
    );
    assert_eq!(std::fs::read(foreign.join("other")).unwrap(), b"not ours");
    assert!(journal.exists(), "journal removed");
    assert!(
        csi2.driver()
            .expect("built-in driver")
            .publications()
            .contains(&target),
        "record dropped"
    );
    assert_eq!(std::fs::read(dir.join("sentinel")).unwrap(), b"volume data");

    // The cover goes away.
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(&ours, &target).unwrap();
    let again = Bridge::publish_direct(&csi2, &uid, &csi)
        .await
        .expect("verified once the cover is gone");
    assert_eq!(again, target);
    assert_eq!(
        std::fs::read(target.join("sentinel")).unwrap(),
        b"volume data"
    );
    Bridge::unpublish_direct(&csi2, &uid).await;
    csi2.shutdown();
    b.stop().await;
}

/// Force-deletes pod `name` from the API and waits until it is gone.
async fn delete_pod_now(b: &Bridge, name: &str) {
    let force = DeleteOptions {
        grace_period_seconds: Some(0),
        ..DeleteOptions::default()
    };
    Box::pin(b.remote.delete_typed::<PodObj>(
        &admin(),
        NamespaceScope::namespaced(NS),
        name,
        &force,
    ))
    .await
    .expect("delete pod");
    let r = &b.remote;
    eventually(&format!("pod {name} gone"), move || async move {
        Box::pin(r.get_typed::<PodObj>(
            &admin(),
            NamespaceScope::namespaced(NS),
            name,
            &GetOptions::default(),
        ))
        .await
        .is_err()
        .then_some(())
    })
    .await;
}

/// `method` calls of `mock` whose path names pod `uid`.
fn calls_for(mock: &MockCsiDriver, method: &str, uid: &str) -> usize {
    mock.calls()
        .iter()
        .filter(|c| c.method.ends_with(method) && c.path.contains(uid))
        .count()
}

/// rc17 audit2 RC16FC-05-D: pods A and B share a staged volume; A is fully
/// deleted (unpublished, gone from the API) while B stays mounted; the
/// server restarts; B is deleted. A's UID, left in the stage's record by an
/// rc16 / r7 node, is never read as an owner (r8 S1: owners derive from pod
/// journals and desired pods), so once the synced pod list confirms the
/// stage unowned B's deletion is the one final unstage, promptly, with no
/// call for A; a further restart finds nothing left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_retires_a_consumer_deleted_before_the_restart() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("dep", "pv-dep", REC, "h-dep", |_| {}).await;
    let pa = b.create_pod(pod("dep-a", NODE, "dep", false)).await;
    let pb = b.create_pod(pod("dep-b", NODE, "dep", false)).await;
    let (ua, ub) = (pa.metadata.uid.clone(), pb.metadata.uid.clone());
    let csi = b.planned_csi(&pa).await;
    for u in [&ua, &ub] {
        Bridge::publish_direct(&b.node_csi, u, &csi).await.unwrap();
    }
    Bridge::unpublish_direct(&b.node_csi, &ua).await;
    delete_pod_now(&b, "dep-a").await;
    assert_eq!(applied(&b.rec.mock, "h-dep"), (1, 1));
    // The stage's record never names A (rc17 audit2 r8 S1: the global
    // record is stage state only; owners derive from pod journals).
    let global = walk_files(&csi_root(&b.data.join("kubelet")))
        .into_iter()
        .find(|f| {
            f.ends_with("vol_data.json")
                && f.to_string_lossy().contains("/plugins/kubernetes.io/csi/")
        })
        .expect("the stage's journal");
    let (g, a) = (&global, &ua);
    eventually("the stage's record never names a", move || async move {
        let text = std::fs::read_to_string(g).unwrap();
        (!text.contains(a.as_str()) && !text.contains("rkConsumers")).then_some(())
    })
    .await;
    // As an rc16 / r7 node leaves it: the record still lists A (and B) as
    // stage consumers at the restart. r8 never reads that list as owners.
    let mut j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&global).unwrap()).unwrap();
    j["rkConsumers"] = serde_json::json!([ua.as_str(), ub.as_str()]);
    let text = j.to_string();
    assert!(text.contains(&ua), "{text}");
    std::fs::write(&global, text).unwrap();
    let a_calls = b
        .rec
        .mock
        .calls()
        .iter()
        .filter(|c| c.path.contains(&ua))
        .count();

    let csi2 = b.restart_node_csi(REC).await;
    Bridge::publish_direct(&csi2, &ub, &csi).await.unwrap();
    depart(&b, &["dep-b"]).await;
    let started = Instant::now();
    Bridge::unpublish_direct(&csi2, &ub).await;
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "b released late"
    );
    unstaged_eventually(&b.rec.mock, "h-dep").await;
    assert_eq!(
        b.rec.mock.call_count(rk_csi_node::csi::NODE_UNSTAGE_VOLUME),
        1
    );
    assert_eq!(
        b.rec
            .mock
            .calls()
            .iter()
            .filter(|c| c.path.contains(&ua))
            .count(),
        a_calls,
        "a call for the departed pod"
    );
    assert_eq!(calls_for(&b.rec.mock, "NodeUnpublishVolume", &ua), 1);
    assert!(!global.exists(), "the stage's journal is left");
    csi2.shutdown();

    let csi3 = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        csi2.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    Bridge::unpublish_direct(&csi3, &ua).await;
    assert_eq!(
        b.rec.mock.call_count(rk_csi_node::csi::NODE_UNSTAGE_VOLUME),
        1
    );
    let left: Vec<_> = walk_files(&csi_root(&b.data.join("kubelet")))
        .into_iter()
        .filter(|f| f.ends_with("vol_data.json"))
        .collect();
    assert!(left.is_empty(), "journals left: {left:?}");
    csi3.shutdown();
    b.stop().await;
}

fn walk_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() && !p.is_symlink() {
            out.extend(walk_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// rc17 audit2 RC16FC-02-C: identities recovered at startup are reserved
/// before any new registration. Pod A uses PV X of a volume handle; the
/// server restarts; pod B, naming the same handle through a different PV
/// (own label and Secret), arrives FIRST: it is refused before any RPC,
/// and A's recovered publication keeps its own PV and Secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_reserves_recovered_identities_before_new_registrations() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv) in [("rev-x", "pv-rev-x"), ("rev-y", "pv-rev-y")] {
        b.bind(claim, pv, REC, "h-rev", move |pv| {
            pv.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert("tier".to_owned(), claim.to_owned());
            let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
            csi.node_publish_secret_ref = secret_ref(&format!("{claim}-pub"));
        })
        .await;
    }
    b.put_secret("rev-x-pub", &[("token", "x-token")]).await;
    b.put_secret("rev-y-pub", &[("token", "y-token")]).await;
    let px = b.create_pod(pod("rev-a", NODE, "rev-x", false)).await;
    let py = b.create_pod(pod("rev-b", NODE, "rev-y", false)).await;
    let (cx, cy) = (b.planned_csi(&px).await, b.planned_csi(&py).await);
    Bridge::publish_direct(&b.node_csi, &px.metadata.uid, &cx)
        .await
        .expect("first PV mounts");

    let csi2 = b.restart_node_csi(REC).await;
    let err = Bridge::publish_direct(&csi2, &py.metadata.uid, &cy)
        .await
        .expect_err("a second PV of a recovered volume handle was published");
    assert!(err.contains("in use"), "{err}");
    let tokens = || {
        b.rec
            .mock
            .publish_requests()
            .iter()
            .filter(|r| r.volume_id == "h-rev")
            .map(|r| r.secrets.get("token").cloned().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    assert_eq!(tokens(), ["x-token"]);
    Bridge::publish_direct(&csi2, &px.metadata.uid, &cx)
        .await
        .expect("the recovered publication is verified");
    assert_eq!(tokens(), ["x-token", "x-token"]);
    depart(&b, &["rev-a"]).await;
    Bridge::unpublish_direct(&csi2, &px.metadata.uid).await;
    unpublish_eventually(&csi2, &py.metadata.uid).await;
    unstaged_eventually(&b.rec.mock, "h-rev").await;
    csi2.shutdown();
    b.stop().await;
}

/// Recording driver whose `CSIDriver` sets `requiresRepublish: true`.
const RPB: &str = "rpb.csi.example.com";

/// rc17 audit2 RC16FC-06-C: after a restart, a live publication is
/// published again with the CURRENT Secret (upstream re-runs `SetUp`),
/// and only a driver with `requiresRepublish: true` is republished on
/// every later refresh (upstream `RequiresRemount`); neither ever tears
/// the mount down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_republishes_with_rotated_secrets_across_a_restart() {
    let b = Box::pin(Bridge::start()).await;
    let d = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: RPB.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            fs_group_policy: Some("File".to_owned()),
            requires_republish: Some(true),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    Box::pin(
        b.remote
            .create_typed(&admin(), &d, &CreateOptions::default()),
    )
    .await
    .expect("create CSIDriver");
    let rpb = b.install(RPB, &[]).await;
    let mut cases = Vec::new();
    for (driver, claim) in [(REC, "rot-off"), (RPB, "rot-on")] {
        let secret = format!("{claim}-pub");
        b.bind(claim, &format!("pv-{claim}"), driver, claim, |pv| {
            let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
            csi.node_publish_secret_ref = secret_ref(&secret);
        })
        .await;
        b.put_secret(&secret, &[("token", "v1")]).await;
        let p = b
            .create_pod(pod(&format!("{claim}-app"), NODE, claim, false))
            .await;
        let csi = b.planned_csi(&p).await;
        Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &csi)
            .await
            .unwrap();
        cases.push((driver, claim, secret, p.metadata.uid.clone(), csi));
    }
    let tokens = |driver: &str, handle: &str| {
        let mock = if driver == RPB {
            &rpb.mock
        } else {
            &b.rec.mock
        };
        mock.publish_requests()
            .iter()
            .filter(|r| r.volume_id == handle)
            .map(|r| r.secrets.get("token").cloned().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    for (_, _, secret, _, _) in &cases {
        b.put_secret(secret, &[("token", "v2")]).await;
    }
    let csi2 = b.restart_node_csi(REC).await;
    for (driver, claim, _, uid, csi) in &cases {
        Bridge::publish_direct(&csi2, uid, csi).await.unwrap();
        assert_eq!(tokens(driver, claim), ["v1", "v2"], "{claim}: restart");
    }
    for (_, _, secret, _, _) in &cases {
        b.put_secret(secret, &[("token", "v3")]).await;
    }
    for (_, _, _, uid, csi) in &cases {
        Bridge::publish_direct(&csi2, uid, csi).await.unwrap();
    }
    eventually("requiresRepublish refresh", || async {
        (tokens(RPB, "rot-on") == ["v1", "v2", "v3"]).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        tokens(REC, "rot-off"),
        ["v1", "v2"],
        "republished without opt-in"
    );
    for (driver, claim, _, uid, _) in &cases {
        let mock = if *driver == RPB {
            &rpb.mock
        } else {
            &b.rec.mock
        };
        assert_eq!(applied(mock, claim), (1, 1), "{claim}: torn down");
        Bridge::unpublish_direct(&csi2, uid).await;
    }
    csi2.shutdown();
    drop(rpb);
    b.stop().await;
}

/// The kubelet's plan of `pod`'s claim volume `name`.
async fn planned_volume(b: &Bridge, pod: &Pod, name: &str) -> CsiVolume {
    let plans =
        plan_volumes(pod, &b.sources(pod).await, &PodRuntimeFacts::default()).expect("planned");
    match plans.into_iter().find(|p| p.name == name).map(|p| p.kind) {
        Some(rk_kubelet::volumes::VolumeKind::Csi(v)) => *v,
        other => panic!("a CSI volume {name}: {other:?}"),
    }
}

/// [`pod`] also mounting claim `claim` as volume `volume`.
fn with_claim(mut pod: Pod, volume: &str, claim: &str) -> Pod {
    pod.spec.volumes.push(Volume {
        name: volume.to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    });
    pod.spec.containers.as_mut().unwrap()[0]
        .volume_mounts
        .push(VolumeMount {
            name: volume.to_owned(),
            mount_path: format!("/{volume}"),
            ..VolumeMount::default()
        });
    pod
}

/// Creates `CSIDriver/<name>` (`fsGroupPolicy: File`).
async fn create_csi_driver(b: &Bridge, name: &str, attach: bool, republish: bool) {
    let d = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(attach),
            fs_group_policy: Some("File".to_owned()),
            requires_republish: Some(republish),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    Box::pin(
        b.remote
            .create_typed(&admin(), &d, &CreateOptions::default()),
    )
    .await
    .expect("create CSIDriver");
}

/// [`Bridge::publish_direct`] of several volumes of pod `uid`.
async fn publish_all(
    host: &Arc<NodeCsi>,
    uid: &str,
    volumes: &[(&str, &CsiVolume)],
) -> Result<(), String> {
    let (host, uid) = (Arc::clone(host), uid.to_owned());
    let owned: Vec<(String, CsiVolume)> = volumes
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).clone()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<(&str, &CsiVolume)> = owned.iter().map(|(n, v)| (n.as_str(), v)).collect();
        host.publish(&uid, &refs)
            .map(drop)
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap()
}

/// [`Bridge::unpublish_direct`] in the background (its result ignored:
/// a held teardown fails after the operation timeout).
fn unpublish_in_background(host: &Arc<NodeCsi>, uid: &str) -> tokio::task::JoinHandle<()> {
    let (host, uid) = (Arc::clone(host), uid.to_owned());
    tokio::task::spawn_blocking(move || drop(host.unpublish(&uid)))
}

/// `true` when `host` reports `driver` / `handle` in `volumesInUse`.
fn in_use(host: &NodeCsi, driver: &str, handle: &str) -> bool {
    let unique = format!("kubernetes.io/csi/{driver}^{handle}");
    host.volumes_in_use().contains(&unique)
}

/// `method` calls `mock` received on `volume_id`.
fn called(mock: &MockCsiDriver, method: &str, volume_id: &str) -> usize {
    mock.calls()
        .iter()
        .filter(|c| c.method.ends_with(method) && c.volume_id == volume_id)
        .count()
}

/// Repeats `f` until it succeeds (the held target's back-off may run
/// beyond [`WAIT`]).
async fn until_ok<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = Result<(), String>>,
{
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        match f().await {
            Ok(()) => return,
            Err(e) => assert!(Instant::now() < deadline, "{what}: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// rc17 audit2 r5 RC16FC-05-D: a stage only departed pods pin is unstaged
/// without any caller, and nothing that pins it is released before that
/// unstage and its cleanup succeed. Two crash boundaries, both with the pod
/// deleted from the API before the restart: (1) after the last target was
/// unpublished, while its unstage keeps failing; (2) after the stage,
/// before the publication (its pod journal never written). After the
/// restart the background recovery unstages (2) right away; (1) keeps
/// failing, so it stays staged, in `volumesInUse` and reserved (a different
/// PV of its handle is refused), across a further restart, until the
/// unstage succeeds: then it leaves `volumesInUse` and the other PV may
/// use the handle. No call ever names a departed pod again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_unstages_a_stage_only_departed_pods_pin_without_any_caller() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv, handle) in [
        ("u1", "pv-u1", "h-u1"),
        ("u2", "pv-u2", "h-u2"),
        ("u1x", "pv-u1x", "h-u1"),
    ] {
        b.bind(claim, pv, REC, handle, |_| {}).await;
    }
    let pa = b.create_pod(pod("dep1-a", NODE, "u1", false)).await;
    let pb = b.create_pod(pod("dep2-b", NODE, "u2", false)).await;
    let pc = b.create_pod(pod("dep1-c", NODE, "u1x", false)).await;
    let (ua, ub, uc) = (
        pa.metadata.uid.clone(),
        pb.metadata.uid.clone(),
        pc.metadata.uid.clone(),
    );
    let (ca, cb, cc) = (
        b.planned_csi(&pa).await,
        b.planned_csi(&pb).await,
        b.planned_csi(&pc).await,
    );
    let mock = &b.rec.mock;
    // (1) unpublished, the unstage refused.
    Bridge::publish_direct(&b.node_csi, &ua, &ca).await.unwrap();
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_UNSTAGE_VOLUME,
            "h-u1",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "unstage refused".to_owned()),
        );
    }
    let held = unpublish_in_background(&b.node_csi, &ua);
    eventually("a unpublished, its unstage refused", || async {
        (calls_for(mock, "NodeUnpublishVolume", &ua) == 1
            && called(mock, "NodeUnstageVolume", "h-u1") >= 1)
            .then_some(())
    })
    .await;
    held.await.unwrap();
    assert_eq!(applied(mock, "h-u1"), (1, 0));
    // (2) staged, the publication refused.
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_PUBLISH_VOLUME,
            "h-u2",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "publish refused".to_owned()),
        );
    }
    let err = Bridge::publish_direct(&b.node_csi, &ub, &cb)
        .await
        .expect_err("a refused publication");
    assert!(!err.is_empty());
    assert_eq!(applied(mock, "h-u2"), (1, 0));
    delete_pod_now(&b, "dep1-a").await;
    delete_pod_now(&b, "dep2-b").await;
    b.node_csi.shutdown();
    // The crash came before b's pod journal was written.
    for f in walk_files(&csi_root(&b.data.join("kubelet"))) {
        if f.ends_with("vol_data.json") && f.to_string_lossy().contains(ub.as_str()) {
            std::fs::remove_dir_all(f.parent().unwrap()).unwrap();
        }
    }
    let pod_calls = |m: &MockCsiDriver| {
        m.calls()
            .iter()
            .filter(|c| c.path.contains(ua.as_str()) || c.path.contains(ub.as_str()))
            .count()
    };
    let departed_calls = pod_calls(mock);

    let restart = |csi: &Arc<NodeCsi>| {
        csi.shutdown();
        Arc::new(start_node_csi(
            &b.handle,
            &b.data,
            csi.driver().expect("built-in driver").clone(),
            &b.mounts,
        ))
    };
    let csi2 = restart(&b.node_csi);
    // No publish, no teardown call: the recovery task alone.
    eventually("b's stage unstaged", || async {
        (applied(mock, "h-u2") == (0, 0) && !in_use(&csi2, REC, "h-u2")).then_some(())
    })
    .await;
    let failed = called(mock, "NodeUnstageVolume", "h-u1");
    eventually("a's stage retried", || async {
        (called(mock, "NodeUnstageVolume", "h-u1") > failed).then_some(())
    })
    .await;
    assert_eq!(applied(mock, "h-u1"), (1, 0), "a's stage left");
    assert!(in_use(&csi2, REC, "h-u1"), "volumesInUse cleared early");
    let err = Bridge::publish_direct(&csi2, &uc, &cc)
        .await
        .expect_err("a different PV of a pinned stage was published");
    assert!(err.contains("in use"), "{err}");

    // A restart while the unstage still fails changes nothing.
    let csi3 = restart(&csi2);
    let failed = called(mock, "NodeUnstageVolume", "h-u1");
    eventually("a's stage retried after the restart", || async {
        (called(mock, "NodeUnstageVolume", "h-u1") > failed).then_some(())
    })
    .await;
    assert_eq!(applied(mock, "h-u1"), (1, 0), "a's stage left");
    assert!(in_use(&csi3, REC, "h-u1"), "volumesInUse cleared early");
    let err = Bridge::publish_direct(&csi3, &uc, &cc)
        .await
        .expect_err("a different PV of a pinned stage was published");
    assert!(err.contains("in use"), "{err}");

    mock.clear_faults();
    let deadline = Instant::now() + Duration::from_secs(150);
    while applied(mock, "h-u1") != (0, 0) {
        assert!(in_use(&csi3, REC, "h-u1"), "volumesInUse cleared early");
        assert!(Instant::now() < deadline, "a's stage never unstaged");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eventually("a's stage out of volumesInUse", || async {
        (!in_use(&csi3, REC, "h-u1")).then_some(())
    })
    .await;
    until_ok("the other PV, once the stage is gone", || {
        let (csi3, uc, cc) = (Arc::clone(&csi3), uc.clone(), cc.clone());
        async move { Bridge::publish_direct(&csi3, &uc, &cc).await.map(drop) }
    })
    .await;
    assert_eq!(pod_calls(mock), departed_calls, "a call for a departed pod");
    assert_eq!(mock.call_count(NODE_UNPUBLISH_VOLUME), 1);
    Bridge::unpublish_direct(&csi3, &uc).await;
    unstaged_eventually(mock, "h-u1").await;
    csi3.shutdown();
    b.stop().await;
}

/// rc17 audit2 r5 RC16FC-02-C: reservations are per volume and pod. Pod A
/// uses X and Y; its desired set drops X, whose unstage then keeps
/// failing; A is deleted from the API; the server restarts. A is departed
/// for X only (it still holds Y's publication). Reverse arrival: pods
/// naming X and Y through other PVs come first: both are refused; X's
/// reservation goes only once X is unstaged (its new PV is then
/// accepted), Y's only once A's own teardown of Y succeeded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_releases_only_the_reservation_a_partial_teardown_finished() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv, handle) in [
        ("px", "pv-px", "hx"),
        ("py", "pv-py", "hy"),
        ("px2", "pv-px2", "hx"),
        ("py2", "pv-py2", "hy"),
    ] {
        b.bind(claim, pv, REC, handle, |_| {}).await;
    }
    let pa = b
        .create_pod(with_claim(pod("part-a", NODE, "px", false), "y", "py"))
        .await;
    let pbx = b.create_pod(pod("part-bx", NODE, "px2", false)).await;
    let pby = b.create_pod(pod("part-by", NODE, "py2", false)).await;
    let ua = pa.metadata.uid.clone();
    let (cx, cy) = (
        planned_volume(&b, &pa, "data").await,
        planned_volume(&b, &pa, "y").await,
    );
    let (cbx, cby) = (b.planned_csi(&pbx).await, b.planned_csi(&pby).await);
    let mock = &b.rec.mock;
    publish_all(&b.node_csi, &ua, &[("data", &cx), ("y", &cy)])
        .await
        .unwrap();
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_UNSTAGE_VOLUME,
            "hx",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "unstage refused".to_owned()),
        );
    }
    // A keeps Y only: X is unpublished, its unstage refused.
    publish_all(&b.node_csi, &ua, &[("y", &cy)]).await.unwrap();
    eventually("x unpublished, its unstage refused", || async {
        (called(mock, "NodeUnpublishVolume", "hx") == 1
            && called(mock, "NodeUnstageVolume", "hx") >= 1)
            .then_some(())
    })
    .await;
    assert_eq!(applied(mock, "hx"), (1, 0));
    assert_eq!(applied(mock, "hy"), (1, 1));
    delete_pod_now(&b, "part-a").await;

    let csi2 = b.restart_node_csi(REC).await;
    let failed = called(mock, "NodeUnstageVolume", "hx");
    for (uid, csi, what) in [
        (&pby.metadata.uid, &cby, "Y while A still holds it"),
        (&pbx.metadata.uid, &cbx, "X while its stage is left"),
    ] {
        let err = Bridge::publish_direct(&csi2, uid, csi)
            .await
            .expect_err(what);
        assert!(err.contains("in use"), "{what}: {err}");
    }
    eventually("x's unstage retried", || async {
        (called(mock, "NodeUnstageVolume", "hx") > failed).then_some(())
    })
    .await;
    assert_eq!(applied(mock, "hx"), (1, 0), "x's stage left");
    mock.clear_faults();
    until_ok("X's other PV once X is unstaged", || {
        let (csi2, u, c) = (Arc::clone(&csi2), pbx.metadata.uid.clone(), cbx.clone());
        async move { Bridge::publish_direct(&csi2, &u, &c).await.map(drop) }
    })
    .await;
    let err = Bridge::publish_direct(&csi2, &pby.metadata.uid, &cby)
        .await
        .expect_err("Y's reservation released with X's");
    assert!(err.contains("in use"), "{err}");
    assert_eq!(applied(mock, "hy"), (1, 1), "A's Y publication torn down");
    // A's own teardown of Y (the kubelet's orphan sweep) releases A; Y's
    // stage stays reserved for its PV until it is unstaged (rc17 audit2 r9
    // R9-1: the gate never retires a stage on pod release), then Y's other
    // PV is admitted.
    Bridge::unpublish_direct(&csi2, &ua).await;
    until_ok("Y's other PV once A released Y and Y is unstaged", || {
        let (csi2, u, c) = (Arc::clone(&csi2), pby.metadata.uid.clone(), cby.clone());
        async move { Bridge::publish_direct(&csi2, &u, &c).await.map(drop) }
    })
    .await;
    assert!(
        called(mock, "NodeUnstageVolume", "hy") >= 1,
        "Y's other PV admitted before Y's stage left"
    );
    for u in [&pbx.metadata.uid, &pby.metadata.uid] {
        Bridge::unpublish_direct(&csi2, u).await;
    }
    unstaged_eventually(mock, "hx").await;
    unstaged_eventually(mock, "hy").await;
    csi2.shutdown();
    b.stop().await;
}

/// `CSIDriver` with `attachRequired` and `requiresRepublish`.
const ATT_ON: &str = "att-on.csi.example.com";
/// `CSIDriver` with `attachRequired` only.
const ATT_OFF: &str = "att-off.csi.example.com";

/// Sets `VolumeAttachment/<name>`'s status (`attachmentMetadata`
/// `gen=<generation>`).
async fn set_attachment(b: &Bridge, name: &str, attached: bool, generation: &str) {
    for _ in 0..100 {
        let got = Box::pin(b.remote.get_typed::<VolumeAttachmentObj>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        ))
        .await;
        if let Ok(mut va) = got {
            va.0.status.attached = attached;
            va.0.status.attachment_metadata =
                Some(BTreeMap::from([("gen".to_owned(), generation.to_owned())]));
            let put = Box::pin(
                b.remote
                    .update_status(&admin(), &va, &UpdateOptions::default()),
            )
            .await;
            if put.is_ok() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("could not set volumeattachment {name}");
}

/// The `gen` publish context of `mock`'s `NodePublishVolume` requests on
/// `handle`.
fn publish_gens(mock: &MockCsiDriver, handle: &str) -> Vec<String> {
    mock.publish_requests()
        .iter()
        .filter(|r| r.volume_id == handle)
        .map(|r| r.publish_context.get("gen").cloned().unwrap_or_default())
        .collect()
}

/// rc17 audit2 r5 RC16FC-06-C: for a driver that requires attachment,
/// every publish attempt resolves the CURRENT `VolumeAttachment` (upstream
/// `csiMountMgr.SetUpAt`): a recovered publication retried after a
/// restart carries the current `attachmentMetadata`, never the plan's;
/// a detached attachment holds the attempts (no RPC, the mount kept); a
/// reattached one with new metadata is used. Both `requiresRepublish`
/// settings; nothing is ever unpublished or unstaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_republish_resolves_the_current_attachment_every_attempt() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, ATT_ON, true, true).await;
    create_csi_driver(&b, ATT_OFF, true, false).await;
    // rc17 r10 (A): the node's status updates report what it uses.
    let _reported = spawn_in_use_reporter(&b.node_csi);
    let on = b.install(ATT_ON, &[]).await;
    let off = b.install(ATT_OFF, &[]).await;
    let mut cases = Vec::new();
    for (driver, claim, plugin) in [(ATT_ON, "att-on", &on), (ATT_OFF, "att-off", &off)] {
        b.bind(claim, &format!("pv-{claim}"), driver, claim, |_| {})
            .await;
        let p = b
            .create_pod(pod(&format!("{claim}-app"), NODE, claim, false))
            .await;
        let va = rk_volume_binding::volume_attachment_name(claim, driver, NODE);
        set_attachment(&b, &va, true, "1").await;
        let csi = b.planned_csi(&p).await;
        assert_eq!(
            csi.publish_context.get("gen").map(String::as_str),
            Some("1")
        );
        Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &csi)
            .await
            .unwrap();
        cases.push((claim, plugin, va, p.metadata.uid.clone(), csi));
    }
    let before: Vec<usize> = cases
        .iter()
        .map(|(claim, plugin, ..)| publish_gens(&plugin.mock, claim).len())
        .collect();
    for (_, plugin, va, ..) in &cases {
        set_attachment(&b, va, true, "2").await;
        plugin.mock.fail_next(
            NODE_PUBLISH_VOLUME,
            Code::Unavailable,
            "driver busy",
            100_000,
        );
    }
    let csi2 = b.restart_node_csi(ATT_ON).await;
    let _reported2 = spawn_in_use_reporter(&csi2);
    // The kubelet re-adds each pod with its plan from before the restart.
    let pending: Vec<_> = cases
        .iter()
        .map(|(_, _, _, uid, csi)| {
            let (h, u, c) = (Arc::clone(&csi2), uid.clone(), csi.clone());
            tokio::spawn(async move { drop(Bridge::publish_direct(&h, &u, &c).await) })
        })
        .collect();
    for (claim, plugin, ..) in &cases {
        eventually("a retry with the current attachment", || async {
            publish_gens(&plugin.mock, claim)
                .iter()
                .any(|g| g == "2")
                .then_some(())
        })
        .await;
    }
    for (_, _, va, ..) in &cases {
        set_attachment(&b, va, false, "2").await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let detached: Vec<usize> = cases
        .iter()
        .map(|(claim, plugin, ..)| publish_gens(&plugin.mock, claim).len())
        .collect();
    tokio::time::sleep(Duration::from_secs(4)).await;
    for ((claim, plugin, ..), n) in cases.iter().zip(&detached) {
        assert_eq!(
            publish_gens(&plugin.mock, claim).len(),
            *n,
            "{claim}: published while detached"
        );
        assert_eq!(applied(&plugin.mock, claim), (1, 1), "{claim}: mount lost");
    }
    for (_, plugin, va, ..) in &cases {
        set_attachment(&b, va, true, "3").await;
        plugin.mock.clear_faults();
    }
    for ((claim, plugin, _, uid, csi), n0) in cases.iter().zip(&before) {
        until_ok("republished once reattached", || {
            let (h, u, c) = (Arc::clone(&csi2), uid.clone(), csi.clone());
            async move { Bridge::publish_direct(&h, &u, &c).await.map(drop) }
        })
        .await;
        let gens = publish_gens(&plugin.mock, claim);
        assert_eq!(
            gens.last().map(String::as_str),
            Some("3"),
            "{claim}: {gens:?}"
        );
        let after = gens.get(*n0..).unwrap_or_default();
        assert!(
            after.iter().all(|g| g != "1"),
            "{claim}: a stale publish context after the restart: {gens:?}"
        );
        assert_eq!(applied(&plugin.mock, claim), (1, 1), "{claim}: torn down");
        assert_eq!(
            plugin
                .mock
                .call_count(rk_csi_node::csi::NODE_UNPUBLISH_VOLUME)
                + plugin
                    .mock
                    .call_count(rk_csi_node::csi::NODE_UNSTAGE_VOLUME),
            0,
            "{claim}: unpublished or unstaged"
        );
    }
    for p in pending {
        p.await.unwrap();
    }
    for (_, _, _, uid, _) in &cases {
        Bridge::unpublish_direct(&csi2, uid).await;
    }
    csi2.shutdown();
    drop((on, off));
    b.stop().await;
}

/// [`CsiVolumeHost::refresh`] of pod `uid`'s `volumes` through `host`.
async fn refresh(host: &Arc<NodeCsi>, uid: &str, volumes: &[(&str, &CsiVolume)]) {
    let (host, uid) = (Arc::clone(host), uid.to_owned());
    let owned: Vec<(String, CsiVolume)> = volumes
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).clone()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<(&str, &CsiVolume)> = owned.iter().map(|(n, v)| (n.as_str(), v)).collect();
        host.refresh(&uid, &refs)
    })
    .await
    .unwrap()
    .expect("refresh");
}

/// rc17 audit2 r5 RC16FC-06-D: a pod's existing CSI publication is
/// refreshed on its own while another of its claims waits (never set up:
/// its PV's node affinity no longer admits the node): the refresh
/// republishes the existing target with the rotated Secret
/// (`requiresRepublish`), before and after a restart, and never publishes
/// the waiting claim or tears anything down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_refreshes_an_existing_publication_while_another_claim_waits() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, RPB, false, true).await;
    let rpb = b.install(RPB, &[]).await;
    b.label_node(ZONE, "a").await;
    b.bind("mx-ext", "pv-mx-ext", RPB, "mx-ext", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_publish_secret_ref = secret_ref("mx-pub");
    })
    .await;
    b.bind("mx-wait", "pv-mx-wait", REC, "mx-wait", |pv| {
        pv.spec.node_affinity = zone_affinity("b");
    })
    .await;
    b.put_secret("mx-pub", &[("token", "v1")]).await;
    let p = b
        .create_pod(with_claim(
            pod("mixed", NODE, "mx-wait", false),
            "ext",
            "mx-ext",
        ))
        .await;
    let uid = p.metadata.uid.clone();
    let (cw, ce) = (
        planned_volume(&b, &p, "data").await,
        planned_volume(&b, &p, "ext").await,
    );
    publish_all(&b.node_csi, &uid, &[("ext", &ce)])
        .await
        .unwrap();
    let tokens = || {
        rpb.mock
            .publish_requests()
            .iter()
            .filter(|r| r.volume_id == "mx-ext")
            .map(|r| r.secrets.get("token").cloned().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    assert_eq!(tokens(), ["v1"]);

    b.put_secret("mx-pub", &[("token", "v2")]).await;
    refresh(&b.node_csi, &uid, &[("data", &cw), ("ext", &ce)]).await;
    eventually("ext republished with v2", || async {
        (tokens() == ["v1", "v2"]).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(node_rpcs(&b.rec.mock, "mx-wait"), 0, "the waiting claim");

    let csi2 = b.restart_node_csi(RPB).await;
    b.put_secret("mx-pub", &[("token", "v3")]).await;
    refresh(&csi2, &uid, &[("data", &cw), ("ext", &ce)]).await;
    eventually("ext republished with v3 after the restart", || async {
        (tokens().last().map(String::as_str) == Some("v3")).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(node_rpcs(&b.rec.mock, "mx-wait"), 0, "the waiting claim");
    assert_eq!(applied(&rpb.mock, "mx-ext"), (1, 1), "ext torn down");
    assert_eq!(
        rpb.mock.call_count(rk_csi_node::csi::NODE_UNPUBLISH_VOLUME),
        0
    );
    depart(&b, &["mixed"]).await;
    Bridge::unpublish_direct(&csi2, &uid).await;
    unstaged_eventually(&rpb.mock, "mx-ext").await;
    csi2.shutdown();
    drop(rpb);
    b.stop().await;
}

/// rc17 audit2 r5 RC16FC-05-K (release evidence: a pod stayed in a
/// `FailedMount` loop for minutes after a foreign cover went away): a
/// recovered built-in publication covered across a restart is held, sync
/// after sync, for 40 s; once the cover goes away the pod's next sync
/// mounts it at once: a held target is retried per target (bounded) and
/// on every sync of its pod, never after a volume-wide back-off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_a_cleared_cover_mounts_on_the_next_sync() {
    let b = Box::pin(Bridge::start_with(|data| {
        let dir = data.join("local-path-provisioner").join("pvc-cov2");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sentinel"), b"volume data").unwrap();
    }))
    .await;
    let dir = b.data.join("local-path-provisioner").join("pvc-cov2");
    b.bind(
        "cov2",
        "pvc-cov2",
        REC,
        "unused",
        adopted_with_handoff(&dir),
    )
    .await;
    let p = b.create_pod(pod("cov2-app", NODE, "cov2", false)).await;
    let uid = p.metadata.uid.clone();
    let csi = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, &uid, &csi)
        .await
        .expect("adopted volume published");
    let ours = std::fs::read_link(&target).expect("a symlink publication");
    let foreign = b.data.join("foreign2");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(&foreign, &target).unwrap();

    let csi2 = b.restart_node_csi(REC).await;
    // The kubelet's syncs while the cover stays (each waits out the
    // operation timeout).
    let covered = Instant::now();
    while covered.elapsed() < Duration::from_secs(40) {
        let err = Bridge::publish_direct(&csi2, &uid, &csi)
            .await
            .expect_err("a covered publication was released");
        assert!(err.contains("foreign"), "{err}");
    }
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(&ours, &target).unwrap();
    let synced = Instant::now();
    let again = Bridge::publish_direct(&csi2, &uid, &csi)
        .await
        .expect("the next sync after the cover went away mounts it");
    assert!(
        synced.elapsed() < Duration::from_secs(6),
        "mounted {:?} after the sync",
        synced.elapsed()
    );
    assert_eq!(again, target);
    assert_eq!(
        std::fs::read(target.join("sentinel")).unwrap(),
        b"volume data"
    );
    Bridge::unpublish_direct(&csi2, &uid).await;
    csi2.shutdown();
    b.stop().await;
}

/// Unmounts `target` the way its driver would (the driver's own state and
/// the mount table entry go); the bare directory is left behind.
async fn lose_target_mount(mock: &MockCsiDriver, volume_id: &str, target: &Path) {
    use rk_csi_node::mock::GrpcHandler as _;
    use rk_csi_node::proto::Message as _;
    let req = rk_csi_node::csi::NodeUnpublishVolumeRequest {
        volume_id: volume_id.to_owned(),
        target_path: target.to_string_lossy().into_owned(),
    };
    mock.call(
        NODE_UNPUBLISH_VOLUME,
        bytes::Bytes::from(req.encode_to_vec()),
    )
    .await
    .unwrap();
    std::fs::create_dir_all(target).unwrap();
}

/// rc17 audit2 RC16FC-05-J (the kubelet pins the handle the host returns
/// and binds it on a container restart): a running `requiresRepublish`
/// pod's target mount is lost, its bare directory left in place, and the
/// periodic republish is held (its publish Secret deleted). The host never
/// returns that unverified directory, so the kubelet keeps the handle it
/// pinned; once the republish succeeds the verified target is returned
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_never_hands_out_a_lost_target_before_it_is_verified() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, RPB, false, true).await;
    let rpb = b.install(RPB, &[]).await;
    b.bind("rj", "pv-rj", RPB, "h-rj", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_publish_secret_ref = secret_ref("rj-pub");
    })
    .await;
    b.put_secret("rj-pub", &[("token", "v1")]).await;
    let p = b.create_pod(pod("rj-a", NODE, "rj", false)).await;
    let uid = p.metadata.uid.clone();
    let c = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, &uid, &c).await.unwrap();
    assert!(b.mounts.mount_points().contains(&target));

    lose_target_mount(&rpb.mock, "h-rj", &target).await;
    b.delete_secret("rj-pub").await;
    let err = Bridge::publish_direct(&b.node_csi, &uid, &c)
        .await
        .expect_err("the host handed out a lost target's bare directory");
    assert!(!err.is_empty());
    assert!(!b.mounts.mount_points().contains(&target));

    b.put_secret("rj-pub", &[("token", "v2")]).await;
    until_ok("the republished target", || {
        let (csi, uid, c) = (Arc::clone(&b.node_csi), uid.clone(), c.clone());
        let want = target.clone();
        async move {
            let path = Bridge::publish_direct(&csi, &uid, &c).await?;
            (path == want)
                .then_some(())
                .ok_or_else(|| format!("{}", path.display()))
        }
    })
    .await;
    assert!(b.mounts.mount_points().contains(&target));
    assert_eq!(
        rpb.mock
            .publish_requests()
            .iter()
            .rfind(|r| r.volume_id == "h-rj")
            .and_then(|r| r.secrets.get("token").cloned()),
        Some("v2".to_owned())
    );
    Bridge::unpublish_direct(&b.node_csi, &uid).await;
    drop(rpb);
    b.stop().await;
}

/// rc17 audit2 RC16FC-05-D (option (a)), through the server: a stage
/// recovered with an empty owner record (no pod pins, wants or publishes
/// it; round 5 could leave it so) keeps its reservation and its
/// `volumesInUse` entry: a pod naming its volume handle through another PV
/// arriving first is refused. Its unstage (the pod list confirmed it
/// unowned) keeps failing, so the reservation stays; once the unstage
/// succeeds the other PV is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_keeps_the_reservation_of_an_ownerless_recovered_stage() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv) in [("ol", "pv-ol"), ("olx", "pv-olx")] {
        b.bind(claim, pv, REC, "h-ol", |_| {}).await;
    }
    let pa = b.create_pod(pod("ol-a", NODE, "ol", false)).await;
    let pc = b.create_pod(pod("ol-c", NODE, "olx", false)).await;
    let (ua, uc) = (pa.metadata.uid.clone(), pc.metadata.uid.clone());
    let (ca, cc) = (b.planned_csi(&pa).await, b.planned_csi(&pc).await);
    let mock = &b.rec.mock;
    let target = Bridge::publish_direct(&b.node_csi, &ua, &ca).await.unwrap();
    b.node_csi.shutdown();
    // The publication is gone (its driver unmounted it, its directory
    // removed), the pod deleted, and no pod journal attributes the stage
    // (an rc16 owner list, if any, is not an owner either: r8 S1).
    lose_target_mount(mock, "h-ol", &target).await;
    std::fs::remove_dir_all(target.parent().unwrap()).unwrap();
    delete_pod_now(&b, "ol-a").await;
    let global = walk_files(&csi_root(&b.data.join("kubelet")))
        .into_iter()
        .find(|f| {
            f.ends_with("vol_data.json")
                && !f.to_string_lossy().contains("/pods/")
                && std::fs::read_to_string(f).is_ok_and(|t| t.contains("h-ol"))
        })
        .expect("the stage's owner record");
    let mut j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&global).unwrap()).unwrap();
    j.as_object_mut().unwrap().remove("rkConsumers");
    std::fs::write(&global, serde_json::to_vec(&j).unwrap()).unwrap();
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_UNSTAGE_VOLUME,
            "h-ol",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "unstage refused".to_owned()),
        );
    }

    let csi2 = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let err = Bridge::publish_direct(&csi2, &uc, &cc)
        .await
        .expect_err("another PV reused an ownerless recovered stage");
    assert!(err.contains("in use"), "{err}");
    assert!(in_use(&csi2, REC, "h-ol"));
    let failed = called(mock, "NodeUnstageVolume", "h-ol");
    eventually("the confirmed-unowned stage's unstage tried", || async {
        (called(mock, "NodeUnstageVolume", "h-ol") > failed).then_some(())
    })
    .await;
    assert_eq!(applied(mock, "h-ol"), (1, 0), "the stage went");
    assert!(in_use(&csi2, REC, "h-ol"), "volumesInUse cleared early");
    let err = Bridge::publish_direct(&csi2, &uc, &cc)
        .await
        .expect_err("another PV reused a stage whose unstage failed");
    assert!(err.contains("in use"), "{err}");

    mock.clear_faults();
    eventually("the ownerless stage unstaged and released", || async {
        (applied(mock, "h-ol") == (0, 0) && !in_use(&csi2, REC, "h-ol")).then_some(())
    })
    .await;
    until_ok("the other PV, once the stage is gone", || {
        let (csi2, uc, cc) = (Arc::clone(&csi2), uc.clone(), cc.clone());
        async move { Bridge::publish_direct(&csi2, &uc, &cc).await.map(drop) }
    })
    .await;
    Bridge::unpublish_direct(&csi2, &uc).await;
    csi2.shutdown();
    b.stop().await;
}

// ------------------------------------------------------------------ rc17 audit2 round 7

/// `(dev, ino)` of what `p` resolves to now.
fn dev_ino(p: &Path) -> (u64, u64) {
    let m = std::fs::metadata(p).unwrap();
    (m.dev(), m.ino())
}

/// `(dev, ino)` of an open descriptor.
fn fd_dev_ino(fd: std::os::fd::BorrowedFd<'_>) -> (u64, u64) {
    let m = std::fs::File::from(fd.try_clone_to_owned().unwrap())
        .metadata()
        .unwrap();
    (m.dev(), m.ino())
}

/// A host that loses `target`'s mount right after the node CSI stack
/// answered: on the old handoff, between the host's check of the path and
/// the kubelet opening it.
struct LosingHost {
    inner: Arc<NodeCsi>,
    mock: MockCsiDriver,
    volume_id: String,
    target: PathBuf,
    rt: tokio::runtime::Handle,
}

impl LosingHost {
    fn lose(&self) {
        self.rt
            .block_on(lose_target_mount(&self.mock, &self.volume_id, &self.target));
    }
}

impl CsiVolumeHost for LosingHost {
    fn publish(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, rk_kubelet::error::Error> {
        let out = self.inner.publish(pod_uid, volumes)?;
        self.lose();
        Ok(out)
    }

    fn publish_pinned(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, (PathBuf, std::os::fd::OwnedFd)>, rk_kubelet::error::Error> {
        let out = self.inner.publish_pinned(pod_uid, volumes)?;
        self.lose();
        Ok(out)
    }

    fn unpublish(&self, pod_uid: &str) -> Result<(), rk_kubelet::error::Error> {
        self.inner.unpublish(pod_uid)
    }
}

/// rc17 audit2 RC16FC-05-J (r7 R2), through the server and the kubelet's
/// volume manager: a running `requiresRepublish` pod's target is replaced
/// by a symlink to another directory, or removed while the mount table
/// still lists it, its republish held (publish Secret deleted). Neither is
/// handed over. And the kubelet pins the descriptor the node CSI stack
/// verified: a loss right after the stack answered never makes it pin the
/// bare directory left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_hands_over_only_the_verified_publication_root() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, RPB, false, true).await;
    let rpb = b.install(RPB, &[]).await;
    b.bind("rv", "pv-rv", RPB, "h-rv", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        csi.node_publish_secret_ref = secret_ref("rv-pub");
    })
    .await;
    b.put_secret("rv-pub", &[("token", "v1")]).await;
    let p = b.create_pod(pod("rv-a", NODE, "rv", false)).await;
    let uid = p.metadata.uid.clone();
    let c = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, &uid, &c).await.unwrap();
    let elsewhere = b.data.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("decoy"), b"not the volume").unwrap();
    let br = &b;
    let repaired = |token: &'static str| {
        let (csi, uid, c, want) = (
            Arc::clone(&b.node_csi),
            uid.clone(),
            c.clone(),
            target.clone(),
        );
        async move {
            br.put_secret("rv-pub", &[("token", token)]).await;
            until_ok("the repaired target", || {
                let (csi, uid, c, want) = (Arc::clone(&csi), uid.clone(), c.clone(), want.clone());
                async move {
                    let path = Bridge::publish_direct(&csi, &uid, &c).await?;
                    (path == want)
                        .then_some(())
                        .ok_or_else(|| format!("{}", path.display()))
                }
            })
            .await;
        }
    };

    // A symlink to another directory where the target was.
    lose_target_mount(&rpb.mock, "h-rv", &target).await;
    b.delete_secret("rv-pub").await;
    std::fs::remove_dir(&target).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &target).unwrap();
    let err = Bridge::publish_direct(&b.node_csi, &uid, &c)
        .await
        .expect_err("a target replaced by a symlink was handed over");
    assert!(!err.is_empty());
    std::fs::remove_file(&target).unwrap();
    repaired("v2").await;

    // Gone while the mount table still lists it.
    b.delete_secret("rv-pub").await;
    assert!(b.mounts.mount_points().contains(&target));
    std::fs::remove_dir_all(&target).unwrap();
    let err = Bridge::publish_direct(&b.node_csi, &uid, &c)
        .await
        .expect_err("a vanished target was handed over");
    assert!(!err.is_empty());
    repaired("v3").await;

    // Lost right after the node CSI stack answered (its republish held).
    b.delete_secret("rv-pub").await;
    let before = dev_ino(&target);
    let host = Arc::new(LosingHost {
        inner: Arc::clone(&b.node_csi),
        mock: rpb.mock.clone(),
        volume_id: "h-rv".to_owned(),
        target: target.clone(),
        rt: tokio::runtime::Handle::current(),
    });
    let mgr = Arc::new(
        HostVolumeManager::new(&b.data.join("kubelet"), false)
            .with_csi(host as Arc<dyn CsiVolumeHost>),
    );
    let plans = vec![VolumePlan {
        name: "data".to_owned(),
        kind: rk_kubelet::volumes::VolumeKind::Csi(Box::new(c.clone())),
    }];
    let (m, u) = (Arc::clone(&mgr), uid.clone());
    let vols = tokio::task::spawn_blocking(move || m.setup(&u, &plans))
        .await
        .unwrap()
        .expect("setup");
    let handle = vols.handles.get("data").expect("a pinned root");
    assert_eq!(
        fd_dev_ino(std::os::fd::AsFd::as_fd(handle)),
        before,
        "the kubelet pinned a root that was never verified"
    );
    assert_ne!(dev_ino(&target), before, "the target was not lost");
    drop(vols);
    repaired("v4").await;
    Bridge::unpublish_direct(&b.node_csi, &uid).await;
    drop(rpb);
    b.stop().await;
}

/// rc17 audit2 RC16FC-05-J-repair (r7 R1), through the server: a target
/// whose mount is lost (its bare directory left behind) with
/// `requiresRepublish` off and the driver healthy. The identical retry of
/// the publish gets another `NodePublishVolume` and the verified target:
/// the confirmed loss is set up again rather than refused until a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_sets_up_a_lost_target_again_without_requires_republish() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("rr", "pv-rr", REC, "h-rr", |_| {}).await;
    let p = b.create_pod(pod("rr-a", NODE, "rr", false)).await;
    let uid = p.metadata.uid.clone();
    let c = b.planned_csi(&p).await;
    let mock = &b.rec.mock;
    let target = Bridge::publish_direct(&b.node_csi, &uid, &c).await.unwrap();
    assert_eq!(publishes(mock, "h-rr"), 1);
    lose_target_mount(mock, "h-rr", &target).await;
    until_ok("another NodePublishVolume and the verified target", || {
        let (csi, uid, c, want) = (
            Arc::clone(&b.node_csi),
            uid.clone(),
            c.clone(),
            target.clone(),
        );
        async move {
            let path = Bridge::publish_direct(&csi, &uid, &c).await?;
            (path == want)
                .then_some(())
                .ok_or_else(|| format!("{}", path.display()))
        }
    })
    .await;
    assert!(publishes(mock, "h-rr") >= 2);
    assert!(b.mounts.mount_points().contains(&target));
    assert!(target.join("child").exists());
    Bridge::unpublish_direct(&b.node_csi, &uid).await;
    b.stop().await;
}

/// Removes every pod journal directory of `uid` under the node's CSI root
/// (a crash before the pod journal was written).
fn drop_pod_journals(b: &Bridge, uid: &str) {
    for f in walk_files(&csi_root(&b.data.join("kubelet"))) {
        if f.ends_with("vol_data.json") && f.to_string_lossy().contains(uid) {
            std::fs::remove_dir_all(f.parent().unwrap()).unwrap();
        }
    }
}

/// rc17 audit2 r9 R9-2 (RC16FC-05-D-sync): two pods are staged but their
/// publications refused, and the crash comes before their pod journals
/// were written. Pod `sync-b` stays assigned under its UID; `sync-n` is
/// replaced by a new UID of the same name. After the restart neither
/// worker registers its pod for a while: the recovery's synced pod list
/// still names both claims, so neither stage is unstaged. Each late
/// registration then publishes through the stage it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_keeps_the_stages_of_assigned_pods_not_registered_yet() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv, handle) in [("s1", "pv-s1", "h-s1"), ("s2", "pv-s2", "h-s2")] {
        b.bind(claim, pv, REC, handle, |_| {}).await;
    }
    let pb = b.create_pod(pod("sync-b", NODE, "s1", false)).await;
    let pn = b.create_pod(pod("sync-n", NODE, "s2", false)).await;
    let mock = &b.rec.mock;
    for (p, handle) in [(&pb, "h-s1"), (&pn, "h-s2")] {
        for _ in 0..100_000 {
            mock.inject_for_volume(
                NODE_PUBLISH_VOLUME,
                handle,
                rk_csi_node::mock::Fault::Fail(Code::Internal, "publish refused".to_owned()),
            );
        }
        let c = b.planned_csi(p).await;
        Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &c)
            .await
            .expect_err("a refused publication");
        assert_eq!(applied(mock, handle), (1, 0));
    }
    b.node_csi.shutdown();
    drop_pod_journals(&b, &pb.metadata.uid);
    drop_pod_journals(&b, &pn.metadata.uid);
    delete_pod_now(&b, "sync-n").await;
    let pn2 = b.create_pod(pod("sync-n", NODE, "s2", false)).await;
    assert_ne!(pn2.metadata.uid, pn.metadata.uid);
    mock.clear_faults();

    let csi2 = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    // Several recovery passes, no registration yet.
    tokio::time::sleep(Duration::from_secs(5)).await;
    // Terminal pods correctly release stages. Check that the consumers
    // whose stages we are asking recovery to retain are still assigned.
    for expected in [&pb, &pn2] {
        let actual = Box::pin(b.remote.get_typed::<PodObj>(
            &admin(),
            NamespaceScope::namespaced(NS),
            &expected.metadata.name,
            &GetOptions::default(),
        ))
        .await
        .expect("assigned consumer")
        .0;
        assert_eq!(actual.metadata.uid, expected.metadata.uid);
        assert_eq!(actual.spec.node_name, NODE);
        assert!(actual.metadata.deletion_timestamp.is_none());
        assert!(
            !matches!(actual.status.phase.as_str(), "Succeeded" | "Failed"),
            "consumer {} terminated: {}",
            actual.metadata.name,
            actual.status.reason
        );
    }
    for handle in ["h-s1", "h-s2"] {
        assert_eq!(
            called(mock, "NodeUnstageVolume", handle),
            0,
            "the stage {handle} of an assigned pod was unstaged before its worker registered it"
        );
        assert!(in_use(&csi2, REC, handle), "{handle}");
    }
    let stages = mock.call_count(NODE_STAGE_VOLUME);
    for (p, handle) in [(&pb, "h-s1"), (&pn2, "h-s2")] {
        let c = b.planned_csi(p).await;
        Bridge::publish_direct(&csi2, &p.metadata.uid, &c)
            .await
            .expect("the late registration publishes");
        assert_eq!(applied(mock, handle), (1, 1), "{handle}");
    }
    assert_eq!(called(mock, "NodeUnstageVolume", "h-s1"), 0);
    assert_eq!(called(mock, "NodeUnstageVolume", "h-s2"), 0);
    assert!(mock.call_count(NODE_STAGE_VOLUME) >= stages);
    depart(&b, &["sync-b", "sync-n"]).await;
    for (p, handle) in [(&pb, "h-s1"), (&pn2, "h-s2")] {
        Bridge::unpublish_direct(&csi2, &p.metadata.uid).await;
        unstaged_eventually(mock, handle).await;
    }
    csi2.shutdown();
    b.stop().await;
}

/// rc17 audit2 r9 R9-1 (RC16FC-05-D-pin): pods A and B publish one staged
/// volume. A's unpublish is slow; B is removed while it runs; every unstage
/// fails. Both pods are released after their own unpublish (upstream
/// `podVolumesExist`), while the stage stays in `volumesInUse` and the
/// server gate keeps it for its PV: a pod naming the handle through
/// another PV is refused until the stage is unstaged, and admitted then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_overlapping_removals_release_both_pods_and_keep_the_stage_reserved() {
    let b = Box::pin(Bridge::start()).await;
    for (claim, pv) in [("ov", "pv-ov"), ("ovx", "pv-ovx")] {
        b.bind(claim, pv, REC, "h-ov", |_| {}).await;
    }
    let pa = b.create_pod(pod("ov-a", NODE, "ov", false)).await;
    let pb = b.create_pod(pod("ov-b", NODE, "ov", false)).await;
    let pc = b.create_pod(pod("ov-c", NODE, "ovx", false)).await;
    let (ua, ub, uc) = (
        pa.metadata.uid.clone(),
        pb.metadata.uid.clone(),
        pc.metadata.uid.clone(),
    );
    let (ca, cb, cc) = (
        b.planned_csi(&pa).await,
        b.planned_csi(&pb).await,
        b.planned_csi(&pc).await,
    );
    let mock = &b.rec.mock;
    Bridge::publish_direct(&b.node_csi, &ua, &ca).await.unwrap();
    Bridge::publish_direct(&b.node_csi, &ub, &cb).await.unwrap();
    assert_eq!(applied(mock, "h-ov"), (1, 2));
    mock.inject_for_volume(
        NODE_UNPUBLISH_VOLUME,
        "h-ov",
        rk_csi_node::mock::Fault::Delay(Duration::from_millis(1500)),
    );
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_UNSTAGE_VOLUME,
            "h-ov",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "unstage refused".to_owned()),
        );
    }
    let release = |uid: &str| {
        let (host, uid) = (Arc::clone(&b.node_csi), uid.to_owned());
        tokio::task::spawn_blocking(move || host.unpublish(&uid))
    };
    let ta = release(&ua);
    eventually("a's unpublish in flight", || async {
        (calls_for(mock, "NodeUnpublishVolume", &ua) == 1).then_some(())
    })
    .await;
    let tb = release(&ub);
    ta.await
        .unwrap()
        .expect("a released after its own unpublish");
    tb.await
        .unwrap()
        .expect("b released after its own unpublish");
    eventually("the unstage refused", || async {
        (called(mock, "NodeUnstageVolume", "h-ov") >= 1).then_some(())
    })
    .await;
    assert_eq!(applied(mock, "h-ov"), (1, 0), "the stage left");
    // `REC` sets `attachRequired: false`, so the stage is omitted from
    // `volumesInUse` (attachable stages are covered by `r10`), while the gate
    // still holds the reservation for `pv-ov` until unstage finishes.
    assert!(
        !in_use(&b.node_csi, REC, "h-ov"),
        "non-attachable volume must not stay in volumesInUse"
    );
    let err = Bridge::publish_direct(&b.node_csi, &uc, &cc)
        .await
        .expect_err("another PV was admitted to a stage still on the node");
    assert!(err.contains("in use"), "{err}");
    assert_eq!(applied(mock, "h-ov"), (1, 0));

    mock.clear_faults();
    unstaged_eventually(mock, "h-ov").await;
    eventually("the stage out of volumesInUse", || async {
        (!in_use(&b.node_csi, REC, "h-ov")).then_some(())
    })
    .await;
    until_ok("the other PV, once the stage is gone", || {
        let (host, uc, cc) = (Arc::clone(&b.node_csi), uc.clone(), cc.clone());
        async move { Bridge::publish_direct(&host, &uc, &cc).await.map(drop) }
    })
    .await;
    Bridge::unpublish_direct(&b.node_csi, &uc).await;
    unstaged_eventually(mock, "h-ov").await;
    b.stop().await;
}

/// A gate the node CSI stack's mount table waits at: every snapshot blocks
/// until it is opened (a slow reconstruction, held deterministically).
#[derive(Clone, Default)]
struct MountGate(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl MountGate {
    fn wait(&self) {
        let (open, cv) = &*self.0;
        let mut open = open.lock().unwrap();
        while !*open {
            open = cv.wait(open).unwrap();
        }
    }

    fn open(&self) {
        let (open, cv) = &*self.0;
        *open.lock().unwrap() = true;
        cv.notify_all();
    }
}

/// Opens its [`MountGate`] when dropped: a failed assertion never leaves
/// the node CSI stack blocked at the gate (declare it after the stack).
struct OpenOnDrop(MountGate);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// [`start_node_csi`] whose mount table waits at `gate`.
fn start_node_csi_gated(b: &Bridge, gate: &MountGate) -> NodeCsi {
    let kubelet_root = b.data.join("kubelet");
    let (mirror, gate) = (b.mounts.clone(), gate.clone());
    NodeCsi::start_with_driver_synced_mounts(
        b.node_csi.driver().expect("built-in driver").clone(),
        &csi_root(&kubelet_root),
        &plugins_registry_dir(&kubelet_root),
        NODE,
        b.handle.loopback(),
        Some(Arc::new(move || {
            gate.wait();
            mirror.mount_points().into_iter().collect()
        })),
    )
    .expect("node CSI stack")
    .with_timeout(Duration::from_secs(10))
}

/// The Node the R9-01 status writer reports for (the test server's own
/// kubelet writes `NODE`'s status).
const STATUS_NODE: &str = "csi-status-node";

/// Registers [`STATUS_NODE`] with `in_use` as its stored `volumesInUse`.
async fn seed_status_node(b: &Bridge, in_use: &[String]) {
    let node = Typed(rk_api_core::Node {
        type_meta: rk_api_core::Node::type_meta(),
        metadata: ObjectMeta {
            name: STATUS_NODE.to_owned(),
            ..ObjectMeta::default()
        },
        ..rk_api_core::Node::default()
    });
    b.remote
        .create_typed(&admin(), &node, &CreateOptions::default())
        .await
        .expect("create the status node");
    let r = &b.remote;
    Box::pin(eventually("volumesInUse seeded", move || async move {
        let mut node = r
            .get_typed::<NodeObj>(
                &admin(),
                NamespaceScope::Cluster,
                STATUS_NODE,
                &GetOptions::default(),
            )
            .await
            .ok()?;
        node.0.status.volumes_in_use = in_use.to_vec();
        r.update_status(&admin(), &node, &rk_client_api::UpdateOptions::default())
            .await
            .ok()
            .map(drop)
    }))
    .await;
}

/// [`STATUS_NODE`]'s stored `volumesInUse`.
async fn stored_in_use(b: &Bridge) -> Vec<String> {
    b.remote
        .get_typed::<NodeObj>(
            &admin(),
            NamespaceScope::Cluster,
            STATUS_NODE,
            &GetOptions::default(),
        )
        .await
        .expect("status node")
        .0
        .status
        .volumes_in_use
}

/// One node status sync of `vm` (the kubelet's status loop step) with a
/// fresh reporter, so every call writes.
async fn status_sync(b: &Bridge, vm: &HostVolumeManager) -> Option<String> {
    let cfg = rk_kubelet::config::KubeletConfig::new(STATUS_NODE);
    let mut reporter = rk_kubelet::node::NodeStatusReporter::default();
    let (out, hint) = Box::pin(rk_kubelet::node::sync_node_status_volumes(
        &mut reporter,
        vm,
        &b.remote,
        &admin(),
        &cfg,
        rk_kubelet::node::HealthSnapshot::default(),
        std::time::SystemTime::now(),
    ))
    .await;
    out.expect("node status update");
    hint
}

/// [RC16FC-05-R9-01] rc17 audit2 r10 (A): a restart whose reconstruction is
/// slow (its mount table held at a gate) or incomplete (a corrupt record
/// of another stage) never shrinks the stored `volumesInUse`: every status
/// update until a clean pass completes keeps the persisted list (the
/// recovered stage and a stale entry alike), with the hint naming the
/// failed path. Once the pass completes the list converges to the actual
/// report: the recovered stage stays, the stale entry goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r10_volumes_in_use_never_shrinks_before_reconstruction_completes() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("iu", "pv-iu", REC, "h-iu", |_| {}).await;
    let p = b.create_pod(pod("iu-a", NODE, "iu", false)).await;
    let u = p.metadata.uid.clone();
    let csi = b.planned_csi(&p).await;
    Bridge::publish_direct(&b.node_csi, &u, &csi).await.unwrap();
    b.node_csi.shutdown();
    let unique = format!("kubernetes.io/csi/{REC}^h-iu");
    let stale = format!("kubernetes.io/csi/{REC}^h-gone");
    Box::pin(seed_status_node(&b, &[unique.clone(), stale.clone()])).await;
    // A corrupt record of another stage: the first clean pass needs it gone.
    let corrupt = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")))
        .csi_global_dir(REC, "h-corrupt");
    std::fs::create_dir_all(&corrupt).unwrap();
    std::fs::write(corrupt.join("vol_data.json"), b"{not json").unwrap();

    let gate = MountGate::default();
    let csi2 = Arc::new(start_node_csi_gated(&b, &gate));
    let _open_on_exit = OpenOnDrop(gate.clone());
    let host = Arc::clone(&csi2) as Arc<dyn CsiVolumeHost>;
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false).with_csi(host);
    for round in 0..3 {
        let hint = Box::pin(status_sync(&b, &vm)).await;
        let stored = stored_in_use(&b).await;
        assert!(
            stored.contains(&unique) && stored.contains(&stale),
            "round {round}: volumesInUse shrank before reconstruction completed: {stored:?}"
        );
        assert!(
            hint.is_some(),
            "round {round}: synced while held at the gate"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    gate.open();
    let (vmr, c) = (&vm, &corrupt);
    let hint = eventually(
        "the incomplete pass names the corrupt record",
        move || async move {
            vmr.volumes_in_use_synced()
                .err()
                .filter(|h| h.contains(&*c.file_name().unwrap().to_string_lossy()))
        },
    )
    .await;
    assert!(hint.contains("Hint"), "{hint}");
    Box::pin(status_sync(&b, &vm))
        .await
        .expect("still not synced");
    let stored = stored_in_use(&b).await;
    assert!(
        stored.contains(&unique) && stored.contains(&stale),
        "volumesInUse shrank after an incomplete pass: {stored:?}"
    );
    std::fs::remove_dir_all(&corrupt).unwrap();
    eventually("a clean pass", move || async move {
        vmr.volumes_in_use_synced().ok()
    })
    .await;
    assert_eq!(Box::pin(status_sync(&b, &vm)).await, None);
    assert_eq!(
        stored_in_use(&b).await,
        std::slice::from_ref(&unique),
        "converged to the reconstructed report"
    );
    Bridge::unpublish_direct(&csi2, &u).await;
    csi2.shutdown();
    b.stop().await;
}

/// [PR52-A2-N1-R2] rc17 audit2 pr52-fixes-r2: one recovery state machine
/// across a restart whose journal scan is first held (its mount table at a
/// gate), then incomplete (a corrupt record of another stage), with an
/// external driver's stage whose consumer departed meanwhile. The stored
/// `volumesInUse` keeps the handle, nothing is unpublished or unstaged and
/// population stays pending. Once access is restored a clean rescan
/// completes; the publication still waits for its pod's teardown (the
/// kubelet's orphan sweep), which unpublishes it; the synced pod list then
/// confirms the stage unowned, it is unstaged, and the status converges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_pr52_a2_n1_r2_an_incomplete_scan_holds_a_departed_stage_until_a_clean_rescan() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("n1", "pv-n1", REC, "h-n1", |_| {}).await;
    let p = b.create_pod(pod("n1-a", NODE, "n1", false)).await;
    let u = p.metadata.uid.clone();
    let csi = b.planned_csi(&p).await;
    Bridge::publish_direct(&b.node_csi, &u, &csi).await.unwrap();
    b.node_csi.shutdown();
    depart(&b, &["n1-a"]).await;
    let unique = format!("kubernetes.io/csi/{REC}^h-n1");
    Box::pin(seed_status_node(&b, std::slice::from_ref(&unique))).await;
    let corrupt = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")))
        .csi_global_dir(REC, "h-n1-corrupt");
    std::fs::create_dir_all(&corrupt).unwrap();
    std::fs::write(corrupt.join("vol_data.json"), b"{not json").unwrap();
    let mock = &b.rec.mock;
    let released = |m: &MockCsiDriver| {
        m.calls()
            .iter()
            .filter(|c| c.volume_id == "h-n1")
            .filter(|c| {
                c.method.ends_with("NodeUnpublishVolume") || c.method.ends_with("NodeUnstageVolume")
            })
            .count()
    };
    assert_eq!(released(mock), 0);

    let gate = MountGate::default();
    let csi2 = Arc::new(start_node_csi_gated(&b, &gate));
    let _open_on_exit = OpenOnDrop(gate.clone());
    let host = Arc::clone(&csi2) as Arc<dyn CsiVolumeHost>;
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false).with_csi(host);
    for round in 0..2 {
        let hint = Box::pin(status_sync(&b, &vm)).await;
        assert!(hint.is_some(), "round {round}: synced while held");
        assert_eq!(
            stored_in_use(&b).await,
            std::slice::from_ref(&unique),
            "round {round}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    gate.open();
    let (vmr, c) = (&vm, &corrupt);
    eventually("the incomplete pass", move || async move {
        vmr.volumes_in_use_synced()
            .err()
            .filter(|h| h.contains(&*c.file_name().unwrap().to_string_lossy()))
    })
    .await;
    // Several recovery passes run meanwhile.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    Box::pin(status_sync(&b, &vm))
        .await
        .expect("still not synced");
    assert_eq!(stored_in_use(&b).await, std::slice::from_ref(&unique));
    assert_eq!(released(mock), 0, "released before a clean scan");
    assert_eq!(applied(mock, "h-n1"), (1, 1));

    std::fs::remove_dir_all(&corrupt).unwrap();
    eventually("a clean pass", move || async move {
        vmr.volumes_in_use_synced().ok()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        applied(mock, "h-n1"),
        (1, 1),
        "a publication of a pod not torn down yet was released"
    );
    Bridge::unpublish_direct(&csi2, &u).await;
    unstaged_eventually(mock, "h-n1").await;
    let br = &b;
    eventually("volumesInUse converged", move || async move {
        Box::pin(status_sync(br, vmr))
            .await
            .is_none()
            .then_some(())?;
        stored_in_use(br).await.is_empty().then_some(())
    })
    .await;
    csi2.shutdown();
    b.stop().await;
}

/// Marks what `host` reports in use as reported, every 100 ms (the
/// kubelet's node status updates succeeding; until `host` is dropped).
fn spawn_in_use_reporter(host: &Arc<NodeCsi>) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(host);
    tokio::spawn(async move {
        while let Some(h) = weak.upgrade() {
            h.mark_volumes_reported_in_use(&h.volumes_in_use());
            drop(h);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

/// `CSIDriver` with `attachRequired` (R9-02).
const ATT_IU: &str = "att-iu.csi.example.com";

/// [RC16FC-05-R9-02] rc17 audit2 r10 (A): an attachable volume is reported
/// in use from the start of desire, staged only once a node status update
/// reporting it succeeded and its `VolumeAttachment` is attached at
/// dispatch, and reported through the end of its unstage (a held unstage
/// after the consumer is deleted keeps it in the Node's `volumesInUse`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r10_an_attachable_volume_is_staged_only_once_reported_in_use() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, ATT_IU, true, false).await;
    let plugin = b.install(ATT_IU, &[]).await;
    let mock = &plugin.mock;
    b.bind("aiu", "pv-aiu", ATT_IU, "h-aiu", |_| {}).await;
    let p = b.create_pod(pod("aiu-a", NODE, "aiu", false)).await;
    let va = rk_volume_binding::volume_attachment_name("h-aiu", ATT_IU, NODE);
    set_attachment(&b, &va, true, "1").await;
    let csi = b.planned_csi(&p).await;
    let u = p.metadata.uid.clone();
    let unique = format!("kubernetes.io/csi/{ATT_IU}^h-aiu");
    // The last node status update reported nothing in use.
    b.node_csi.mark_volumes_reported_in_use(&[]);
    let (h, uu, c) = (Arc::clone(&b.node_csi), u.clone(), csi.clone());
    let first = tokio::spawn(async move { drop(Bridge::publish_direct(&h, &uu, &c).await) });
    let host = &b.node_csi;
    eventually("reported from the start of desire", move || async move {
        in_use(host, ATT_IU, "h-aiu").then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        called(mock, "NodeStageVolume", "h-aiu"),
        0,
        "staged before a node status update reported it in use"
    );
    // Reported, but detached at dispatch: still no stage.
    set_attachment(&b, &va, false, "1").await;
    b.node_csi
        .mark_volumes_reported_in_use(std::slice::from_ref(&unique));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        called(mock, "NodeStageVolume", "h-aiu"),
        0,
        "staged while detached"
    );
    set_attachment(&b, &va, true, "2").await;
    first.await.unwrap();
    until_ok("published once reported and attached", || {
        let (h, u, c) = (Arc::clone(&b.node_csi), u.clone(), csi.clone());
        async move { Bridge::publish_direct(&h, &u, &c).await.map(drop) }
    })
    .await;
    assert_eq!(applied(mock, "h-aiu"), (1, 1));
    // Teardown with the unstage held: reported through the end of unstage.
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_UNSTAGE_VOLUME,
            "h-aiu",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "unstage held".to_owned()),
        );
    }
    depart(&b, &["aiu-a"]).await;
    let bg = unpublish_in_background(&b.node_csi, &u);
    eventually("the unstage attempted", || async {
        (called(mock, "NodeUnstageVolume", "h-aiu") >= 1).then_some(())
    })
    .await;
    assert!(
        in_use(&b.node_csi, ATT_IU, "h-aiu"),
        "left volumesInUse before its unstage succeeded"
    );
    Box::pin(seed_status_node(&b, &[])).await;
    let host = Arc::clone(&b.node_csi) as Arc<dyn CsiVolumeHost>;
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false).with_csi(host);
    assert_eq!(Box::pin(status_sync(&b, &vm)).await, None);
    assert!(
        stored_in_use(&b).await.contains(&unique),
        "the Node stopped reporting a volume whose unstage is held"
    );
    mock.clear_faults();
    unstaged_eventually(mock, "h-aiu").await;
    let host = &b.node_csi;
    eventually("left volumesInUse after the unstage", move || async move {
        (!in_use(host, ATT_IU, "h-aiu")).then_some(())
    })
    .await;
    bg.await.unwrap();
    b.stop().await;
}

/// A live mount nobody's journal attributes under `pods/` (an unresolved
/// hold: every `NodeUnstageVolume` is held, without an RPC, while it stays).
fn stray_mount(b: &Bridge) -> PathBuf {
    let dir =
        csi_root(&b.data.join("kubelet")).join("pods/stray-uid/volumes/kubernetes.io~csi/pv-stray");
    let target = dir.join("mount");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(dir.join("vol_data.json"), b"{corrupt").unwrap();
    b.mounts.insert(target.clone());
    target
}

/// [RC16FC-05-R9-04] rc17 audit2 r10 (B): a stage-only crash (no pod
/// journal) whose pod is gone at the restart: the recovery's verification
/// of the journaled PV fails (the node may not read it), so the
/// reservation keeps it as an unverified candidate. The assigned successor
/// arrives later; its registration re-verifies the candidate against the
/// driver and handle and publishes through the kept stage, never unstaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r10_an_unverified_recovered_pv_is_reverified_for_the_successor() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("rv1", "pv-rv1", REC, "h-rv1", |_| {}).await;
    let p = b.create_pod(pod("rv-a", NODE, "rv1", false)).await;
    let mock = &b.rec.mock;
    for _ in 0..100_000 {
        mock.inject_for_volume(
            NODE_PUBLISH_VOLUME,
            "h-rv1",
            rk_csi_node::mock::Fault::Fail(Code::Internal, "publish refused".to_owned()),
        );
    }
    let c = b.planned_csi(&p).await;
    Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &c)
        .await
        .expect_err("a refused publication");
    assert_eq!(applied(mock, "h-rv1"), (1, 0));
    b.node_csi.shutdown();
    drop_pod_journals(&b, &p.metadata.uid);
    mock.clear_faults();
    let stray = stray_mount(&b);
    delete_pod_now(&b, "rv-a").await;
    // The node may no longer read the PV (no pod of this node names it).
    let lb = b.handle.loopback();
    let node_ctx = RequestContext::new(
        Identity::new(format!("system:node:{NODE}")).with_group("system:nodes"),
    );
    let (lb, ctx) = (&lb, &node_ctx);
    eventually("the PV unreadable as the node", move || async move {
        lb.get_typed::<rk_kubelet::api::PvObj>(
            ctx,
            NamespaceScope::Cluster,
            "pv-rv1",
            &GetOptions::default(),
        )
        .await
        .is_err()
        .then_some(())
    })
    .await;
    let csi2 = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let h2 = &csi2;
    eventually("the stage recovered", move || async move {
        in_use(h2, REC, "h-rv1").then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let p2 = b.create_pod(pod("rv-a", NODE, "rv1", false)).await;
    assert_ne!(p2.metadata.uid, p.metadata.uid);
    let c2 = b.planned_csi(&p2).await;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let Err(e) = Bridge::publish_direct(&csi2, &p2.metadata.uid, &c2).await else {
            break;
        };
        assert!(
            Instant::now() < deadline,
            "the successor never published through the kept stage: {e}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(applied(mock, "h-rv1"), (1, 1));
    assert_eq!(called(mock, "NodeUnstageVolume", "h-rv1"), 0);
    b.mounts.apply(&MountEvent::Unpublished {
        volume_id: "stray".to_owned(),
        path: stray.to_string_lossy().into_owned(),
    });
    depart(&b, &["rv-a"]).await;
    Bridge::unpublish_direct(&csi2, &p2.metadata.uid).await;
    // S45 requires a complete scan, even after the stray mount goes.
    // Check the hold, then retire this fixture's corrupt journal too.
    let journal = stray.parent().unwrap().join("vol_data.json");
    assert_eq!(std::fs::read(&journal).unwrap(), b"{corrupt");
    assert!(csi2.volumes_in_use_synced().is_err());
    assert_eq!(called(mock, "NodeUnstageVolume", "h-rv1"), 0);
    std::fs::remove_file(journal).unwrap();
    eventually(
        "complete scan after stray journal repair",
        move || async move { h2.volumes_in_use_synced().ok() },
    )
    .await;
    unstaged_eventually(mock, "h-rv1").await;
    csi2.shutdown();
    b.stop().await;
}

/// [RC16FC-05-R9-05] rc17 audit2 r10 (B): a journaled stage is recovered
/// after its consumer departed, while another assigned pod waits on a
/// claim that exists but is not bound (and another pod lists a claim no
/// container uses). Population completes per volume, like upstream: the
/// unbound claim keeps only a stage it might own (none here), so the
/// recovered stage is unstaged and leaves `volumesInUse`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r10_an_unrelated_unbound_claim_never_pins_recovered_stages() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("ua", "pv-ua", REC, "h-ua", |_| {}).await;
    let pa = b.create_pod(pod("ua-a", NODE, "ua", false)).await;
    let c = b.planned_csi(&pa).await;
    let target = Bridge::publish_direct(&b.node_csi, &pa.metadata.uid, &c)
        .await
        .unwrap();
    b.node_csi.shutdown();
    // The consumer's publication is gone with its journal: only the
    // journaled stage is recovered.
    lose_target_mount(&b.rec.mock, "h-ua", &target).await;
    std::fs::remove_dir_all(target.parent().unwrap()).unwrap();
    delete_pod_now(&b, "ua-a").await;
    // A claim that exists but stays unbound (no such class), used by a pod.
    let mut requests = BTreeMap::new();
    requests.insert(
        "storage".to_owned(),
        Quantity::new(16 << 20, Format::BinarySI),
    );
    let pvc = PvcObj(PersistentVolumeClaim {
        type_meta: PersistentVolumeClaim::type_meta(),
        metadata: ObjectMeta {
            name: "ub".to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            storage_class_name: Some("no-such-class".to_owned()),
            resources: VolumeResourceRequirements {
                requests: Some(requests),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    });
    b.remote
        .create_typed(&admin(), &pvc, &CreateOptions::default())
        .await
        .expect("create the unbound claim");
    b.create_pod(pod("ub-b", NODE, "ub", false)).await;
    // A claim listed but used by no container is skipped too.
    let mut unused = pod("uc-c", NODE, "no-such-claim", false);
    unused.spec.containers.as_mut().unwrap()[0]
        .volume_mounts
        .clear();
    b.create_pod(unused).await;

    let csi2 = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    unstaged_eventually(&b.rec.mock, "h-ua").await;
    let h2 = &csi2;
    eventually("left volumesInUse", move || async move {
        (!in_use(h2, REC, "h-ua")).then_some(())
    })
    .await;
    csi2.shutdown();
    b.stop().await;
}

/// [PR52-A2-N1-R2] With only a global journal left, no publication
/// implicitly pins the stage. An incomplete scan must still hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r11_a_stage_without_a_publication_waits_for_a_complete_scan() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("scan", "pv-scan", REC, "h-scan", |_| {}).await;
    let p = b.create_pod(pod("scan-a", NODE, "scan", false)).await;
    let c = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &c)
        .await
        .unwrap();
    b.node_csi.shutdown();
    let mock = &b.rec.mock;
    lose_target_mount(mock, "h-scan", &target).await;
    std::fs::remove_dir_all(target.parent().unwrap()).unwrap();
    delete_pod_now(&b, "scan-a").await;
    let corrupt = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")))
        .csi_global_dir(REC, "h-incomplete");
    std::fs::create_dir_all(&corrupt).unwrap();
    std::fs::write(corrupt.join("vol_data.json"), b"{incomplete").unwrap();
    let host = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let h = &host;
    eventually("the incomplete stage scan", move || async move {
        h.volumes_in_use_synced()
            .err()
            .filter(|s| s.contains("incomplete"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(host.volumes_in_use_synced().is_err());
    assert_eq!(
        called(mock, "NodeUnstageVolume", "h-scan"),
        0,
        "a stage-only journal was released before a clean scan"
    );
    assert!(in_use(&host, REC, "h-scan"));
    std::fs::remove_dir_all(&corrupt).unwrap();
    unstaged_eventually(mock, "h-scan").await;
    assert!(host.volumes_in_use_synced().is_ok());
    host.shutdown();
    b.stop().await;
}

/// RC16FC-05-R10-10. A healthy host with an unreadable external record
/// keeps it through teardown and retries the driver after repair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_10_malformed_external_journal_survives_teardown() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("bad", "pv-bad", PUB, "h-bad", |_| {}).await;
    let p = b.create_pod(pod("bad-a", NODE, "bad", false)).await;
    let c = b.planned_csi(&p).await;
    let uid = p.metadata.uid.clone();
    let target = Bridge::publish_direct(&b.node_csi, &uid, &c).await.unwrap();
    b.node_csi.shutdown();
    delete_pod_now(&b, "bad-a").await;
    let file = target.parent().unwrap().join("vol_data.json");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"{bad").unwrap();
    let h = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let (host, u) = (Arc::clone(&h), uid.clone());
    let result = tokio::task::spawn_blocking(move || host.unpublish(&u))
        .await
        .unwrap();
    assert!(
        result.is_err() && std::fs::read(&file).ok().as_deref() == Some(b"{bad".as_slice()),
        "teardown acknowledged or erased an unreadable journal"
    );
    assert_eq!(called(&plugin.mock, "NodeUnpublishVolume", "h-bad"), 0);
    std::fs::write(&file, bytes).unwrap();
    let host = &h;
    eventually("repaired publication recovered", move || async move {
        host.volumes_in_use_synced().ok()
    })
    .await;
    Bridge::unpublish_direct(&h, &uid).await;
    assert_eq!(called(&plugin.mock, "NodeUnpublishVolume", "h-bad"), 1);
    assert!(!file.exists());
    h.shutdown();
    b.stop().await;
}

/// RC16FC-05-R10-04. Only the driver/hash and the live stage survive.
/// Retain the matching stored name, release the unrelated stale name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_04_unrecorded_stage_keeps_its_stored_name() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("hash", "pv-hash", REC, "h-hash", |_| {}).await;
    let p = b.create_pod(pod("hash-a", NODE, "hash", false)).await;
    let c = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, &p.metadata.uid, &c)
        .await
        .unwrap();
    b.node_csi.shutdown();
    lose_target_mount(&b.rec.mock, "h-hash", &target).await;
    std::fs::remove_dir_all(target.parent().unwrap()).unwrap();
    let root = b.data.join("kubelet");
    let dir = rk_volume_manager::KubeletPaths::new(csi_root(&root)).csi_global_dir(REC, "h-hash");
    std::fs::remove_file(dir.join("vol_data.json")).unwrap();
    let name = format!("kubernetes.io/csi/{REC}^h-hash");
    Box::pin(seed_status_node(
        &b,
        &[name.clone(), format!("kubernetes.io/csi/{REC}^stale")],
    ))
    .await;
    let h = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let vm =
        HostVolumeManager::new(&root, false).with_csi(Arc::clone(&h) as Arc<dyn CsiVolumeHost>);
    let host = &h;
    eventually("stage scan", move || async move {
        host.volumes_in_use_synced().ok()
    })
    .await;
    Box::pin(status_sync(&b, &vm)).await;
    assert_eq!(
        stored_in_use(&b).await,
        [name],
        "lost the unrecorded stage from node status"
    );
    assert_eq!(called(&b.rec.mock, "NodeUnstageVolume", "h-hash"), 0);
    b.mounts.apply(&MountEvent::Unstaged {
        volume_id: "h-hash".into(),
        path: dir.join("globalmount").to_string_lossy().into_owned(),
    });
    Box::pin(status_sync(&b, &vm)).await;
    assert!(stored_in_use(&b).await.is_empty());
    h.shutdown();
    b.stop().await;
}

/// RC16FC-05-R10-01. An attached publish-only device must appear in
/// a successful in-use report before its first NodePublishVolume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_01_publish_only_waits_for_reflected_use() {
    let b = Box::pin(Bridge::start()).await;
    create_csi_driver(&b, ATT_IU, true, false).await;
    let plugin = b.install_with_caps(ATT_IU, Vec::new()).await;
    b.bind("first", "pv-first", ATT_IU, "h-first", |_| {}).await;
    let p = b.create_pod(pod("first-app", NODE, "first", false)).await;
    let va = rk_volume_binding::volume_attachment_name("h-first", ATT_IU, NODE);
    set_attachment(&b, &va, true, "1").await;
    let unique = format!("kubernetes.io/csi/{ATT_IU}^h-first");
    let remote = &b.remote;
    let name = &unique;
    eventually("attached on node", move || async move {
        let n = Box::pin(remote.get_typed::<NodeObj>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            &GetOptions::default(),
        ))
        .await
        .ok()?;
        n.0.status
            .volumes_attached
            .iter()
            .any(|a| a.name == *name)
            .then_some(())
    })
    .await;
    let c = b.planned_csi(&p).await;
    let host = &b.node_csi;
    host.mark_volumes_reported_in_use(&[]);
    let (h, uid) = (Arc::clone(host), p.metadata.uid.clone());
    let first = tokio::spawn(async move { Bridge::publish_direct(&h, &uid, &c).await });
    eventually("desire reportable", move || async move {
        in_use(host, ATT_IU, "h-first").then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        called(&plugin.mock, "NodePublishVolume", "h-first"),
        0,
        "publish-only device used before reflected report"
    );
    host.mark_volumes_reported_in_use(&[unique]);
    first.await.unwrap().unwrap();
    assert_eq!(applied(&plugin.mock, "h-first"), (0, 1));
    b.stop().await;
}

const INLINE_R12: &str = "inline-r12.csi.example.com";

async fn inline_driver(b: &Bridge, policy: &str) -> Plugin {
    let driver = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: INLINE_R12.into(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            volume_lifecycle_modes: vec!["Ephemeral".into()],
            fs_group_policy: Some(policy.into()),
            requires_republish: Some(true),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    Box::pin(
        b.remote
            .create_typed(&admin(), &driver, &CreateOptions::default()),
    )
    .await
    .unwrap();
    b.install_with_caps(INLINE_R12, Vec::new()).await
}

fn with_inline(mut p: Pod, secret: bool) -> Pod {
    p.spec.volumes.insert(
        0,
        Volume {
            name: "inline".into(),
            volume_source: VolumeSource {
                csi: Some(Box::new(rk_api_core::CSIVolumeSource {
                    driver: INLINE_R12.into(),
                    fs_type: Some("ext4".into()),
                    node_publish_secret_ref: secret.then(|| {
                        Box::new(rk_api_core::LocalObjectReference {
                            name: "inline-pub".into(),
                        })
                    }),
                    ..Default::default()
                })),
                ..VolumeSource::default()
            },
        },
    );
    p.spec.containers.as_mut().unwrap()[0]
        .volume_mounts
        .push(VolumeMount {
            name: "inline".into(),
            mount_path: "/inline".into(),
            ..VolumeMount::default()
        });
    p
}

/// RC16FC-05-R10-08. Pod settings are independent of volume order.
/// A delegated PVC gets its group and the inline driver retains its policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_08_inline_first_preserves_the_delegated_pvc_group() {
    let b = Box::pin(Bridge::start()).await;
    let _inline = inline_driver(&b, "None").await;
    for claim in ["inline-first", "inline-last"] {
        b.bind(claim, &format!("pv-{claim}"), VMG, claim, |_| {})
            .await;
        let mut p = with_inline(
            with_fs_group(pod(claim, NODE, claim, false), 1234, Some("OnRootMismatch")),
            false,
        );
        if claim == "inline-last" {
            p.spec.volumes.reverse();
        }
        let p = b.create_pod(p).await;
        let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
        let vols = b.setup(&p.metadata.uid, plans).await;
        let stage = b.vmg.mock.stage_requests();
        let publish = b.vmg.mock.publish_requests();
        assert_eq!(applied(&b.vmg.mock, claim), (1, 1));
        for cap in stage
            .iter()
            .filter(|r| r.volume_id == claim)
            .map(|r| r.volume_capability.as_ref())
            .chain(
                publish
                    .iter()
                    .filter(|r| r.volume_id == claim)
                    .map(|r| r.volume_capability.as_ref()),
            )
        {
            assert_eq!(
                cap.unwrap().as_mount().unwrap().volume_mount_group,
                "1234",
                "{claim} lost the delegated group"
            );
        }
        assert_eq!(mode(&vols.paths["inline"].join("child")), 0o600);
        b.teardown(&p.metadata.uid).await;
    }
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_08_inline_ownership_uses_the_drivers_policy() {
    let b = Box::pin(Bridge::start()).await;
    let _inline = inline_driver(&b, "File").await;
    for (name, policy, read_only, expected) in [
        ("file", "File", false, 0o660),
        ("ro", "File", true, 0o600),
        ("none", "None", false, 0o600),
    ] {
        if policy == "None" {
            Box::pin(set_fs_group_policy(&b, INLINE_R12, policy)).await;
        }
        let mut p = with_inline(
            with_fs_group(
                pod(name, NODE, "unused", false),
                rustix::process::getegid().as_raw(),
                None,
            ),
            false,
        );
        p.spec.volumes.truncate(1);
        p.spec.volumes[0]
            .volume_source
            .csi
            .as_mut()
            .unwrap()
            .read_only = Some(read_only);
        p.spec.containers.as_mut().unwrap()[0]
            .volume_mounts
            .retain(|m| m.name == "inline");
        let p = b.create_pod(p).await;
        let plans = plan_volumes(&p, &b.sources(&p).await, &PodRuntimeFacts::default()).unwrap();
        let vols = b.setup(&p.metadata.uid, plans).await;
        assert_eq!(
            mode(&vols.paths["inline"].join("child")),
            expected,
            "inline {name} ownership"
        );
        b.teardown(&p.metadata.uid).await;
    }
    b.stop().await;
}

async fn refresh_inline(b: &Bridge, p: &Pod, host: &Arc<NodeCsi>) {
    let sources = b.sources(p).await;
    assert!(matches!(
        sources.claims.get("waiting"),
        Some(ClaimSource::Pending(_))
    ));
    let plans =
        rk_kubelet::volumes::plan_resolved_csi_volumes(p, &sources, &PodRuntimeFacts::default())
            .unwrap();
    let uid = p.metadata.uid.clone();
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false)
        .with_csi(Arc::clone(host) as Arc<dyn CsiVolumeHost>);
    tokio::task::spawn_blocking(move || vm.refresh_csi(&uid, &plans))
        .await
        .unwrap()
        .unwrap();
}

/// RC16FC-05-R10-09. A waiting PVC cannot suppress an existing inline
/// publication's independent refresh. The fallback never starts a mount.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r12_09_waiting_claim_allows_existing_inline_secret_refresh() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = inline_driver(&b, "File").await;
    b.put_secret("inline-pub", &[("token", "first")]).await;
    let p = b
        .create_pod(with_inline(
            pod("waiting-app", NODE, "waiting", false),
            true,
        ))
        .await;
    let uid = &p.metadata.uid;
    let host = &b.node_csi;
    refresh_inline(&b, &p, host).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        plugin.mock.publish_requests().is_empty(),
        "fallback made a first publication"
    );
    let mut only = p.clone();
    only.spec.volumes.truncate(1);
    let inline = planned_volume(&b, &only, "inline").await;
    publish_all(host, uid, &[("inline", &inline)])
        .await
        .unwrap();
    let rotated = |expected: &str| {
        plugin
            .mock
            .publish_requests()
            .last()
            .and_then(|req| req.secrets.get("token"))
            .is_some_and(|s| s == expected)
    };
    assert!(rotated("first"));
    b.put_secret("inline-pub", &[("token", "second")]).await;
    refresh_inline(&b, &p, host).await;
    eventually("existing inline refresh while a claim waits", || async {
        rotated("second").then_some(())
    })
    .await;
    let restarted = b.restart_node_csi(INLINE_R12).await;
    // The kubelet calls this synchronous host interface on a blocking worker.
    let (probe, owner, volume) = (
        Arc::clone(&restarted),
        p.metadata.uid.clone(),
        inline.clone(),
    );
    tokio::task::spawn_blocking(move || {
        assert!(probe.has_publication(&owner, "inline", &volume));
        let mut other = volume.clone();
        other.volume_handle.push_str("-other");
        assert!(!probe.has_publication(&owner, "inline", &other));
        let mut other = volume;
        other.driver.push_str("-other");
        assert!(!probe.has_publication(&owner, "inline", &other));
    })
    .await
    .unwrap();
    b.put_secret("inline-pub", &[("token", "third")]).await;
    refresh_inline(&b, &p, &restarted).await;
    eventually("reconstructed inline refresh", || async {
        rotated("third").then_some(())
    })
    .await;
    assert_eq!(applied(&plugin.mock, &inline.volume_handle), (0, 1));
    assert_eq!(
        called(&plugin.mock, "NodeUnpublishVolume", &inline.volume_handle),
        0
    );
    restarted.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r13_03_missing_journal_keeps_status_until_repaired() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("lost", "pv-lost", PUB, "h-lost", |_| {}).await;
    let p = b.create_pod(pod("lost-a", NODE, "lost", false)).await;
    let c = b.planned_csi(&p).await;
    let uid = p.metadata.uid.clone();
    let target = Bridge::publish_direct(&b.node_csi, &uid, &c).await.unwrap();
    b.node_csi.shutdown();
    delete_pod_now(&b, "lost-a").await;
    let file = target.parent().unwrap().join("vol_data.json");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let name = format!("kubernetes.io/csi/{PUB}^h-lost");
    Box::pin(seed_status_node(&b, std::slice::from_ref(&name))).await;
    let h = Arc::new(start_node_csi(
        &b.handle,
        &b.data,
        b.node_csi.driver().expect("built-in driver").clone(),
        &b.mounts,
    ));
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false)
        .with_csi(Arc::clone(&h) as Arc<dyn CsiVolumeHost>);
    let (host, u) = (Arc::clone(&h), uid.clone());
    let result = tokio::task::spawn_blocking(move || host.unpublish(&u))
        .await
        .unwrap();
    Box::pin(status_sync(&b, &vm)).await;
    assert_eq!(
        stored_in_use(&b).await,
        [name],
        "dropped usage of unattributed live mount"
    );
    assert!(result.is_err());
    assert_eq!(called(&plugin.mock, "NodeUnpublishVolume", "h-lost"), 0);
    std::fs::write(&file, bytes).unwrap();
    let host = &h;
    eventually("repaired publication", move || async move {
        host.volumes_in_use_synced().ok()
    })
    .await;
    Bridge::unpublish_direct(&h, &uid).await;
    assert_eq!(called(&plugin.mock, "NodeUnpublishVolume", "h-lost"), 1);
    Box::pin(status_sync(&b, &vm)).await;
    assert!(stored_in_use(&b).await.is_empty());
    h.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r13_04_incomplete_scan_blocks_a_second_pv() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("one", "pv-one", PUB, "shared", |_| {}).await;
    b.bind("two", "pv-two", PUB, "shared", |_| {}).await;
    let x = b.create_pod(pod("one-a", NODE, "one", false)).await;
    let y = b.create_pod(pod("two-b", NODE, "two", false)).await;
    let a = b.planned_csi(&x).await;
    let z = b.planned_csi(&y).await;
    let target = Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &a)
        .await
        .unwrap();
    b.node_csi.shutdown();
    let file = target.parent().unwrap().join("vol_data.json");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let h = b.restart_node_csi(PUB).await;
    assert!(
        Bridge::publish_direct(&h, &y.metadata.uid, &z)
            .await
            .is_err(),
        "second PV admitted during incomplete scan"
    );
    assert_eq!(called(&plugin.mock, "NodePublishVolume", "shared"), 1);
    std::fs::remove_dir(&file).unwrap();
    std::fs::write(&file, bytes).unwrap();
    let host = &h;
    eventually("repaired reservation", move || async move {
        host.volumes_in_use_synced().ok()
    })
    .await;
    assert!(
        Bridge::publish_direct(&h, &y.metadata.uid, &z)
            .await
            .is_err()
    );
    depart(&b, &["one-a"]).await;
    Bridge::unpublish_direct(&h, &x.metadata.uid).await;
    Bridge::publish_direct(&h, &y.metadata.uid, &z)
        .await
        .unwrap();
    Bridge::unpublish_direct(&h, &y.metadata.uid).await;
    h.shutdown();
    b.stop().await;
}

// Model adoption immediately before the status writer asks about unresolved hashes.
#[derive(Debug, Default)]
struct AdoptingStage(std::sync::atomic::AtomicBool);

impl CsiVolumeHost for AdoptingStage {
    fn publish(
        &self,
        _: &str,
        _: &[(&str, &CsiVolume)],
    ) -> Result<BTreeMap<String, PathBuf>, rk_kubelet::error::Error> {
        Ok(BTreeMap::new())
    }
    fn unpublish(&self, _: &str) -> Result<(), rk_kubelet::error::Error> {
        Ok(())
    }
    fn volumes_in_use(&self) -> Vec<String> {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            vec![format!("kubernetes.io/csi/{REC}^adopted")]
        } else {
            Vec::new()
        }
    }
    fn retain_unrecorded(&self, _: &[String], _: &mut Vec<String>) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r13_10_adoption_during_status_keeps_the_stage() {
    let b = Box::pin(Bridge::start()).await;
    let name = format!("kubernetes.io/csi/{REC}^adopted");
    Box::pin(seed_status_node(&b, std::slice::from_ref(&name))).await;
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false)
        .with_csi(Arc::new(AdoptingStage::default()));
    Box::pin(status_sync(&b, &vm)).await;
    assert_eq!(
        stored_in_use(&b).await,
        [name],
        "lost continuously mounted stage during adoption"
    );
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r13_01_pending_pvc_stays_mounted_during_inline_refresh() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = inline_driver(&b, "None").await;
    b.put_secret("inline-pub", &[("token", "first")]).await;
    b.bind("waiting", "pv-waiting", REC, "mixed", |_| {}).await;
    let p = b
        .create_pod(with_inline(pod("mixed-app", NODE, "waiting", false), true))
        .await;
    let uid = p.metadata.uid.clone();
    let inline = planned_volume(&b, &p, "inline").await;
    let pvc = planned_volume(&b, &p, "data").await;
    let all = [("inline", &inline), ("data", &pvc)];
    publish_all(&b.node_csi, &uid, &all).await.unwrap();
    let h = b.restart_node_csi(INLINE_R12).await;
    b.put_secret("inline-pub", &[("token", "second")]).await;
    // Only the fresh worker's PVC lookup is pending. Inventory still
    // observes the original pod and the bound volume.
    let mut sources = b.sources(&p).await;
    sources.claims.insert(
        "waiting".into(),
        ClaimSource::Pending("waiting for binding".into()),
    );
    let plans =
        rk_kubelet::volumes::plan_resolved_csi_volumes(&p, &sources, &PodRuntimeFacts::default())
            .unwrap();
    let vm = HostVolumeManager::new(&b.data.join("kubelet"), false)
        .with_csi(Arc::clone(&h) as Arc<dyn CsiVolumeHost>);
    let owner = uid.clone();
    tokio::task::spawn_blocking(move || vm.refresh_csi(&owner, &plans))
        .await
        .unwrap()
        .unwrap();
    eventually("inline refresh", || async {
        plugin
            .mock
            .publish_requests()
            .last()
            .is_some_and(|r| r.secrets.get("token").is_some_and(|v| v == "second"))
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(called(&b.rec.mock, "NodeUnpublishVolume", "mixed"), 0);
    publish_all(&h, &uid, &all).await.unwrap();
    depart(&b, &["mixed-app"]).await;
    unpublish_eventually(&h, &uid).await;
    assert_eq!(called(&b.rec.mock, "NodeUnpublishVolume", "mixed"), 1);
    h.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r14_04_withheld_unstage_keeps_known_uid() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("held", "pv-held", REC, "h-held", |_| {}).await;
    let x = b.create_pod(pod("held-one", NODE, "held", false)).await;
    let y = b.create_pod(pod("held-two", NODE, "held", false)).await;
    let first = b.planned_csi(&x).await;
    let same = b.planned_csi(&y).await;
    assert!(!first.pv_uid.is_empty());
    assert_eq!(first.pv_uid, same.pv_uid);
    let mock = &b.rec.mock;
    Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &first)
        .await
        .unwrap();
    mock.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    Bridge::unpublish_direct(&b.node_csi, &x.metadata.uid).await;
    eventually("withheld unstage", || async {
        (called(mock, "NodeUnstageVolume", "h-held") > 0).then_some(())
    })
    .await;
    let mut changed = same.clone();
    changed.pv_uid.push_str("-recreated");
    let err = Bridge::publish_direct(&b.node_csi, &y.metadata.uid, &changed)
        .await
        .unwrap_err();
    assert!(err.contains("in use"), "{err}");
    assert_eq!(called(mock, "NodePublishVolume", "h-held"), 1);
    Bridge::publish_direct(&b.node_csi, &y.metadata.uid, &same)
        .await
        .unwrap();
    assert_eq!(called(mock, "NodePublishVolume", "h-held"), 2);
    mock.clear_faults();
    Bridge::unpublish_direct(&b.node_csi, &y.metadata.uid).await;
    eventually("released", || async {
        (!in_use(&b.node_csi, REC, "h-held")).then_some(())
    })
    .await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r14_03_unnamed_pending_holder_cannot_choose_another_pv() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("ka", "pv-ka", PUB, "h-constraint", |_| {}).await;
    b.bind("ub", "pv-ub", PUB, "h-constraint", |_| {}).await;
    let x = b.create_pod(pod("known-a", NODE, "ka", false)).await;
    let y = b.create_pod(pod("unknown-b", NODE, "ub", false)).await;
    let a = b.planned_csi(&x).await;
    let other = b.planned_csi(&y).await;
    let target = Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &a)
        .await
        .unwrap();
    b.node_csi.shutdown();
    let mut j = rk_volume_manager::VolData::load(target.parent().unwrap())
        .unwrap()
        .unwrap();
    j.pv_name.clear();
    j.spec_vol_id.clone_from(&other.pv_name);
    j.pod_uid.clone_from(&y.metadata.uid);
    j.state = rk_volume_manager::JournalState::Pending;
    let paths = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")));
    let path = paths.csi_publish_target(
        &rk_volume_manager::PodUid::new(&y.metadata.uid).unwrap(),
        &other.pv_name,
    );
    std::fs::create_dir_all(&path).unwrap();
    j.store(path.parent().unwrap()).unwrap();
    let host = b.restart_node_csi(PUB).await;
    assert!(
        Bridge::publish_direct(&host, &y.metadata.uid, &other)
            .await
            .unwrap_err()
            .contains("in use")
    );
    assert_eq!(called(&plugin.mock, "NodePublishVolume", "h-constraint"), 1);
    Bridge::unpublish_direct(&host, &y.metadata.uid).await;
    assert!(
        Bridge::publish_direct(&host, &y.metadata.uid, &other)
            .await
            .is_err()
    );
    Bridge::unpublish_direct(&host, &x.metadata.uid).await;
    Bridge::publish_direct(&host, &y.metadata.uid, &other)
        .await
        .unwrap();
    Bridge::unpublish_direct(&host, &y.metadata.uid).await;
    host.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r15_01_cold_restart_preserves_pv_uid_across_withheld_unstage() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("held-cold", "pv-held-cold", REC, "h-held-cold", |_| {})
        .await;
    let x = b
        .create_pod(pod("held-cold-one", NODE, "held-cold", false))
        .await;
    let y = b
        .create_pod(pod("held-cold-two", NODE, "held-cold", false))
        .await;
    let first = b.planned_csi(&x).await;
    let same = b.planned_csi(&y).await;
    assert!(!first.pv_uid.is_empty());
    assert_eq!(first.pv_uid, same.pv_uid);
    let mock = &b.rec.mock;
    Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &first)
        .await
        .unwrap();
    mock.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    Bridge::unpublish_direct(&b.node_csi, &x.metadata.uid).await;
    eventually("withheld unstage before restart", || async {
        (called(mock, "NodeUnstageVolume", "h-held-cold") > 0).then_some(())
    })
    .await;
    b.node_csi.shutdown();

    // Cold restart with the staged global journal still on disk.
    let host = b.restart_node_csi(REC).await;
    let mut changed = same.clone();
    changed.pv_uid.push_str("-recreated");
    let err = Bridge::publish_direct(&host, &y.metadata.uid, &changed)
        .await
        .unwrap_err();
    assert!(err.contains("in use"), "{err}");
    assert_eq!(
        called(mock, "NodePublishVolume", "h-held-cold"),
        1,
        "recreated PV UID published onto held stage after cold restart"
    );

    // Same-incarnation PV UID still succeeds through the kept stage.
    Bridge::publish_direct(&host, &y.metadata.uid, &same)
        .await
        .unwrap();
    assert_eq!(called(mock, "NodePublishVolume", "h-held-cold"), 2);
    depart(&b, &["held-cold-one", "held-cold-two"]).await;
    mock.clear_faults();
    Bridge::unpublish_direct(&host, &y.metadata.uid).await;
    eventually("released after cold restart", || async {
        (!in_use(&host, REC, "h-held-cold")).then_some(())
    })
    .await;
    host.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r15_02_unnamed_holder_blocks_non_holder_until_departure() {
    let b = Box::pin(Bridge::start()).await;
    let plugin = b.install_with_caps(PUB, Vec::new()).await;
    b.bind("ka2", "pv-ka2", PUB, "h-mixed-nh", |_| {}).await;
    b.bind("ub2", "pv-ub2", PUB, "h-mixed-nh", |_| {}).await;
    let x = b.create_pod(pod("mixed-x", NODE, "ka2", false)).await;
    let y = b.create_pod(pod("mixed-y", NODE, "ub2", false)).await;
    let z = b.create_pod(pod("mixed-z", NODE, "ka2", false)).await;
    let a = b.planned_csi(&x).await;
    let other = b.planned_csi(&y).await;
    let third = b.planned_csi(&z).await;
    let target = Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &a)
        .await
        .unwrap();
    b.node_csi.shutdown();

    let mut j = rk_volume_manager::VolData::load(target.parent().unwrap())
        .unwrap()
        .unwrap();
    j.pv_name.clear();
    j.pv_uid.clear();
    j.spec_vol_id.clone_from(&other.pv_name);
    j.pod_uid.clone_from(&y.metadata.uid);
    j.state = rk_volume_manager::JournalState::Pending;
    let paths = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")));
    let path = paths.csi_publish_target(
        &rk_volume_manager::PodUid::new(&y.metadata.uid).unwrap(),
        &other.pv_name,
    );
    std::fs::create_dir_all(&path).unwrap();
    j.store(path.parent().unwrap()).unwrap();

    let host = b.restart_node_csi(PUB).await;
    // Non-holder z on pv-ka2 must be held while unnamed holder y is live.
    let err = Bridge::publish_direct(&host, &z.metadata.uid, &third)
        .await
        .unwrap_err();
    assert!(
        err.contains("unverified holder") || err.contains("in use"),
        "unexpected error: {err}"
    );
    assert_eq!(called(&plugin.mock, "NodePublishVolume", "h-mixed-nh"), 1);
    assert!(
        Bridge::publish_direct(&host, &y.metadata.uid, &other)
            .await
            .is_err()
    );

    // Once unnamed holder y departs, non-holder z on pv-ka2 succeeds.
    Bridge::unpublish_direct(&host, &y.metadata.uid).await;
    Bridge::publish_direct(&host, &z.metadata.uid, &third)
        .await
        .unwrap();
    assert_eq!(called(&plugin.mock, "NodePublishVolume", "h-mixed-nh"), 2);
    Bridge::unpublish_direct(&host, &x.metadata.uid).await;
    Bridge::unpublish_direct(&host, &z.metadata.uid).await;
    host.shutdown();
    b.stop().await;
}

async fn delete_pv_for_recreation(b: &Bridge, claim_name: &str, pv_name: &str) {
    drop(
        b.remote
            .delete_typed::<PvcObj>(
                &admin(),
                NamespaceScope::namespaced(NS),
                claim_name,
                &DeleteOptions::default(),
            )
            .await,
    );
    if let Ok(mut pvc) = Box::pin(b.remote.get_typed::<PvcObj>(
        &admin(),
        NamespaceScope::namespaced(NS),
        claim_name,
        &GetOptions::default(),
    ))
    .await
    {
        if !pvc.0.metadata.finalizers.is_empty() {
            pvc.0.metadata.finalizers.clear();
            drop(
                Box::pin(
                    b.remote
                        .update_typed(&admin(), &pvc, &UpdateOptions::default()),
                )
                .await,
            );
        }
    }
    Box::pin(b.remote.delete_typed::<PvObj>(
        &admin(),
        NamespaceScope::Cluster,
        pv_name,
        &DeleteOptions::default(),
    ))
    .await
    .expect("delete persistentvolume");
    let r = &b.remote;
    Box::pin(eventually(
        &format!("PV {pv_name} deleted"),
        move || async move {
            match Box::pin(r.get_typed::<PvObj>(
                &admin(),
                NamespaceScope::Cluster,
                pv_name,
                &GetOptions::default(),
            ))
            .await
            {
                Err(_) => Some(()),
                Ok(mut pv) => {
                    if !pv.0.metadata.finalizers.is_empty() {
                        pv.0.metadata.finalizers.clear();
                        drop(
                            Box::pin(r.update_typed(&admin(), &pv, &UpdateOptions::default()))
                                .await,
                        );
                    }
                    None
                }
            }
        },
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r16_01_legacy_global_conserves_pod_uid_across_two_cold_restarts() {
    let b = Box::pin(Bridge::start()).await;
    b.bind("r16-cold-a", "pv-r16-cold", REC, "h-r16-cold", |_| {})
        .await;
    let x = b
        .create_pod(pod("r16-cold-x", NODE, "r16-cold-a", false))
        .await;
    let first = b.planned_csi(&x).await;
    assert!(!first.pv_uid.is_empty());
    let orig_uid = first.pv_uid.clone();
    let mock = &b.rec.mock;
    Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &first)
        .await
        .unwrap();
    b.node_csi.shutdown();

    // Simulate a legacy rkFormat=1 global stage (no rkPvUID) while keeping
    // pod x's known UID on disk.
    let paths = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")));
    let gdir = paths.csi_global_dir(REC, "h-r16-cold");
    let mut g = rk_volume_manager::VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g.pv_uid, orig_uid);
    g.pv_uid.clear();
    g.store(&gdir).unwrap();
    assert!(
        rk_volume_manager::VolData::load(&gdir)
            .unwrap()
            .unwrap()
            .pv_uid
            .is_empty()
    );

    // Cold restart #1: unpublish final pod x while NodeUnstageVolume is withheld.
    mock.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let host1 = b.restart_node_csi(REC).await;
    depart(&b, &["r16-cold-x"]).await;
    Bridge::unpublish_direct(&host1, &x.metadata.uid).await;
    eventually("withheld unstage after legacy global restart", || async {
        (called(mock, "NodeUnstageVolume", "h-r16-cold") > 0).then_some(())
    })
    .await;
    host1.shutdown();

    // Cold restart #2: pod x's journal is gone; only the global TearingDown
    // journal remains, and it must have conserved orig_uid.
    let host2 = b.restart_node_csi(REC).await;
    Box::pin(delete_pv_for_recreation(&b, "r16-cold-a", "pv-r16-cold")).await;
    b.bind("r16-cold-b", "pv-r16-cold", REC, "h-r16-cold", |_| {})
        .await;
    let z = b
        .create_pod(pod("r16-cold-z", NODE, "r16-cold-b", false))
        .await;
    let recreated = b.planned_csi(&z).await;
    assert_ne!(recreated.pv_uid, orig_uid);

    let err = Bridge::publish_direct(&host2, &z.metadata.uid, &recreated)
        .await
        .unwrap_err();
    assert!(err.contains("in use"), "unexpected error: {err}");
    assert_eq!(
        called(mock, "NodePublishVolume", "h-r16-cold"),
        1,
        "recreated PV published onto held stage after legacy global lost last pod"
    );
    let g_after = rk_volume_manager::VolData::load(&gdir).unwrap().unwrap();
    assert_eq!(g_after.format, 1);
    assert_eq!(g_after.state, rk_volume_manager::JournalState::TearingDown);
    assert_eq!(g_after.pv_uid, orig_uid);

    // Clearing unstage faults while pod z (recreated PV uid-2) stays assigned
    // to the node must still unstage the old uid-1 held stage and let pod z mount.
    mock.clear_faults();
    eventually(
        "held stage released while recreated pod z is assigned",
        || async { (!in_use(&host2, REC, "h-r16-cold")).then_some(()) },
    )
    .await;
    Bridge::publish_direct(&host2, &z.metadata.uid, &recreated)
        .await
        .unwrap();
    assert_eq!(called(mock, "NodePublishVolume", "h-r16-cold"), 2);
    depart(&b, &["r16-cold-z"]).await;
    Bridge::unpublish_direct(&host2, &z.metadata.uid).await;
    host2.shutdown();
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r16_02_legacy_global_same_uid_successor_and_live_republish() {
    let b = Box::pin(Bridge::start()).await;
    let paths = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")));
    let mock = &b.rec.mock;

    // Arm 1: legacy global + known pod -> unpublish with withheld unstage ->
    // 2nd cold restart still admits the same-UID successor and releases cleanly.
    b.bind("r16-same", "pv-r16-same", REC, "h-r16-same", |_| {})
        .await;
    let x = b
        .create_pod(pod("r16-same-x", NODE, "r16-same", false))
        .await;
    let first = b.planned_csi(&x).await;
    let orig_uid = first.pv_uid.clone();
    Bridge::publish_direct(&b.node_csi, &x.metadata.uid, &first)
        .await
        .unwrap();
    b.node_csi.shutdown();

    let gdir = paths.csi_global_dir(REC, "h-r16-same");
    let mut g = rk_volume_manager::VolData::load(&gdir).unwrap().unwrap();
    g.pv_uid.clear();
    g.store(&gdir).unwrap();

    mock.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "held", 100);
    let host1 = b.restart_node_csi(REC).await;
    depart(&b, &["r16-same-x"]).await;
    Bridge::unpublish_direct(&host1, &x.metadata.uid).await;
    eventually("withheld unstage for same-uid arm", || async {
        (called(mock, "NodeUnstageVolume", "h-r16-same") > 0).then_some(())
    })
    .await;
    host1.shutdown();

    let host2 = b.restart_node_csi(REC).await;
    assert_eq!(
        rk_volume_manager::VolData::load(&gdir)
            .unwrap()
            .unwrap()
            .pv_uid,
        orig_uid
    );
    let y = b
        .create_pod(pod("r16-same-y", NODE, "r16-same", false))
        .await;
    let same = b.planned_csi(&y).await;
    assert_eq!(orig_uid, same.pv_uid);
    Bridge::publish_direct(&host2, &y.metadata.uid, &same)
        .await
        .unwrap();
    assert_eq!(called(mock, "NodePublishVolume", "h-r16-same"), 2);
    depart(&b, &["r16-same-y"]).await;
    mock.clear_faults();
    Bridge::unpublish_direct(&host2, &y.metadata.uid).await;
    eventually("same-uid stage released", || async {
        (!in_use(&host2, REC, "h-r16-same")).then_some(())
    })
    .await;
    host2.shutdown();

    // Arm 2: live same-ID republish over legacy global + legacy pod journals
    // durably promotes rkPvUID into both journals while keeping rkFormat = 1.
    b.bind("r16-live", "pv-r16-live", REC, "h-r16-live", |_| {})
        .await;
    let p = b
        .create_pod(pod("r16-live-p", NODE, "r16-live", false))
        .await;
    let live_spec = b.planned_csi(&p).await;
    let live_uid = live_spec.pv_uid.clone();
    let host3 = b.restart_node_csi(REC).await;
    let target = Bridge::publish_direct(&host3, &p.metadata.uid, &live_spec)
        .await
        .unwrap();
    host3.shutdown();

    let lgdir = paths.csi_global_dir(REC, "h-r16-live");
    let lpdir = target.parent().unwrap().to_owned();
    let mut lg = rk_volume_manager::VolData::load(&lgdir).unwrap().unwrap();
    lg.pv_uid.clear();
    lg.store(&lgdir).unwrap();
    let mut lp = rk_volume_manager::VolData::load(&lpdir).unwrap().unwrap();
    lp.pv_uid.clear();
    lp.store(&lpdir).unwrap();

    let host4 = b.restart_node_csi(REC).await;
    Bridge::publish_direct(&host4, &p.metadata.uid, &live_spec)
        .await
        .unwrap();
    let lg_after = rk_volume_manager::VolData::load(&lgdir).unwrap().unwrap();
    let lp_after = rk_volume_manager::VolData::load(&lpdir).unwrap().unwrap();
    assert_eq!(lg_after.format, 1);
    assert_eq!(lg_after.pv_uid, live_uid);
    assert_eq!(lp_after.format, 1);
    assert_eq!(lp_after.pv_uid, live_uid);
    Bridge::unpublish_direct(&host4, &p.metadata.uid).await;
    host4.shutdown();
    b.stop().await;
}

/// A clean, holder-free restart must retire a stale reservation even while
/// an assigned Pod wants the new incarnation of the same PV and handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_r16_03_pending_stage_retires_while_only_the_recreated_pv_is_wanted() {
    const HANDLE: &str = "h-pending-release";
    const NAME: &str = "pv-pending-release";
    let b = Box::pin(Bridge::start()).await;
    b.bind("old-pending", NAME, REC, HANDLE, |_| {}).await;
    let old = b
        .create_pod(pod("old-worker", NODE, "old-pending", false))
        .await;
    let first = b.planned_csi(&old).await;
    let driver = &b.rec.mock;
    Bridge::publish_direct(&b.node_csi, &old.metadata.uid, &first)
        .await
        .unwrap();
    driver.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "retain stage", 100);
    depart(&b, &["old-worker"]).await;
    Bridge::unpublish_direct(&b.node_csi, &old.metadata.uid).await;
    eventually("old stage withheld", || async {
        (called(driver, "NodeUnstageVolume", HANDLE) > 0).then_some(())
    })
    .await;
    b.node_csi.shutdown();

    // Model a crash after the named legacy stage obtained a provisional UID.
    // There are no holder journals, and no other unresolved directories at boot.
    let paths = rk_volume_manager::KubeletPaths::new(csi_root(&b.data.join("kubelet")));
    let dir = paths.csi_global_dir(REC, HANDLE);
    let mut stage = rk_volume_manager::VolData::load(&dir).unwrap().unwrap();
    assert_eq!(stage.pv_uid, first.pv_uid);
    assert!(!first.pv_uid.is_empty());
    stage.pending_pv_uid = std::mem::take(&mut stage.pv_uid);
    stage.state = rk_volume_manager::JournalState::Complete;
    stage.store(&dir).unwrap();
    Box::pin(delete_pv_for_recreation(&b, "old-pending", NAME)).await;
    b.bind("new-pending", NAME, REC, HANDLE, |_| {}).await;
    let next = b
        .create_pod(pod("new-worker", NODE, "new-pending", false))
        .await;
    let second = b.planned_csi(&next).await;
    assert_ne!(first.pv_uid, second.pv_uid);
    assert!(!second.pv_uid.is_empty());

    let host = b.restart_node_csi(REC).await;
    let err = Bridge::publish_direct(&host, &next.metadata.uid, &second)
        .await
        .unwrap_err();
    assert!(err.contains("in use"), "unexpected refusal: {err}");
    assert_eq!(called(driver, "NodePublishVolume", HANDLE), 1);
    assert!(in_use(&host, REC, HANDLE));
    let attempts = called(driver, "NodeUnstageVolume", HANDLE);
    driver.clear_faults();
    eventually(
        "unowned pending stage to retire while the recreated PV stays wanted",
        || async {
            (called(driver, "NodeUnstageVolume", HANDLE) > attempts && !in_use(&host, REC, HANDLE))
                .then_some(())
        },
    )
    .await;
    assert!(rk_volume_manager::VolData::load(&dir).unwrap().is_none());
    assert_eq!(called(driver, "NodePublishVolume", HANDLE), 1);
    Bridge::publish_direct(&host, &next.metadata.uid, &second)
        .await
        .unwrap();
    assert_eq!(called(driver, "NodePublishVolume", HANDLE), 2);
    let fresh = rk_volume_manager::VolData::load(&dir).unwrap().unwrap();
    assert!(fresh.pending_pv_uid.is_empty());
    assert_eq!(fresh.pv_uid, second.pv_uid);
    depart(&b, &["new-worker"]).await;
    Bridge::unpublish_direct(&host, &next.metadata.uid).await;
    host.shutdown();
    b.stop().await;
}

/// F-325. A joined worker starts with no built-in driver after a reboot.
/// No mock mounts are added to its fresh mount table. The pod disappeared
/// from the API while it was down and its external driver still has both
/// operations. Only the journals link this worker to the old publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_only_worker_reclaims_a_deleted_pod_without_another_setup() {
    use rustkube_server_single::csi::LocalCsi;

    const HANDLE: &str = "h-external-reboot";
    let b = Box::pin(Bridge::start()).await;
    b.bind("ext", "pv-ext", REC, HANDLE, |_| {}).await;
    let p = b.create_pod(pod("ext-old", NODE, "ext", false)).await;
    let uid = &p.metadata.uid;
    let plan = b.planned_csi(&p).await;
    let target = Bridge::publish_direct(&b.node_csi, uid, &plan)
        .await
        .unwrap();
    let journal = target.parent().unwrap().join("vol_data.json");
    let driver = &b.rec.mock;
    assert_eq!(applied(driver, HANDLE), (1, 1));
    assert!(journal.is_file());
    b.node_csi.shutdown();
    delete_pod_now(&b, "ext-old").await;

    // The loopback applies the caller identity supplied by the node client.
    let root = csi_root(&b.data.join("kubelet"));
    let stage = rk_volume_manager::KubeletPaths::new(root.clone())
        .csi_global_dir(REC, HANDLE)
        .join("vol_data.json");
    let host = Arc::new(
        NodeCsi::start_local_node_client(
            &LocalCsi::Disabled,
            &root,
            &b.reg_dir,
            NODE,
            b.handle.loopback(),
        )
        .expect("start the external-only worker")
        .with_timeout(WAIT),
    );
    assert!(host.driver().is_none() && host.syncs_csi_node());
    let registry = host.plugin_registry();
    assert!(registry.wait_for_driver(REC, WAIT).await.is_some());
    eventually("completed external recovery", || async {
        host.volumes_in_use_synced().is_ok().then_some(())
    })
    .await;
    assert!(in_use(&host, REC, HANDLE));
    assert!(journal.is_file() && stage.is_file());
    assert_eq!(called(driver, "NodeUnpublishVolume", HANDLE), 0);

    // A refused unstage must not clear recorded usage. The pod can be
    // released as soon as its own unpublish has completed.
    driver.fail_next(NODE_UNSTAGE_VOLUME, Code::Internal, "stage retained", 100);
    Bridge::unpublish_direct(&host, uid).await;
    eventually("first refused unstage", || async {
        (called(driver, "NodeUnstageVolume", HANDLE) > 0).then_some(())
    })
    .await;
    assert_eq!(calls_for(driver, "NodeUnpublishVolume", uid), 1);
    assert_eq!(applied(driver, HANDLE), (1, 0));
    assert!(!journal.exists());
    assert!(stage.is_file() && in_use(&host, REC, HANDLE));

    driver.clear_faults();
    eventually("stage released and no longer reported", || async {
        (applied(driver, HANDLE) == (0, 0) && !in_use(&host, REC, HANDLE)).then_some(())
    })
    .await;
    assert!(!stage.exists());
    assert_eq!(called(driver, "NodeStageVolume", HANDLE), 1);
    assert_eq!(called(driver, "NodePublishVolume", HANDLE), 1);
    assert_eq!(called(driver, "NodeUnpublishVolume", HANDLE), 1);
    assert!(called(driver, "NodeUnstageVolume", HANDLE) >= 2);
    host.shutdown();
    b.stop().await;
}

struct R4Env;

impl rk_kubelet::KubeletEnv for R4Env {
    type Client = RemoteClient;
    type Runtime = rk_kubelet::fake::FakeRuntime;
    type Images = rk_kubelet::fake::FakeImages;
    type Volumes = HostVolumeManager;
    type Network = rk_kubelet::fake::FakeNetwork;
}

struct R4Host {
    node_name: String,
    kubelet_root: PathBuf,
    reg_dir: PathBuf,
    mounts: MountMirror,
    node_csi: Arc<NodeCsi>,
    kubelet: Arc<rk_kubelet::Kubelet<R4Env>>,
    runtime: Arc<rk_kubelet::fake::FakeRuntime>,
    clock: rk_kubelet::ManualClock,
}

impl R4Host {
    fn start<'a>(
        b: &'a Bridge,
        node_name: &'a str,
        csi_timeout: Duration,
    ) -> Pin<Box<impl Future<Output = Self> + 'a>> {
        Box::pin(async move {
            let data = b.data.join(node_name);
            let kubelet_root = data.join("kubelet");
            let reg_dir = plugins_registry_dir(&kubelet_root);
            let mounts = MountMirror::new();
            let mirror = mounts.clone();
            let driver = b.node_csi.driver().expect("built-in driver").clone();
            let node_csi = Arc::new(
                NodeCsi::start_with_driver_synced_mounts(
                    driver,
                    &csi_root(&kubelet_root),
                    &reg_dir,
                    node_name,
                    b.handle.loopback(),
                    Some(Arc::new(move || {
                        mirror.mount_points().into_iter().collect()
                    })),
                )
                .expect("r4 node CSI")
                .with_timeout(csi_timeout),
            );
            let host = Arc::clone(&node_csi) as Arc<dyn CsiVolumeHost>;
            let volumes = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
            let runtime = Arc::new(rk_kubelet::fake::FakeRuntime::default());
            let images = Arc::new(rk_kubelet::fake::FakeImages::default());
            let network = Arc::new(rk_kubelet::fake::FakeNetwork::default());
            let clock = rk_kubelet::ManualClock::new(std::time::SystemTime::now());
            let client =
                Arc::new(RemoteClient::from_kubeconfig_file(b.handle.kubeconfig_path()).unwrap());
            let mut cfg = rk_kubelet::KubeletConfig::new(node_name);
            cfg.volume_refresh_interval = Duration::from_millis(200);
            cfg.pod_resync = Duration::from_millis(200);
            cfg.eviction
                .thresholds
                .retain(|t| t.signal.pressure() != rk_kubelet::eviction::Pressure::Disk);
            let kubelet = Arc::new(
                rk_kubelet::Kubelet::<R4Env>::new(
                    rk_kubelet::Deps {
                        client,
                        runtime: Arc::clone(&runtime),
                        images,
                        volumes,
                        network,
                        clock: Arc::new(clock.clone()),
                    },
                    cfg,
                )
                .expect("r4 kubelet"),
            );
            Box::pin(kubelet.start()).await.expect("start r4 kubelet");
            Box::pin(eventually("joined test worker registered", || async {
                b.remote
                    .get_typed::<NodeObj>(
                        &admin(),
                        NamespaceScope::Cluster,
                        node_name,
                        &GetOptions::default(),
                    )
                    .await
                    .ok()
            }))
            .await;
            let sa = rk_kubelet::api::Typed(ServiceAccount {
                type_meta: ServiceAccount::type_meta(),
                metadata: ObjectMeta {
                    name: "sa-r4".to_owned(),
                    namespace: NS.to_owned(),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            });
            Box::pin(
                b.remote
                    .create_typed(&admin(), &sa, &CreateOptions::default()),
            )
            .await
            .expect("create the bridge test service account");
            Self {
                node_name: node_name.to_owned(),
                kubelet_root,
                reg_dir,
                mounts,
                node_csi,
                kubelet,
                runtime,
                clock,
            }
        })
    }

    fn install_driver<'a>(
        &'a self,
        name: &'a str,
        caps: Vec<NodeRpcType>,
    ) -> Pin<Box<impl Future<Output = Plugin> + 'a>> {
        Box::pin(async move {
            let dir = self.kubelet_root.join("plugins").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let endpoint = dir.join("csi.sock");
            let mut cfg = MockCsiConfig::new(name);
            cfg.node_id.clone_from(&self.node_name);
            cfg.capabilities = caps;
            cfg.real_targets = true;
            let mock = MockCsiDriver::new(cfg);
            let mirror = self.mounts.clone();
            mock.set_mount_hook(move |ev| {
                match ev {
                    MountEvent::Published { path, .. } => {
                        let p = Path::new(path);
                        let child = p.join("child");
                        if !child.exists() {
                            std::fs::create_dir_all(p).unwrap();
                            std::fs::write(&child, b"data").unwrap();
                        }
                    }
                    MountEvent::Unpublished { path, .. } => {
                        let p = Path::new(path);
                        std::fs::remove_file(p.join("child")).ok();
                        std::fs::remove_dir(p).ok();
                    }
                    _ => {}
                }
                mirror.apply(ev);
            });
            let csi = mock.serve(&endpoint).unwrap();
            let registrar = MockRegistrar::csi(name, &endpoint);
            let reg = registrar
                .serve(&self.reg_dir.join(format!("{name}-reg.sock")))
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
        })
    }

    fn projected_token(&self, pod_uid: &str) -> Option<Vec<u8>> {
        std::fs::read(
            self.kubelet_root
                .join("pods")
                .join(pod_uid)
                .join("volumes")
                .join("proj-tok")
                .join("token"),
        )
        .ok()
    }

    fn has_container(&self, pod_uid: &str, name: &str) -> bool {
        self.runtime
            .containers()
            .into_iter()
            .any(|c| c.pod_uid == pod_uid && c.name == name)
    }

    fn has_event<'a>(
        &'a self,
        b: &'a Bridge,
        pod_name: &'a str,
        reason: &'a str,
        needle: &'a str,
    ) -> Pin<Box<impl Future<Output = bool> + 'a>> {
        Box::pin(async move {
            let Ok(list) = Box::pin(b.remote.list_typed::<rk_kubelet::api::EventObj>(
                &admin(),
                NamespaceScope::namespaced(NS),
                &ListOptions::default(),
            ))
            .await
            else {
                return false;
            };
            list.items.iter().any(|e| {
                e.0.involved_object.name == pod_name
                    && e.0.reason == reason
                    && e.0.message.contains(needle)
            })
        })
    }

    fn append_ephemeral<'a>(
        &'a self,
        b: &'a Bridge,
        pod_name: &'a str,
        mounts: Vec<VolumeMount>,
    ) -> Pin<Box<impl Future<Output = ()> + 'a>> {
        Box::pin(async move {
            let debug = rk_api_core::EphemeralContainer {
                ephemeral_container_common: rk_api_core::EphemeralContainerCommon {
                    name: "debug".to_owned(),
                    image: "registry.local/debug:1".to_owned(),
                    image_pull_policy: "IfNotPresent".to_owned(),
                    termination_message_path: "/dev/termination-log".to_owned(),
                    termination_message_policy: "File".to_owned(),
                    volume_mounts: mounts,
                    ..rk_api_core::EphemeralContainerCommon::default()
                },
                target_container_name: String::new(),
            };
            let target = ObjectRef::new(PodObj::gvr(), NamespaceScope::namespaced(NS), pod_name);
            // The projected token can appear before the kubelet finishes its
            // status write. Retry only a real version change on the same Pod.
            const STEPS: usize = 5;
            let mut rejected = None;
            for attempt in 1..=STEPS {
                let mut p = Box::pin(b.remote.get_typed::<PodObj>(
                    &admin(),
                    NamespaceScope::namespaced(NS),
                    pod_name,
                    &GetOptions::default(),
                ))
                .await
                .expect("get pod");
                if let Some((uid, rv)) = rejected {
                    assert_eq!(
                        p.0.metadata.uid, uid,
                        "{pod_name}: pod replaced during retry"
                    );
                    assert_ne!(
                        p.0.metadata.resource_version, rv,
                        "{pod_name}: 409 Conflict with unchanged resourceVersion"
                    );
                }
                p.0.spec.ephemeral_containers.push(debug.clone());
                match Box::pin(b.remote.update_subresource_typed(
                    &admin(),
                    &target,
                    &Subresource::EphemeralContainers,
                    &p,
                    &UpdateOptions::default(),
                ))
                .await
                {
                    Ok(_) => return,
                    Err(e) if e.is_conflict() && attempt < STEPS => {
                        rejected = Some((p.0.metadata.uid, p.0.metadata.resource_version));
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(e) => panic!(
                        "append ephemeral container to {pod_name} (attempt {attempt}): {e:?}"
                    ),
                }
            }
        })
    }

    fn shutdown(self) -> Pin<Box<impl Future<Output = ()>>> {
        Box::pin(async move {
            Box::pin(self.kubelet.shutdown()).await;
            self.node_csi.shutdown();
        })
    }
}

fn r4_projected_token_volume() -> Volume {
    Volume {
        name: "proj-tok".to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(rk_api_core::ProjectedVolumeSource {
                sources: Some(vec![rk_api_core::VolumeProjection {
                    service_account_token: Some(Box::new(
                        rk_api_core::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(600),
                            path: "token".to_owned(),
                            user: None,
                        },
                    )),
                    ..rk_api_core::VolumeProjection::default()
                }]),
                ..rk_api_core::ProjectedVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    }
}

fn r4_inline_csi_volume(name: &str, driver: &str, secret_name: &str) -> Volume {
    Volume {
        name: name.to_owned(),
        volume_source: VolumeSource {
            csi: Some(Box::new(rk_api_core::CSIVolumeSource {
                driver: driver.to_owned(),
                node_publish_secret_ref: Some(Box::new(LocalObjectReference {
                    name: secret_name.to_owned(),
                })),
                ..rk_api_core::CSIVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    }
}

fn r4_pvc_volume(name: &str, claim_name: &str) -> Volume {
    Volume {
        name: name.to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: claim_name.to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }
}

/// [PR52-A2-04-R4-01] Through the real host adapter (`HostVolumeManager` +
/// `NodeCsi` + recording inline driver), deleting an established inline CSI
/// volume's Secret holds republishing (zero stale v1 `NodePublishVolume` calls,
/// zero unpublishes) while projected ServiceAccount tokens continue rotating,
/// and restoring Secret v2 resumes publishing with v2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_pr52_a2_04_r4_01_held_inline_refresh_never_republishes_cached_secret() {
    let b = Box::pin(Bridge::with_worker()).await;
    let driver_name = "r4-01.csi.example.com";
    let d = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: driver_name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            requires_republish: Some(true),
            volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    Box::pin(
        b.remote
            .create_typed(&admin(), &d, &CreateOptions::default()),
    )
    .await
    .expect("create inline CSIDriver");
    b.put_secret("r4-01-sec", &[("k", "v1")]).await;

    let host = R4Host::start(&b, "r4-node-01", Duration::from_secs(10)).await;
    let plugin = host.install_driver(driver_name, Vec::new()).await;

    let mut p = sample_pod(NS, "r4-01-pod").0;
    p.spec.node_name = "r4-node-01".to_owned();
    p.spec.service_account_name = "sa-r4".to_owned();
    p.spec.volumes = vec![
        r4_inline_csi_volume("ephem", driver_name, "r4-01-sec"),
        r4_projected_token_volume(),
    ];
    if let Some(cs) = p.spec.containers.as_mut() {
        if let Some(c) = cs.first_mut() {
            c.volume_mounts = vec![
                VolumeMount {
                    name: "ephem".to_owned(),
                    mount_path: "/mnt/ephem".to_owned(),
                    ..VolumeMount::default()
                },
                VolumeMount {
                    name: "proj-tok".to_owned(),
                    mount_path: "/var/run/token".to_owned(),
                    ..VolumeMount::default()
                },
            ];
        }
    }
    let created = b.create_pod(p).await;
    let uid = created.metadata.uid.clone();

    let tok1 = Box::pin(eventually("initial v1 publish and projected token", || {
        let host = &host;
        let plugin = &plugin;
        let uid = &uid;
        async move {
            let reqs = plugin.mock.publish_requests();
            let tok = host.projected_token(uid);
            if reqs.len() == 1
                && reqs
                    .first()
                    .and_then(|r| r.secrets.get("k"))
                    .map(String::as_str)
                    == Some("v1")
            {
                tok
            } else {
                None
            }
        }
    }))
    .await;
    assert_eq!(plugin.mock.call_count(NODE_UNPUBLISH_VOLUME), 0);

    // Delete Secret v1, advance wall clock past 80 % token TTL, and allow
    // multiple refresh + retry cycles to run.
    b.delete_secret("r4-01-sec").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    host.clock.advance(Duration::from_secs(500));
    Box::pin(eventually(
        "projected token rotated while inline Secret missing",
        || {
            let host = &host;
            let b = &b;
            let uid = &uid;
            let tok1 = &tok1;
            async move {
                let rotated = host.projected_token(uid).is_some_and(|t| t != *tok1);
                let warned = host
                    .has_event(b, "r4-01-pod", "FailedMount", "r4-01-sec")
                    .await;
                (rotated && warned).then_some(())
            }
        },
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        plugin.mock.publish_requests().len(),
        1,
        "held inline refresh must not republish cached v1: {:?}",
        plugin.mock.publish_requests()
    );
    assert_eq!(plugin.mock.call_count(NODE_UNPUBLISH_VOLUME), 0);

    // Restore Secret with v2: next publish must run once with v2.
    b.put_secret("r4-01-sec", &[("k", "v2")]).await;
    Box::pin(eventually("inline publish resumes with v2", || {
        let plugin = &plugin;
        async move {
            let reqs = plugin.mock.publish_requests();
            (reqs.len() >= 2
                && reqs
                    .last()
                    .and_then(|r| r.secrets.get("k"))
                    .map(String::as_str)
                    == Some("v2"))
            .then_some(())
        }
    }))
    .await;
    assert_eq!(plugin.mock.call_count(NODE_UNPUBLISH_VOLUME), 0);

    host.shutdown().await;
    b.stop().await;
}

/// [PR52-A2-04-R4-02] Through the real host adapter (`HostVolumeManager` +
/// `NodeCsi` + recording inline driver), after a late debug container's first
/// inline publish times out under `Unavailable`, deleting the Secret and
/// letting the worker observe `Pending` holds the queued retry even after the
/// driver recovers and backoff elapses; the projection keeps rotating, and the
/// debug container starts only once Secret v2 is created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_pr52_a2_04_r4_02_pending_first_publish_held_after_secret_deleted() {
    let b = Box::pin(Bridge::with_worker()).await;
    let driver_name = "r4-02.csi.example.com";
    let d = Kube::new(CSIDriver {
        metadata: ObjectMeta {
            name: driver_name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    Box::pin(
        b.remote
            .create_typed(&admin(), &d, &CreateOptions::default()),
    )
    .await
    .expect("create inline CSIDriver");
    b.put_secret("r4-02-sec", &[("k", "v1")]).await;

    let host = R4Host::start(&b, "r4-node-02", Duration::from_millis(600)).await;
    let plugin = host.install_driver(driver_name, Vec::new()).await;

    let mut p = sample_pod(NS, "r4-02-pod").0;
    p.spec.node_name = "r4-node-02".to_owned();
    p.spec.service_account_name = "sa-r4".to_owned();
    p.spec.volumes = vec![
        r4_inline_csi_volume("dbg-csi", driver_name, "r4-02-sec"),
        r4_projected_token_volume(),
    ];
    if let Some(cs) = p.spec.containers.as_mut() {
        if let Some(c) = cs.first_mut() {
            c.volume_mounts = vec![VolumeMount {
                name: "proj-tok".to_owned(),
                mount_path: "/var/run/token".to_owned(),
                ..VolumeMount::default()
            }];
        }
    }
    let created = b.create_pod(p).await;
    let uid = created.metadata.uid.clone();

    let tok1 = Box::pin(eventually(
        "initial pod running with projected token",
        || {
            let host = &host;
            let uid = &uid;
            async move { host.projected_token(uid) }
        },
    ))
    .await;
    assert!(plugin.mock.publish_requests().is_empty());

    // Fail first inline publishes through the short host timeout, then append
    // a debug container mounting dbg-csi.
    plugin
        .mock
        .fail_next(NODE_PUBLISH_VOLUME, Code::Unavailable, "r4-02-down", 1000);
    host.append_ephemeral(
        &b,
        "r4-02-pod",
        vec![VolumeMount {
            name: "dbg-csi".to_owned(),
            mount_path: "/mnt/dbg".to_owned(),
            ..VolumeMount::default()
        }],
    )
    .await;

    Box::pin(eventually(
        "first v1 publish fails through host timeout",
        || {
            let host = &host;
            let b = &b;
            let plugin = &plugin;
            async move {
                let attempted = !plugin.mock.publish_requests().is_empty();
                let timed_out = host
                    .has_event(b, "r4-02-pod", "FailedMount", "timed out")
                    .await;
                (attempted && timed_out).then_some(())
            }
        },
    ))
    .await;

    // Delete Secret v1, let worker observe Pending + rotate projected token,
    // then unblock driver and wait well past initial target backoff (500 ms).
    b.delete_secret("r4-02-sec").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    host.clock.advance(Duration::from_secs(500));
    let tok2 = Box::pin(eventually(
        "worker observed Pending and rotated projection",
        || {
            let host = &host;
            let uid = &uid;
            let tok1 = &tok1;
            async move { host.projected_token(uid).filter(|t| t != tok1) }
        },
    ))
    .await;

    plugin.mock.clear_faults();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        plugin.mock.published().is_empty(),
        "held pending first publish must not succeed with invalidated v1: {:?}",
        plugin.mock.published()
    );
    assert!(
        !host.has_container(&uid, "debug"),
        "debug container must not start while Secret is missing"
    );

    // Projection continues rotating even while debug container stays held.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    host.clock.advance(Duration::from_secs(500));
    Box::pin(eventually("projection rotates again while held", || {
        let host = &host;
        let uid = &uid;
        let tok2 = &tok2;
        async move { host.projected_token(uid).filter(|t| t != tok2) }
    }))
    .await;
    assert!(plugin.mock.published().is_empty());

    // Create Secret v2: first publish succeeds with v2 and debug container starts.
    b.put_secret("r4-02-sec", &[("k", "v2")]).await;
    Box::pin(eventually("debug container starts with v2", || {
        let host = &host;
        let plugin = &plugin;
        let uid = &uid;
        async move {
            let ok_v2 = !plugin.mock.published().is_empty()
                && plugin
                    .mock
                    .publish_requests()
                    .last()
                    .and_then(|r| r.secrets.get("k"))
                    .map(String::as_str)
                    == Some("v2");
            (ok_v2 && host.has_container(uid, "debug")).then_some(())
        }
    }))
    .await;

    host.shutdown().await;
    b.stop().await;
}

/// [PR52-A2-05-R4-01] Through the real host adapter (`HostVolumeManager` +
/// `NodeCsi` + two recording drivers), when a running pod adds an ephemeral
/// container mounting claims A and B and A publishes (`handle-orig`) while B
/// times out, replacing claim A and enabling `requiresRepublish` +
/// `tokenRequests` must not retarget A or issue replacement credentials;
/// restoring B completes setup with A still pinned to `handle-orig`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_bridge_pr52_a2_05_r4_01_partial_late_setup_keeps_published_pvc_pinned() {
    let b = Box::pin(Bridge::with_worker()).await;
    let drv_a_name = "r4-05-a.csi.example.com";
    let drv_b_name = "r4-05-b.csi.example.com";
    Box::pin(create_csi_driver(&b, drv_a_name, false, false)).await;
    Box::pin(create_csi_driver(&b, drv_b_name, false, false)).await;
    b.bind("r4-claim-a", "r4-pv-a1", drv_a_name, "handle-orig", |_| {})
        .await;
    b.bind("r4-claim-b", "r4-pv-b1", drv_b_name, "handle-b", |_| {})
        .await;

    let host = R4Host::start(&b, "r4-node-03", Duration::from_millis(600)).await;
    let drv_a = host.install_driver(drv_a_name, Vec::new()).await;
    let drv_b = host.install_driver(drv_b_name, Vec::new()).await;

    let mut p = sample_pod(NS, "r4-05-pod").0;
    p.spec.node_name = "r4-node-03".to_owned();
    p.spec.service_account_name = "sa-r4".to_owned();
    p.spec.volumes = vec![
        r4_projected_token_volume(),
        r4_pvc_volume("vol-a", "r4-claim-a"),
        r4_pvc_volume("vol-b", "r4-claim-b"),
    ];
    if let Some(cs) = p.spec.containers.as_mut() {
        if let Some(c) = cs.first_mut() {
            c.volume_mounts = vec![VolumeMount {
                name: "proj-tok".to_owned(),
                mount_path: "/var/run/token".to_owned(),
                ..VolumeMount::default()
            }];
        }
    }
    let created = b.create_pod(p).await;
    let uid = created.metadata.uid.clone();

    Box::pin(eventually(
        "initial pod running with projected token",
        || {
            let host = &host;
            let uid = &uid;
            async move { host.projected_token(uid) }
        },
    ))
    .await;

    // Fault driver B so aggregate late setup times out after driver A publishes
    // handle-orig.
    drv_b
        .mock
        .fail_next(NODE_PUBLISH_VOLUME, Code::Unavailable, "b-down", 1000);
    host.append_ephemeral(
        &b,
        "r4-05-pod",
        vec![
            VolumeMount {
                name: "vol-a".to_owned(),
                mount_path: "/mnt/a".to_owned(),
                ..VolumeMount::default()
            },
            VolumeMount {
                name: "vol-b".to_owned(),
                mount_path: "/mnt/b".to_owned(),
                ..VolumeMount::default()
            },
        ],
    )
    .await;

    Box::pin(eventually(
        "claim A published while claim B timed out",
        || {
            let host = &host;
            let b = &b;
            let drv_a = &drv_a;
            async move {
                let a_ok = called(&drv_a.mock, "NodePublishVolume", "handle-orig") == 1;
                let b_to = host
                    .has_event(b, "r4-05-pod", "FailedMount", "timed out")
                    .await;
                (a_ok && b_to).then_some(())
            }
        },
    ))
    .await;

    // Replace claim A + PV with a mutually bound new pair and enable
    // requiresRepublish + unique token audience on driver A.
    Box::pin(delete_pv_for_recreation(&b, "r4-claim-a", "r4-pv-a1")).await;
    b.bind(
        "r4-claim-a",
        "r4-pv-a2",
        drv_a_name,
        "handle-replacement",
        |_| {},
    )
    .await;
    let mut updated_drv = Box::pin(b.remote.get_typed::<rk_kubelet::api::CsiDriverObj>(
        &admin(),
        NamespaceScope::Cluster,
        drv_a_name,
        &GetOptions::default(),
    ))
    .await
    .expect("get CSIDriver A");
    updated_drv.0.spec.requires_republish = Some(true);
    updated_drv.0.spec.token_requests = vec![rk_api_storage::TokenRequest {
        audience: "r4-05-replacement-aud".to_owned(),
        expiration_seconds: Some(600),
    }];
    Box::pin(
        b.remote
            .update_typed(&admin(), &updated_drv, &UpdateOptions::default()),
    )
    .await
    .expect("update CSIDriver A");

    Box::pin(eventually(
        "worker rejects replacement for partially published claim A",
        || {
            let host = &host;
            let b = &b;
            async move {
                host.has_event(b, "r4-05-pod", "FailedMount", "refusing to retarget")
                    .await
                    .then_some(())
            }
        },
    ))
    .await;
    assert_eq!(
        called(&drv_a.mock, "NodePublishVolume", "handle-replacement"),
        0
    );
    assert!(
        !drv_a.mock.publish_requests().iter().any(|r| {
            r.volume_context
                .get("csi.storage.k8s.io/serviceAccount.tokens")
                .is_some_and(|v| v.contains("r4-05-replacement-aud"))
        }),
        "must not deliver replacement tokens to driver A"
    );

    // Restore driver B: aggregate setup succeeds, debug container starts, and
    // claim A stays pinned to handle-orig (never retargeted).
    drv_b.mock.clear_faults();
    Box::pin(eventually(
        "claim B publishes and debug container starts",
        || {
            let host = &host;
            let drv_b = &drv_b;
            let uid = &uid;
            async move {
                (called(&drv_b.mock, "NodePublishVolume", "handle-b") >= 1
                    && host.has_container(uid, "debug"))
                .then_some(())
            }
        },
    ))
    .await;
    assert_eq!(
        called(&drv_a.mock, "NodePublishVolume", "handle-replacement"),
        0
    );
    assert_eq!(called(&drv_a.mock, "NodePublishVolume", "handle-orig"), 1);

    host.shutdown().await;
    b.stop().await;
}

mod simultaneous_reads {
    use super::*;
    use rk_kubelet::fake::{FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVerb};

    const POD_NAME: &str = "r5-03-inline-pod";
    const DRIVER: &str = "r5-03.csi.example.com";
    const SECRET: &str = "r5-03-inline-sec";
    const DEBUG_CM: &str = "r5-03-debug-config";

    struct Env;
    impl rk_kubelet::KubeletEnv for Env {
        type Client = FakeApiServer;
        type Runtime = FakeRuntime;
        type Images = FakeImages;
        type Volumes = HostVolumeManager;
        type Network = FakeNetwork;
    }

    fn put_secret(api: &FakeApiServer, value: &str) {
        let mut secret = Secret::default();
        SECRET.clone_into(&mut secret.metadata.name);
        NS.clone_into(&mut secret.metadata.namespace);
        secret.string_data = Some(BTreeMap::from([("k".to_owned(), value.to_owned())]));
        api.create(&secret).expect("create inline Secret");
    }

    fn seed(api: &FakeApiServer) -> Pod {
        let mut driver = CSIDriver::default();
        DRIVER.clone_into(&mut driver.metadata.name);
        driver.spec = CSIDriverSpec {
            attach_required: Some(false),
            fs_group_policy: Some("File".to_owned()),
            requires_republish: Some(true),
            volume_lifecycle_modes: vec!["Ephemeral".to_owned()],
            ..CSIDriverSpec::default()
        };
        api.create(&driver).expect("create inline CSIDriver");

        put_secret(api, "v1");
        let mut config = ConfigMap::default();
        DEBUG_CM.clone_into(&mut config.metadata.name);
        NS.clone_into(&mut config.metadata.namespace);
        config.data = Some(BTreeMap::from([("MODE".to_owned(), "debug".to_owned())]));
        api.create(&config).expect("create debug ConfigMap");

        let mut pod = sample_pod(NS, POD_NAME).0;
        NODE.clone_into(&mut pod.spec.node_name);
        pod.spec.volumes = vec![r4_inline_csi_volume("ephem", DRIVER, SECRET)];
        if let Some(containers) = pod.spec.containers.as_mut() {
            if let Some(container) = containers.first_mut() {
                container.volume_mounts = vec![VolumeMount {
                    name: "ephem".to_owned(),
                    mount_path: "/mnt/ephem".to_owned(),
                    ..VolumeMount::default()
                }];
            }
        }
        pod
    }

    async fn queue_republish(b: &Bridge, plugin: &Plugin, api: &FakeApiServer, uid: &str) {
        let pod_now = api.get::<Pod>(NS, POD_NAME).expect("read synthetic pod");
        let ctx = admin();
        let sources = Box::pin(fetch_volume_sources(
            api,
            &ctx,
            &pod_now,
            None,
            std::time::SystemTime::now(),
        ))
        .await
        .expect("fetch initial inline sources");
        let plans = plan_volumes(&pod_now, &sources, &PodRuntimeFacts::default())
            .expect("plan initial inline");
        let csi = match plans
            .into_iter()
            .find(|plan| plan.name == "ephem")
            .map(|plan| plan.kind)
        {
            Some(rk_kubelet::volumes::VolumeKind::Csi(volume)) => *volume,
            other => panic!("expected inline CSI plan: {other:?}"),
        };
        assert_eq!(csi.publish_secrets.get("k").map(String::as_str), Some("v1"));

        plugin.mock.fail_next(
            NODE_PUBLISH_VOLUME,
            Code::Unavailable,
            "r5-03 republish unavailable",
            1000,
        );
        refresh(&b.node_csi, uid, &[("ephem", &csi)]).await;
        Box::pin(eventually("queued inline republish failed", || {
            let mock = &plugin.mock;
            async move {
                let requests = mock.publish_requests();
                (requests.len() >= 2 && mock.published().len() == 1).then_some(())
            }
        }))
        .await;
    }

    async fn break_both_reads(api: &FakeApiServer) {
        api.delete::<Secret>(NS, SECRET, None)
            .expect("delete v1 inline Secret");
        let faults_taken_before = api.faults_taken(FakeVerb::Get, "configmaps");
        for _ in 0..256 {
            api.inject_fault(
                FakeVerb::Get,
                "configmaps",
                ClientError::transport("r5-03 debug config unavailable"),
            );
        }
        let mut debug_pod = api
            .get::<Pod>(NS, POD_NAME)
            .expect("read pod for debug append");
        debug_pod
            .spec
            .ephemeral_containers
            .push(rk_api_core::EphemeralContainer {
                ephemeral_container_common: rk_api_core::EphemeralContainerCommon {
                    name: "debug".to_owned(),
                    image: "registry.local/debug:1".to_owned(),
                    image_pull_policy: "IfNotPresent".to_owned(),
                    termination_message_path: "/dev/termination-log".to_owned(),
                    termination_message_policy: "File".to_owned(),
                    env_from: vec![EnvFromSource {
                        config_map_ref: Some(Box::new(rk_api_core::ConfigMapEnvSource {
                            local_object_reference: LocalObjectReference {
                                name: DEBUG_CM.to_owned(),
                            },
                            ..rk_api_core::ConfigMapEnvSource::default()
                        })),
                        ..EnvFromSource::default()
                    }],
                    ..rk_api_core::EphemeralContainerCommon::default()
                },
                target_container_name: String::new(),
            });
        api.force_update(&debug_pod)
            .expect("append debug container");

        Box::pin(eventually(
            "unrelated configmap read failed",
            || async move {
                (api.faults_taken(FakeVerb::Get, "configmaps") > faults_taken_before).then_some(())
            },
        ))
        .await;
    }

    async fn check_mount_warning(api: &FakeApiServer) {
        let has_failed_mount = || {
            api.list::<rk_api_core::Event>().iter().any(|event| {
                event.reason == "FailedMount"
                    && event.involved_object.name == POD_NAME
                    && event.message.contains("inline/ephem")
            })
        };
        let event_deadline = Instant::now() + Duration::from_secs(3);
        while !has_failed_mount() {
            assert!(
                Instant::now() < event_deadline,
                "a non-404 ConfigMap read hid the missing inline Secret: {:?}",
                api.list::<rk_api_core::Event>()
                    .iter()
                    .map(|event| format!("{}: {}", event.reason, event.message))
                    .collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn check_paused(plugin: &Plugin, runtime: &FakeRuntime, uid: &str, baseline: usize) {
        let failed = baseline - 1;
        let retry_window = match failed {
            1 => Duration::from_secs(2),
            2 => Duration::from_secs(3),
            3 => Duration::from_secs(5),
            _ => Duration::from_secs(6),
        };
        let published_before = plugin.mock.published();
        plugin.mock.clear_faults();

        let deadline = Instant::now() + retry_window;
        loop {
            assert_eq!(
                plugin.mock.publish_requests().len(),
                baseline,
                "paused inline target retried stale v1 after driver recovery: {:?}",
                plugin
                    .mock
                    .publish_requests()
                    .iter()
                    .map(|request| request.secrets.get("k").cloned())
                    .collect::<Vec<_>>()
            );
            assert!(
                !runtime
                    .containers()
                    .iter()
                    .any(|container| container.pod_uid == uid && container.name == "debug"),
                "debug container started while its inline Secret and ConfigMap were unavailable"
            );
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(plugin.mock.published(), published_before);
        assert_eq!(plugin.mock.call_count(NODE_UNPUBLISH_VOLUME), 0);
    }

    /// [PR52-A2-04-R5-03] Through the real host adapter (`HostVolumeManager` +
    /// `NodeCsi` + a recording inline driver), a queued `requiresRepublish`
    /// failure stays paused when the missing inline Secret coincides with a
    /// non-404 ConfigMap read error from a late debug container, even after the
    /// driver recovers through its retry window. Restoring Secret v2 and the
    /// ConfigMap performs one fresh v2 setup and never unpublishes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn csi_bridge_pr52_a2_04_r5_03_config_error_pauses_queued_inline_republish() {
        let b = Box::pin(Bridge::start()).await;
        let plugin = Box::pin(b.install_with_caps(DRIVER, Vec::new())).await;
        let clock: rk_kubelet::SharedClock =
            Arc::new(rk_kubelet::TokioClock::new(std::time::SystemTime::now()));
        let api = FakeApiServer::new(Arc::clone(&clock));
        let runtime = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
        let images = Arc::new(FakeImages::default());
        let network = Arc::new(FakeNetwork::default());

        let pod = seed(&api);
        let mut cfg = rk_kubelet::KubeletConfig::new(NODE);
        cfg.root_dir = b.data.join("kubelet");
        cfg.log_root = b.data.join("r5-pod-logs");
        cfg.pod_resync = Duration::from_millis(200);
        cfg.volume_refresh_interval = Duration::from_secs(3600);
        cfg.eviction
            .thresholds
            .retain(|t| t.signal.pressure() != rk_kubelet::eviction::Pressure::Disk);
        let kubelet = rk_kubelet::Kubelet::<Env>::new(
            rk_kubelet::Deps {
                client: Arc::new(api.clone()),
                runtime: Arc::clone(&runtime),
                images,
                volumes: Arc::clone(&b.mgr),
                network,
                clock,
            },
            cfg,
        )
        .expect("r5 kubelet");
        Box::pin(kubelet.start()).await.expect("start r5 kubelet");

        let uid = api.create(&pod).expect("create synthetic pod").metadata.uid;
        Box::pin(eventually("initial inline v1 delivered", || {
            let plugin = &plugin;
            let runtime = &runtime;
            let uid = &uid;
            async move {
                let requests = plugin.mock.publish_requests();
                let delivered = requests.len() == 1
                    && requests
                        .first()
                        .and_then(|request| request.secrets.get("k"))
                        .map(String::as_str)
                        == Some("v1");
                let app = runtime
                    .containers()
                    .iter()
                    .any(|container| container.pod_uid == uid.as_str() && container.name == "app");
                (delivered && app).then_some(())
            }
        }))
        .await;

        queue_republish(&b, &plugin, &api, &uid).await;
        break_both_reads(&api).await;
        let baseline = plugin.mock.publish_requests().len();
        assert!(baseline >= 2);
        let published_before = plugin.mock.published();
        assert_eq!(published_before.len(), 1);
        check_paused(&plugin, &runtime, &uid, baseline).await;
        check_mount_warning(&api).await;
        put_secret(&api, "v2");
        api.clear_faults();

        Box::pin(eventually("fresh inline v2 setup", || {
            let plugin = &plugin;
            let runtime = &runtime;
            let uid = &uid;
            async move {
                let requests = plugin.mock.publish_requests();
                let fresh = requests.len() == baseline + 1
                    && requests
                        .last()
                        .and_then(|request| request.secrets.get("k"))
                        .map(String::as_str)
                        == Some("v2");
                let debug = runtime.containers().iter().any(|container| {
                    container.pod_uid == uid.as_str() && container.name == "debug"
                });
                (fresh && debug).then_some(())
            }
        }))
        .await;

        let requests = plugin.mock.publish_requests();
        assert_eq!(requests.len(), baseline + 1);
        assert!(
            requests
                .iter()
                .skip(1)
                .take(baseline - 1)
                .all(|request| request.secrets.get("k").map(String::as_str) == Some("v1")),
            "all pre-restore attempts were the failed v1 republishes"
        );
        assert_eq!(
            requests
                .last()
                .and_then(|request| request.secrets.get("k"))
                .map(String::as_str),
            Some("v2")
        );
        assert_eq!(plugin.mock.published(), published_before);
        assert_eq!(plugin.mock.call_count(NODE_UNPUBLISH_VOLUME), 0);

        Box::pin(kubelet.shutdown()).await;
        b.stop().await;
    }
}
