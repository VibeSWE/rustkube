//! rk-csi-local through the shipped server path: `SingleNodeServer` started
//! the way `main` does (controllers on), driven over HTTPS with the admin
//! kubeconfig.
//!
//! * the `local-path` (default, `rancher.io/local-path`) and `local-csi`
//!   StorageClasses, the `local.csi.rustkube.io` CSIDriver and the node's
//!   CSINode entry are bootstrapped;
//! * a claim of an `Immediate` class is provisioned (`pvc-<uid>`, backing
//!   directory under `<data-dir>/csi-local/volumes`) and bound;
//! * the provisioned volume is staged / published through the server's own
//!   (shared) driver into the kubelet's CSI tree: same inode, no copy;
//! * `Delete` removes the PV and its directory, `Retain` keeps both;
//! * a `WaitForFirstConsumer` `local-path` claim is provisioned only once a
//!   pod is scheduled with it;
//! * a symlink planted at a volume's future path is never followed, and a
//!   forged PV cannot delete another volume's data.

use super::*;
use std::os::unix::fs::MetadataExt as _;

use rk_api_core::{
    CSIPersistentVolumeSource, Event, ObjectReference, PersistentVolume, PersistentVolumeSource,
    PersistentVolumeSpec,
};
use rk_api_storage::{CSIDriver, CSINode, StorageClass};
use rk_kubelet::volumes::{CsiVolume, HostVolumeManager, VolumeKind, VolumeManager, VolumePlan};
use rustkube_server_single::csi::{LocalCsi, node_csi_host_with};

test_obj!(
    LcPvObj,
    PersistentVolume,
    "",
    "v1",
    "persistentvolumes",
    "PersistentVolume",
    false
);
test_obj!(
    LcScObj,
    StorageClass,
    "storage.k8s.io",
    "v1",
    "storageclasses",
    "StorageClass",
    false
);
test_obj!(
    LcDriverObj,
    CSIDriver,
    "storage.k8s.io",
    "v1",
    "csidrivers",
    "CSIDriver",
    false
);
test_obj!(
    LcCsiNodeObj,
    CSINode,
    "storage.k8s.io",
    "v1",
    "csinodes",
    "CSINode",
    false
);
test_obj!(LcEventObj, Event, "", "v1", "events", "Event", true);

const NODE: &str = "csi-local-node";
const NS: &str = "default";
const DRIVER: &str = "local.csi.rustkube.io";
const WAIT: Duration = Duration::from_secs(30);

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn class(name: &str, mode: &str, reclaim: &str) -> LcScObj {
    LcScObj(StorageClass {
        type_meta: StorageClass::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        provisioner: DRIVER.to_owned(),
        reclaim_policy: Some(reclaim.to_owned()),
        volume_binding_mode: Some(mode.to_owned()),
        ..StorageClass::default()
    })
}

fn claim(name: &str, cls: &str) -> PvcObj {
    let mut requests = BTreeMap::new();
    requests.insert(
        "storage".to_owned(),
        Quantity::new(16 << 20, Format::BinarySI),
    );
    PvcObj(PersistentVolumeClaim {
        type_meta: PersistentVolumeClaim::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            storage_class_name: Some(cls.to_owned()),
            resources: VolumeResourceRequirements {
                requests: Some(requests),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    })
}

fn consumer(name: &str, claim: &str) -> PodObj {
    let mut pod = sample_pod(NS, name);
    pod.0.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    pod
}

async fn create<T: ResourceObject>(remote: &RemoteClient, obj: &T) {
    remote
        .create_typed(&admin(), obj, &CreateOptions::default())
        .await
        .unwrap_or_else(|e| panic!("create {}: {e}", obj.metadata().name));
}

async fn get<T: ResourceObject>(remote: &RemoteClient, name: &str) -> Option<T> {
    let scope = if T::is_namespaced() {
        NamespaceScope::Namespaced(NS.to_owned())
    } else {
        NamespaceScope::Cluster
    };
    match remote
        .get_typed::<T>(&admin(), scope, name, &GetOptions::default())
        .await
    {
        Ok(o) => Some(o),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("get {name}: {e}"),
    }
}

async fn delete<T: ResourceObject>(remote: &RemoteClient, name: &str) {
    let scope = if T::is_namespaced() {
        NamespaceScope::Namespaced(NS.to_owned())
    } else {
        NamespaceScope::Cluster
    };
    remote
        .delete_typed::<T>(&admin(), scope, name, &DeleteOptions::default())
        .await
        .unwrap_or_else(|e| panic!("delete {name}: {e}"));
}

/// Polls `f` until it yields `Some`, failing after [`WAIT`].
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

async fn bound(r: &RemoteClient, name: &'static str) -> PvcObj {
    eventually(&format!("{name} Bound"), move || async move {
        get::<PvcObj>(r, name)
            .await
            .filter(|c| c.0.status.phase == "Bound" && !c.0.spec.volume_name.is_empty())
    })
    .await
}

async fn events_for(r: &RemoteClient, involved: &str) -> Vec<Event> {
    let list = r
        .list_typed::<LcEventObj>(
            &admin(),
            NamespaceScope::Namespaced(NS.to_owned()),
            &ListOptions::default(),
        )
        .await
        .expect("list events");
    list.items
        .into_iter()
        .map(|e| e.0)
        .filter(|e| e.involved_object.name == involved)
        .collect()
}

fn ino(p: &std::path::Path) -> (u64, u64) {
    let md = std::fs::metadata(p).expect("stat");
    (md.dev(), md.ino())
}

fn csi_volume(pv: &PersistentVolume) -> CsiVolume {
    let csi = pv
        .spec
        .persistent_volume_source
        .csi
        .as_deref()
        .expect("csi source");
    CsiVolume {
        pv_name: pv.metadata.name.clone(),
        driver: csi.driver.clone(),
        volume_handle: csi.volume_handle.clone(),
        fs_type: csi.fs_type.clone(),
        volume_attributes: csi.volume_attributes.clone().unwrap_or_default(),
        access_modes: pv.spec.access_modes.clone(),
        mount_options: pv.spec.mount_options.clone(),
        ..CsiVolume::default()
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csi_local_provisions_binds_publishes_and_reclaims_in_the_server() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let r = &remote;
    let volumes_root = data.join("csi-local").join("volumes");

    // Bootstrapped objects.
    let lp = get::<LcScObj>(r, "local-path")
        .await
        .expect("local-path class");
    assert_eq!(lp.0.provisioner, "rancher.io/local-path");
    assert_eq!(
        lp.0.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("storageclass.kubernetes.io/is-default-class"))
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        lp.0.volume_binding_mode.as_deref(),
        Some("WaitForFirstConsumer")
    );
    let lc = get::<LcScObj>(r, "local-csi")
        .await
        .expect("local-csi class");
    assert_eq!(lc.0.provisioner, DRIVER);
    let d = get::<LcDriverObj>(r, DRIVER).await.expect("CSIDriver");
    assert_eq!(d.0.spec.attach_required, Some(false));
    eventually("CSINode lists the driver", move || async move {
        get::<LcCsiNodeObj>(r, NODE).await.filter(|n| {
            n.0.spec
                .drivers
                .iter()
                .flatten()
                .any(|d| d.name == DRIVER && d.node_id == NODE)
        })
    })
    .await;

    // Immediate + Delete: provisioned and bound.
    create(r, &class("imm-delete", "Immediate", "Delete")).await;
    create(r, &claim("c-delete", "imm-delete")).await;
    let c = bound(r, "c-delete").await;
    let pv_name = c.0.spec.volume_name.clone();
    assert_eq!(pv_name, format!("pvc-{}", c.0.metadata.uid));
    let pvn = pv_name.clone();
    let pv = eventually("provisioned PV Bound", move || {
        let n = pvn.clone();
        async move {
            get::<LcPvObj>(r, &n)
                .await
                .filter(|v| v.0.status.phase == "Bound")
        }
    })
    .await;
    assert_eq!(
        pv.0.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("pv.kubernetes.io/provisioned-by"))
            .map(String::as_str),
        Some(DRIVER)
    );
    assert_eq!(pv.0.spec.persistent_volume_reclaim_policy, "Delete");
    assert_eq!(pv.0.spec.storage_class_name, "imm-delete");
    let vol_dir = volumes_root.join(&pv_name);
    let md = std::fs::symlink_metadata(&vol_dir).expect("backing directory");
    assert!(md.is_dir() && !md.file_type().is_symlink());
    assert_eq!(
        driver.volume(&pv_name).map(|v| v.path),
        Some(vol_dir.clone())
    );

    // NodeStage / NodePublish of the provisioned volume through the
    // server's shared driver into the kubelet CSI tree: same inode.
    let kubelet_root = data.join("kubelet");
    let (host, node_csi) =
        node_csi_host_with(&LocalCsi::Ready(driver.clone()), &kubelet_root, NODE);
    let node_csi = node_csi.expect("node CSI stack over the shared driver");
    let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
    let plan = vec![VolumePlan {
        name: "data".to_owned(),
        kind: VolumeKind::Csi(Box::new(csi_volume(&pv.0))),
    }];
    let m = Arc::clone(&mgr);
    let vols = tokio::task::spawn_blocking(move || m.setup("pod-uid-1", &plan))
        .await
        .unwrap()
        .expect("stage + publish");
    let published = vols.paths.get("data").cloned().expect("published path");
    assert!(
        published.starts_with(node_csi.root()),
        "{}",
        published.display()
    );
    assert_eq!(ino(&published), ino(&vol_dir));
    std::fs::write(published.join("hello"), b"from the pod").unwrap();
    assert_eq!(
        std::fs::read(vol_dir.join("hello")).unwrap(),
        b"from the pod"
    );
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-uid-1"))
        .await
        .unwrap()
        .expect("unpublish + unstage");
    assert!(driver.publications().is_empty());
    node_csi.shutdown();

    // Delete: PV and backing directory are removed.
    delete::<PvcObj>(r, "c-delete").await;
    let pvn = pv_name.clone();
    eventually("Delete PV removed", move || {
        let n = pvn.clone();
        async move { get::<LcPvObj>(r, &n).await.is_none().then_some(()) }
    })
    .await;
    let vd = vol_dir.clone();
    eventually("Delete backing directory removed", move || {
        let p = vd.clone();
        async move { (!p.exists()).then_some(()) }
    })
    .await;
    assert!(driver.volume(&pv_name).is_none());

    // Retain: PV Released, data kept.
    create(r, &class("imm-retain", "Immediate", "Retain")).await;
    create(r, &claim("c-retain", "imm-retain")).await;
    let c = bound(r, "c-retain").await;
    let kept = c.0.spec.volume_name.clone();
    let kept_dir = volumes_root.join(&kept);
    std::fs::write(kept_dir.join("keep.txt"), b"retained").unwrap();
    delete::<PvcObj>(r, "c-retain").await;
    let k = kept.clone();
    let released = eventually("Retain PV Released", move || {
        let n = k.clone();
        async move {
            get::<LcPvObj>(r, &n)
                .await
                .filter(|v| v.0.status.phase == "Released")
        }
    })
    .await;
    assert!(
        released
            .0
            .metadata
            .finalizers
            .iter()
            .all(|f| !f.contains("external-provisioner"))
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        get::<LcPvObj>(r, &kept).await.is_some(),
        "Retain PV deleted"
    );
    assert_eq!(
        std::fs::read(kept_dir.join("keep.txt")).unwrap(),
        b"retained"
    );

    // A forged PV naming the retained volume (and a traversal handle) with
    // `Delete` cannot delete its data.
    for (name, handle) in [
        ("forged-pv", kept.as_str()),
        ("forged-dotdot", "../../outside"),
    ] {
        let mut ann = BTreeMap::new();
        ann.insert(
            "pv.kubernetes.io/provisioned-by".to_owned(),
            DRIVER.to_owned(),
        );
        let mut cap = BTreeMap::new();
        cap.insert(
            "storage".to_owned(),
            Quantity::new(16 << 20, Format::BinarySI),
        );
        create(
            r,
            &LcPvObj(PersistentVolume {
                type_meta: PersistentVolume::type_meta(),
                metadata: ObjectMeta {
                    name: name.to_owned(),
                    annotations: Some(ann),
                    ..ObjectMeta::default()
                },
                spec: PersistentVolumeSpec {
                    capacity: Some(cap),
                    persistent_volume_source: PersistentVolumeSource {
                        csi: Some(Box::new(CSIPersistentVolumeSource {
                            driver: DRIVER.to_owned(),
                            volume_handle: handle.to_owned(),
                            ..CSIPersistentVolumeSource::default()
                        })),
                        ..PersistentVolumeSource::default()
                    },
                    access_modes: vec!["ReadWriteOnce".to_owned()],
                    persistent_volume_reclaim_policy: "Delete".to_owned(),
                    claim_ref: Some(Box::new(ObjectReference {
                        kind: "PersistentVolumeClaim".to_owned(),
                        namespace: NS.to_owned(),
                        name: "never-existed".to_owned(),
                        uid: "00000000-0000-0000-0000-000000000000".to_owned(),
                        ..ObjectReference::default()
                    })),
                    ..PersistentVolumeSpec::default()
                },
                ..PersistentVolume::default()
            }),
        )
        .await;
    }
    for name in ["forged-pv", "forged-dotdot"] {
        eventually("forged PV Released", move || async move {
            get::<LcPvObj>(r, name)
                .await
                .filter(|v| v.0.status.phase == "Released")
        })
        .await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        get::<LcPvObj>(r, "forged-pv").await.is_some(),
        "forged PV processed"
    );
    assert_eq!(
        std::fs::read(kept_dir.join("keep.txt")).unwrap(),
        b"retained"
    );
    assert!(
        driver.volume(&kept).is_some(),
        "retained volume record lost"
    );
    let refused = events_for(r, "forged-pv").await;
    assert!(
        refused.iter().any(|e| e.reason == "VolumeFailedDelete"),
        "{refused:?}"
    );

    // WaitForFirstConsumer `local-path`: Pending until a pod is scheduled;
    // a symlink planted at the volume's path is never followed.
    create(r, &claim("c-wffc", "local-path")).await;
    let c = eventually("c-wffc created", move || async move {
        get::<PvcObj>(r, "c-wffc").await
    })
    .await;
    let wffc_name = format!("pvc-{}", c.0.metadata.uid);
    let outside = data.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, volumes_root.join(&wffc_name)).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let c = get::<PvcObj>(r, "c-wffc").await.unwrap();
    assert_eq!(
        c.0.status.phase, "Pending",
        "WFFC claim bound without a consumer"
    );
    create(r, &consumer("wffc-pod", "c-wffc")).await;
    eventually(
        "ProvisioningFailed on the planted symlink",
        move || async move {
            events_for(r, "c-wffc")
                .await
                .into_iter()
                .find(|e| e.reason == "ProvisioningFailed")
        },
    )
    .await;
    assert!(
        std::fs::read_dir(&outside).unwrap().next().is_none(),
        "wrote through the symlink"
    );
    assert!(get::<LcPvObj>(r, &wffc_name).await.is_none());
    std::fs::remove_file(volumes_root.join(&wffc_name)).unwrap();
    let c = bound(r, "c-wffc").await;
    assert_eq!(c.0.spec.volume_name, wffc_name);
    let p = eventually("wffc-pod scheduled", move || async move {
        get::<PodObj>(r, "wffc-pod")
            .await
            .filter(|p| !p.0.spec.node_name.is_empty())
    })
    .await;
    assert_eq!(p.0.spec.node_name, NODE);
    let wd = volumes_root.join(&wffc_name);
    let md = std::fs::symlink_metadata(&wd).expect("wffc backing directory");
    assert!(md.is_dir() && !md.file_type().is_symlink());
    assert!(std::fs::read_dir(&outside).unwrap().next().is_none());

    handle.shutdown().await.unwrap();
}
