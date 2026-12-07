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

    // Astra R1 P1-1: deleting a Retain PV and creating a replacement Delete PV
    // with the EXACT same name, handle and nodeAffinity (different PV UID) must
    // NEVER delete the retained backing data.
    delete::<LcPvObj>(r, &kept).await;
    let k = kept.clone();
    eventually("Retain PV object deleted", move || {
        let n = k.clone();
        async move { get::<LcPvObj>(r, &n).await.is_none().then_some(()) }
    })
    .await;
    assert_eq!(
        std::fs::read(kept_dir.join("keep.txt")).unwrap(),
        b"retained",
        "retained data stays after Retain PV object deletion"
    );
    let mut reuse_ann = BTreeMap::new();
    reuse_ann.insert(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        DRIVER.to_owned(),
    );
    let mut reuse_cap = BTreeMap::new();
    reuse_cap.insert(
        "storage".to_owned(),
        Quantity::new(16 << 20, Format::BinarySI),
    );
    create(
        r,
        &LcPvObj(PersistentVolume {
            type_meta: PersistentVolume::type_meta(),
            metadata: ObjectMeta {
                name: kept.clone(),
                annotations: Some(reuse_ann),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeSpec {
                capacity: Some(reuse_cap),
                persistent_volume_source: PersistentVolumeSource {
                    csi: Some(Box::new(CSIPersistentVolumeSource {
                        driver: DRIVER.to_owned(),
                        volume_handle: kept.clone(),
                        ..CSIPersistentVolumeSource::default()
                    })),
                    ..PersistentVolumeSource::default()
                },
                access_modes: vec!["ReadWriteOnce".to_owned()],
                persistent_volume_reclaim_policy: "Delete".to_owned(),
                claim_ref: Some(Box::new(ObjectReference {
                    kind: "PersistentVolumeClaim".to_owned(),
                    namespace: NS.to_owned(),
                    name: "never-existed-reuse".to_owned(),
                    uid: "11111111-1111-1111-1111-111111111111".to_owned(),
                    ..ObjectReference::default()
                })),
                node_affinity: Some(Box::new(rk_api_core::VolumeNodeAffinity {
                    required: Some(Box::new(rk_api_core::NodeSelector {
                        node_selector_terms: Some(vec![rk_api_core::NodeSelectorTerm {
                            match_expressions: vec![rk_api_core::NodeSelectorRequirement {
                                key: "kubernetes.io/hostname".to_owned(),
                                operator: "In".to_owned(),
                                values: vec![NODE.to_owned()],
                            }],
                            match_fields: Vec::new(),
                        }]),
                    })),
                })),
                ..PersistentVolumeSpec::default()
            },
            ..PersistentVolume::default()
        }),
    )
    .await;
    let k = kept.clone();
    eventually("same-name replacement PV VolumeFailedDelete", move || {
        let n = k.clone();
        async move {
            events_for(r, &n)
                .await
                .into_iter()
                .find(|e| e.reason == "VolumeFailedDelete")
        }
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        std::fs::read(kept_dir.join("keep.txt")).unwrap(),
        b"retained",
        "same-name replacement PV must never delete retained data"
    );
    assert!(driver.volume(&kept).is_some());

    // Astra R1 P1-3: a Released/Delete PV pinned to another node is NEVER
    // deleted or touched by this node's provisioner.
    let mut other_ann = BTreeMap::new();
    other_ann.insert(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        DRIVER.to_owned(),
    );
    let mut other_cap = BTreeMap::new();
    other_cap.insert(
        "storage".to_owned(),
        Quantity::new(16 << 20, Format::BinarySI),
    );
    create(
        r,
        &LcPvObj(PersistentVolume {
            type_meta: PersistentVolume::type_meta(),
            metadata: ObjectMeta {
                name: "pv-other-node".to_owned(),
                annotations: Some(other_ann),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeSpec {
                capacity: Some(other_cap),
                persistent_volume_source: PersistentVolumeSource {
                    csi: Some(Box::new(CSIPersistentVolumeSource {
                        driver: DRIVER.to_owned(),
                        volume_handle: "pv-other-node".to_owned(),
                        ..CSIPersistentVolumeSource::default()
                    })),
                    ..PersistentVolumeSource::default()
                },
                access_modes: vec!["ReadWriteOnce".to_owned()],
                persistent_volume_reclaim_policy: "Delete".to_owned(),
                claim_ref: Some(Box::new(ObjectReference {
                    kind: "PersistentVolumeClaim".to_owned(),
                    namespace: NS.to_owned(),
                    name: "gone-elsewhere".to_owned(),
                    uid: "22222222-2222-2222-2222-222222222222".to_owned(),
                    ..ObjectReference::default()
                })),
                node_affinity: Some(Box::new(rk_api_core::VolumeNodeAffinity {
                    required: Some(Box::new(rk_api_core::NodeSelector {
                        node_selector_terms: Some(vec![rk_api_core::NodeSelectorTerm {
                            match_expressions: vec![rk_api_core::NodeSelectorRequirement {
                                key: "kubernetes.io/hostname".to_owned(),
                                operator: "In".to_owned(),
                                values: vec!["remote-node-b".to_owned()],
                            }],
                            match_fields: Vec::new(),
                        }]),
                    })),
                })),
                ..PersistentVolumeSpec::default()
            },
            ..PersistentVolume::default()
        }),
    )
    .await;
    eventually("pv-other-node Released", move || async move {
        get::<LcPvObj>(r, "pv-other-node")
            .await
            .filter(|v| v.0.status.phase == "Released")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        get::<LcPvObj>(r, "pv-other-node").await.is_some(),
        "PV pinned to remote-node-b must never be deleted by {NODE}"
    );

    // Astra R1 P1-5: omitted storageClassName resolves to default `local-path`
    // while explicit `Some("")` stays opted out.
    let mut omitted = claim("c-default-omitted", "local-path");
    omitted.0.spec.storage_class_name = None;
    create(r, &omitted).await;
    let mut optout = claim("c-optout-empty", "");
    optout.0.spec.storage_class_name = Some(String::new());
    create(r, &optout).await;
    create(r, &consumer("default-sc-pod", "c-default-omitted")).await;
    let bound_default = bound(r, "c-default-omitted").await;
    assert_eq!(
        bound_default.0.spec.storage_class_name.as_deref(),
        Some("local-path")
    );
    let optout_now = get::<PvcObj>(r, "c-optout-empty").await.unwrap();
    assert_eq!(optout_now.0.status.phase, "Pending");
    assert!(optout_now.0.spec.volume_name.is_empty());

    // Astra R1 P1-7: claims with dataSource or selector are rejected with
    // ProvisioningFailed and stay unbound (no empty volume bound).
    let mut ds_claim = claim("c-datasource", "imm-delete");
    ds_claim.0.spec.data_source = Some(Box::new(rk_api_core::TypedLocalObjectReference {
        api_group: None,
        kind: "PersistentVolumeClaim".to_owned(),
        name: "missing-src".to_owned(),
    }));
    create(r, &ds_claim).await;
    let mut sel_claim = claim("c-selector", "imm-delete");
    sel_claim.0.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(BTreeMap::from([("tier".to_owned(), "gold".to_owned())])),
        match_expressions: Vec::new(),
    }));
    create(r, &sel_claim).await;
    for bad_name in ["c-datasource", "c-selector"] {
        eventually(
            "ProvisioningFailed for unsupported claim",
            move || async move {
                events_for(r, bad_name)
                    .await
                    .into_iter()
                    .find(|e| e.reason == "ProvisioningFailed")
            },
        )
        .await;
        let bad = get::<PvcObj>(r, bad_name).await.unwrap();
        assert_eq!(bad.0.status.phase, "Pending");
        assert!(bad.0.spec.volume_name.is_empty());
    }

    // Astra R1 P1-12: deleting CSINode while running is automatically healed
    // without restarting the server.
    delete::<LcCsiNodeObj>(r, NODE).await;
    eventually("CSINode auto-healed after deletion", move || async move {
        get::<LcCsiNodeObj>(r, NODE).await.filter(|n| {
            n.0.spec
                .drivers
                .iter()
                .flatten()
                .any(|d| d.name == DRIVER && d.node_id == NODE)
        })
    })
    .await;

    handle.shutdown().await.unwrap();
}

/// Astra R1 P1-6: an existing bound Rancher `local-path` (`hostPath` / `local`)
/// PV/PVC pair is adopted in place and mounted without copy (same inode)
/// through shipped `rk-kubelet` + `SingleNodeServer`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_bound_rancher_local_path_pv_mounts_without_copy_through_kubelet() {
    use rk_kubelet::downward::PodRuntimeFacts;
    use rk_kubelet::volumes::{fetch_volume_sources, plan_volumes};

    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let lp_root = data.join("local-path-provisioner");
    let legacy_dir = lp_root.join("pvc-legacy-rancher_default_legacy-claim");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    std::fs::write(legacy_dir.join("restored.txt"), b"pre-existing k3s data").unwrap();

    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;

    // D-7a: shipped server MUST refuse `--adopt-k3s-local-path` fail-fast
    // before touching disk or opening CSI until D-7b operator preflight lands.
    let mut optin_cfg = cfg.clone();
    optin_cfg.adopt_k3s_local_path = true;
    let optin_err = SingleNodeServer::start(optin_cfg)
        .await
        .expect_err("shipped server must refuse adopt_k3s_local_path until D-7b")
        .to_string();
    assert!(
        optin_err.contains("adopting K3s local-path storage is not yet supported"),
        "unexpected adopt_k3s_local_path refusal: {optin_err}"
    );

    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();

    // Shipped-server discovery check plus default D-7 safety invariants.
    let (_, discovery_body) = remote
        .get_path(&admin(), "/apis/storage.k8s.io/v1")
        .await
        .expect("storage.k8s.io/v1 discovery");
    let discovery_text = String::from_utf8_lossy(&discovery_body);
    assert!(
        discovery_text.contains("storageclasses"),
        "storage.k8s.io/v1 discovery must list storageclasses: {discovery_text}"
    );
    assert_eq!(
        driver.config().adopted_delete_policy,
        rk_csi_local::AdoptedDeletePolicy::Retain,
        "shipped server must default adopted_delete_policy to Retain"
    );
    assert!(
        !driver
            .config()
            .local_path_roots
            .iter()
            .any(|p| p == std::path::Path::new(rustkube_server_single::csi::K3S_LOCAL_PATH_ROOT)),
        "shipped server must not include K3s storage root without --adopt-k3s-local-path"
    );

    // Create existing bound Rancher `local-path` hostPath PV + PVC pair
    // WITHOUT ownership handoff (simulating an imported K3s PV).
    let mut pvc = claim("legacy-claim", "local-path");
    pvc.0.spec.volume_name = "pvc-legacy-rancher".to_owned();
    create(&remote, &pvc).await;
    let live_pvc = get::<PvcObj>(&remote, "legacy-claim").await.unwrap();

    let mut ann = BTreeMap::new();
    ann.insert(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        "rancher.io/local-path".to_owned(),
    );
    let mut cap = BTreeMap::new();
    cap.insert(
        "storage".to_owned(),
        Quantity::new(16 << 20, Format::BinarySI),
    );
    create(
        &remote,
        &LcPvObj(PersistentVolume {
            type_meta: PersistentVolume::type_meta(),
            metadata: ObjectMeta {
                name: "pvc-legacy-rancher".to_owned(),
                annotations: Some(ann),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeSpec {
                capacity: Some(cap),
                persistent_volume_source: PersistentVolumeSource {
                    host_path: Some(Box::new(rk_api_core::HostPathVolumeSource {
                        path: legacy_dir.to_string_lossy().into_owned(),
                        type_: Some("DirectoryOrCreate".to_owned()),
                    })),
                    ..PersistentVolumeSource::default()
                },
                access_modes: vec!["ReadWriteOnce".to_owned()],
                persistent_volume_reclaim_policy: "Retain".to_owned(),
                storage_class_name: "local-path".to_owned(),
                claim_ref: Some(Box::new(ObjectReference {
                    kind: "PersistentVolumeClaim".to_owned(),
                    api_version: "v1".to_owned(),
                    namespace: NS.to_owned(),
                    name: "legacy-claim".to_owned(),
                    uid: live_pvc.0.metadata.uid.clone(),
                    ..ObjectReference::default()
                })),
                ..PersistentVolumeSpec::default()
            },
            ..PersistentVolume::default()
        }),
    )
    .await;
    let _ = bound(&remote, "legacy-claim").await;

    // Resolve and attempt mount through shipped `rk-kubelet` + `NodeCsi`:
    // WITHOUT explicit ownership handoff, mounting the adopted directory MUST
    // be refused (preventing accidental two-writer corruption).
    let pod = consumer("legacy-reader", "legacy-claim").0;
    let sources = Box::pin(fetch_volume_sources(
        &remote,
        &admin(),
        &pod,
        None,
        std::time::SystemTime::now(),
    ))
    .await
    .expect("fetch_volume_sources");
    let plans = plan_volumes(&pod, &sources, &PodRuntimeFacts::default()).expect("plan_volumes");

    let kubelet_root = data.join("kubelet");
    let node_csi = Arc::new(
        rustkube_server_single::csi::NodeCsi::start_with_driver(
            driver.clone(),
            &rustkube_server_single::csi::csi_root(&kubelet_root),
            &rustkube_server_single::csi::plugins_registry_dir(&kubelet_root),
            NODE,
        )
        .expect("node CSI")
        .with_timeout(Duration::from_secs(3)),
    );
    let host = Arc::clone(&node_csi) as Arc<dyn rk_kubelet::volumes::CsiVolumeHost>;
    let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
    let m = Arc::clone(&mgr);
    let refused = tokio::task::spawn_blocking(move || m.setup("pod-unhanded-uid", &plans))
        .await
        .unwrap()
        .expect_err("adopted PV without explicit ownership handoff must be refused");
    assert!(
        refused.to_string().contains("ownership handoff"),
        "expected ownership handoff refusal, got: {refused}"
    );
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-unhanded-uid"))
        .await
        .unwrap()
        .expect("teardown unhanded");

    // Operator explicitly records ownership handoff on the PV through the live
    // API server (real client request), then the kubelet mounts zero-copy.
    let mut live_pv = get::<LcPvObj>(&remote, "pvc-legacy-rancher").await.unwrap();
    live_pv
        .0
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            rk_csi_local::local_path::OWNERSHIP_HANDOFF_ANNOTATION.to_owned(),
            "true".to_owned(),
        );
    remote
        .update_typed(&admin(), &live_pv, &UpdateOptions::default())
        .await
        .expect("annotate PV with ownership handoff");

    let sources = fetch_volume_sources(&remote, &admin(), &pod, None, std::time::SystemTime::now())
        .await
        .expect("fetch_volume_sources after handoff");
    let plans =
        plan_volumes(&pod, &sources, &PodRuntimeFacts::default()).expect("plan_volumes after");
    let m = Arc::clone(&mgr);
    let vols = tokio::task::spawn_blocking(move || m.setup("pod-legacy-uid", &plans))
        .await
        .unwrap()
        .expect("mount existing local-path PV without copy");
    let mounted = vols.paths.get("data").cloned().expect("published path");
    assert_eq!(
        ino(&mounted),
        ino(&legacy_dir),
        "restored local-path PV must mount the exact same inode (zero copy)"
    );
    assert_eq!(
        std::fs::read(mounted.join("restored.txt")).unwrap(),
        b"pre-existing k3s data"
    );
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-legacy-uid"))
        .await
        .unwrap()
        .expect("teardown");

    // Astra R2 P1-5: a restored same-name PV pointing to a different directory
    // B under the local-path root MUST NOT mount retained directory A.
    let dir_b = lp_root.join("pvc-legacy-rancher_default_restored-b");
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_b.join("restored.txt"), b"from-dir-B").unwrap();
    let mut pv_b = get::<LcPvObj>(&remote, "pvc-legacy-rancher")
        .await
        .unwrap()
        .0;
    pv_b.spec.persistent_volume_source.host_path =
        Some(Box::new(rk_api_core::HostPathVolumeSource {
            path: dir_b.to_string_lossy().into_owned(),
            type_: Some("DirectoryOrCreate".to_owned()),
        }));
    let csi_b = match rk_kubelet::volumes::claim_source("pvc-legacy-rancher", &pv_b) {
        rk_kubelet::volumes::ClaimSource::Csi(v) => v,
        other => panic!("expected Csi adoption for restored PV, got {other:?}"),
    };
    let plans_b = vec![VolumePlan {
        name: "data".to_owned(),
        kind: VolumeKind::Csi(Box::new(csi_b)),
    }];
    let m = Arc::clone(&mgr);
    let err = tokio::task::spawn_blocking(move || m.setup("pod-legacy-b", &plans_b))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        err.to_string().contains("refusing to publish")
            || err.to_string().contains("FailedPrecondition")
            || err.to_string().contains("failed_precondition")
            || err.to_string().contains("already recorded"),
        "restored same-name PV pointing to dir B must fail instead of mounting dir A: {err}"
    );

    // Astra R2 P1-2: verify the live HTTP API server enforces the
    // `local.csi.rustkube.io/reclaim-in-progress` transition on PersistentVolumes.
    let mut rel_pv = LcPvObj(PersistentVolume {
        type_meta: PersistentVolume::type_meta(),
        metadata: ObjectMeta {
            name: "pv-api-reclaim-guard".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            capacity: Some(BTreeMap::from([(
                "storage".to_owned(),
                Quantity::new(16 << 20, Format::BinarySI),
            )])),
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: "other.csi.example.com".to_owned(),
                    volume_handle: "h-guard".to_owned(),
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            access_modes: vec!["ReadWriteOnce".to_owned()],
            persistent_volume_reclaim_policy: "Delete".to_owned(),
            claim_ref: Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: NS.to_owned(),
                name: "gone-guard".to_owned(),
                uid: "33333333-3333-3333-3333-333333333333".to_owned(),
                ..ObjectReference::default()
            })),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    });
    create(&remote, &rel_pv).await;
    let r = &remote;
    let released = eventually("pv-api-reclaim-guard Released", move || async move {
        get::<LcPvObj>(r, "pv-api-reclaim-guard")
            .await
            .filter(|v| v.0.status.phase == "Released")
    })
    .await;
    // Mark reclaim-in-progress on Released Delete PV -> succeeds.
    rel_pv = released;
    rel_pv
        .0
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            rustkube_server_single::csi_provisioner::ANN_RECLAIM_IN_PROGRESS.to_owned(),
            "test-node:1".to_owned(),
        );
    let locked = remote
        .update_typed(&admin(), &rel_pv, &UpdateOptions::default())
        .await
        .expect("reclaim-in-progress transition succeeds on Released Delete PV");
    // Conflicting Retain update MUST be rejected by the live API server!
    let mut flip_retain = locked.clone();
    flip_retain.0.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    let retain_err = remote
        .update_typed(&admin(), &flip_retain, &UpdateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        retain_err.status().map(|s| s.code),
        Some(422),
        "live API server must reject Retain change while reclaim is in progress: {retain_err}"
    );
    // Stripping the marker MUST also be rejected by the live API server!
    let mut stripped = locked;
    if let Some(a) = stripped.0.metadata.annotations.as_mut() {
        a.remove(rustkube_server_single::csi_provisioner::ANN_RECLAIM_IN_PROGRESS);
    }
    let strip_err = remote
        .update_typed(&admin(), &stripped, &UpdateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        strip_err.status().map(|s| s.code),
        Some(422),
        "live API server must reject removing reclaim-in-progress: {strip_err}"
    );

    node_csi.shutdown();
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k3s_storage_root_present_refuses_local_csi_without_touching_k3s_or_state() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let k3s_root = dir.path().join("k3s-storage");
    std::fs::create_dir_all(&k3s_root).unwrap();
    let sentinel = k3s_root.join("pvc-sentinel_default_db");
    let sentinel_bytes = b"owned-by-k3s-do-not-touch";
    std::fs::write(&sentinel, sentinel_bytes).unwrap();

    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    cfg.k3s_storage_root = k3s_root.clone();

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Shipped server check: authenticated discovery + one real client request.
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (disc_code, disc_body) = raw_https_get(
        handle.local_addr(),
        "/apis/storage.k8s.io/v1",
        &kc.ca_cert_pem,
        creds,
    )
    .await;
    assert_eq!(disc_code, 200, "GET /apis/storage.k8s.io/v1: {disc_body}");
    let disc_json: serde_json::Value = serde_json::from_str(&disc_body).unwrap();
    assert_eq!(disc_json["kind"], "APIResourceList");
    assert_eq!(disc_json["groupVersion"], "storage.k8s.io/v1");

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let sc = get::<LcScObj>(&remote, "local-path")
        .await
        .expect("GET StorageClass/local-path over authenticated HTTPS");
    assert_eq!(sc.0.metadata.name, "local-path");

    // Local CSI refused fail-closed with the actionable message; no driver opened
    // and no `<data-dir>/csi-local` state created.
    assert!(
        handle.local_csi_driver().is_none(),
        "local CSI driver must not open when K3s storage root exists"
    );
    let expected_msg = format!(
        "refusing to start local CSI: K3s local-path storage exists at {}; \
         adopting it is not supported yet. Run this host with --no-local-csi, \
         or remove the K3s storage after migrating it.",
        k3s_root.display()
    );
    assert_eq!(
        handle.local_csi().failure_reason(),
        Some(expected_msg.as_str()),
        "expected LocalCsi::Failed with actionable message, got {:?}",
        handle.local_csi()
    );
    assert!(
        std::fs::symlink_metadata(data.join("csi-local")).is_err(),
        "driver must not create <data-dir>/csi-local state when refused"
    );

    // K3s sentinel file and directory listing are unchanged.
    assert_eq!(std::fs::read(&sentinel).unwrap(), sentinel_bytes);
    let mut entries: Vec<String> = std::fs::read_dir(&k3s_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["pvc-sentinel_default_db".to_owned()]);

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k3s_storage_root_absent_starts_local_csi_ready() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let k3s_root = dir.path().join("absent-k3s-storage");

    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    cfg.k3s_storage_root = k3s_root;

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Shipped server check: authenticated discovery + one real client request.
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (disc_code, disc_body) = raw_https_get(
        handle.local_addr(),
        "/apis/storage.k8s.io/v1",
        &kc.ca_cert_pem,
        creds,
    )
    .await;
    assert_eq!(disc_code, 200, "GET /apis/storage.k8s.io/v1: {disc_body}");
    let disc_json: serde_json::Value = serde_json::from_str(&disc_body).unwrap();
    assert_eq!(disc_json["kind"], "APIResourceList");
    assert_eq!(disc_json["groupVersion"], "storage.k8s.io/v1");

    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let sc = get::<LcScObj>(&remote, "local-path")
        .await
        .expect("GET StorageClass/local-path over authenticated HTTPS");
    assert_eq!(sc.0.metadata.name, "local-path");

    assert!(
        matches!(handle.local_csi(), LocalCsi::Ready(_)),
        "expected LocalCsi::Ready when K3s root is absent, got {:?}",
        handle.local_csi()
    );
    let driver = handle
        .local_csi_driver()
        .expect("local CSI driver open when K3s root is absent");
    assert!(
        !driver.config().local_path_roots.iter().any(|p| {
            p.as_path()
                == std::path::Path::new(rustkube_server_single::csi::K3S_LOCAL_PATH_STORAGE_ROOT)
        }),
        "default local_path_roots must not include K3s storage root"
    );
    assert!(data.join("csi-local").is_dir());

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_local_csi_with_k3s_storage_root_present_starts_disabled() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let k3s_root = dir.path().join("k3s-storage");
    std::fs::create_dir_all(&k3s_root).unwrap();
    let sentinel = k3s_root.join("pvc-sentinel_default_db");
    let sentinel_bytes = b"owned-by-k3s-do-not-touch";
    std::fs::write(&sentinel, sentinel_bytes).unwrap();

    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    cfg.local_csi = false;
    cfg.k3s_storage_root = k3s_root.clone();

    let handle = SingleNodeServer::start(cfg).await.unwrap();

    // Shipped server check: authenticated discovery + one real client request.
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let (disc_code, disc_body) = raw_https_get(
        handle.local_addr(),
        "/apis/storage.k8s.io/v1",
        &kc.ca_cert_pem,
        creds,
    )
    .await;
    assert_eq!(disc_code, 200, "GET /apis/storage.k8s.io/v1: {disc_body}");
    let disc_json: serde_json::Value = serde_json::from_str(&disc_body).unwrap();
    assert_eq!(disc_json["kind"], "APIResourceList");
    assert_eq!(disc_json["groupVersion"], "storage.k8s.io/v1");

    let (pv_code, pv_body) = raw_https_get(
        handle.local_addr(),
        "/api/v1/persistentvolumes",
        &kc.ca_cert_pem,
        creds,
    )
    .await;
    assert_eq!(pv_code, 200, "GET /api/v1/persistentvolumes: {pv_body}");
    let pv_json: serde_json::Value = serde_json::from_str(&pv_body).unwrap();
    assert_eq!(pv_json["kind"], "PersistentVolumeList");

    assert!(
        matches!(handle.local_csi(), LocalCsi::Disabled),
        "expected LocalCsi::Disabled with --no-local-csi, got {:?}",
        handle.local_csi()
    );
    assert!(handle.local_csi_driver().is_none());
    assert!(
        std::fs::symlink_metadata(data.join("csi-local")).is_err(),
        "no csi-local state should be created with --no-local-csi"
    );

    assert_eq!(std::fs::read(&sentinel).unwrap(), sentinel_bytes);
    let mut entries: Vec<String> = std::fs::read_dir(&k3s_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["pvc-sentinel_default_db".to_owned()]);

    handle.shutdown().await.unwrap();
}

/// Astra R1 Blocker 1: migrate an annotated `rancher.io/local-path` PV via
/// `migrate_pv`, persist the resulting native CSI PV through the shipped API
/// server, remove its `local.csi.rustkube.io/ownership-handoff` annotation via
/// the API, and request a fresh consumer. Both `NodeStageVolume` and
/// `NodePublishVolume` MUST reject it (even if `spec.csi.volumeAttributes`
/// contains a stale handoff key) until the annotation is restored via the API.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrated_csi_pv_requires_live_handoff_annotation_on_stage_and_publish() {
    use rk_csi_local::local_path::{
        CTX_OWNERSHIP_HANDOFF, OWNERSHIP_HANDOFF_ANNOTATION, migrate_pv,
    };
    use rk_csi_node::Code;
    use rk_csi_node::csi::{
        AccessModeKind, NodePublishVolumeRequest, NodeStageVolumeRequest, VolumeCapability,
    };
    use rk_kubelet::downward::PodRuntimeFacts;
    use rk_kubelet::volumes::{fetch_volume_sources, plan_volumes};

    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let lp_root = data.join("local-path-provisioner");
    let legacy_dir = lp_root.join("pvc-migrated-live_default_mig-claim");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    std::fs::write(legacy_dir.join("sentinel.txt"), b"migrated-data").unwrap();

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

    // Shipped-server discovery check.
    let (_, discovery_body) = remote
        .get_path(&admin(), "/apis/storage.k8s.io/v1")
        .await
        .expect("storage.k8s.io/v1 discovery");
    assert!(
        String::from_utf8_lossy(&discovery_body).contains("storageclasses"),
        "storage.k8s.io/v1 discovery must list storageclasses"
    );

    // 1. Migrate an annotated local-path PV: `migrate_pv` must NEVER copy the
    //    handoff annotation into `spec.csi.volumeAttributes`.
    let mut source_pv = PersistentVolume {
        type_meta: PersistentVolume::type_meta(),
        metadata: ObjectMeta {
            name: "pvc-migrated-live".to_owned(),
            annotations: Some(BTreeMap::from([
                (
                    "pv.kubernetes.io/provisioned-by".to_owned(),
                    "rancher.io/local-path".to_owned(),
                ),
                (OWNERSHIP_HANDOFF_ANNOTATION.to_owned(), "true".to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            capacity: Some(BTreeMap::from([(
                "storage".to_owned(),
                Quantity::new(16 << 20, Format::BinarySI),
            )])),
            persistent_volume_source: PersistentVolumeSource {
                host_path: Some(Box::new(rk_api_core::HostPathVolumeSource {
                    path: legacy_dir.to_string_lossy().into_owned(),
                    type_: Some("DirectoryOrCreate".to_owned()),
                })),
                ..PersistentVolumeSource::default()
            },
            access_modes: vec!["ReadWriteOnce".to_owned()],
            persistent_volume_reclaim_policy: "Retain".to_owned(),
            storage_class_name: "local-path".to_owned(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };
    let migrated = migrate_pv(&source_pv, rk_csi_local::DRIVER_NAME, false).unwrap();
    assert!(
        !migrated
            .csi
            .volume_attributes
            .as_ref()
            .unwrap()
            .contains_key(CTX_OWNERSHIP_HANDOFF),
        "migrate_pv must not copy ownership-handoff into spec.csi.volumeAttributes"
    );

    // 2. Persist the migrated CSI PV (also planting a stale consent key in
    //    `spec.csi.volumeAttributes` to prove stored attributes cannot grant
    //    consent once the annotation is removed) + bound PVC via real API calls.
    let mut pvc = claim("mig-claim", "local-path");
    pvc.0.spec.volume_name = "pvc-migrated-live".to_owned();
    create(&remote, &pvc).await;
    let live_pvc = get::<PvcObj>(&remote, "mig-claim").await.unwrap();

    let mut csi_src = migrated.csi;
    csi_src
        .volume_attributes
        .get_or_insert_with(BTreeMap::new)
        .insert(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned());
    source_pv.spec.persistent_volume_source.host_path = None;
    source_pv.spec.persistent_volume_source.csi = Some(Box::new(csi_src));
    source_pv.spec.claim_ref = Some(Box::new(ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        api_version: "v1".to_owned(),
        namespace: NS.to_owned(),
        name: "mig-claim".to_owned(),
        uid: live_pvc.0.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    create(&remote, &LcPvObj(source_pv)).await;
    let _ = bound(&remote, "mig-claim").await;

    // 3. Remove the ownership-handoff annotation via a real API update.
    let mut live_pv = get::<LcPvObj>(&remote, "pvc-migrated-live").await.unwrap();
    live_pv
        .0
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .remove(OWNERSHIP_HANDOFF_ANNOTATION);
    remote
        .update_typed(&admin(), &live_pv, &UpdateOptions::default())
        .await
        .expect("remove ownership-handoff annotation via API");

    // 4. Request a fresh consumer: kubelet must strip the stale volumeAttribute
    //    and both stage AND publish must reject until the annotation is restored.
    let pod = consumer("mig-reader", "mig-claim").0;
    let sources = fetch_volume_sources(&remote, &admin(), &pod, None, std::time::SystemTime::now())
        .await
        .expect("fetch_volume_sources after removal");
    let plans =
        plan_volumes(&pod, &sources, &PodRuntimeFacts::default()).expect("plan_volumes after");
    let stripped_ctx = match &plans.first().expect("plan").kind {
        VolumeKind::Csi(v) => v.volume_attributes.clone(),
        other => panic!("expected Csi plan, got {other:?}"),
    };
    assert!(
        !stripped_ctx.contains_key(CTX_OWNERSHIP_HANDOFF),
        "kubelet must strip stale consent from spec.csi.volumeAttributes: {stripped_ctx:?}"
    );

    let kubelet_root = data.join("kubelet");
    let node_csi = Arc::new(
        rustkube_server_single::csi::NodeCsi::start_with_driver(
            driver.clone(),
            &rustkube_server_single::csi::csi_root(&kubelet_root),
            &rustkube_server_single::csi::plugins_registry_dir(&kubelet_root),
            NODE,
        )
        .expect("node CSI")
        .with_timeout(Duration::from_secs(3)),
    );
    let host = Arc::clone(&node_csi) as Arc<dyn rk_kubelet::volumes::CsiVolumeHost>;
    let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));

    // Reject through the full kubelet VolumeManager path (stage).
    let m = Arc::clone(&mgr);
    let refused = tokio::task::spawn_blocking(move || m.setup("pod-mig-revoked", &plans))
        .await
        .unwrap()
        .expect_err("fresh consumer after annotation removal must be refused");
    assert!(
        refused.to_string().contains("ownership handoff"),
        "expected ownership handoff refusal, got: {refused}"
    );
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-mig-revoked"))
        .await
        .unwrap()
        .expect("teardown revoked");

    // Verify BOTH direct NodeStageVolume AND NodePublishVolume reject with the
    // kubelet-derived volume_context.
    let csi_dir = rustkube_server_single::csi::csi_root(&kubelet_root);
    let stage_path = csi_dir.join("mig-direct-stage");
    let pub_path = csi_dir.join("mig-direct-pub/mount");
    std::fs::create_dir_all(&stage_path).unwrap();
    std::fs::create_dir_all(pub_path.parent().unwrap()).unwrap();
    let cap = VolumeCapability::mount("", Vec::new(), AccessModeKind::SingleNodeWriter);
    let stage_err = driver
        .node_stage_volume(&NodeStageVolumeRequest {
            volume_id: "pvc-migrated-live".to_owned(),
            staging_target_path: stage_path.to_string_lossy().into_owned(),
            volume_capability: Some(cap.clone()),
            volume_context: stripped_ctx.clone(),
            ..NodeStageVolumeRequest::default()
        })
        .expect_err("NodeStageVolume must reject without live annotation");
    assert_eq!(stage_err.code(), Code::FailedPrecondition, "{stage_err}");
    assert!(
        stage_err.message().contains("ownership handoff"),
        "{stage_err}"
    );
    let pub_err = driver
        .node_publish_volume(&NodePublishVolumeRequest {
            volume_id: "pvc-migrated-live".to_owned(),
            staging_target_path: stage_path.to_string_lossy().into_owned(),
            target_path: pub_path.to_string_lossy().into_owned(),
            volume_capability: Some(cap),
            volume_context: stripped_ctx,
            ..NodePublishVolumeRequest::default()
        })
        .expect_err("NodePublishVolume must reject without live annotation");
    assert_eq!(pub_err.code(), Code::FailedPrecondition, "{pub_err}");
    assert!(pub_err.message().contains("ownership handoff"), "{pub_err}");

    // 5. Restore the annotation via the API -> fresh consumer mounts zero-copy.
    let mut restored_pv = get::<LcPvObj>(&remote, "pvc-migrated-live").await.unwrap();
    restored_pv
        .0
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(OWNERSHIP_HANDOFF_ANNOTATION.to_owned(), "true".to_owned());
    remote
        .update_typed(&admin(), &restored_pv, &UpdateOptions::default())
        .await
        .expect("restore ownership-handoff annotation via API");

    let sources = fetch_volume_sources(&remote, &admin(), &pod, None, std::time::SystemTime::now())
        .await
        .expect("fetch_volume_sources after restore");
    let plans =
        plan_volumes(&pod, &sources, &PodRuntimeFacts::default()).expect("plan_volumes restored");
    let m = Arc::clone(&mgr);
    let vols = tokio::task::spawn_blocking(move || m.setup("pod-mig-restored", &plans))
        .await
        .unwrap()
        .expect("mount after restoring annotation");
    let mounted = vols.paths.get("data").cloned().expect("published path");
    assert_eq!(ino(&mounted), ino(&legacy_dir));
    assert_eq!(
        std::fs::read(mounted.join("sentinel.txt")).unwrap(),
        b"migrated-data"
    );
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-mig-restored"))
        .await
        .unwrap()
        .expect("teardown restored");

    node_csi.shutdown();
    handle.shutdown().await.unwrap();
}

/// Astra R2 / R1 B2: a node that previously ran wave5 (adopting a K3s root by
/// default) with a complete writable publication and live target MUST fail
/// closed at shipped `SingleNodeServer::start` without mutating state, targets,
/// or data until the consumer drains and unpublishes/unstages. Once drained,
/// startup passes, discovery + real client requests succeed, and the sentinel
/// survives both checks.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_refuses_startup_with_live_wave5_adopted_publication_until_drained() {
    use rk_csi_local::local_path::CTX_OWNERSHIP_HANDOFF;
    use rk_csi_local::{BackendSelection, LocalDriver, LocalDriverConfig, PublishMode};
    use rk_csi_node::csi::{
        AccessModeKind, NodePublishVolumeRequest, NodeStageVolumeRequest,
        NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest, VolumeCapability,
    };

    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fake_k3s = dir.path().join("fake-k3s-storage");
    let pvc_dir = fake_k3s.join("pvc-wave5-k3s_default_db");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&pvc_dir).unwrap();
    let sentinel = pvc_dir.join("sentinel.txt");
    std::fs::write(&sentinel, b"k3s-live-sentinel").unwrap();

    let kubelet_root = data.join("kubelet");
    let csi_dir = rustkube_server_single::csi::csi_root(&kubelet_root);
    let stage_path = csi_dir.join("wave5-stage");
    let pub_path = csi_dir.join("pods/pod-wave5/mount");
    std::fs::create_dir_all(&stage_path).unwrap();
    std::fs::create_dir_all(pub_path.parent().unwrap()).unwrap();

    // 1. Seed wave5 state: adopt the stand-in K3s PV dir and record a complete
    //    writable publication + stage with a live target on disk.
    let mut wave5_cfg = LocalDriverConfig::new(NODE, data.join("csi-local"));
    wave5_cfg.storage_base = Some(data.clone());
    wave5_cfg.allowed_target_roots = vec![csi_dir.clone()];
    wave5_cfg.local_path_roots = vec![fake_k3s.clone()];
    wave5_cfg.backend = BackendSelection::Portable;
    wave5_cfg.publish_mode = PublishMode::Symlink;
    wave5_cfg.adopt_local_path_on_start = true;
    let wave5 = LocalDriver::open(wave5_cfg.clone()).unwrap();
    assert_eq!(wave5.recovery_report().adopted, ["pvc-wave5-k3s"]);
    let cap = VolumeCapability::mount("", Vec::new(), AccessModeKind::SingleNodeWriter);
    let ctx = BTreeMap::from([(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned())]);
    wave5
        .node_stage_volume(&NodeStageVolumeRequest {
            volume_id: "pvc-wave5-k3s".to_owned(),
            staging_target_path: stage_path.to_string_lossy().into_owned(),
            volume_capability: Some(cap.clone()),
            volume_context: ctx.clone(),
            ..NodeStageVolumeRequest::default()
        })
        .unwrap();
    wave5
        .node_publish_volume(&NodePublishVolumeRequest {
            volume_id: "pvc-wave5-k3s".to_owned(),
            staging_target_path: stage_path.to_string_lossy().into_owned(),
            target_path: pub_path.to_string_lossy().into_owned(),
            volume_capability: Some(cap),
            volume_context: ctx,
            ..NodePublishVolumeRequest::default()
        })
        .unwrap();
    drop(wave5);

    let state_dir = data.join("csi-local/state");
    let pubs_before = std::fs::read(state_dir.join("publications.json")).unwrap();
    let vol_before = std::fs::read(state_dir.join("volumes/pvc-wave5-k3s.json")).unwrap();

    // 2. Start shipped SingleNodeServer with default config (stand-in K3s root
    //    not enabled): startup MUST fail closed and mutate nothing.
    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let err = SingleNodeServer::start(cfg.clone())
        .await
        .expect_err("shipped server must fail closed while wave5 adopted publication is live")
        .to_string();
    assert!(err.contains("pvc-wave5-k3s"), "missing volume id: {err}");
    assert!(
        err.contains(&pvc_dir.canonicalize().unwrap().display().to_string()),
        "missing source path: {err}"
    );
    let canon_pub = pub_path
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("mount");
    let canon_stage = stage_path.canonicalize().unwrap();
    assert!(
        err.contains(&canon_pub.display().to_string()),
        "missing publish target: {err}"
    );
    assert!(
        err.contains(&canon_stage.display().to_string()),
        "missing stage target: {err}"
    );
    assert!(
        err.contains("drain and unpublish"),
        "missing remediation: {err}"
    );
    // Nothing was mutated: records, live target, and sentinel survive intact.
    assert_eq!(
        std::fs::read(state_dir.join("publications.json")).unwrap(),
        pubs_before
    );
    assert_eq!(
        std::fs::read(state_dir.join("volumes/pvc-wave5-k3s.json")).unwrap(),
        vol_before
    );
    assert!(std::fs::symlink_metadata(&pub_path).is_ok());
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"k3s-live-sentinel");

    // 3. Drain old consumer with the previous driver config (unpublish + unstage).
    let prev = LocalDriver::open(wave5_cfg).unwrap();
    prev.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "pvc-wave5-k3s".to_owned(),
        target_path: pub_path.to_string_lossy().into_owned(),
    })
    .unwrap();
    prev.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-wave5-k3s".to_owned(),
        staging_target_path: stage_path.to_string_lossy().into_owned(),
    })
    .unwrap();
    drop(prev);

    // 4. Now shipped SingleNodeServer starts cleanly, serves discovery + real
    //    client requests, and preserves the sentinel.
    let handle = SingleNodeServer::start(cfg)
        .await
        .expect("shipped server starts once wave5 adopted publication is drained");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let (_, discovery_body) = remote
        .get_path(&admin(), "/apis/storage.k8s.io/v1")
        .await
        .expect("storage.k8s.io/v1 discovery");
    assert!(
        String::from_utf8_lossy(&discovery_body).contains("storageclasses"),
        "storage.k8s.io/v1 discovery must list storageclasses"
    );
    let lp = get::<LcScObj>(&remote, "local-path")
        .await
        .expect("local-path StorageClass via real client request");
    assert_eq!(lp.0.provisioner, "rancher.io/local-path");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"k3s-live-sentinel");

    handle.shutdown().await.unwrap();
}
