//! rk-controllers-storage through the shipped server path: `SingleNodeServer`
//! started the way `main` does (controllers on, scheduler with
//! `VolumeBinding`), driven over HTTPS with the admin kubeconfig.
//!
//! * `storage.k8s.io/v1` is served (StorageClass / CSIDriver /
//!   VolumeAttachment round trips);
//! * `Immediate`: a matching PV + PVC bind on their own, and the PVC / PV
//!   protection finalizers are added;
//! * `WaitForFirstConsumer`: the claim stays `Pending` until a pod uses it,
//!   then binds to the PV whose node affinity admits the node (never the
//!   smaller PV pinned elsewhere) and the pod is scheduled;
//! * a deleted claim a pod uses stays terminating (`pvc-protection`) until the
//!   pod is gone;
//! * a scheduled pod with a CSI claim gets its `VolumeAttachment`, which is
//!   deleted again once the pod is.

use super::*;
use rk_api_core::{
    CSIPersistentVolumeSource, HostPathVolumeSource, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, PersistentVolume, PersistentVolumeSource, PersistentVolumeSpec,
    VolumeNodeAffinity,
};
use rk_api_storage::{CSIDriver, CSIDriverSpec, StorageClass, VolumeAttachment};

test_obj!(
    PvObj,
    PersistentVolume,
    "",
    "v1",
    "persistentvolumes",
    "PersistentVolume",
    false
);
test_obj!(
    ScObj,
    StorageClass,
    "storage.k8s.io",
    "v1",
    "storageclasses",
    "StorageClass",
    false
);
test_obj!(
    CsiDriverObj,
    CSIDriver,
    "storage.k8s.io",
    "v1",
    "csidrivers",
    "CSIDriver",
    false
);
test_obj!(
    VaObj,
    VolumeAttachment,
    "storage.k8s.io",
    "v1",
    "volumeattachments",
    "VolumeAttachment",
    false
);

const NODE: &str = "storage-node";
const NS: &str = "default";
const WAIT: Duration = Duration::from_secs(30);

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn class(name: &str, mode: &str, provisioner: &str) -> ScObj {
    ScObj(StorageClass {
        type_meta: StorageClass::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        provisioner: provisioner.to_owned(),
        reclaim_policy: Some("Retain".to_owned()),
        volume_binding_mode: Some(mode.to_owned()),
        ..StorageClass::default()
    })
}

fn gib(n: i64) -> BTreeMap<String, Quantity> {
    let mut m = BTreeMap::new();
    m.insert(
        "storage".to_owned(),
        Quantity::new(n << 30, Format::BinarySI),
    );
    m
}

fn volume(name: &str, cls: &str, size: i64, source: PersistentVolumeSource) -> PvObj {
    PvObj(PersistentVolume {
        type_meta: PersistentVolume::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            capacity: Some(gib(size)),
            persistent_volume_source: source,
            access_modes: vec!["ReadWriteOnce".to_owned()],
            persistent_volume_reclaim_policy: "Retain".to_owned(),
            storage_class_name: cls.to_owned(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    })
}

fn host_path(path: &str) -> PersistentVolumeSource {
    PersistentVolumeSource {
        host_path: Some(Box::new(HostPathVolumeSource {
            path: path.to_owned(),
            type_: None,
        })),
        ..PersistentVolumeSource::default()
    }
}

fn pinned(mut pv: PvObj, hostname: &str) -> PvObj {
    pv.0.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(NodeSelector {
            node_selector_terms: Some(vec![NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: "kubernetes.io/hostname".to_owned(),
                    operator: "In".to_owned(),
                    values: vec![hostname.to_owned()],
                }],
                ..NodeSelectorTerm::default()
            }]),
        })),
    }));
    pv
}

fn claim(name: &str, cls: &str) -> PvcObj {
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
                requests: Some(gib(1)),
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

fn has_finalizer(meta: &ObjectMeta, f: &str) -> bool {
    meta.finalizers.iter().any(|x| x == f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controllers_storage_binder_wffc_protection_and_attach_run_in_the_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let r = &remote;

    // Immediate: PV + PVC bind on their own; protection finalizers added.
    create(
        r,
        &class("imm", "Immediate", "kubernetes.io/no-provisioner"),
    )
    .await;
    create(r, &volume("pv-imm", "imm", 1, host_path("/tmp/rk-pv-imm"))).await;
    create(r, &claim("pvc-imm", "imm")).await;
    let c = eventually("pvc-imm Bound with pvc-protection", move || async move {
        get::<PvcObj>(r, "pvc-imm").await.filter(|c| {
            c.0.status.phase == "Bound"
                && c.0.spec.volume_name == "pv-imm"
                && has_finalizer(&c.0.metadata, "kubernetes.io/pvc-protection")
        })
    })
    .await;
    let v = eventually("pv-imm Bound with pv-protection", move || async move {
        get::<PvObj>(r, "pv-imm").await.filter(|v| {
            v.0.status.phase == "Bound"
                && has_finalizer(&v.0.metadata, "kubernetes.io/pv-protection")
        })
    })
    .await;
    assert_eq!(
        v.0.spec.claim_ref.as_ref().map(|r| r.uid.clone()),
        Some(c.0.metadata.uid.clone())
    );

    // WaitForFirstConsumer: Pending until a pod consumes it, then the
    // node-local PV (larger) wins over the smaller PV pinned elsewhere.
    create(
        r,
        &class(
            "wffc",
            "WaitForFirstConsumer",
            "kubernetes.io/no-provisioner",
        ),
    )
    .await;
    create(
        r,
        &pinned(
            volume("pv-elsewhere", "wffc", 1, host_path("/tmp/rk-pv-e")),
            "other-node",
        ),
    )
    .await;
    create(
        r,
        &pinned(
            volume("pv-local", "wffc", 2, host_path("/tmp/rk-pv-l")),
            NODE,
        ),
    )
    .await;
    create(r, &claim("pvc-wffc", "wffc")).await;
    let pending_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < pending_until {
        let c = get::<PvcObj>(r, "pvc-wffc").await.unwrap();
        assert_eq!(
            c.0.status.phase, "Pending",
            "WFFC claim bound without a consumer"
        );
        assert!(c.0.spec.volume_name.is_empty());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    create(r, &consumer("wffc-consumer", "pvc-wffc")).await;
    let c = eventually("pvc-wffc Bound", move || async move {
        get::<PvcObj>(r, "pvc-wffc")
            .await
            .filter(|c| c.0.status.phase == "Bound")
    })
    .await;
    assert_eq!(c.0.spec.volume_name, "pv-local");
    let p = eventually("wffc-consumer scheduled", move || async move {
        get::<PodObj>(r, "wffc-consumer")
            .await
            .filter(|p| !p.0.spec.node_name.is_empty())
    })
    .await;
    assert_eq!(p.0.spec.node_name, NODE);
    let other = get::<PvObj>(r, "pv-elsewhere").await.unwrap();
    assert!(
        other.0.spec.claim_ref.is_none(),
        "PV pinned to another node bound"
    );

    // PVC protection: held while the pod uses it, released after.
    create(r, &consumer("imm-consumer", "pvc-imm")).await;
    delete::<PvcObj>(r, "pvc-imm").await;
    let held_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < held_until {
        let c = get::<PvcObj>(r, "pvc-imm")
            .await
            .expect("in-use claim deleted despite pvc-protection");
        assert!(c.0.metadata.deletion_timestamp.is_some());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    delete::<PodObj>(r, "imm-consumer").await;
    eventually("pvc-imm gone once the pod is", move || async move {
        get::<PvcObj>(r, "pvc-imm").await.is_none().then_some(())
    })
    .await;
    eventually("pv-imm Released", move || async move {
        get::<PvObj>(r, "pv-imm")
            .await
            .filter(|v| v.0.status.phase == "Released")
    })
    .await;

    // VolumeAttachment lifecycle for a CSI volume of a scheduled pod.
    let driver = "attach.csi.rustkube.test";
    create(
        r,
        &CsiDriverObj(CSIDriver {
            type_meta: CSIDriver::type_meta(),
            metadata: ObjectMeta {
                name: driver.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(true),
                ..CSIDriverSpec::default()
            },
        }),
    )
    .await;
    create(r, &class("csi", "Immediate", driver)).await;
    let csi = PersistentVolumeSource {
        csi: Some(Box::new(CSIPersistentVolumeSource {
            driver: driver.to_owned(),
            volume_handle: "vol-1".to_owned(),
            ..CSIPersistentVolumeSource::default()
        })),
        ..PersistentVolumeSource::default()
    };
    create(r, &volume("pv-csi", "csi", 1, csi)).await;
    create(r, &claim("pvc-csi", "csi")).await;
    eventually("pvc-csi Bound", move || async move {
        get::<PvcObj>(r, "pvc-csi")
            .await
            .filter(|c| c.0.status.phase == "Bound")
    })
    .await;
    create(r, &consumer("csi-consumer", "pvc-csi")).await;
    let va_name = format!("csi-{}", sha256_hex(&format!("vol-1{driver}{NODE}")));
    let va = va_name.as_str();
    let attachment = eventually("VolumeAttachment created", move || async move {
        get::<VaObj>(r, va).await
    })
    .await;
    assert_eq!(attachment.0.spec.attacher, driver);
    assert_eq!(attachment.0.spec.node_name, NODE);
    assert_eq!(
        attachment.0.spec.source.persistent_volume_name.as_deref(),
        Some("pv-csi")
    );
    delete::<PodObj>(r, "csi-consumer").await;
    eventually(
        "VolumeAttachment deleted after the pod",
        move || async move { get::<VaObj>(r, va).await.is_none().then_some(()) },
    )
    .await;

    handle.shutdown().await.unwrap();
}

/// Lower-case hex SHA-256 (the CSI attachment name hash).
fn sha256_hex(s: &str) -> String {
    use core::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    digest.as_ref().iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").expect("write to a String");
        out
    })
}
