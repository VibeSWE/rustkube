//! Track 09 storage end-to-end: the real `rk-scheduler` (`VolumeBinding`)
//! plus the PV binder, protection and attach/detach controllers against
//! the fake API server.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use rk_api_core::{
    CSIPersistentVolumeSource, Node, NodeCondition, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, ObjectReference, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeClaimVolumeSource, Pod, Taint, Volume, VolumeNodeAffinity,
};
use rk_api_meta::{ObjectMeta, Quantity};
use rk_api_storage::{
    CSIDriver, CSINode, CSINodeDriver, StorageClass, VolumeAttachment, VolumeNodeResources,
};
use rk_client_api::{Identity, RequestContext};
use rk_controller_manager::storage::attach_detach::DEFAULT_AMBIGUOUS_CREATE_FENCE;
use rk_controller_manager::storage::{
    VolumeControllersConfig, start_volume_controllers as start_storage_controllers,
};
use rk_controller_manager::{ControllerManagerConfig, ControllerName};
use rk_controller_runtime::{ManualRuntimeClock, RuntimeClock};
use rk_informer::ShutdownController;
use rk_scheduler::{Scheduler, SchedulerOptions, VolumeBindingOptions};
use rk_volume_binding::{
    ANN_BIND_COMPLETED, ANN_BOUND_BY_CONTROLLER, ANN_PRE_RESIZE_CAPACITY, ANN_SELECTED_NODE,
    ANN_STORAGE_PROVISIONER, PV_PROTECTION_FINALIZER, PVC_PROTECTION_FINALIZER,
    TAINT_OUT_OF_SERVICE, csi_unique_volume_name, has_annotation, volume_attachment_name,
};

use super::fake::{CreateFault, DeleteFault, FAKE_NODE, FakeServer};
use super::{base_config, consistently, eventually, labels, make_ns, meta, start, stop};

const ZONE: &str = "topology.kubernetes.io/zone";
const DRIVER: &str = "csi.example.com";

fn q(s: &str) -> Quantity {
    s.parse().unwrap()
}

fn storage_config(controllers: &[ControllerName]) -> ControllerManagerConfig {
    base_config(controllers)
}

fn class(name: &str, mode: &str, provisioner: &str) -> StorageClass {
    StorageClass {
        metadata: meta("", name),
        provisioner: provisioner.to_owned(),
        volume_binding_mode: Some(mode.to_owned()),
        ..StorageClass::default()
    }
}

fn pv(name: &str, size: &str, class: &str, zone: Option<&str>) -> PersistentVolume {
    let mut pv = PersistentVolume {
        metadata: meta("", name),
        ..PersistentVolume::default()
    };
    pv.spec.capacity = Some(BTreeMap::from([("storage".to_owned(), q(size))]));
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    class.clone_into(&mut pv.spec.storage_class_name);
    "Retain".clone_into(&mut pv.spec.persistent_volume_reclaim_policy);
    pv.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
        driver: DRIVER.to_owned(),
        volume_handle: format!("handle-{name}"),
        ..CSIPersistentVolumeSource::default()
    }));
    if let Some(z) = zone {
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: ZONE.to_owned(),
                        operator: "In".to_owned(),
                        values: vec![z.to_owned()],
                    }],
                    ..NodeSelectorTerm::default()
                }]),
            })),
        }));
    }
    pv
}

fn pvc(ns: &str, name: &str, size: &str, class: &str) -> PersistentVolumeClaim {
    let mut c = PersistentVolumeClaim {
        metadata: meta(ns, name),
        ..PersistentVolumeClaim::default()
    };
    c.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    c.spec.resources.requests = Some(BTreeMap::from([("storage".to_owned(), q(size))]));
    c.spec.storage_class_name = Some(class.to_owned());
    c
}

fn pod_with_claims(ns: &str, name: &str, claims: &[&str]) -> Pod {
    let mut p = Pod {
        metadata: meta(ns, name),
        ..Pod::default()
    };
    p.spec.containers = Some(vec![rk_api_core::Container {
        name: "c".to_owned(),
        image: "busybox".to_owned(),
        ..rk_api_core::Container::default()
    }]);
    p.spec.volumes = claims
        .iter()
        .map(|c| {
            let mut v = Volume {
                name: format!("v-{c}"),
                ..Volume::default()
            };
            v.volume_source.persistent_volume_claim =
                Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: (*c).to_owned(),
                    read_only: false,
                }));
            v
        })
        .collect();
    p
}

/// A schedulable node (allocatable, `Ready`, zone label).
fn node(name: &str, zone: &str, ready: bool) -> Node {
    let mut n = Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(labels(&[(ZONE, zone), ("kubernetes.io/hostname", name)])),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    let res = BTreeMap::from([
        ("cpu".to_owned(), q("8")),
        ("memory".to_owned(), q("16Gi")),
        ("pods".to_owned(), q("110")),
    ]);
    n.status.capacity = Some(res.clone());
    n.status.allocatable = Some(res);
    n.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: if ready { "True" } else { "False" }.to_owned(),
        ..NodeCondition::default()
    }];
    n
}

/// Replaces `name`'s status / labels with [`node`]'s.
fn put_node(server: &FakeServer, name: &str, zone: &str, ready: bool) {
    let want = node(name, zone, ready);
    match server.get::<Node>("", name) {
        Some(mut cur) => {
            cur.metadata.labels.clone_from(&want.metadata.labels);
            let cur = server.update_now(cur);
            let mut st = cur;
            st.status = want.status;
            server.update_status_now(st);
        }
        None => {
            let created = server.create_now(want.clone());
            let mut st = created;
            st.status = want.status;
            server.update_status_now(st);
        }
    }
}

fn pv_of(server: &FakeServer, name: &str) -> Option<PersistentVolume> {
    server.get::<PersistentVolume>("", name)
}

fn pvc_of(server: &FakeServer, ns: &str, name: &str) -> Option<PersistentVolumeClaim> {
    server.get::<PersistentVolumeClaim>(ns, name)
}

fn scheduler_options() -> SchedulerOptions {
    SchedulerOptions {
        volume_binding: Some(VolumeBindingOptions {
            bind_timeout: Duration::from_secs(20),
            poll_interval: Duration::from_millis(50),
            score_weight: 0,
        }),
        // The fake serves no ReplicationControllers / StatefulSets.
        default_spread: false,
        ..SchedulerOptions::default()
    }
}

// ---------------------------------------------------------------------------
// Exit criterion 1: WaitForFirstConsumer binds after scheduling
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wffc_claim_binds_only_after_scheduling_on_the_volume_node() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "wffc").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z2", true);
    server.create_now(class(
        "local",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    ));
    // Too small, wrong zone, and the right one (only reachable on node-b).
    server.create_now(pv("pv-small", "1Gi", "local", Some("z2")));
    server.create_now(pv("pv-z1", "5Gi", "local", Some("z9")));
    server.create_now(pv("pv-b", "10Gi", "local", Some("z2")));
    server.create_now(pvc("wffc", "data", "5Gi", "local"));

    let h = start(
        &server,
        storage_config(&[
            ControllerName::PersistentVolumeBinder,
            ControllerName::PvcProtection,
            ControllerName::PvProtection,
        ]),
    )
    .await;
    eventually(&server, "wffc", "WFFC claim Pending + protected", || {
        pvc_of(&server, "wffc", "data").is_some_and(|c| {
            c.status.phase == "Pending"
                && c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
        })
    })
    .await;
    consistently(
        "WFFC claim stays unbound without a consumer",
        Duration::from_millis(400),
        || {
            pvc_of(&server, "wffc", "data").is_some_and(|c| c.spec.volume_name.is_empty())
                && pv_of(&server, "pv-b").is_some_and(|p| p.spec.claim_ref.is_none())
        },
    )
    .await;

    // R1 P2-6: when `pods/binding` arrives, BOTH halves of the PV / PVC
    // binding are already committed (and both phases are `Bound`).
    let committed = Arc::new(AtomicU8::new(0));
    let seen = Arc::clone(&committed);
    server.on_write("", "pods/binding", "app", move |s| {
        let claim = s.get::<PersistentVolumeClaim>("wffc", "data").unwrap();
        let vol = s.get::<PersistentVolume>("", "pv-b").unwrap();
        let both = claim.spec.volume_name == "pv-b"
            && has_annotation(&claim.metadata, ANN_BIND_COMPLETED)
            && claim.status.phase == "Bound"
            && vol.status.phase == "Bound"
            && vol.spec.claim_ref.as_deref().is_some_and(|r| {
                r.namespace == "wffc" && r.name == "data" && r.uid == claim.metadata.uid
            });
        seen.store(if both { 1 } else { 2 }, Ordering::SeqCst);
    });
    let stop_sched = ShutdownController::new();
    let sched = Scheduler::new(server.clone(), scheduler_options()).unwrap();
    let sched_task = tokio::spawn(Box::pin(sched.run(stop_sched.signal())));
    server.create_now(pod_with_claims("wffc", "app", &["data"]));

    eventually(&server, "wffc", "pod scheduled to node-b", || {
        server
            .get::<Pod>("wffc", "app")
            .is_some_and(|p| p.spec.node_name == "node-b")
    })
    .await;
    assert_eq!(
        committed.load(Ordering::SeqCst),
        1,
        "pods/binding issued only after the PV/PVC binding fully committed"
    );
    let claim = pvc_of(&server, "wffc", "data").unwrap();
    assert_eq!(
        claim.spec.volume_name, "pv-b",
        "smallest feasible PV on the chosen node"
    );
    assert!(has_annotation(&claim.metadata, ANN_BIND_COMPLETED));
    assert!(has_annotation(&claim.metadata, ANN_BOUND_BY_CONTROLLER));
    eventually(&server, "wffc", "claim + volume Bound", || {
        pvc_of(&server, "wffc", "data").is_some_and(|c| c.status.phase == "Bound")
            && pv_of(&server, "pv-b").is_some_and(|p| p.status.phase == "Bound")
    })
    .await;
    let vol = pv_of(&server, "pv-b").unwrap();
    let r = vol.spec.claim_ref.as_deref().unwrap();
    assert_eq!((r.namespace.as_str(), r.name.as_str()), ("wffc", "data"));
    assert_eq!(r.uid, claim.metadata.uid, "claimRef carries the claim UID");
    assert!(
        vol.metadata
            .finalizers
            .iter()
            .any(|f| f == PV_PROTECTION_FINALIZER)
    );
    for other in ["pv-small", "pv-z1"] {
        assert!(
            pv_of(&server, other).unwrap().spec.claim_ref.is_none(),
            "{other} untouched"
        );
    }

    stop_sched.shutdown();
    sched_task.await.unwrap().unwrap();
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wffc_dynamic_provisioning_hands_off_with_selected_node() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "dyn").await;
    put_node(&server, FAKE_NODE, "z1", true);
    server.create_now(class("fast", "WaitForFirstConsumer", DRIVER));
    server.create_now(pvc("dyn", "data", "1Gi", "fast"));
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    let stop_sched = ShutdownController::new();
    let sched = Scheduler::new(server.clone(), scheduler_options()).unwrap();
    let sched_task = tokio::spawn(Box::pin(sched.run(stop_sched.signal())));
    server.create_now(pod_with_claims("dyn", "app", &["data"]));

    // Scheduler PreBind stamps `selected-node`; the binder hands off.
    eventually(
        &server,
        "dyn",
        "selected-node + provisioner hand-off",
        || {
            pvc_of(&server, "dyn", "data").is_some_and(|c| {
                rk_volume_binding::annotation(&c.metadata, ANN_SELECTED_NODE) == Some(FAKE_NODE)
                    && rk_volume_binding::annotation(&c.metadata, ANN_STORAGE_PROVISIONER)
                        == Some(DRIVER)
            })
        },
    )
    .await;
    assert!(
        server
            .get::<Pod>("dyn", "app")
            .unwrap()
            .spec
            .node_name
            .is_empty(),
        "the pod binds only once provisioning completed"
    );
    // The external provisioner creates a pre-bound PV; the binder completes.
    let claim = pvc_of(&server, "dyn", "data").unwrap();
    let mut made = pv("pvc-dyn", "1Gi", "fast", Some("z1"));
    made.spec.claim_ref = Some(Box::new(ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        namespace: "dyn".to_owned(),
        name: "data".to_owned(),
        uid: claim.metadata.uid.clone(),
        api_version: "v1".to_owned(),
        ..ObjectReference::default()
    }));
    made.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DYNAMICALLY_PROVISIONED.to_owned(),
        DRIVER.to_owned(),
    )]));
    "Delete".clone_into(&mut made.spec.persistent_volume_reclaim_policy);
    server.create_now(made);
    eventually(&server, "dyn", "pod bound after provisioning", || {
        server
            .get::<Pod>("dyn", "app")
            .is_some_and(|p| p.spec.node_name == FAKE_NODE)
            && pvc_of(&server, "dyn", "data").is_some_and(|c| c.spec.volume_name == "pvc-dyn")
    })
    .await;
    stop_sched.shutdown();
    sched_task.await.unwrap().unwrap();
    stop(h).await;
}

// ---------------------------------------------------------------------------
// PV binder: static binding, reclaim, UID safety
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binder_static_binding_reclaim_and_recreated_claim_safety() {
    let server = FakeServer::new();
    make_ns(&server, "bind").await;
    server.create_now(class("std", "Immediate", "kubernetes.io/no-provisioner"));
    server.create_now(class("other", "Immediate", "kubernetes.io/no-provisioner"));
    server.create_now(pv("big", "100Gi", "std", None));
    server.create_now(pv("fit", "10Gi", "std", None));
    let mut recycle = pv("recycle", "1Gi", "other", None);
    "Recycle".clone_into(&mut recycle.spec.persistent_volume_reclaim_policy);
    server.create_now(recycle);
    let h = start(
        &server,
        storage_config(&[
            ControllerName::PersistentVolumeBinder,
            ControllerName::PvcProtection,
            ControllerName::PvProtection,
        ]),
    )
    .await;
    eventually(&server, "bind", "volumes Available", || {
        ["big", "fit", "recycle"]
            .iter()
            .all(|n| pv_of(&server, n).is_some_and(|p| p.status.phase == "Available"))
    })
    .await;
    server.create_now(pvc("bind", "c1", "8Gi", "std"));
    eventually(
        &server,
        "bind",
        "c1 bound to the smallest sufficient PV",
        || {
            pvc_of(&server, "bind", "c1")
                .is_some_and(|c| c.status.phase == "Bound" && c.spec.volume_name == "fit")
                && pv_of(&server, "fit").is_some_and(|p| p.status.phase == "Bound")
        },
    )
    .await;
    let c1 = pvc_of(&server, "bind", "c1").unwrap();
    assert_eq!(
        c1.status.capacity.as_ref().and_then(|c| c.get("storage")),
        Some(&q("10Gi"))
    );
    assert!(pv_of(&server, "big").unwrap().spec.claim_ref.is_none());

    // Deleting the claim releases (Retain) the volume; protection lets the
    // unused claim go.
    server.delete_now::<PersistentVolumeClaim>("bind", "c1");
    eventually(&server, "bind", "fit Released", || {
        pvc_of(&server, "bind", "c1").is_none()
            && pv_of(&server, "fit").is_some_and(|p| p.status.phase == "Released")
    })
    .await;
    // A recreated claim with the same name (new UID) never inherits it.
    let mut again = pvc("bind", "c1", "8Gi", "std");
    "fit".clone_into(&mut again.spec.volume_name);
    server.create_now(again);
    consistently(
        "recreated claim does not bind the Released PV",
        Duration::from_millis(400),
        || {
            pvc_of(&server, "bind", "c1").is_some_and(|c| c.status.phase != "Bound")
                && pv_of(&server, "fit").is_some_and(|p| p.status.phase == "Released")
        },
    )
    .await;

    // Recycle is rejected.
    let mut c2 = pvc("bind", "c2", "1Gi", "other");
    c2.spec.storage_class_name = Some("other".to_owned());
    server.create_now(c2);
    eventually(&server, "bind", "c2 bound to recycle", || {
        pvc_of(&server, "bind", "c2").is_some_and(|c| c.status.phase == "Bound")
    })
    .await;
    server.delete_now::<PersistentVolumeClaim>("bind", "c2");
    eventually(&server, "bind", "Recycle → Failed", || {
        pv_of(&server, "recycle")
            .is_some_and(|p| p.status.phase == "Failed" && p.status.reason == "VolumeFailedRecycle")
    })
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nfs_pv_recycle_runs_recycler_pod_and_unbinds_to_available() {
    let server = FakeServer::new();
    make_ns(&server, "default").await;
    make_ns(&server, "nfs-ns").await;
    server.create_now(class("nfs-sc", "Immediate", "kubernetes.io/no-provisioner"));

    let mut nfs_pv = PersistentVolume {
        metadata: meta("", "nfs-recycle"),
        ..PersistentVolume::default()
    };
    nfs_pv.spec.capacity = Some(BTreeMap::from([("storage".to_owned(), q("1Gi"))]));
    nfs_pv.spec.access_modes = vec!["ReadWriteMany".to_owned()];
    "nfs-sc".clone_into(&mut nfs_pv.spec.storage_class_name);
    "Recycle".clone_into(&mut nfs_pv.spec.persistent_volume_reclaim_policy);
    nfs_pv.spec.persistent_volume_source.nfs = Some(Box::new(rk_api_core::NFSVolumeSource {
        server: "10.96.0.42".to_owned(),
        path: "/exports".to_owned(),
        read_only: false,
    }));
    server.create_now(nfs_pv);

    // Pre-existing unrelated/forged pod with the recycler name must be deleted
    // and replaced rather than trusted.
    let mut forged = Pod {
        metadata: meta("default", "recycler-for-nfs-recycle"),
        ..Pod::default()
    };
    "Succeeded".clone_into(&mut forged.status.phase);
    server.create_now(forged);

    let h = start(
        &server,
        storage_config(&[
            ControllerName::PersistentVolumeBinder,
            ControllerName::PvcProtection,
            ControllerName::PvProtection,
        ]),
    )
    .await;

    eventually(&server, "nfs-ns", "nfs-recycle Available", || {
        pv_of(&server, "nfs-recycle").is_some_and(|p| p.status.phase == "Available")
    })
    .await;

    let mut claim1 = pvc("nfs-ns", "c1", "1Gi", "nfs-sc");
    claim1.spec.access_modes = vec!["ReadWriteMany".to_owned()];
    server.create_now(claim1);
    eventually(&server, "nfs-ns", "c1 Bound", || {
        pvc_of(&server, "nfs-ns", "c1").is_some_and(|c| c.status.phase == "Bound")
            && pv_of(&server, "nfs-recycle").is_some_and(|p| p.status.phase == "Bound")
    })
    .await;

    // Delete claim -> PV becomes Released, forged pod is replaced by real recycler pod.
    server.delete_now::<PersistentVolumeClaim>("nfs-ns", "c1");
    eventually(&server, "default", "real recycler pod created", || {
        server
            .get::<Pod>("default", "recycler-for-nfs-recycle")
            .is_some_and(|p| {
                p.metadata
                    .annotations
                    .as_ref()
                    .is_some_and(|a| a.contains_key("pv.kubernetes.io/recycler-pv-uid"))
                    && p.spec
                        .volumes
                        .first()
                        .and_then(|v| v.volume_source.nfs.as_deref())
                        .is_some_and(|n| n.server == "10.96.0.42" && n.path == "/exports")
            })
    })
    .await;

    // Complete the recycler pod -> pod deleted, PV unbound and Available again.
    let mut rec = server
        .get::<Pod>("default", "recycler-for-nfs-recycle")
        .unwrap();
    "Succeeded".clone_into(&mut rec.status.phase);
    server.update_status_now(rec);

    eventually(
        &server,
        "nfs-ns",
        "nfs-recycle Available & pod deleted",
        || {
            pv_of(&server, "nfs-recycle")
                .is_some_and(|p| p.status.phase == "Available" && p.spec.claim_ref.is_none())
                && server
                    .get::<Pod>("default", "recycler-for-nfs-recycle")
                    .is_none()
        },
    )
    .await;

    // Second bind + Failed recycler pod -> PV becomes Failed (VolumeFailedRecycle).
    let mut claim2 = pvc("nfs-ns", "c2", "1Gi", "nfs-sc");
    claim2.spec.access_modes = vec!["ReadWriteMany".to_owned()];
    server.create_now(claim2);
    eventually(&server, "nfs-ns", "c2 Bound", || {
        pvc_of(&server, "nfs-ns", "c2").is_some_and(|c| c.status.phase == "Bound")
    })
    .await;
    server.delete_now::<PersistentVolumeClaim>("nfs-ns", "c2");
    eventually(&server, "default", "second recycler pod created", || {
        server
            .get::<Pod>("default", "recycler-for-nfs-recycle")
            .is_some()
    })
    .await;
    let mut rec2 = server
        .get::<Pod>("default", "recycler-for-nfs-recycle")
        .unwrap();
    "Failed".clone_into(&mut rec2.status.phase);
    "scrub exited 1".clone_into(&mut rec2.status.message);
    server.update_status_now(rec2);

    eventually(&server, "nfs-ns", "nfs-recycle Failed", || {
        pv_of(&server, "nfs-recycle").is_some_and(|p| {
            p.status.phase == "Failed"
                && p.status.reason == "VolumeFailedRecycle"
                && p.status.message.contains("scrub exited 1")
        }) && server
            .get::<Pod>("default", "recycler-for-nfs-recycle")
            .is_none()
    })
    .await;

    stop(h).await;
}

// ---------------------------------------------------------------------------
// Exit criterion 3: PVC / PV protection finalizers
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protection_finalizers_hold_in_use_claims_and_bound_volumes() {
    let server = FakeServer::new();
    make_ns(&server, "prot").await;
    server.create_now(class("std", "Immediate", "kubernetes.io/no-provisioner"));
    server.create_now(pv("vol", "1Gi", "std", None));
    server.create_now(pvc("prot", "data", "1Gi", "std"));
    let h = start(
        &server,
        storage_config(&[
            ControllerName::PersistentVolumeBinder,
            ControllerName::PvcProtection,
            ControllerName::PvProtection,
        ]),
    )
    .await;
    eventually(&server, "prot", "bound + both finalizers", || {
        pvc_of(&server, "prot", "data").is_some_and(|c| {
            c.status.phase == "Bound"
                && c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
        }) && pv_of(&server, "vol").is_some_and(|p| {
            p.metadata
                .finalizers
                .iter()
                .any(|f| f == PV_PROTECTION_FINALIZER)
        })
    })
    .await;
    // Running pod (instant kubelet) uses the claim.
    server.create_now(pod_with_claims("prot", "user", &["data"]));
    // A bound volume survives deletion while bound.
    server.delete_now::<PersistentVolume>("", "vol");
    server.delete_now::<PersistentVolumeClaim>("prot", "data");
    consistently(
        "in-use claim and bound volume are held",
        Duration::from_millis(500),
        || {
            pvc_of(&server, "prot", "data").is_some_and(|c| c.metadata.deletion_timestamp.is_some())
                && pv_of(&server, "vol").is_some_and(|p| p.metadata.deletion_timestamp.is_some())
        },
    )
    .await;
    server.delete_now::<Pod>("prot", "user");
    eventually(
        &server,
        "prot",
        "claim then volume released and removed",
        || pvc_of(&server, "prot", "data").is_none() && pv_of(&server, "vol").is_none(),
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Exit criterion 2: VolumeAttachment lifecycle
// ---------------------------------------------------------------------------

/// Pre-bound CSI volume `name` + claim `name` in `ns`.
fn bound_pair(server: &FakeServer, ns: &str, name: &str, driver: &str) {
    let claim = server.create_now(pvc(ns, name, "1Gi", "std"));
    let mut v = pv(name, "1Gi", "std", None);
    driver.clone_into(
        &mut v
            .spec
            .persistent_volume_source
            .csi
            .as_deref_mut()
            .unwrap()
            .driver,
    );
    v.spec.claim_ref = Some(Box::new(ObjectReference {
        namespace: ns.to_owned(),
        name: name.to_owned(),
        uid: claim.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    server.create_now(v);
    let mut c = claim;
    name.clone_into(&mut c.spec.volume_name);
    c.metadata.annotations = Some(BTreeMap::from([(
        ANN_BIND_COMPLETED.to_owned(),
        "yes".to_owned(),
    )]));
    let mut c = server.update_now(c);
    "Bound".clone_into(&mut c.status.phase);
    server.update_status_now(c);
}

fn va_name(name: &str, driver: &str, node: &str) -> String {
    volume_attachment_name(&format!("handle-{name}"), driver, node)
}

fn attachments(server: &FakeServer) -> Vec<VolumeAttachment> {
    server.list::<VolumeAttachment>(None)
}

/// External attacher: mark `name` attached.
fn mark_attached(server: &FakeServer, name: &str) {
    let mut va = server.get::<VolumeAttachment>("", name).unwrap();
    va.status.attached = true;
    server.update_status_now(va);
}

fn set_in_use(server: &FakeServer, node: &str, names: &[String]) {
    let mut n = server.get::<Node>("", node).unwrap();
    n.status.volumes_in_use = names.to_vec();
    server.update_status_now(n);
}

fn ad_config() -> ControllerManagerConfig {
    let mut cfg = storage_config(&[ControllerName::AttachDetach]);
    cfg.max_wait_for_unmount = Duration::from_millis(600);
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_attachment_lifecycle_attach_report_safe_detach() {
    let server = FakeServer::new();
    make_ns(&server, "ad").await;
    put_node(&server, FAKE_NODE, "z1", true);
    server.create_now(CSIDriver {
        metadata: meta("", "noattach.example.com"),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(false),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    bound_pair(&server, "ad", "vol", DRIVER);
    bound_pair(&server, "ad", "nfs", "noattach.example.com");
    let h = start(&server, ad_config()).await;
    // Instant kubelet schedules the pod onto FAKE_NODE.
    server.create_now(pod_with_claims("ad", "app", &["vol", "nfs"]));
    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "ad", "VolumeAttachment created", || {
        attachments(&server).iter().any(|va| {
            va.metadata.name == name
                && va.spec.attacher == DRIVER
                && va.spec.node_name == FAKE_NODE
                && va.spec.source.persistent_volume_name.as_deref() == Some("vol")
        })
    })
    .await;
    assert_eq!(
        attachments(&server).len(),
        1,
        "attachRequired=false is skipped"
    );

    mark_attached(&server, &name);
    let unique = csi_unique_volume_name(DRIVER, "handle-vol");
    eventually(
        &server,
        "ad",
        "Node.status.volumesAttached reported",
        || {
            server
                .get::<Node>("", FAKE_NODE)
                .is_some_and(|n| n.status.volumes_attached.iter().any(|v| v.name == unique))
        },
    )
    .await;

    // Kubelet still mounts it: never detach from a healthy node.
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&unique));
    server.delete_now::<Pod>("ad", "app");
    consistently(
        "in-use volume stays attached",
        Duration::from_millis(900),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;
    // R1 P2-6: the attachment DELETE comes only after the volume left
    // `volumesAttached` and while `volumesInUse` is clear.
    let ordered = Arc::new(AtomicU8::new(0));
    let seen = Arc::clone(&ordered);
    let u = unique.clone();
    server.on_write("storage.k8s.io", "volumeattachments", &name, move |s| {
        let n = s.get::<Node>("", FAKE_NODE).unwrap();
        let ok = !n.status.volumes_attached.iter().any(|v| v.name == u)
            && !n.status.volumes_in_use.contains(&u);
        seen.store(if ok { 1 } else { 2 }, Ordering::SeqCst);
    });
    // Unmounted → detached, report cleared.
    set_in_use(&server, FAKE_NODE, &[]);
    eventually(&server, "ad", "detached + report cleared", || {
        attachments(&server).is_empty()
            && server
                .get::<Node>("", FAKE_NODE)
                .is_some_and(|n| n.status.volumes_attached.is_empty())
    })
    .await;
    assert_eq!(
        ordered.load(Ordering::SeqCst),
        1,
        "volumesAttached withdrawn (and volumesInUse clear) before the DELETE"
    );
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_detach_force_detach_limits_and_restart_rebuild() {
    let server = FakeServer::new();
    make_ns(&server, "ad2").await;
    put_node(&server, FAKE_NODE, "z1", false);
    put_node(&server, "node-oos", "z1", true);
    // FAKE_NODE's driver accepts a single attachment.
    server.create_now(CSINode {
        metadata: meta("", FAKE_NODE),
        spec: rk_api_storage::CSINodeSpec {
            drivers: Some(vec![CSINodeDriver {
                name: DRIVER.to_owned(),
                node_id: FAKE_NODE.to_owned(),
                allocatable: Some(Box::new(VolumeNodeResources { count: Some(1) })),
                ..CSINodeDriver::default()
            }]),
            ..rk_api_storage::CSINodeSpec::default()
        },
        ..CSINode::default()
    });
    for v in ["a", "b", "c"] {
        bound_pair(&server, "ad2", v, DRIVER);
    }
    let h = start(&server, ad_config()).await;
    server.create_now(pod_with_claims("ad2", "p", &["a", "b"]));
    eventually(&server, "ad2", "one attachment (CSINode limit 1)", || {
        attachments(&server).len() == 1
    })
    .await;
    consistently("limit holds", Duration::from_millis(300), || {
        attachments(&server).len() == 1
    })
    .await;
    let first = attachments(&server).remove(0).metadata.name;

    // Unready node + volume in use: forced after max_wait_for_unmount.
    let in_use: Vec<String> = ["a", "b"]
        .iter()
        .map(|v| csi_unique_volume_name(DRIVER, &format!("handle-{v}")))
        .collect();
    set_in_use(&server, FAKE_NODE, &in_use);
    stop(h).await;
    server.delete_now::<Pod>("ad2", "p");
    // Restart: desired / actual state are rebuilt from live objects.
    let h = start(&server, ad_config()).await;
    consistently(
        "not before the unmount timeout",
        Duration::from_millis(250),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == first)
        },
    )
    .await;
    eventually(
        &server,
        "ad2",
        "force-detached from the unready node",
        || attachments(&server).is_empty(),
    )
    .await;

    // Out-of-service taint: immediate force detach from a Ready node.
    let mut p = pod_with_claims("ad2", "q", &["c"]);
    "node-oos".clone_into(&mut p.spec.node_name);
    server.create_now(p);
    let c_name = va_name("c", DRIVER, "node-oos");
    eventually(&server, "ad2", "attached on node-oos", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == c_name)
    })
    .await;
    set_in_use(
        &server,
        "node-oos",
        &[csi_unique_volume_name(DRIVER, "handle-c")],
    );
    let mut n = server.get::<Node>("", "node-oos").unwrap();
    n.spec.taints = vec![Taint {
        key: TAINT_OUT_OF_SERVICE.to_owned(),
        value: "nodeshutdown".to_owned(),
        effect: "NoExecute".to_owned(),
        ..Taint::default()
    }];
    server.update_now(n);
    server.delete_now::<Pod>("ad2", "q");
    eventually(&server, "ad2", "out-of-service force detach", || {
        attachments(&server).is_empty()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Astra 6.2 R1 regressions
// ---------------------------------------------------------------------------

fn unique_of(name: &str) -> String {
    csi_unique_volume_name(DRIVER, &format!("handle-{name}"))
}

fn node_attached(server: &FakeServer, node: &str, unique: &str) -> bool {
    server
        .get::<Node>("", node)
        .is_some_and(|n| n.status.volumes_attached.iter().any(|v| v.name == unique))
}

/// R1 P1-1: an attachment whose PV is gone keeps its identity (recovered
/// from the node's `volumesInUse` / `volumesAttached` through the name
/// hash) across a controller restart, so it is never detached while
/// mounted; an attachment whose identity cannot be established at all is
/// never detached from a `Ready` node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_pv_attachment_survives_restart_until_unmounted() {
    let server = FakeServer::new();
    make_ns(&server, "gone").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "gone", "vol", DRIVER);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_with_claims("gone", "app", &["vol"]));
    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "gone", "attachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;
    mark_attached(&server, &name);
    let unique = unique_of("vol");
    eventually(&server, "gone", "reported attached", || {
        node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&unique));
    stop(h).await;

    // While the controller is down: the pod goes, the PV is deleted, and
    // an attachment nobody can identify appears.
    server.delete_now::<Pod>("gone", "app");
    server.delete_now::<PersistentVolume>("", "vol");
    assert!(pv_of(&server, "vol").is_none());
    let mut orphan = VolumeAttachment {
        metadata: meta("", "csi-orphan"),
        ..VolumeAttachment::default()
    };
    orphan.spec.attacher = DRIVER.to_owned();
    orphan.spec.node_name = FAKE_NODE.to_owned();
    orphan.spec.source.persistent_volume_name = Some("never-existed".to_owned());
    let mut orphan = server.create_now(orphan);
    orphan.status.attached = true;
    server.update_status_now(orphan);

    let h = start(&server, ad_config()).await;
    consistently(
        "mounted volume of a deleted PV and an unidentifiable disk stay attached",
        Duration::from_millis(900),
        || {
            let vas = attachments(&server);
            vas.iter().any(|va| va.metadata.name == name)
                && vas.iter().any(|va| va.metadata.name == "csi-orphan")
                && node_attached(&server, FAKE_NODE, &unique)
        },
    )
    .await;

    let ordered = Arc::new(AtomicU8::new(0));
    let seen = Arc::clone(&ordered);
    let u = unique.clone();
    server.on_write("storage.k8s.io", "volumeattachments", &name, move |s| {
        let n = s.get::<Node>("", FAKE_NODE).unwrap();
        let ok = !n.status.volumes_attached.iter().any(|v| v.name == u)
            && !n.status.volumes_in_use.contains(&u);
        seen.store(if ok { 1 } else { 2 }, Ordering::SeqCst);
    });
    set_in_use(&server, FAKE_NODE, &[]);
    eventually(&server, "gone", "unmounted volume detached", || {
        !attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
            && !node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    assert_eq!(ordered.load(Ordering::SeqCst), 1, "withdraw before delete");
    consistently(
        "unidentifiable disk never detached from a Ready node",
        Duration::from_millis(400),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == "csi-orphan")
        },
    )
    .await;
    stop(h).await;
}

/// served-surface `storage.k8s.io`: a user-created / external
/// `VolumeAttachment` (not named `csi-<sha256>`, or named like `csi-<64 hex>`
/// with no verifiable CSI volume identity) is never deleted by the
/// attach/detach controller -- not even on a node that does not exist --
/// while a stale controller-owned `csi-<sha256>` attachment backed by its real
/// CSI PV on that same missing node is still force-detached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unowned_volume_attachment_is_never_detached() {
    let server = FakeServer::new();
    make_ns(&server, "own").await;
    put_node(&server, FAKE_NODE, "z1", true);
    let external = |name: &str, node: &str| {
        let mut va = VolumeAttachment {
            metadata: meta("", name),
            ..VolumeAttachment::default()
        };
        va.spec.attacher = DRIVER.to_owned();
        va.spec.node_name = node.to_owned();
        va.spec.source.persistent_volume_name = Some(format!("{name}-pv"));
        server.create_now(va)
    };
    let forged_csi = format!("csi-{}", "0".repeat(64));
    // `kubectl create` of a standalone attachment on a missing node.
    external("surface-va", "node-a");
    // Syntactically `csi-<64 hex>` on a missing node, but unresolved identity.
    external(&forged_csi, "node-a");
    // An external attachment on an existing node whose volume is unknown.
    external("external-va", FAKE_NODE);
    // Stale controller-owned attachment backed by its real CSI PV on the same missing node.
    bound_pair(&server, "own", "stale", DRIVER);
    let stale = va_for("stale", "node-a");
    let stale_name = stale.metadata.name.clone();
    server.create_now(stale);
    let h = start(&server, ad_config()).await;
    eventually(
        &server,
        "own",
        "stale csi-* attachment force-detached",
        || {
            !attachments(&server)
                .iter()
                .any(|va| va.metadata.name == stale_name)
        },
    )
    .await;
    consistently(
        "user / external attachments are never deleted",
        Duration::from_millis(900),
        || {
            let vas = attachments(&server);
            ["surface-va", forged_csi.as_str(), "external-va"]
                .iter()
                .all(|n| {
                    vas.iter().any(|va| {
                        va.metadata.name == *n && va.metadata.deletion_timestamp.is_none()
                    })
                })
        },
    )
    .await;
    // A later change to the user attachment still never deletes it.
    let mut va = server.get::<VolumeAttachment>("", "surface-va").unwrap();
    va.status.attached = true;
    server.update_status_now(va);
    consistently(
        "updated user attachment stays",
        Duration::from_millis(400),
        || server.get::<VolumeAttachment>("", "surface-va").is_some(),
    )
    .await;
    stop(h).await;
}

/// R1 P1-4: a `ReadWriteOnce` volume is never attached to a second node
/// while its attachment on the first node exists; it moves once detached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_node_volume_is_never_attached_to_two_nodes() {
    let server = FakeServer::new();
    make_ns(&server, "rwo").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "rwo", "vol", DRIVER);
    let h = start(&server, ad_config()).await;
    // The instant kubelet places `first` on FAKE_NODE.
    server.create_now(pod_with_claims("rwo", "first", &["vol"]));
    let a = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "rwo", "attached to the first node", || {
        attachments(&server).iter().any(|va| va.metadata.name == a)
    })
    .await;
    mark_attached(&server, &a);
    let mut second = pod_with_claims("rwo", "second", &["vol"]);
    "node-b".clone_into(&mut second.spec.node_name);
    server.create_now(second);
    let b = va_name("vol", DRIVER, "node-b");
    consistently(
        "no second attachment while the first exists",
        Duration::from_millis(900),
        || {
            let vas = attachments(&server);
            vas.len() == 1 && vas.iter().all(|va| va.metadata.name == a)
        },
    )
    .await;
    server.delete_now::<Pod>("rwo", "first");
    eventually(&server, "rwo", "volume moved to node-b", || {
        let vas = attachments(&server);
        vas.len() == 1 && vas.iter().all(|va| va.metadata.name == b)
    })
    .await;
    stop(h).await;
}

/// Turns the bound pair `name` into an `iscsi` volume; its unique name.
fn make_iscsi(server: &FakeServer, name: &str, modes: &[&str]) -> String {
    let mut v = pv_of(server, name).unwrap();
    v.spec.access_modes = modes.iter().map(|m| (*m).to_owned()).collect();
    v.spec.persistent_volume_source.csi = None;
    v.spec.persistent_volume_source.iscsi =
        Some(Box::new(rk_api_core::ISCSIPersistentVolumeSource {
            target_portal: "10.0.0.1".to_owned(),
            iqn: format!("iqn.2003-01.io.k8s:{name}"),
            lun: 3,
            ..Default::default()
        }));
    server.update_now(v);
    let unique = rk_volume_binding::iscsi_unique_volume_name(
        "10.0.0.1",
        &format!("iqn.2003-01.io.k8s:{name}"),
        3,
    );
    assert_eq!(
        unique,
        format!("kubernetes.io/iscsi/10.0.0.1:iqn.2003-01.io.k8s:{name}:3")
    );
    unique
}

/// A single-node `iscsi` volume moves only once the first node stopped using
/// it, although both kubelets already list it in `volumesInUse`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_node_iscsi_volume_is_never_on_two_nodes() {
    let server = FakeServer::new();
    make_ns(&server, "isc").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "isc", "vol", DRIVER);
    let unique = make_iscsi(&server, "vol", &["ReadWriteOnce"]);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_with_claims("isc", "first", &["vol"]));
    eventually(&server, "isc", "listed on the first node", || {
        node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    assert!(attachments(&server).is_empty());
    let in_use = std::slice::from_ref(&unique);
    set_in_use(&server, FAKE_NODE, in_use);
    server.create_now(pod_on("isc", "second", &["vol"], "node-b"));
    set_in_use(&server, "node-b", in_use);
    server.delete_now::<Pod>("isc", "first");
    consistently(
        "stays with the node that still uses it",
        Duration::from_millis(900),
        || node_attached(&server, FAKE_NODE, &unique) && !node_attached(&server, "node-b", &unique),
    )
    .await;
    set_in_use(&server, FAKE_NODE, &[]);
    eventually(&server, "isc", "moved to node-b", || {
        node_attached(&server, "node-b", &unique) && !node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    stop(h).await;
}

/// A restarted controller knows the holder only from `volumesAttached`; an
/// unhealthy holder loses the volume after the unmount timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iscsi_holder_survives_a_restart_and_is_dropped_when_unhealthy() {
    let server = FakeServer::new();
    make_ns(&server, "isr").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "isr", "vol", DRIVER);
    let unique = make_iscsi(&server, "vol", &["ReadWriteOnce"]);
    let mut holder = server.get::<Node>("", FAKE_NODE).unwrap();
    holder.status.volumes_in_use = vec![unique.clone()];
    holder.status.volumes_attached = vec![rk_api_core::AttachedVolume {
        name: unique.clone(),
        device_path: String::new(),
    }];
    server.update_status_now(holder);
    server.create_now(pod_on("isr", "second", &["vol"], "node-b"));
    let h = start(&server, ad_config()).await;
    consistently(
        "a healthy node keeps it",
        Duration::from_millis(900),
        || node_attached(&server, FAKE_NODE, &unique) && !node_attached(&server, "node-b", &unique),
    )
    .await;
    set_ready(&server, FAKE_NODE, false);
    eventually(&server, "isr", "moved off the unhealthy node", || {
        node_attached(&server, "node-b", &unique) && !node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    stop(h).await;
}

/// The name of [`inline_iscsi`] in a node's volume lists.
const INLINE_ISCSI: &str = "kubernetes.io/iscsi/10.0.0.2:3260:iqn.2003-01.io.k8s:inline:0";

fn inline_iscsi() -> rk_api_core::Volume {
    rk_api_core::Volume {
        name: "inline".to_owned(),
        volume_source: rk_api_core::VolumeSource {
            iscsi: Some(Box::new(rk_api_core::ISCSIVolumeSource {
                target_portal: "10.0.0.2:3260".to_owned(),
                iqn: "iqn.2003-01.io.k8s:inline".to_owned(),
                ..Default::default()
            })),
            ..Default::default()
        },
    }
}

/// `ReadOnlyMany` volumes and volumes in the pod spec may be on many nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_node_iscsi_volumes_are_listed_on_every_node() {
    let server = FakeServer::new();
    make_ns(&server, "ism").await;
    put_node(&server, "node-a", "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "ism", "vol", DRIVER);
    let shared = make_iscsi(&server, "vol", &["ReadOnlyMany"]);
    let h = start(&server, ad_config()).await;
    for node in ["node-a", "node-b"] {
        let mut pod = pod_on("ism", node, &["vol"], node);
        pod.spec.volumes.push(inline_iscsi());
        server.create_now(pod);
    }
    eventually(&server, "ism", "listed on both nodes", || {
        ["node-a", "node-b"]
            .iter()
            .all(|n| node_attached(&server, n, &shared) && node_attached(&server, n, INLINE_ISCSI))
    })
    .await;
    stop(h).await;
}

/// The server binary starts the controllers with trimmed pods. The trimming
/// keeps the volumes the attach/detach controller lists on the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_lists_iscsi_volumes_of_the_pod_spec_on_the_node() {
    let server = FakeServer::new();
    make_ns(&server, "isp").await;
    put_node(&server, FAKE_NODE, "z1", true);
    let handle = start_storage_controllers(
        server.clone(),
        RequestContext::new(Identity::default()),
        VolumeControllersConfig::default(),
    )
    .unwrap();
    let mut pod = pod_on("isp", "app", &[], FAKE_NODE);
    pod.spec.volumes.push(inline_iscsi());
    server.create_now(pod);
    eventually(&server, "isp", "listed on the node", || {
        node_attached(&server, FAKE_NODE, INLINE_ISCSI)
    })
    .await;
    handle.shutdown().await;
}

/// R1 P1-3: a half-bound claim (volume names it, claim not yet `Bound`) or
/// a PV whose `claimRef` carries another UID is never attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_fully_bound_claims_are_attached() {
    let server = FakeServer::new();
    make_ns(&server, "half").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "half", "vol", DRIVER);
    // Claim phase still Pending.
    let mut c = pvc_of(&server, "half", "vol").unwrap();
    "Pending".clone_into(&mut c.status.phase);
    server.update_status_now(c);
    // `stolen` PV's claimRef names the claim with a foreign UID.
    bound_pair(&server, "half", "stolen", DRIVER);
    let mut v = pv_of(&server, "stolen").unwrap();
    v.spec.claim_ref.as_deref_mut().unwrap().uid = "someone-else".to_owned();
    server.update_now(v);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_with_claims("half", "app", &["vol", "stolen"]));
    consistently(
        "nothing attached for half-bound claims",
        Duration::from_millis(600),
        || attachments(&server).is_empty(),
    )
    .await;
    let mut c = pvc_of(&server, "half", "vol").unwrap();
    "Bound".clone_into(&mut c.status.phase);
    server.update_status_now(c);
    eventually(&server, "half", "attached once fully bound", || {
        let vas = attachments(&server);
        vas.len() == 1 && vas[0].metadata.name == va_name("vol", DRIVER, FAKE_NODE)
    })
    .await;
    stop(h).await;
}

/// R1 P1-13: with the built-in `StorageObjectInUseProtection` admission
/// plugin, a claim (and a volume) carries its protection finalizer from
/// the very first revision — before any controller reconciled it — and the
/// protection controller still removes it once unused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_adds_protection_finalizers_before_any_reconcile() {
    let server = FakeServer::new();
    server.set_storage_admission(true);
    make_ns(&server, "adm").await;
    let claim = server.create_now(pvc("adm", "data", "1Gi", "std"));
    assert_eq!(
        claim.metadata.finalizers,
        vec![PVC_PROTECTION_FINALIZER.to_owned()],
        "finalizer present at create, no controller running"
    );
    let vol = server.create_now(pv("vol", "1Gi", "std", None));
    assert_eq!(
        vol.metadata.finalizers,
        vec![PV_PROTECTION_FINALIZER.to_owned()]
    );
    // Deleted before any reconcile: held by the finalizer.
    server.delete_now::<PersistentVolumeClaim>("adm", "data");
    assert!(
        pvc_of(&server, "adm", "data").is_some_and(|c| c.metadata.deletion_timestamp.is_some())
    );
    let h = start(
        &server,
        storage_config(&[ControllerName::PvcProtection, ControllerName::PvProtection]),
    )
    .await;
    eventually(
        &server,
        "adm",
        "unused claim released by the controller",
        || pvc_of(&server, "adm", "data").is_none(),
    )
    .await;
    stop(h).await;
}

/// Upstream v1.37.3 `pvc_protection_controller.go` (`isPodUsingPVC`): an
/// unscheduled `Pending` pod (`spec.nodeName == ""`) never holds a deleting
/// claim (the scheduler refuses to schedule onto a deleting claim, so holding
/// would deadlock), while a scheduled pod (`!spec.nodeName.is_empty()`) still
/// holds it until the pod is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unscheduled_pending_pod_releases_deleting_pvc_while_scheduled_pod_holds_it() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "pend").await;
    server.create_now(pvc("pend", "unsched", "1Gi", "std"));
    server.create_now(pvc("pend", "sched", "1Gi", "std"));
    let h = start(&server, storage_config(&[ControllerName::PvcProtection])).await;
    eventually(&server, "pend", "both claims protected", || {
        ["unsched", "sched"].iter().all(|name| {
            pvc_of(&server, "pend", name).is_some_and(|c| {
                c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
            })
        })
    })
    .await;

    // Unscheduled Pending pod (empty spec.nodeName): deleting the claim must
    // release and remove it while the unscheduled pod still exists.
    server.create_now(pod_with_claims("pend", "waiting", &["unsched"]));
    assert!(
        server
            .get::<Pod>("pend", "waiting")
            .is_some_and(|p| p.spec.node_name.is_empty()),
        "pod is unscheduled"
    );
    server.delete_now::<PersistentVolumeClaim>("pend", "unsched");
    eventually(
        &server,
        "pend",
        "deleting claim released despite unscheduled pod",
        || pvc_of(&server, "pend", "unsched").is_none(),
    )
    .await;
    assert!(
        server.get::<Pod>("pend", "waiting").is_some(),
        "unscheduled pod still exists when claim is released"
    );

    // Scheduled pod (non-empty spec.nodeName): deleting the claim must stay
    // held until the pod is deleted.
    let mut active = pod_with_claims("pend", "running", &["sched"]);
    FAKE_NODE.clone_into(&mut active.spec.node_name);
    server.create_now(active);
    server.delete_now::<PersistentVolumeClaim>("pend", "sched");
    consistently(
        "claim of a scheduled pod is held",
        Duration::from_millis(600),
        || pvc_of(&server, "pend", "sched").is_some(),
    )
    .await;
    server.delete_now::<Pod>("pend", "running");
    eventually(
        &server,
        "pend",
        "claim released once the scheduled pod is gone",
        || pvc_of(&server, "pend", "sched").is_none(),
    )
    .await;
    stop(h).await;
}

/// R2 P1-3: upstream `podUsesPVCForDeletion` lifecycle predicate:
/// an unscheduled `Pending` pod does NOT hold a terminating PVC, while a
/// scheduled terminal (`Succeeded`) pod still holds a direct PVC until the
/// pod is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unscheduled_pending_pod_releases_and_scheduled_terminal_holds_claim() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "pend").await;
    server.create_now(pvc("pend", "unsched-data", "1Gi", "std"));
    server.create_now(pvc("pend", "term-data", "1Gi", "std"));
    let h = start(&server, storage_config(&[ControllerName::PvcProtection])).await;
    eventually(&server, "pend", "both claims protected", || {
        ["unsched-data", "term-data"].iter().all(|name| {
            pvc_of(&server, "pend", name).is_some_and(|c| {
                c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
            })
        })
    })
    .await;

    // 1. Unscheduled Pending pod does NOT block PVC deletion.
    server.create_now(pod_with_claims("pend", "waiting", &["unsched-data"]));
    assert!(
        server
            .get::<Pod>("pend", "waiting")
            .is_some_and(|p| p.spec.node_name.is_empty()),
        "pod is unscheduled"
    );
    server.delete_now::<PersistentVolumeClaim>("pend", "unsched-data");
    eventually(
        &server,
        "pend",
        "claim of an unscheduled Pending pod is released",
        || pvc_of(&server, "pend", "unsched-data").is_none(),
    )
    .await;

    // 2. Scheduled terminal (Succeeded) pod STILL holds its direct PVC until deleted.
    let mut done_pod = pod_with_claims("pend", "done", &["term-data"]);
    done_pod.spec.node_name = "node-a".to_owned();
    done_pod.status.phase = "Succeeded".to_owned();
    let created = server.create_now(done_pod);
    let mut with_status = created;
    with_status.status.phase = "Succeeded".to_owned();
    server.update_status_now(with_status);

    server.delete_now::<PersistentVolumeClaim>("pend", "term-data");
    consistently(
        "scheduled Succeeded pod still holds direct PVC",
        Duration::from_millis(500),
        || pvc_of(&server, "pend", "term-data").is_some(),
    )
    .await;
    server.delete_now::<Pod>("pend", "done");
    eventually(
        &server,
        "pend",
        "claim released once the scheduled terminal pod is gone",
        || pvc_of(&server, "pend", "term-data").is_none(),
    )
    .await;
    stop(h).await;
}

/// R1 P1-12 / P2-3 / P2-4: a claim whose class the cache misses never binds
/// on the cache's word: the binder reads the class live, so a class that
/// exists but is not cached yet (the class may turn out
/// `WaitForFirstConsumer`) still defers; a static CSI `Delete` volume stays
/// `Released` for the external deleter; an expanded claim's
/// `status.capacity` is never reset to the PV size.
///
/// Upstream `IsDelayBindingMode`: a class name with no StorageClass object
/// at all binds `Immediate` (the e2e storage suite's pre-provisioned PVs use
/// the namespace name as an object-less class).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binder_resolves_uncached_classes_live_and_keeps_bound_claim_status() {
    let server = FakeServer::new();
    make_ns(&server, "late").await;
    server.create_now(pv("manual", "1Gi", "no-such-class", None));
    server.create_now(pvc("late", "static", "1Gi", "no-such-class"));
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(&server, "late", "object-less class binds Immediate", || {
        pvc_of(&server, "late", "static")
            .is_some_and(|c| c.status.phase == "Bound" && c.spec.volume_name == "manual")
            && pv_of(&server, "manual").is_some_and(|p| p.status.phase == "Bound")
    })
    .await;

    // The class exists but the binder's cache has not seen it yet.
    server.hold_watch_events("storage.k8s.io", "storageclasses");
    server.create_now(class(
        "late",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    ));
    server.create_now(pv("lazy", "1Gi", "late", None));
    server.create_now(pvc("late", "wait", "1Gi", "late"));
    eventually(&server, "late", "claim Pending", || {
        pvc_of(&server, "late", "wait").is_some_and(|c| c.status.phase == "Pending")
    })
    .await;
    consistently(
        "an uncached WaitForFirstConsumer class still waits for a consumer",
        Duration::from_millis(500),
        || {
            pvc_of(&server, "late", "wait")
                .is_some_and(|c| c.spec.volume_name.is_empty() && c.status.phase == "Pending")
                && pv_of(&server, "lazy").is_some_and(|p| p.spec.claim_ref.is_none())
        },
    )
    .await;
    server.release_watch_events("storage.k8s.io", "storageclasses");
    consistently(
        "a late WaitForFirstConsumer class still waits for a consumer",
        Duration::from_millis(500),
        || pv_of(&server, "lazy").is_some_and(|p| p.spec.claim_ref.is_none()),
    )
    .await;

    // Known Immediate class: binds. Static CSI Delete volume.
    server.create_now(class("now", "Immediate", "kubernetes.io/no-provisioner"));
    let mut del = pv("csi-del", "5Gi", "now", None);
    "Delete".clone_into(&mut del.spec.persistent_volume_reclaim_policy);
    server.create_now(del);
    server.create_now(pvc("late", "grow", "5Gi", "now"));
    eventually(&server, "late", "grow Bound", || {
        pvc_of(&server, "late", "grow")
            .is_some_and(|c| c.status.phase == "Bound" && c.spec.volume_name == "csi-del")
    })
    .await;
    // Volume expansion grew the claim's status; resyncs never shrink it.
    let mut c = pvc_of(&server, "late", "grow").unwrap();
    c.status.capacity = Some(BTreeMap::from([("storage".to_owned(), q("8Gi"))]));
    server.update_status_now(c);
    let mut v = pv_of(&server, "csi-del").unwrap();
    v.metadata.labels = Some(labels(&[("resync", "1")]));
    server.update_now(v);
    let mut c = pvc_of(&server, "late", "grow").unwrap();
    c.metadata.labels = Some(labels(&[("resync", "1")]));
    server.update_now(c);
    consistently("expanded capacity kept", Duration::from_millis(500), || {
        pvc_of(&server, "late", "grow").is_some_and(|c| {
            c.status.capacity.as_ref().and_then(|m| m.get("storage")) == Some(&q("8Gi"))
        })
    })
    .await;
    server.delete_now::<PersistentVolumeClaim>("late", "grow");
    eventually(&server, "late", "csi-del Released", || {
        pv_of(&server, "csi-del").is_some_and(|p| p.status.phase == "Released")
    })
    .await;
    consistently(
        "static CSI Delete volume is left to the external deleter",
        Duration::from_millis(400),
        || {
            pv_of(&server, "csi-del")
                .is_some_and(|p| p.status.phase == "Released" && p.status.reason.is_empty())
        },
    )
    .await;
    stop(h).await;
}

/// Offline volume expansion after PVC deletion/rebind: binding a new PVC to
/// a retained, already-grown PV initializes `status.capacity` from
/// `volume.alpha.kubernetes.io/pre-resize-capacity` when present and valid,
/// and falls back to `spec.capacity` when absent or unparseable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebound_pv_initializes_claim_capacity_from_pre_resize_annotation() {
    let server = FakeServer::new();
    make_ns(&server, "rebind").await;
    // Dedicated classes so each claim deterministically matches its PV.
    for name in ["valid", "invalid", "plain"] {
        server.create_now(class(name, "Immediate", "kubernetes.io/no-provisioner"));
        let mut volume = pv(&format!("pv-{name}"), "6Gi", name, None);
        match name {
            "valid" => {
                volume.metadata.annotations = Some(BTreeMap::from([(
                    ANN_PRE_RESIZE_CAPACITY.to_owned(),
                    "1Gi".to_owned(),
                )]));
            }
            "invalid" => {
                volume.metadata.annotations = Some(BTreeMap::from([(
                    ANN_PRE_RESIZE_CAPACITY.to_owned(),
                    "not-a-quantity".to_owned(),
                )]));
            }
            _ => {}
        }
        server.create_now(volume);
        server.create_now(pvc("rebind", name, "6Gi", name));
    }
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(&server, "rebind", "all claims bound", || {
        ["valid", "invalid", "plain"].iter().all(|name| {
            pvc_of(&server, "rebind", name)
                .is_some_and(|c| c.status.phase == "Bound" && !c.spec.volume_name.is_empty())
        })
    })
    .await;
    let capacity = |name: &str| {
        pvc_of(&server, "rebind", name)
            .and_then(|c| c.status.capacity)
            .and_then(|m| m.get("storage").cloned())
    };
    assert_eq!(capacity("valid"), Some(q("1Gi")));
    assert_eq!(capacity("invalid"), Some(q("6Gi")));
    assert_eq!(capacity("plain"), Some(q("6Gi")));
    stop(h).await;
}

/// R1 P1-5: the PVC informer lags (its events are held) while the claim is
/// recreated and the volume re-bound to the new UID: the volume is never
/// marked `Released` on the stale cached UID — a live read proves the
/// claim exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_claim_cache_never_releases_a_bound_volume() {
    let server = FakeServer::new();
    make_ns(&server, "held").await;
    server.create_now(class("std", "Immediate", "kubernetes.io/no-provisioner"));
    server.create_now(pv("vol", "1Gi", "std", None));
    server.create_now(pvc("held", "data", "1Gi", "std"));
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(&server, "held", "bound", || {
        pvc_of(&server, "held", "data").is_some_and(|c| c.status.phase == "Bound")
            && pv_of(&server, "vol").is_some_and(|p| p.status.phase == "Bound")
    })
    .await;
    let old_uid = pvc_of(&server, "held", "data").unwrap().metadata.uid;

    server.hold_watch_events("", "persistentvolumeclaims");
    server.delete_now::<PersistentVolumeClaim>("held", "data");
    let mut again = pvc("held", "data", "1Gi", "std");
    "vol".clone_into(&mut again.spec.volume_name);
    again.metadata.annotations = Some(BTreeMap::from([(
        ANN_BIND_COMPLETED.to_owned(),
        "yes".to_owned(),
    )]));
    let again = server.create_now(again);
    assert_ne!(again.metadata.uid, old_uid);
    let mut v = pv_of(&server, "vol").unwrap();
    v.spec.claim_ref.as_deref_mut().unwrap().uid = again.metadata.uid.clone();
    server.update_now(v);
    consistently(
        "volume bound to the live claim is never Released",
        Duration::from_millis(700),
        || {
            pv_of(&server, "vol").is_some_and(|p| {
                p.status.phase == "Bound"
                    && p.spec
                        .claim_ref
                        .as_deref()
                        .is_some_and(|r| r.uid == again.metadata.uid)
            })
        },
    )
    .await;
    server.release_watch_events("", "persistentvolumeclaims");
    eventually(&server, "held", "recreated claim Bound", || {
        pvc_of(&server, "held", "data").is_some_and(|c| c.status.phase == "Bound")
    })
    .await;
    stop(h).await;
}

/// A PV rebound to another claim (generic volume populator flow) makes the
/// previous claim `Lost` immediately, so the populator can clean up its
/// prime PVC and release the original claim's finalizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebound_volume_marks_previous_claim_lost() {
    let server = FakeServer::new();
    make_ns(&server, "rebind").await;
    server.create_now(class("std", "Immediate", "kubernetes.io/no-provisioner"));
    server.create_now(pv("vol", "1Gi", "std", None));
    server.create_now(pvc("rebind", "prime", "1Gi", "std"));
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(&server, "rebind", "prime claim bound", || {
        pvc_of(&server, "rebind", "prime").is_some_and(|c| c.status.phase == "Bound")
    })
    .await;
    let target = server.create_now(pvc("rebind", "target", "1Gi", "std"));
    let mut v = pv_of(&server, "vol").unwrap();
    let claim_ref = v.spec.claim_ref.as_deref_mut().unwrap();
    "target".clone_into(&mut claim_ref.name);
    claim_ref.uid.clone_from(&target.metadata.uid);
    server.update_now(v);
    eventually(&server, "rebind", "target claim bound", || {
        pvc_of(&server, "rebind", "target").is_some_and(|c| c.status.phase == "Bound")
    })
    .await;
    eventually(&server, "rebind", "prime claim marked Lost", || {
        pvc_of(&server, "rebind", "prime").is_some_and(|c| c.status.phase == "Lost")
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Astra 6.2 R2 regressions
// ---------------------------------------------------------------------------

/// R2 P1-4: worker B never steals worker A's handle reservation while A's
/// `VolumeAttachment` create is still in flight (sent, not committed): B
/// defers, so a `ReadWriteOnce` volume only ever gets ONE attachment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_attach_reservation_is_never_stolen() {
    let server = FakeServer::new();
    make_ns(&server, "inflight").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "inflight", "vol", DRIVER);
    let (entered, release) = server.pause_create("storage.k8s.io", "volumeattachments");
    let h = start(&server, ad_config()).await;
    let mut first = pod_with_claims("inflight", "first", &["vol"]);
    FAKE_NODE.clone_into(&mut first.spec.node_name);
    server.create_now(first);
    tokio::time::timeout(Duration::from_secs(20), entered.notified())
        .await
        .expect("worker A's create is in flight");
    let mut second = pod_with_claims("inflight", "second", &["vol"]);
    "node-b".clone_into(&mut second.spec.node_name);
    server.create_now(second);
    consistently(
        "worker B defers while A's create is in flight",
        Duration::from_millis(1500),
        || attachments(&server).is_empty(),
    )
    .await;
    release.notify_one();
    let a = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "inflight", "A's attachment committed", || {
        attachments(&server).iter().any(|va| va.metadata.name == a)
    })
    .await;
    consistently(
        "exactly one attachment ever",
        Duration::from_millis(1200),
        || {
            let vas = attachments(&server);
            vas.len() == 1 && vas.iter().all(|va| va.metadata.name == a)
        },
    )
    .await;
    stop(h).await;
}

/// R2 P1-1: after a restart, an attachment whose PV was recreated under
/// the same name with another handle on the same driver never borrows the
/// replacement's handle (it does not hash to the attachment name): while
/// its identity is unknown it is neither detached from the `Ready` node
/// nor advertised as the replacement volume; once the kubelet reports the
/// original handle in `volumesInUse` it stays attached, and it is detached
/// only after that original disk was unmounted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recreated_pv_handle_never_identifies_an_old_attachment() {
    let server = FakeServer::new();
    make_ns(&server, "recr").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "recr", "vol", DRIVER);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_with_claims("recr", "app", &["vol"]));
    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "recr", "attachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;
    mark_attached(&server, &name);
    let original = unique_of("vol");
    eventually(&server, "recr", "reported attached", || {
        node_attached(&server, FAKE_NODE, &original)
    })
    .await;
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&original));
    stop(h).await;

    // While the controller is down: the pod goes, PV `vol` is recreated
    // with another handle on the same driver, and the node's volume
    // reports are rebuilt from scratch (not re-reported yet).
    server.delete_now::<Pod>("recr", "app");
    let old = pv_of(&server, "vol").unwrap();
    server.delete_now::<PersistentVolume>("", "vol");
    let mut replacement = pv("vol", "1Gi", "std", None);
    "handle-vol-new".clone_into(
        &mut replacement
            .spec
            .persistent_volume_source
            .csi
            .as_deref_mut()
            .unwrap()
            .volume_handle,
    );
    replacement.spec.claim_ref.clone_from(&old.spec.claim_ref);
    server.create_now(replacement);
    let replacement_unique = csi_unique_volume_name(DRIVER, "handle-vol-new");
    let mut n = server.get::<Node>("", FAKE_NODE).unwrap();
    n.status.volumes_in_use.clear();
    n.status.volumes_attached.clear();
    server.update_status_now(n);

    let h = start(&server, ad_config()).await;
    let untouched = || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
            && !node_attached(&server, FAKE_NODE, &replacement_unique)
    };
    consistently(
        "unidentified attachment neither detached nor reported as the replacement",
        Duration::from_millis(900),
        untouched,
    )
    .await;
    // The kubelet re-reports the ORIGINAL disk as mounted.
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&original));
    consistently(
        "mounted original disk never detached from the Ready node",
        Duration::from_millis(600),
        untouched,
    )
    .await;
    set_in_use(&server, FAKE_NODE, &[]);
    eventually(
        &server,
        "recr",
        "detached once the original unmounted",
        || {
            !attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
                && !node_attached(&server, FAKE_NODE, &original)
                && !node_attached(&server, FAKE_NODE, &replacement_unique)
        },
    )
    .await;
    stop(h).await;
}

/// R2 P1-2: after the detach DELETE of an attachment held by the external
/// attacher's finalizer, a new pod wanting the same volume on the same
/// node before the informer delivers the `deletionTimestamp` never makes
/// the controller re-advertise the deleting attachment in
/// `Node.status.volumesAttached`; once it is gone, a new incarnation is
/// attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_attachment_is_never_readvertised_while_the_informer_lags() {
    let server = FakeServer::new();
    make_ns(&server, "lag").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "lag", "vol", DRIVER);
    let h = start(&server, ad_config()).await;
    let mut app = pod_with_claims("lag", "app", &["vol"]);
    FAKE_NODE.clone_into(&mut app.spec.node_name);
    server.create_now(app);
    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "lag", "attachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;
    // The external attacher holds it with its finalizer and attaches it.
    let mut va = server.get::<VolumeAttachment>("", &name).unwrap();
    va.metadata.finalizers = vec!["external-attacher/csi-example-com".to_owned()];
    server.update_now(va);
    mark_attached(&server, &name);
    let unique = unique_of("vol");
    eventually(&server, "lag", "reported attached", || {
        node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    let old_uid = server
        .get::<VolumeAttachment>("", &name)
        .unwrap()
        .metadata
        .uid;
    // From here the attachment informer lags (no deletionTimestamp seen).
    server.hold_watch_events("storage.k8s.io", "volumeattachments");
    server.delete_now::<Pod>("lag", "app");
    eventually(&server, "lag", "withdrawn, then DELETE issued", || {
        server
            .get::<VolumeAttachment>("", &name)
            .is_some_and(|va| va.metadata.deletion_timestamp.is_some())
            && !node_attached(&server, FAKE_NODE, &unique)
    })
    .await;
    let mut again = pod_with_claims("lag", "again", &["vol"]);
    FAKE_NODE.clone_into(&mut again.spec.node_name);
    server.create_now(again);
    consistently(
        "deleting attachment never re-advertised (lagging informer)",
        Duration::from_millis(900),
        || !node_attached(&server, FAKE_NODE, &unique),
    )
    .await;
    server.release_watch_events("storage.k8s.io", "volumeattachments");
    consistently(
        "nor once the deletionTimestamp is observed",
        Duration::from_millis(300),
        || !node_attached(&server, FAKE_NODE, &unique),
    )
    .await;
    // The external attacher detaches: the old incarnation goes away and a
    // new one is attached for the new pod.
    let mut va = server.get::<VolumeAttachment>("", &name).unwrap();
    va.metadata.finalizers.clear();
    server.update_now(va);
    eventually(&server, "lag", "re-attached as a new incarnation", || {
        server.get::<VolumeAttachment>("", &name).is_some_and(|va| {
            va.metadata.uid != old_uid && va.metadata.deletion_timestamp.is_none()
        })
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Astra 6.2 R3 regressions
// ---------------------------------------------------------------------------

const VA_GROUP: &str = "storage.k8s.io";
const VA_RESOURCE: &str = "volumeattachments";

/// Pod `name` using `claims`, scheduled to `node`.
fn pod_on(ns: &str, name: &str, claims: &[&str], node: &str) -> Pod {
    let mut p = pod_with_claims(ns, name, claims);
    node.clone_into(&mut p.spec.node_name);
    p
}

/// R3 P1-4a (ABA): worker B issues its `GET` of A's attachment while A's
/// reservation is idle (A's create failed without committing) and reads
/// `404`; before that stale `404` is delivered, A retries, commits, and its
/// reservation goes idle again under the SAME `(node, attachment)`. The
/// retry bumped `attempt_gen`, so B's stale `404` can never take over: no
/// second `VolumeAttachment` is ever created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_404_never_steals_a_reservation_after_an_owner_retry() {
    let server = FakeServer::new();
    make_ns(&server, "aba").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "aba", "vol", DRIVER);
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let b = va_name("vol", DRIVER, "node-b");
    // A's creates fail BEFORE committing: its reservation stays, idle.
    let failed = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::Before);
    // B's GET of A's attachment reads it (absent: 404) and is held.
    let (b_read, deliver) = server.pause_get_response(VA_GROUP, VA_RESOURCE, &a);
    // The `500` would otherwise fence takeovers (R4 P1-4): this test isolates
    // the attempt-generation check, so the fence is disabled.
    let mut cfg = ad_config();
    cfg.ambiguous_create_fence = Duration::ZERO;
    let h = start(&server, cfg).await;
    server.create_now(pod_on("aba", "first", &["vol"], FAKE_NODE));
    eventually(&server, "aba", "A's first create failed", || {
        failed.load(Ordering::SeqCst) >= 1
    })
    .await;
    server.create_now(pod_on("aba", "second", &["vol"], "node-b"));
    tokio::time::timeout(Duration::from_secs(20), b_read.notified())
        .await
        .expect("B's GET read A's attachment as absent (404)");
    assert!(server.get::<VolumeAttachment>("", &a).is_none());
    // A retries (new attempt generation) and commits before B's stale
    // `404` arrives.
    server.clear_create_faults();
    eventually(&server, "aba", "A's retry committed", || {
        server.get::<VolumeAttachment>("", &a).is_some()
    })
    .await;
    deliver.notify_one();
    consistently(
        "B never takes over on its stale 404: one attachment ever",
        Duration::from_millis(1500),
        || {
            let vas = attachments(&server);
            vas.len() == 1 && vas.iter().all(|va| va.metadata.name == a)
        },
    )
    .await;
    assert!(server.get::<VolumeAttachment>("", &b).is_none());
    stop(h).await;
}

/// R3 P1-4b: A's create commits on the server but its response is lost
/// (undecodable body) -- on every attempt -- and the informer has not seen
/// A's attachment. A keeps its (idle) reservation, so worker B must do a
/// live `GET`, sees A's attachment (`200`) and never creates a second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_create_failure_keeps_the_reservation() {
    let server = FakeServer::new();
    make_ns(&server, "amb").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "amb", "vol", DRIVER);
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let b = va_name("vol", DRIVER, "node-b");
    let h = start(&server, ad_config()).await;
    // The attachment informer lags for the whole race.
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    let lost = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::LoseResponse);
    server.create_now(pod_on("amb", "first", &["vol"], FAKE_NODE));
    eventually(
        &server,
        "amb",
        "A's create committed, response lost",
        || lost.load(Ordering::SeqCst) >= 1 && server.get::<VolumeAttachment>("", &a).is_some(),
    )
    .await;
    server.create_now(pod_on("amb", "second", &["vol"], "node-b"));
    eventually(&server, "amb", "B did a live GET of A's attachment", || {
        server.gets_of(VA_GROUP, VA_RESOURCE, &a) >= 1
    })
    .await;
    consistently(
        "B never creates a second attachment",
        Duration::from_millis(2000),
        || {
            let vas = attachments(&server);
            vas.len() == 1 && vas.iter().all(|va| va.metadata.name == a)
        },
    )
    .await;
    assert!(server.get::<VolumeAttachment>("", &b).is_none());
    server.clear_create_faults();
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    consistently(
        "still one attachment once the informer catches up",
        Duration::from_millis(600),
        || attachments(&server).len() == 1,
    )
    .await;
    stop(h).await;
}

/// R3 P1-2a: a detach DELETE that the server applied but answered with a
/// lost response (`500`), and one answered `404` (already gone), are both
/// recorded as deleting: while the informer still shows the old
/// attachments `attached: true`, new pods wanting the volumes never make
/// the controller re-advertise them in `Node.status.volumesAttached`; once
/// the informer catches up, new incarnations are attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_or_404_delete_is_never_readvertised() {
    let server = FakeServer::new();
    make_ns(&server, "del").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "del", "v404", DRIVER);
    bound_pair(&server, "del", "vamb", DRIVER);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_on("del", "app1", &["v404"], FAKE_NODE));
    server.create_now(pod_on("del", "app2", &["vamb"], FAKE_NODE));
    let (n404, namb) = (
        va_name("v404", DRIVER, FAKE_NODE),
        va_name("vamb", DRIVER, FAKE_NODE),
    );
    eventually(&server, "del", "both attachments created", || {
        let vas = attachments(&server);
        [&n404, &namb]
            .iter()
            .all(|n| vas.iter().any(|va| va.metadata.name == **n))
    })
    .await;
    mark_attached(&server, &n404);
    mark_attached(&server, &namb);
    let (u404, uamb) = (unique_of("v404"), unique_of("vamb"));
    eventually(&server, "del", "both reported attached", || {
        node_attached(&server, FAKE_NODE, &u404) && node_attached(&server, FAKE_NODE, &uamb)
    })
    .await;
    let uid_of = |n: &str| server.get::<VolumeAttachment>("", n).unwrap().metadata.uid;
    let (old404, oldamb) = (uid_of(&n404), uid_of(&namb));
    // From here the attachment informer lags (still `attached: true`).
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    // v404: someone else deletes it just before our DELETE lands -> 404.
    let gone = n404.clone();
    server.on_write(VA_GROUP, VA_RESOURCE, &n404, move |s| {
        s.delete_now::<VolumeAttachment>("", &gone);
    });
    // vamb: our DELETE is applied, its response is lost (500).
    server.lose_delete_response(VA_GROUP, VA_RESOURCE, &namb);
    server.delete_now::<Pod>("del", "app1");
    server.delete_now::<Pod>("del", "app2");
    eventually(&server, "del", "both deleted and withdrawn", || {
        server.get::<VolumeAttachment>("", &n404).is_none()
            && server.get::<VolumeAttachment>("", &namb).is_none()
            && !node_attached(&server, FAKE_NODE, &u404)
            && !node_attached(&server, FAKE_NODE, &uamb)
    })
    .await;
    server.clear_node_reports();
    server.create_now(pod_on("del", "again1", &["v404"], FAKE_NODE));
    server.create_now(pod_on("del", "again2", &["vamb"], FAKE_NODE));
    consistently(
        "old attachments never re-advertised (lagging informer)",
        Duration::from_millis(1500),
        || !node_attached(&server, FAKE_NODE, &u404) && !node_attached(&server, FAKE_NODE, &uamb),
    )
    .await;
    let reports = server.node_reports(FAKE_NODE);
    assert!(
        reports
            .iter()
            .all(|r| !r.contains(&u404) && !r.contains(&uamb)),
        "re-advertised: {reports:?}"
    );
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    eventually(&server, "del", "re-attached as new incarnations", || {
        [(&n404, &old404), (&namb, &oldamb)].iter().all(|(n, old)| {
            server
                .get::<VolumeAttachment>("", n)
                .is_some_and(|va| va.metadata.uid != **old)
        })
    })
    .await;
    stop(h).await;
}

/// R3 P1-2b: node A's sync snapshots its attachments -- including X, whose
/// DELETE A issued (finalizer-held, informer lagging) -- and parks on an
/// unrelated volume's create. X then goes away, the informer observes it,
/// and node B runs a full sync. When A resumes, it never re-advertises X
/// from its older snapshot: B never prunes A's deleting record, and A
/// reports from a fresh snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_snapshot_never_readvertises_a_deleted_attachment() {
    let server = FakeServer::new();
    make_ns(&server, "snap").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "snap", "vx", DRIVER);
    bound_pair(&server, "snap", "vy", DRIVER);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_on("snap", "ax", &["vx"], FAKE_NODE));
    let x = va_name("vx", DRIVER, FAKE_NODE);
    let y = va_name("vy", DRIVER, FAKE_NODE);
    eventually(&server, "snap", "X created", || {
        server.get::<VolumeAttachment>("", &x).is_some()
    })
    .await;
    let mut va = server.get::<VolumeAttachment>("", &x).unwrap();
    va.metadata.finalizers = vec!["external-attacher/csi-example-com".to_owned()];
    server.update_now(va);
    mark_attached(&server, &x);
    let ux = unique_of("vx");
    eventually(&server, "snap", "X reported attached", || {
        node_attached(&server, FAKE_NODE, &ux)
    })
    .await;
    // The attachment informer lags: X's deletionTimestamp is not seen.
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    server.delete_now::<Pod>("snap", "ax");
    eventually(&server, "snap", "X withdrawn, DELETE issued", || {
        server
            .get::<VolumeAttachment>("", &x)
            .is_some_and(|va| va.metadata.deletion_timestamp.is_some())
            && !node_attached(&server, FAKE_NODE, &ux)
    })
    .await;
    server.clear_node_reports();
    // A's next sync snapshots X (stale) and parks on Y's create.
    let (entered, release) = server.pause_create(VA_GROUP, VA_RESOURCE);
    server.create_now(pod_on("snap", "ay", &["vy"], FAKE_NODE));
    tokio::time::timeout(Duration::from_secs(20), entered.notified())
        .await
        .expect("A parked on Y's create");
    // X goes away; the informer observes it.
    let mut va = server.get::<VolumeAttachment>("", &x).unwrap();
    va.metadata.finalizers.clear();
    server.update_now(va);
    assert!(server.get::<VolumeAttachment>("", &x).is_none());
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Node B runs a full sync (its stale report entry makes it observable).
    let mut nb = server.get::<Node>("", "node-b").unwrap();
    nb.status.volumes_attached = vec![rk_api_core::AttachedVolume {
        name: csi_unique_volume_name("other.example.com", "stale"),
        device_path: String::new(),
    }];
    server.update_status_now(nb);
    eventually(&server, "snap", "node B synced", || {
        server.node_reports("node-b").iter().any(Vec::is_empty)
    })
    .await;
    release.notify_one();
    eventually(&server, "snap", "Y created", || {
        server.get::<VolumeAttachment>("", &y).is_some()
    })
    .await;
    consistently(
        "X never re-advertised on node A",
        Duration::from_millis(1000),
        || !node_attached(&server, FAKE_NODE, &ux),
    )
    .await;
    let reports = server.node_reports(FAKE_NODE);
    assert!(
        reports.iter().all(|r| !r.contains(&ux)),
        "node A re-advertised the deleted X: {reports:?}"
    );
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Astra 6.2 R4 regressions
// ---------------------------------------------------------------------------

/// Flips `node`'s `Ready` condition, keeping the rest of its status.
fn set_ready(server: &FakeServer, node: &str, ready: bool) {
    let mut n = server.get::<Node>("", node).unwrap();
    for c in &mut n.status.conditions {
        if c.type_ == "Ready" {
            if ready { "True" } else { "False" }.clone_into(&mut c.status);
        }
    }
    server.update_status_now(n);
}

fn uid_of(server: &FakeServer, name: &str) -> Option<String> {
    server
        .get::<VolumeAttachment>("", name)
        .map(|va| va.metadata.uid)
}

/// `VolumeAttachment` of volume `vol` on `node`, as the controller creates
/// it (not attached).
fn va_for(vol: &str, node: &str) -> VolumeAttachment {
    VolumeAttachment {
        metadata: meta("", &va_name(vol, DRIVER, node)),
        spec: rk_api_storage::VolumeAttachmentSpec {
            attacher: DRIVER.to_owned(),
            source: rk_api_storage::VolumeAttachmentSource {
                persistent_volume_name: Some(vol.to_owned()),
                inline_volume_spec: None,
            },
            node_name: node.to_owned(),
        },
        ..VolumeAttachment::default()
    }
}

/// R4 P1-1: a force-detach DELETE (node unready past the unmount timeout)
/// that fails with `500` is never retried blindly once the node recovered
/// with the volume still in `volumesInUse` (one volume per node, so each
/// node's sync is independent):
///
/// * `keep`: the `500` did NOT commit. The retry sends no DELETE; a live
///   `GET` sees the same UID without `deletionTimestamp`, the deleting
///   record is dropped, and the mounted volume stays attached (re-reported
///   in `volumesAttached`) -- never detached from the healthy node.
/// * `gone`: the `500` DID commit (informer lagging). The live `GET` reads
///   `404`: the record stays and the deleted attachment is never
///   re-advertised.
///
/// A `500` is unanswered (the DELETE may still commit): the live `GET`
/// only happens once the (here shortened, real-time) resolve fence
/// elapsed; see `unanswered_delete_fences_resolution_until_it_can_no_longer_commit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_retry_never_bypasses_live_eligibility() {
    let server = FakeServer::new();
    make_ns(&server, "elig").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "elig", "keep", DRIVER);
    bound_pair(&server, "elig", "gone", DRIVER);
    let mut cfg = ad_config();
    cfg.ambiguous_create_fence = Duration::from_millis(1500);
    let h = start(&server, cfg).await;
    server.create_now(pod_on("elig", "app1", &["keep"], FAKE_NODE));
    server.create_now(pod_on("elig", "app2", &["gone"], "node-b"));
    let (keep, gone) = (
        va_name("keep", DRIVER, FAKE_NODE),
        va_name("gone", DRIVER, "node-b"),
    );
    eventually(&server, "elig", "both attachments created", || {
        uid_of(&server, &keep).is_some() && uid_of(&server, &gone).is_some()
    })
    .await;
    mark_attached(&server, &keep);
    mark_attached(&server, &gone);
    let (ukeep, ugone) = (unique_of("keep"), unique_of("gone"));
    eventually(&server, "elig", "both reported attached", || {
        node_attached(&server, FAKE_NODE, &ukeep) && node_attached(&server, "node-b", &ugone)
    })
    .await;
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&ukeep));
    set_in_use(&server, "node-b", std::slice::from_ref(&ugone));
    let keep_uid = uid_of(&server, &keep).unwrap();
    // From here the attachment informer lags.
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    // keep: every DELETE fails with `500` before applying.
    let keep_500 = server.fail_deletes_of(VA_GROUP, VA_RESOURCE, &keep, DeleteFault::Before);
    // gone: the DELETE is applied, its response lost (`500`).
    server.lose_delete_response(VA_GROUP, VA_RESOURCE, &gone);
    // The nodes go unhealthy with the volumes mounted; the pods go.
    set_ready(&server, FAKE_NODE, false);
    set_ready(&server, "node-b", false);
    server.delete_now::<Pod>("elig", "app1");
    server.delete_now::<Pod>("elig", "app2");
    eventually(
        &server,
        "elig",
        "force detach: both withdrawn, keep's DELETE failed, gone deleted",
        || {
            keep_500.load(Ordering::SeqCst) >= 1
                && uid_of(&server, &gone).is_none()
                && !node_attached(&server, FAKE_NODE, &ukeep)
                && !node_attached(&server, "node-b", &ugone)
        },
    )
    .await;
    server.clear_node_reports();
    // The nodes recover; the kubelets still report the volumes in use.
    set_ready(&server, FAKE_NODE, true);
    set_ready(&server, "node-b", true);
    eventually(
        &server,
        "elig",
        "the retries resolve through live GETs, not DELETEs",
        || {
            server.gets_of(VA_GROUP, VA_RESOURCE, &keep) >= 1
                && server.gets_of(VA_GROUP, VA_RESOURCE, &gone) >= 1
        },
    )
    .await;
    // From now on a DELETE of keep would succeed: none may be sent.
    server.clear_delete_faults();
    let keep_deletes = server.deletes_of(VA_GROUP, VA_RESOURCE, &keep);
    eventually(&server, "elig", "mounted keep re-reported attached", || {
        node_attached(&server, FAKE_NODE, &ukeep)
    })
    .await;
    consistently(
        "mounted keep never detached from the recovered node; gone never re-advertised",
        Duration::from_millis(1500),
        || {
            uid_of(&server, &keep).as_ref() == Some(&keep_uid)
                && server.deletes_of(VA_GROUP, VA_RESOURCE, &keep) == keep_deletes
                && node_attached(&server, FAKE_NODE, &ukeep)
                && !node_attached(&server, "node-b", &ugone)
        },
    )
    .await;
    let reports = server.node_reports("node-b");
    assert!(
        reports.iter().all(|r| !r.contains(&ugone)),
        "re-advertised the deleted attachment: {reports:?}"
    );
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    stop(h).await;
}

/// R4 P1-2: a detach DELETE commits but its response is lost; the
/// informer keeps showing the old incarnation `attached: true`. The retry
/// is then rejected -- `409` (a same-name replacement with another UID
/// exists: `repl` on node A) or `403` (`forb` on node B). Neither drops
/// the old incarnation's deleting record: when new pods want the volumes
/// again, the old attachments are never re-advertised, and the
/// replacement is never deleted. Once the informer catches up, the
/// volumes attach normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_delete_retry_keeps_the_deleting_record() {
    let server = FakeServer::new();
    make_ns(&server, "rej").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "rej", "repl", DRIVER);
    bound_pair(&server, "rej", "forb", DRIVER);
    let h = start(&server, ad_config()).await;
    server.create_now(pod_on("rej", "app1", &["repl"], FAKE_NODE));
    server.create_now(pod_on("rej", "app2", &["forb"], "node-b"));
    let (repl, forb) = (
        va_name("repl", DRIVER, FAKE_NODE),
        va_name("forb", DRIVER, "node-b"),
    );
    eventually(&server, "rej", "both attachments created", || {
        uid_of(&server, &repl).is_some() && uid_of(&server, &forb).is_some()
    })
    .await;
    mark_attached(&server, &repl);
    mark_attached(&server, &forb);
    let (urepl, uforb) = (unique_of("repl"), unique_of("forb"));
    eventually(&server, "rej", "both reported attached", || {
        node_attached(&server, FAKE_NODE, &urepl) && node_attached(&server, "node-b", &uforb)
    })
    .await;
    let forb_uid = uid_of(&server, &forb).unwrap();
    // From here the attachment informer lags (old incarnations attached).
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    server.lose_delete_response(VA_GROUP, VA_RESOURCE, &repl);
    server.lose_delete_response(VA_GROUP, VA_RESOURCE, &forb);
    server.delete_now::<Pod>("rej", "app1");
    server.delete_now::<Pod>("rej", "app2");
    eventually(
        &server,
        "rej",
        "both deleted (responses lost), retried, withdrawn",
        || {
            uid_of(&server, &repl).is_none()
                && uid_of(&server, &forb).is_none()
                && server.deletes_of(VA_GROUP, VA_RESOURCE, &repl) >= 2
                && server.deletes_of(VA_GROUP, VA_RESOURCE, &forb) >= 2
                && !node_attached(&server, FAKE_NODE, &urepl)
                && !node_attached(&server, "node-b", &uforb)
        },
    )
    .await;
    // repl: a same-name replacement (new UID) appears on the server.
    let replacement = server.create_now(va_for("repl", FAKE_NODE));
    let repl_uid = replacement.metadata.uid;
    // forb: every further DELETE is rejected with `403`.
    let forb_403 = server.fail_deletes_of(VA_GROUP, VA_RESOURCE, &forb, DeleteFault::Forbidden);
    server.clear_node_reports();
    let repl_deletes = server.deletes_of(VA_GROUP, VA_RESOURCE, &repl);
    // Node writes re-sync both nodes: their retries are rejected.
    set_in_use(&server, FAKE_NODE, &[]);
    set_in_use(&server, "node-b", &[]);
    eventually(&server, "rej", "retries rejected (409 / 403)", || {
        server.deletes_of(VA_GROUP, VA_RESOURCE, &repl) > repl_deletes
            && forb_403.load(Ordering::SeqCst) >= 1
    })
    .await;
    // New pods want both volumes again on the same nodes.
    server.create_now(pod_on("rej", "again1", &["repl"], FAKE_NODE));
    server.create_now(pod_on("rej", "again2", &["forb"], "node-b"));
    consistently(
        "old incarnations never re-advertised; replacement never deleted",
        Duration::from_millis(1500),
        || {
            !node_attached(&server, FAKE_NODE, &urepl)
                && !node_attached(&server, "node-b", &uforb)
                && uid_of(&server, &repl).as_ref() == Some(&repl_uid)
        },
    )
    .await;
    let reports = [
        server.node_reports(FAKE_NODE),
        server.node_reports("node-b"),
    ];
    assert!(
        reports
            .iter()
            .flatten()
            .all(|r| !r.contains(&urepl) && !r.contains(&uforb)),
        "re-advertised a deleted incarnation: {reports:?}"
    );
    // The informer catches up: the replacement is attached and reported,
    // and forb is re-created as a new incarnation.
    server.clear_delete_faults();
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    mark_attached(&server, &repl);
    eventually(&server, "rej", "replacement reported attached", || {
        node_attached(&server, FAKE_NODE, &urepl)
    })
    .await;
    eventually(
        &server,
        "rej",
        "forb re-attached as a new incarnation",
        || uid_of(&server, &forb).is_some_and(|u| u != forb_uid),
    )
    .await;
    stop(h).await;
}

/// R4 P1-3: A's first create commits but its response is lost; while the
/// informer lags, A's retry is rejected (`403`). That rejection never
/// releases A's reservation (an earlier attempt may have committed): B
/// must do a live `GET`, sees A's attachment and never creates a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_create_retry_after_ambiguous_attempt_keeps_the_reservation() {
    let server = FakeServer::new();
    make_ns(&server, "rcr").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "rcr", "vol", DRIVER);
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let b = va_name("vol", DRIVER, "node-b");
    let h = start(&server, ad_config()).await;
    server.hold_watch_events(VA_GROUP, VA_RESOURCE);
    let lost = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::LoseResponse);
    server.create_now(pod_on("rcr", "first", &["vol"], FAKE_NODE));
    eventually(
        &server,
        "rcr",
        "A's create committed, response lost",
        || lost.load(Ordering::SeqCst) >= 1 && uid_of(&server, &a).is_some(),
    )
    .await;
    // A's retries are now rejected (the latest fault wins).
    let rejected = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::Forbidden);
    eventually(&server, "rcr", "A's retry rejected with 403", || {
        rejected.load(Ordering::SeqCst) >= 1
    })
    .await;
    server.create_now(pod_on("rcr", "second", &["vol"], "node-b"));
    eventually(&server, "rcr", "B did a live GET of A's attachment", || {
        server.gets_of(VA_GROUP, VA_RESOURCE, &a) >= 1
    })
    .await;
    consistently(
        "B never creates a second attachment",
        Duration::from_millis(2000),
        || {
            let vas = attachments(&server);
            vas.len() == 1 && vas.iter().all(|va| va.metadata.name == a)
        },
    )
    .await;
    assert!(uid_of(&server, &b).is_none());
    server.clear_create_faults();
    server.release_watch_events(VA_GROUP, VA_RESOURCE);
    consistently(
        "still one attachment once the informer catches up",
        Duration::from_millis(600),
        || attachments(&server).len() == 1,
    )
    .await;
    stop(h).await;
}

/// Shared setup of the R4 P1-4 tests on a deterministic controller clock:
/// A's create of `vol` times out on the client while the server has not
/// committed it (the POST may still be processed), then A's pod goes away
/// and B's pod wants the volume. Returns `(handle, clock, a, b)`.
async fn unanswered_create_then_move_to_b(
    server: &FakeServer,
    ns: &str,
) -> (
    rk_controller_manager::ManagerHandle,
    Arc<ManualRuntimeClock>,
    String,
    String,
) {
    make_ns(server, ns).await;
    put_node(server, FAKE_NODE, "z1", true);
    put_node(server, "node-b", "z1", true);
    bound_pair(server, ns, "vol", DRIVER);
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let b = va_name("vol", DRIVER, "node-b");
    let clock = ManualRuntimeClock::paused();
    let mut cfg = ad_config();
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    assert_eq!(cfg.ambiguous_create_fence, DEFAULT_AMBIGUOUS_CREATE_FENCE);
    let h = start(server, cfg).await;
    let timeouts = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::Timeout);
    server.create_now(pod_on(ns, "first", &["vol"], FAKE_NODE));
    eventually(server, ns, "A's create timed out (not committed)", || {
        timeouts.load(Ordering::SeqCst) >= 1
    })
    .await;
    server.delete_now::<Pod>(ns, "first");
    server.create_now(pod_on(ns, "second", &["vol"], "node-b"));
    (h, clock, a, b)
}

/// R4 P1-4a: while A's unanswered create may still commit, B never takes
/// over -- not even on a genuine live `404` (it does not even ask) --
/// until the fence elapsed. When A's delayed POST then commits, there is
/// still only one attachment, and B only attaches after A's is detached
/// AND the fence elapsed (the detach keeps the fenced reservation).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unanswered_create_fences_takeover_until_it_can_no_longer_commit() {
    let server = FakeServer::new();
    let (h, clock, a, b) = unanswered_create_then_move_to_b(&server, "fence").await;
    let none_and_no_get =
        || attachments(&server).is_empty() && server.gets_of(VA_GROUP, VA_RESOURCE, &a) == 0;
    consistently(
        "B stays blocked within the fence (no GET, no create)",
        Duration::from_millis(1500),
        none_and_no_get,
    )
    .await;
    clock.advance(DEFAULT_AMBIGUOUS_CREATE_FENCE - Duration::from_secs(1));
    consistently(
        "still blocked one second before the fence elapses",
        Duration::from_millis(1500),
        none_and_no_get,
    )
    .await;
    // A's delayed POST commits now.
    server.create_now(va_for("vol", FAKE_NODE));
    let never_both = || uid_of(&server, &a).is_none() || uid_of(&server, &b).is_none();
    consistently(
        "never two attachments",
        Duration::from_millis(800),
        never_both,
    )
    .await;
    // A's (unwanted) attachment is detached; its reservation stays fenced
    // (the detach never drops it) until the fence elapsed.
    eventually(&server, "fence", "A's delayed attachment detached", || {
        never_both() && uid_of(&server, &a).is_none()
    })
    .await;
    consistently(
        "B still blocked until the fence elapses",
        Duration::from_millis(800),
        || attachments(&server).is_empty(),
    )
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(
        &server,
        "fence",
        "B attached once the fence elapsed",
        || never_both() && uid_of(&server, &a).is_none() && uid_of(&server, &b).is_some(),
    )
    .await;
    stop(h).await;
}

/// R4 P1-4b: A's unanswered create never commits. Once the fence elapsed
/// on the controller clock, B's live `GET` -> `404` takes over cleanly and
/// B's attachment is the only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unanswered_create_takeover_after_the_fence_elapsed() {
    let server = FakeServer::new();
    let (h, clock, a, b) = unanswered_create_then_move_to_b(&server, "fenced").await;
    consistently(
        "B blocked while the fence holds",
        Duration::from_millis(1000),
        || attachments(&server).is_empty() && server.gets_of(VA_GROUP, VA_RESOURCE, &a) == 0,
    )
    .await;
    clock.advance(DEFAULT_AMBIGUOUS_CREATE_FENCE);
    eventually(&server, "fenced", "B took over after a live 404", || {
        server.gets_of(VA_GROUP, VA_RESOURCE, &a) >= 1 && uid_of(&server, &b).is_some()
    })
    .await;
    consistently("only B's attachment", Duration::from_millis(600), || {
        let vas = attachments(&server);
        vas.len() == 1 && vas.iter().all(|va| va.metadata.name == b)
    })
    .await;
    stop(h).await;
}

/// R5 P1-1: a detach DELETE ends unanswered (`500`: the server may still
/// be processing it) and the volume is wanted again on the same node. A
/// live `GET` would show the same UID without `deletionTimestamp`, but the
/// outstanding DELETE may still commit against that UID: until the resolve
/// fence elapsed (on the controller clock) no `GET` is issued, the deleting
/// record stays and the attachment is never re-advertised in
/// `volumesAttached`. Once it elapsed, a fresh live `GET` resolves the
/// record and the attachment is reported again -- with no further DELETE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unanswered_delete_fences_resolution_until_it_can_no_longer_commit() {
    let server = FakeServer::new();
    make_ns(&server, "dfence").await;
    put_node(&server, FAKE_NODE, "z1", true);
    bound_pair(&server, "dfence", "vol", DRIVER);
    let clock = ManualRuntimeClock::paused();
    let mut cfg = ad_config();
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    assert_eq!(cfg.ambiguous_create_fence, DEFAULT_AMBIGUOUS_CREATE_FENCE);
    let h = start(&server, cfg).await;
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let u = unique_of("vol");
    server.create_now(pod_on("dfence", "first", &["vol"], FAKE_NODE));
    eventually(&server, "dfence", "attachment created", || {
        uid_of(&server, &a).is_some()
    })
    .await;
    mark_attached(&server, &a);
    eventually(&server, "dfence", "reported attached", || {
        node_attached(&server, FAKE_NODE, &u)
    })
    .await;
    let uid = uid_of(&server, &a).unwrap();
    // Every DELETE of the attachment ends with a `500` (unanswered).
    let failed = server.fail_deletes_of(VA_GROUP, VA_RESOURCE, &a, DeleteFault::Before);
    server.delete_now::<Pod>("dfence", "first");
    eventually(&server, "dfence", "withdrawn, DELETE unanswered", || {
        failed.load(Ordering::SeqCst) >= 1 && !node_attached(&server, FAKE_NODE, &u)
    })
    .await;
    // The volume is wanted again on the same node.
    server.create_now(pod_on("dfence", "second", &["vol"], FAKE_NODE));
    server.clear_node_reports();
    let fenced = || {
        server.gets_of(VA_GROUP, VA_RESOURCE, &a) == 0
            && !node_attached(&server, FAKE_NODE, &u)
            && uid_of(&server, &a).as_ref() == Some(&uid)
    };
    consistently(
        "within the fence: no resolving GET, never re-advertised",
        Duration::from_millis(1500),
        fenced,
    )
    .await;
    let deletes = server.deletes_of(VA_GROUP, VA_RESOURCE, &a);
    clock.advance(DEFAULT_AMBIGUOUS_CREATE_FENCE - Duration::from_secs(1));
    // The kubelet starts using the volume (re-syncs the node).
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&u));
    consistently(
        "still fenced one second before it elapses",
        Duration::from_millis(1500),
        fenced,
    )
    .await;
    assert!(
        server
            .node_reports(FAKE_NODE)
            .iter()
            .all(|r| !r.contains(&u)),
        "re-advertised under an outstanding DELETE"
    );
    server.clear_delete_faults();
    clock.advance(Duration::from_secs(1));
    set_in_use(&server, FAKE_NODE, std::slice::from_ref(&u));
    eventually(
        &server,
        "dfence",
        "fresh live GET resolves the record; re-reported",
        || server.gets_of(VA_GROUP, VA_RESOURCE, &a) >= 1 && node_attached(&server, FAKE_NODE, &u),
    )
    .await;
    consistently(
        "the same incarnation stays attached; no further DELETE",
        Duration::from_millis(800),
        || {
            uid_of(&server, &a).as_ref() == Some(&uid)
                && node_attached(&server, FAKE_NODE, &u)
                && server.deletes_of(VA_GROUP, VA_RESOURCE, &a) == deletes
        },
    )
    .await;
    stop(h).await;
}

/// R5 P1-4: A's first create times out (fencing the handle: the POST may
/// still commit), A's retry succeeds, then A's pod goes away and A's
/// attachment is detached and observed gone. The detach never drops A's
/// fenced reservation: B's pod wanting the same RWO volume stays blocked
/// (zero attachments, not even a `GET`) until the fence elapsed on the
/// controller clock; only then does B's live `GET` -> `404` take over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detach_keeps_a_fenced_reservation_until_the_fence_elapsed() {
    let server = FakeServer::new();
    make_ns(&server, "rfence").await;
    put_node(&server, FAKE_NODE, "z1", true);
    put_node(&server, "node-b", "z1", true);
    bound_pair(&server, "rfence", "vol", DRIVER);
    let a = va_name("vol", DRIVER, FAKE_NODE);
    let b = va_name("vol", DRIVER, "node-b");
    let clock = ManualRuntimeClock::paused();
    let mut cfg = ad_config();
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    assert_eq!(cfg.ambiguous_create_fence, DEFAULT_AMBIGUOUS_CREATE_FENCE);
    let h = start(&server, cfg).await;
    let timeouts = server.fail_creates_of(VA_GROUP, VA_RESOURCE, &a, CreateFault::Timeout);
    server.create_now(pod_on("rfence", "first", &["vol"], FAKE_NODE));
    eventually(&server, "rfence", "A's first create timed out", || {
        timeouts.load(Ordering::SeqCst) >= 1
    })
    .await;
    server.clear_create_faults();
    eventually(
        &server,
        "rfence",
        "A's retry created the attachment",
        || uid_of(&server, &a).is_some(),
    )
    .await;
    server.delete_now::<Pod>("rfence", "first");
    eventually(
        &server,
        "rfence",
        "A's attachment detached and gone",
        || attachments(&server).is_empty() && server.deletes_of(VA_GROUP, VA_RESOURCE, &a) >= 1,
    )
    .await;
    // Let the informer observe the deletion before B wants the volume.
    consistently(
        "A's attachment stays gone",
        Duration::from_millis(300),
        || attachments(&server).is_empty(),
    )
    .await;
    server.create_now(pod_on("rfence", "second", &["vol"], "node-b"));
    let blocked =
        || attachments(&server).is_empty() && server.gets_of(VA_GROUP, VA_RESOURCE, &a) == 0;
    consistently(
        "B blocked within the fence: zero attachments, no GET",
        Duration::from_millis(1500),
        blocked,
    )
    .await;
    clock.advance(DEFAULT_AMBIGUOUS_CREATE_FENCE - Duration::from_secs(1));
    consistently(
        "still blocked one second before the fence elapses",
        Duration::from_millis(1500),
        blocked,
    )
    .await;
    clock.advance(Duration::from_secs(1));
    eventually(&server, "rfence", "B took over after a live 404", || {
        server.gets_of(VA_GROUP, VA_RESOURCE, &a) >= 1 && uid_of(&server, &b).is_some()
    })
    .await;
    consistently("only B's attachment", Duration::from_millis(600), || {
        let vas = attachments(&server);
        vas.len() == 1 && vas.iter().all(|va| va.metadata.name == b)
    })
    .await;
    stop(h).await;
}

/// Astra R1 P1-5: a PVC with omitted `spec.storageClassName` (`None`) resolves
/// to the unique default `StorageClass` (`is-default-class: "true"`), while an
/// explicit `Some("")` stays opted out and never receives the default class.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn omitted_storage_class_resolves_to_unique_default_while_empty_opts_out() {
    let server = FakeServer::new();
    make_ns(&server, "defsc").await;
    let mut sc = class("local-path", "Immediate", "rancher.io/local-path");
    sc.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(sc);

    let mut omitted = pvc("defsc", "c-omitted", "1Gi", "");
    omitted.spec.storage_class_name = None;
    server.create_now(omitted);

    let mut optout = pvc("defsc", "c-optout", "1Gi", "");
    optout.spec.storage_class_name = Some(String::new());
    server.create_now(optout);

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(
        &server,
        "defsc",
        "omitted PVC assigned default class",
        || {
            pvc_of(&server, "defsc", "c-omitted").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("local-path")
                    && c.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(ANN_STORAGE_PROVISIONER))
                        .map(String::as_str)
                        == Some("rancher.io/local-path")
            })
        },
    )
    .await;
    consistently(
        "explicit empty storageClassName stays opted out",
        Duration::from_millis(400),
        || {
            pvc_of(&server, "defsc", "c-optout").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("")
                    && c.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(ANN_STORAGE_PROVISIONER))
                        .is_none()
            })
        },
    )
    .await;
    stop(h).await;
}

/// Astra R2 P1-6: named PVCs (`spec.volumeName` set) resolve the unique default
/// StorageClass when `spec.storageClassName` is omitted (while keeping explicit
/// `Some("")` opted out) AND enforce `spec.selector` before binding a named PV
/// even when the PV carries a matching `claimRef`.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn named_pvc_resolves_default_class_and_enforces_selector() {
    let server = FakeServer::new();
    make_ns(&server, "named").await;
    let mut sc = class("local-path", "Immediate", "kubernetes.io/no-provisioner");
    sc.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(sc);

    // 1. Named PVC with omitted storageClassName binds to an Available PV in
    // the default class once default-class assignment runs.
    server.create_now(pv("pv-def-named", "1Gi", "local-path", None));
    let mut omitted_named = pvc("named", "c-omitted-named", "1Gi", "");
    omitted_named.spec.storage_class_name = None;
    "pv-def-named".clone_into(&mut omitted_named.spec.volume_name);
    server.create_now(omitted_named);

    // 2. Named PVC with explicit empty storageClassName ("") opts out of
    // default class assignment and stays Pending against a default-class PV.
    server.create_now(pv("pv-def-optout", "1Gi", "local-path", None));
    let mut optout_named = pvc("named", "c-optout-named", "1Gi", "");
    optout_named.spec.storage_class_name = Some(String::new());
    "pv-def-optout".clone_into(&mut optout_named.spec.volume_name);
    server.create_now(optout_named);

    // 3. Named PVC with a label selector pointing at a pre-bound PV (matching
    // `claimRef`) whose labels fail the selector must NOT bind until labels match.
    let mut sel_claim = pvc("named", "c-sel-named", "1Gi", "local-path");
    "pv-prebound-sel".clone_into(&mut sel_claim.spec.volume_name);
    sel_claim.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels(&[("tier", "gold")])),
        match_expressions: Vec::new(),
    }));
    let created_sel = server.create_now(sel_claim);

    let mut prebound = pv("pv-prebound-sel", "1Gi", "local-path", None);
    prebound.metadata.labels = Some(labels(&[("tier", "silver")]));
    prebound.spec.claim_ref = Some(Box::new(ObjectReference {
        namespace: "named".to_owned(),
        name: "c-sel-named".to_owned(),
        uid: created_sel.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    server.create_now(prebound);

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    eventually(
        &server,
        "named",
        "omitted-class named PVC assigned default class and Bound",
        || {
            pvc_of(&server, "named", "c-omitted-named").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("local-path")
                    && c.status.phase == "Bound"
                    && c.spec.volume_name == "pv-def-named"
            }) && pv_of(&server, "pv-def-named").is_some_and(|p| p.status.phase == "Bound")
        },
    )
    .await;

    consistently(
        "explicit empty class opt-out and mismatched selector named PVCs stay Pending",
        Duration::from_millis(500),
        || {
            pvc_of(&server, "named", "c-optout-named").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("") && c.status.phase == "Pending"
            }) && pvc_of(&server, "named", "c-sel-named")
                .is_some_and(|c| c.status.phase == "Pending")
                && !pvc_of(&server, "named", "c-sel-named")
                    .is_some_and(|c| has_annotation(&c.metadata, ANN_BIND_COMPLETED))
        },
    )
    .await;

    // Updating the pre-bound PV's labels to satisfy the selector allows binding.
    let mut fixed_pv = pv_of(&server, "pv-prebound-sel").unwrap();
    fixed_pv.metadata.labels = Some(labels(&[("tier", "gold")]));
    server.update_now(fixed_pv);
    eventually(
        &server,
        "named",
        "named PVC with matching selector now Bound",
        || {
            pvc_of(&server, "named", "c-sel-named").is_some_and(|c| {
                c.status.phase == "Bound" && c.spec.volume_name == "pv-prebound-sel"
            }) && pv_of(&server, "pv-prebound-sel").is_some_and(|p| p.status.phase == "Bound")
        },
    )
    .await;

    stop(h).await;
}

/// Retroactive default StorageClass assignment in `pv_controller`:
/// an unbound claim with omitted `storageClassName` (`None`) acquires the
/// default class once one appears and binds, while an explicit `Some("")`
/// opt-out claim NEVER acquires the default class.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retroactive_default_storage_class_assigns_omitted_and_preserves_opt_out() {
    let server = FakeServer::new();
    make_ns(&server, "defsc").await;

    let mut omitted = pvc("defsc", "omitted", "1Gi", "");
    omitted.spec.storage_class_name = None;
    server.create_now(omitted);

    let mut opt_out = pvc("defsc", "opt-out", "1Gi", "");
    opt_out.spec.storage_class_name = Some(String::new());
    server.create_now(opt_out);

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    // Before any default StorageClass exists, both claims stay Pending.
    consistently(
        "both claims stay pending without a default class",
        Duration::from_millis(400),
        || {
            pvc_of(&server, "defsc", "omitted").is_some_and(|c| {
                c.spec.storage_class_name.is_none() && c.spec.volume_name.is_empty()
            }) && pvc_of(&server, "defsc", "opt-out").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("") && c.spec.volume_name.is_empty()
            })
        },
    )
    .await;

    // Now create a default StorageClass + matching PV.
    let mut def = class("default-sc", "Immediate", "kubernetes.io/no-provisioner");
    def.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(def);
    server.create_now(pv("pv-def", "1Gi", "default-sc", None));

    // Omitted claim retroactively acquires `default-sc` and binds to `pv-def`.
    eventually(
        &server,
        "defsc",
        "omitted claim retroactively assigned default-sc and bound",
        || {
            pvc_of(&server, "defsc", "omitted").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("default-sc")
                    && c.spec.volume_name == "pv-def"
                    && c.status.phase == "Bound"
            })
        },
    )
    .await;

    // Explicit `Some("")` opt-out claim MUST remain `Some("")` and unbound.
    consistently(
        "opt-out claim keeps empty storageClassName",
        Duration::from_millis(400),
        || {
            pvc_of(&server, "defsc", "opt-out").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("") && c.spec.volume_name.is_empty()
            })
        },
    )
    .await;
    stop(h).await;
}

/// P0: a finalizer-held deleting unbound PVC (with `deletionTimestamp` set)
/// must NEVER bind an Available classless PV (whose `Delete` reclaim policy
/// would then delete the PV as soon as the PVC's finalizer clears).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_unbound_pvc_never_binds_available_classless_pv() {
    let server = FakeServer::new();
    make_ns(&server, "delpvc").await;

    // Immediate default StorageClass.
    let mut def = class("default-imm", "Immediate", "kubernetes.io/no-provisioner");
    def.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(def);

    // Available classless CSI PV with ReclaimPolicy=Delete.
    let mut avail = pv("pv-classless-del", "1Gi", "", None);
    "Delete".clone_into(&mut avail.spec.persistent_volume_reclaim_policy);
    let mut avail = server.create_now(avail);
    "Available".clone_into(&mut avail.status.phase);
    server.update_status_now(avail);

    // Unbound PVC with omitted storageClassName held in Terminating by a finalizer.
    let mut claim = pvc("delpvc", "c-deleting", "1Gi", "");
    claim.spec.storage_class_name = None;
    claim.metadata.finalizers = vec![PVC_PROTECTION_FINALIZER.to_owned()];
    server.create_now(claim);
    server.delete_now::<PersistentVolumeClaim>("delpvc", "c-deleting");
    assert!(
        pvc_of(&server, "delpvc", "c-deleting")
            .is_some_and(|c| c.metadata.deletion_timestamp.is_some()),
        "finalizer-held PVC must remain present with deletionTimestamp set"
    );

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    consistently(
        "deleting unbound PVC must never bind Available classless PV",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-classless-del")
                .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
                && pvc_of(&server, "delpvc", "c-deleting").is_some_and(|c| {
                    c.spec.volume_name.is_empty() && c.spec.storage_class_name.is_none()
                })
        },
    )
    .await;

    stop(h).await;
}

/// P1: retroactive default StorageClass assignment with multiple default
/// classes of different ages must pick the NEWER class (upstream
/// `pkg/volume/util/storageclass.go` `GetDefaultClass`), even when the older
/// class sorts lexicographically first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retroactive_default_storage_class_picks_newest_among_multiple_defaults() {
    let server = FakeServer::new();
    make_ns(&server, "multidef").await;

    let mut older = class("a-old-default", "Immediate", "kubernetes.io/no-provisioner");
    older.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(older);
    server.set_creation_timestamp::<StorageClass>(
        "",
        "a-old-default",
        rk_api_meta::Time::from_unix_seconds(1_700_000_100),
    );

    let mut newer = class("z-new-default", "Immediate", "kubernetes.io/no-provisioner");
    newer.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(newer);
    server.set_creation_timestamp::<StorageClass>(
        "",
        "z-new-default",
        rk_api_meta::Time::from_unix_seconds(1_700_000_200),
    );

    server.create_now(pv("pv-old", "1Gi", "a-old-default", None));
    server.create_now(pv("pv-new", "1Gi", "z-new-default", None));

    let mut claim = pvc("multidef", "c-pick-newest", "1Gi", "");
    claim.spec.storage_class_name = None;
    server.create_now(claim);

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    eventually(
        &server,
        "multidef",
        "pending PVC assigned newer default StorageClass and bound to its PV",
        || {
            pvc_of(&server, "multidef", "c-pick-newest").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("z-new-default")
                    && c.spec.volume_name == "pv-new"
                    && c.status.phase == "Bound"
            })
        },
    )
    .await;

    stop(h).await;
}

/// R2 Blocker 1 (data loss): bound-claim repair in `sync_bound_claim` must
/// skip a finalizer-held terminating `Lost` PVC (`deletionTimestamp` set);
/// otherwise repair writes the dying PVC's UID onto a replacement Available
/// `Delete`-policy PV and `syncVolume` releases it for deletion once the
/// finalizer clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bound_claim_repair_skips_terminating_lost_pvc() {
    let server = FakeServer::new();
    make_ns(&server, "repair").await;

    // Previously-bound Lost PVC held in Terminating by its protection finalizer.
    let mut claim = pvc("repair", "c-lost", "1Gi", "");
    "pv-replace".clone_into(&mut claim.spec.volume_name);
    claim.metadata.annotations = Some(BTreeMap::from([(
        ANN_BIND_COMPLETED.to_owned(),
        "yes".to_owned(),
    )]));
    claim.metadata.finalizers = vec![PVC_PROTECTION_FINALIZER.to_owned()];
    let mut claim = server.create_now(claim);
    "Lost".clone_into(&mut claim.status.phase);
    server.update_status_now(claim);
    server.delete_now::<PersistentVolumeClaim>("repair", "c-lost");
    assert!(
        pvc_of(&server, "repair", "c-lost")
            .is_some_and(|c| c.metadata.deletion_timestamp.is_some()),
        "finalizer-held Lost PVC must remain terminating"
    );

    // Replacement Available PV with the same name and Delete reclaim policy.
    let mut replacement = pv("pv-replace", "1Gi", "", None);
    "Delete".clone_into(&mut replacement.spec.persistent_volume_reclaim_policy);
    let mut replacement = server.create_now(replacement);
    "Available".clone_into(&mut replacement.status.phase);
    server.update_status_now(replacement);

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    consistently(
        "replacement PV stays unclaimed while Lost PVC is terminating",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-replace")
                .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
        },
    )
    .await;

    // Clear the finalizer so the terminating PVC disappears; PV must NOT be
    // released/reclaimed.
    let mut clearing = pvc_of(&server, "repair", "c-lost").expect("terminating pvc");
    clearing.metadata.finalizers.clear();
    server.update_now(clearing);
    eventually(&server, "repair", "terminating PVC removed", || {
        pvc_of(&server, "repair", "c-lost").is_none()
    })
    .await;

    consistently(
        "replacement PV remains Available and unclaimed after finalizer clears",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-replace")
                .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
        },
    )
    .await;

    stop(h).await;
}

/// R2 Blocker 2 (data loss, immediate PV controller path): an in-flight bind
/// whose cached PVC was deleted/terminated after matching must re-check the
/// live PVC before writing `pv.spec.claimRef` and leave the Available
/// `Delete`-policy PV unclaimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_bind_aborts_pv_write_when_pvc_deleted_after_matching() {
    let server = FakeServer::new();
    make_ns(&server, "race").await;
    server.create_now(class("imm", "Immediate", "kubernetes.io/no-provisioner"));

    // Create two unbound Immediate PVCs: one held terminating by a finalizer
    // and one deleted immediately (NotFound).
    let mut term = pvc("race", "c-term", "1Gi", "imm");
    term.metadata.finalizers = vec![PVC_PROTECTION_FINALIZER.to_owned()];
    server.create_now(term);
    server.create_now(pvc("race", "c-gone", "1Gi", "imm"));

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    // Wait until the controller's informer has cached both claims as live Pending.
    eventually(&server, "race", "claims observed Pending", || {
        pvc_of(&server, "race", "c-term").is_some_and(|c| c.status.phase == "Pending")
            && pvc_of(&server, "race", "c-gone").is_some_and(|c| c.status.phase == "Pending")
    })
    .await;

    // Barrier: hold PVC watch events so the controller's cache still sees both
    // claims as live when the matching PV arrives.
    server.hold_watch_events("", "persistentvolumeclaims");

    // Delete both claims on the live API server before the matching PV arrives.
    server.delete_now::<PersistentVolumeClaim>("race", "c-term");
    server.delete_now::<PersistentVolumeClaim>("race", "c-gone");
    assert!(
        pvc_of(&server, "race", "c-term").is_some_and(|c| c.metadata.deletion_timestamp.is_some())
            && pvc_of(&server, "race", "c-gone").is_none()
    );

    // Now create Available Delete-policy PVs; their watch events wake
    // PendingClaims and match against the stale cached claims.
    for name in ["pv-race-1", "pv-race-2"] {
        let mut v = pv(name, "1Gi", "imm", None);
        "Delete".clone_into(&mut v.spec.persistent_volume_reclaim_policy);
        let mut v = server.create_now(v);
        "Available".clone_into(&mut v.status.phase);
        server.update_status_now(v);
    }

    consistently(
        "in-flight bind aborts PV write when live PVC is terminating or deleted",
        Duration::from_millis(500),
        || {
            ["pv-race-1", "pv-race-2"].iter().all(|name| {
                pv_of(&server, name)
                    .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
            })
        },
    )
    .await;

    server.release_watch_events("", "persistentvolumeclaims");
    let mut clearing = pvc_of(&server, "race", "c-term").expect("terminating pvc");
    clearing.metadata.finalizers.clear();
    server.update_now(clearing);
    eventually(&server, "race", "c-term removed", || {
        pvc_of(&server, "race", "c-term").is_none()
    })
    .await;

    consistently(
        "PVs stay Available and unclaimed after watch resumes and finalizer clears",
        Duration::from_millis(500),
        || {
            ["pv-race-1", "pv-race-2"].iter().all(|name| {
                pv_of(&server, name)
                    .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
            })
        },
    )
    .await;

    stop(h).await;
}

/// R3 Blocker Test 1 (Astra sketch; F-262 rewrite): an omitted-class
/// (`None`) PVC and its consumer exist BEFORE class A becomes the WFFC
/// default, next to one Available `Delete`-policy PV in class A.
///
/// 1. With retroactive class assignment held (no PV controller), the
///    scheduler never writes the PV, across at least one 1 s backoff retry.
/// 2. The PV controller persists class A onto the claim; with the claim's
///    watch events then held (the scheduler's cache keeps the claim live),
///    the claim is deleted and a new consumer arrives. The scheduler matches
///    the stale claim to the PV, and PreBind's live re-GET (a 404) must
///    abort before it writes `claimRef`. The test waits for that GET, so it
///    fails if PreBind never ran (the fake answers the scheduler's
///    strategic-merge `PodScheduled` patch with 415, so no pod message).
///
/// For the whole run the PV stays `Available` with no `claimRef`: never
/// written, never `Released`, never reclaimed (deleted). Every PreBind PV
/// write is a main-resource PUT, so the counter is an `on_update` hook (the
/// pre-F-262 version used `on_write`, which fires only on PATCH/DELETE, so
/// its hook and its `== 0` assert could never fire; see F-180).
///
/// Not covered (upstream-equal residual window, FINDINGS F-262): a claim
/// deleted after PreBind's live GET but before its PV PUT commits a
/// `claimRef` to the gone UID, which upstream `binder.go` also writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn omitted_class_pvc_deleted_before_prebind_never_claims_or_releases_the_pv() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "astra1").await;
    put_node(&server, "node-a", "z1", true);
    let mut claim = pvc("astra1", "c-omitted", "1Gi", "");
    claim.spec.storage_class_name = None;
    server.create_now(claim);
    server.create_now(pod_with_claims("astra1", "app", &["c-omitted"]));

    let mut avail = pv("pv-class-a", "1Gi", "class-a", Some("z1"));
    "Delete".clone_into(&mut avail.spec.persistent_volume_reclaim_policy);
    let mut avail = server.create_now(avail);
    "Available".clone_into(&mut avail.status.phase);
    server.update_status_now(avail);

    // Counts a main-resource PUT of pv-class-a (PreBind's write path).
    let pv_writes = Arc::new(AtomicU8::new(0));
    let hit = Arc::clone(&pv_writes);
    server.on_update("", "persistentvolumes", "pv-class-a", move |_| {
        hit.fetch_add(1, Ordering::SeqCst);
    });

    // Samples the PV for the whole run: the first state that is not
    // Available-and-unclaimed (written, Released, Failed or deleted).
    let sampling = Arc::new(AtomicBool::new(true));
    let sampler = tokio::spawn({
        let server = server.clone();
        let sampling = Arc::clone(&sampling);
        async move {
            while sampling.load(Ordering::SeqCst) {
                match pv_of(&server, "pv-class-a") {
                    Some(p) if p.spec.claim_ref.is_none() && p.status.phase == "Available" => {}
                    other => {
                        return Some(format!(
                            "{:?}",
                            other.map(|p| (p.status.phase, p.spec.claim_ref))
                        ));
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            None
        }
    });

    // Phase 1: ONLY the scheduler (retroactive class assignment is held).
    let stop_sched = ShutdownController::new();
    let sched = Scheduler::new(server.clone(), scheduler_options()).unwrap();
    let sched_task = tokio::spawn(Box::pin(sched.run(stop_sched.signal())));
    let mut sc_a = class(
        "class-a",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    );
    sc_a.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(sc_a);
    consistently(
        "no PV write while the claim's class is omitted (past the 1 s backoff)",
        Duration::from_millis(1500),
        || {
            pv_writes.load(Ordering::SeqCst) == 0
                && pvc_of(&server, "astra1", "c-omitted")
                    .is_some_and(|c| c.spec.storage_class_name.is_none())
        },
    )
    .await;
    server.delete_now::<Pod>("astra1", "app");

    // Phase 2: the PV controller persists class-a onto the claim (that
    // update reaches every watcher before the hold below).
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(&server, "astra1", "class-a persisted on c-omitted", || {
        pvc_of(&server, "astra1", "c-omitted")
            .is_some_and(|c| c.spec.storage_class_name.as_deref() == Some("class-a"))
    })
    .await;
    server.hold_watch_events("", "persistentvolumeclaims");
    server.delete_now::<PersistentVolumeClaim>("astra1", "c-omitted");
    assert!(pvc_of(&server, "astra1", "c-omitted").is_none());
    // After the delete only PreBind's live re-GET reads c-omitted (the PV
    // controller GETs a claim only for a PV `claimRef` or a non-WFFC bind);
    // the fake logs a GET before answering it (here: 404).
    let gets_before = server.gets_of("", "persistentvolumeclaims", "c-omitted");
    server.create_now(pod_with_claims("astra1", "app2", &["c-omitted"]));
    eventually(
        &server,
        "astra1",
        "PreBind's live GET of the deleted claim (or a PV write)",
        || {
            pv_writes.load(Ordering::SeqCst) > 0
                || server.gets_of("", "persistentvolumeclaims", "c-omitted") > gets_before
        },
    )
    .await;
    // PreBind's PV PUT would follow its GET at once: give it the chance.
    consistently(
        "PreBind aborts on the 404 and never writes pv-class-a",
        Duration::from_millis(300),
        || pv_writes.load(Ordering::SeqCst) == 0,
    )
    .await;
    assert_eq!(
        pv_writes.load(Ordering::SeqCst),
        0,
        "PreBind must not write pv-class-a for a claim deleted after the scheduler matched it"
    );

    // The PV controller then sees the deletion: the PV stays untouched.
    server.release_watch_events("", "persistentvolumeclaims");
    consistently(
        "pv-class-a stays Available and unclaimed after the deletion is observed",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-class-a")
                .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
        },
    )
    .await;
    sampling.store(false, Ordering::SeqCst);
    assert_eq!(
        sampler.await.unwrap(),
        None,
        "pv-class-a must stay Available with no claimRef for the whole run (never Released or reclaimed)"
    );
    assert_eq!(pv_writes.load(Ordering::SeqCst), 0);

    stop_sched.shutdown();
    sched_task.await.unwrap().unwrap();
    stop(h).await;
}

/// R3 Blocker Test 2 (F-180 r1): PreBind writes an omitted-class (`None`)
/// claim into class A's PV only once the claim's class A is persisted, and the
/// claim then binds to that same-class PV.
///
/// Do NOT re-add a class-a -> class-b flip between PreBind's PVC GET and its
/// PV PUT: upstream `storageClassName` is set once (nil -> value, the
/// RetroactiveDefaultStorageClass upgrade; see rk-apiserver `kind.rs:1487`)
/// and immutable afterwards, so a real apiserver rejects that flip and the
/// fake would only manufacture a cross-class bind. The legal races (class
/// still `None`, or `class-b` persisted, at the GET) are pinned by the
/// rk-scheduler `volume.rs` `write_plan` unit test. The old version installed
/// a PATCH/DELETE hook PreBind's PUT never fired, so it never exercised its
/// property and raced the legitimate bind (F-180).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn omitted_class_pvc_pv_write_only_after_class_a_is_persisted() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "astra2").await;
    put_node(&server, "node-a", "z1", true);

    server.create_now(class(
        "class-b",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    ));
    let mut claim = pvc("astra2", "c-omitted", "1Gi", "");
    claim.spec.storage_class_name = None;
    let claim = server.create_now(claim);
    server.create_now(pod_with_claims("astra2", "app", &["c-omitted"]));

    let mut avail = pv("pv-class-a-2", "1Gi", "class-a", Some("z1"));
    "Delete".clone_into(&mut avail.spec.persistent_volume_reclaim_policy);
    let mut avail = server.create_now(avail);
    "Available".clone_into(&mut avail.status.phase);
    server.update_status_now(avail);

    // The first main PUT of pv-class-a-2 records the claim's live class.
    let class_at_pv_write = Arc::new(std::sync::Mutex::new(None::<Option<String>>));
    let seen = Arc::clone(&class_at_pv_write);
    server.on_update("", "persistentvolumes", "pv-class-a-2", move |s| {
        let class = s
            .get::<PersistentVolumeClaim>("astra2", "c-omitted")
            .and_then(|c| c.spec.storage_class_name);
        *seen.lock().unwrap() = Some(class);
    });

    let stop_sched = ShutdownController::new();
    let sched = Scheduler::new(server.clone(), scheduler_options()).unwrap();
    let sched_task = tokio::spawn(Box::pin(sched.run(stop_sched.signal())));

    let mut sc_a = class(
        "class-a",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    );
    sc_a.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(sc_a);

    // While the class is still omitted, nothing may touch pv-class-a-2.
    consistently(
        "pv-class-a-2 must stay unclaimed while the PVC class is omitted",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-class-a-2")
                .is_some_and(|p| p.spec.claim_ref.is_none() && p.status.phase == "Available")
        },
    )
    .await;
    assert_eq!(
        *class_at_pv_write.lock().unwrap(),
        None,
        "pv-class-a-2 was written while the PVC class is omitted"
    );

    // The binder retroactively assigns default class-a; the claim then binds
    // to the same-class PV.
    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    eventually(
        &server,
        "astra2",
        "c-omitted (class-a) bound to pv-class-a-2 (class-a)",
        || {
            let pv_ok = pv_of(&server, "pv-class-a-2").is_some_and(|p| {
                p.spec.storage_class_name == "class-a"
                    && p.spec.claim_ref.as_ref().is_some_and(|r| {
                        r.namespace == "astra2"
                            && r.name == "c-omitted"
                            && r.uid == claim.metadata.uid
                    })
            });
            let pvc_ok = pvc_of(&server, "astra2", "c-omitted").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("class-a")
                    && c.spec.volume_name == "pv-class-a-2"
            });
            pv_ok && pvc_ok
        },
    )
    .await;
    assert_eq!(
        *class_at_pv_write.lock().unwrap(),
        Some(Some("class-a".to_owned())),
        "the PV PUT hook must fire, and only after class-a is persisted on the claim"
    );

    stop_sched.shutdown();
    sched_task.await.unwrap().unwrap();
    stop(h).await;
}

/// R4 Blocker (data exposure, upstream `pv_controller.go:664-690`): a restored
/// previously-bound `Retain` static PV POSTed back into the cluster arrives
/// with `status.phase == Pending`, `pv.kubernetes.io/bound-by-controller: yes`,
/// and its old `spec.claimRef` UID whose owner PVC is gone. `syncVolume` MUST
/// transition it to `Released` keeping the old `claimRef` UID — NEVER clear
/// `claimRef` and let a matching PVC in another namespace bind the retained
/// data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_retain_pv_with_gone_claim_uid_becomes_released_not_rebound_cross_namespace() {
    let server = FakeServer::new();
    make_ns(&server, "tenant-a").await;
    make_ns(&server, "tenant-b").await;
    server.create_now(class(
        "retain-sc",
        "Immediate",
        "kubernetes.io/no-provisioner",
    ));

    // Restored Retain PV (POST resets status.phase to Pending) with old
    // bound-by-controller annotation and claimRef UID from deleted tenant-a PVC.
    let mut restored = pv("pv-restored-retain", "1Gi", "retain-sc", None);
    "Retain".clone_into(&mut restored.spec.persistent_volume_reclaim_policy);
    restored.metadata.annotations = Some(BTreeMap::from([(
        ANN_BOUND_BY_CONTROLLER.to_owned(),
        "yes".to_owned(),
    )]));
    restored.spec.claim_ref = Some(Box::new(ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        namespace: "tenant-a".to_owned(),
        name: "secret-data".to_owned(),
        uid: "uid-tenant-a-gone".to_owned(),
        api_version: "v1".to_owned(),
        ..ObjectReference::default()
    }));
    let mut restored = server.create_now(restored);
    "Pending".clone_into(&mut restored.status.phase);
    server.update_status_now(restored);

    // Matching PVC in ANOTHER namespace must NOT steal the retained PV.
    server.create_now(pvc("tenant-b", "attacker-claim", "1Gi", "retain-sc"));

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;

    eventually(
        &server,
        "tenant-b",
        "restored Retain PV transitions to Released keeping tenant-a claimRef UID",
        || {
            pv_of(&server, "pv-restored-retain").is_some_and(|p| {
                p.status.phase == "Released"
                    && p.spec.claim_ref.as_deref().is_some_and(|r| {
                        r.namespace == "tenant-a"
                            && r.name == "secret-data"
                            && r.uid == "uid-tenant-a-gone"
                    })
            })
        },
    )
    .await;

    consistently(
        "restored Retain PV stays Released with tenant-a UID and never binds to tenant-b PVC",
        Duration::from_millis(500),
        || {
            pv_of(&server, "pv-restored-retain").is_some_and(|p| {
                p.status.phase == "Released"
                    && p.spec.claim_ref.as_deref().is_some_and(|r| {
                        r.namespace == "tenant-a"
                            && r.name == "secret-data"
                            && r.uid == "uid-tenant-a-gone"
                    })
            }) && pvc_of(&server, "tenant-b", "attacker-claim")
                .is_some_and(|c| c.spec.volume_name.is_empty() && c.status.phase == "Pending")
        },
    )
    .await;

    stop(h).await;
}

/// R3 Blocker Test 3 (normal-path regression guard): a pod with an
/// omitted-class PVC waits until retroactive default-class assignment persists
/// the WFFC default class, and then schedules and binds normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn omitted_class_wffc_pvc_schedules_once_default_class_persisted() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "astra3").await;
    put_node(&server, "node-a", "z1", true);

    let mut claim = pvc("astra3", "c-omitted", "1Gi", "");
    claim.spec.storage_class_name = None;
    server.create_now(claim);
    server.create_now(pod_with_claims("astra3", "app", &["c-omitted"]));

    let mut avail = pv("pv-class-a-3", "1Gi", "class-a", Some("z1"));
    "Delete".clone_into(&mut avail.spec.persistent_volume_reclaim_policy);
    let mut avail = server.create_now(avail);
    "Available".clone_into(&mut avail.status.phase);
    server.update_status_now(avail);

    // Positive control for the speculative-write guards above. A real
    // PreBind PUT must reach the hook, with the class already persisted.
    let saw_class_a = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&saw_class_a);
    server.on_write("", "persistentvolumes", "pv-class-a-3", move |s| {
        let claim = pvc_of(s, "astra3", "c-omitted").unwrap();
        seen.store(
            claim.spec.storage_class_name.as_deref() == Some("class-a"),
            Ordering::SeqCst,
        );
    });

    let h = start(
        &server,
        storage_config(&[ControllerName::PersistentVolumeBinder]),
    )
    .await;
    let stop_sched = ShutdownController::new();
    let sched = Scheduler::new(server.clone(), scheduler_options()).unwrap();
    let sched_task = tokio::spawn(Box::pin(sched.run(stop_sched.signal())));

    // Create default WFFC class-a after both PVC and pod already exist.
    let mut sc_a = class(
        "class-a",
        "WaitForFirstConsumer",
        "kubernetes.io/no-provisioner",
    );
    sc_a.metadata.annotations = Some(BTreeMap::from([(
        rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS.to_owned(),
        "true".to_owned(),
    )]));
    server.create_now(sc_a);

    eventually(
        &server,
        "astra3",
        "omitted-class PVC persisted class-a, bound pv-class-a-3, and scheduled pod on node-a",
        || {
            pvc_of(&server, "astra3", "c-omitted").is_some_and(|c| {
                c.spec.storage_class_name.as_deref() == Some("class-a")
                    && c.spec.volume_name == "pv-class-a-3"
                    && c.status.phase == "Bound"
            }) && server
                .get::<Pod>("astra3", "app")
                .is_some_and(|p| p.spec.node_name == "node-a")
        },
    )
    .await;

    assert!(
        saw_class_a.load(Ordering::SeqCst),
        "expected PV PUT after class A assignment"
    );
    stop_sched.shutdown();
    sched_task.await.unwrap().unwrap();
    stop(h).await;
}

/// Wave 7C: scrape-time PV/PVC collector gauges + A/D controller totals and
/// controller storage histograms from the real volume controllers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_volume_metrics_snapshot_and_histograms() {
    let server = FakeServer::new();
    make_ns(&server, "metrics").await;
    put_node(&server, FAKE_NODE, "z1", true);

    // Bound PV/PVC pair (status Bound in both directions).
    let claim = server.create_now(pvc("metrics", "bound", "1Gi", "std"));
    let mut bound_pv = pv("pv-bound", "1Gi", "std", None);
    bound_pv.spec.claim_ref = Some(Box::new(ObjectReference {
        namespace: "metrics".to_owned(),
        name: "bound".to_owned(),
        uid: claim.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    let mut bound_pv = server.create_now(bound_pv);
    "Bound".clone_into(&mut bound_pv.status.phase);
    server.update_status_now(bound_pv);
    let mut bound_claim = claim;
    "pv-bound".clone_into(&mut bound_claim.spec.volume_name);
    bound_claim.spec.storage_class_name = Some("std".to_owned());
    "Bound".clone_into(&mut bound_claim.status.phase);
    server.update_status_now(bound_claim);

    // Unbound PV in another class and an unbound PVC in `metrics`.
    let mut free_pv = pv("pv-free", "1Gi", "other", None);
    free_pv
        .spec
        .persistent_volume_source
        .csi
        .as_deref_mut()
        .unwrap()
        .driver = "metrics-csi.example.com".to_owned();
    let mut free_pv = server.create_now(free_pv);
    "Available".clone_into(&mut free_pv.status.phase);
    server.update_status_now(free_pv);
    server.create_now(pvc("metrics", "pending", "1Gi", "empty-class"));

    let handle = start_storage_controllers(
        server.clone(),
        RequestContext::new(Identity::default()),
        VolumeControllersConfig::default(),
    )
    .unwrap();

    let mut snapshot = None;
    for _ in 0..400 {
        let snap = handle.metric_snapshot();
        let has_pv = snap
            .bound_pv_count
            .iter()
            .any(|r| r.storage_class == "std" && r.count == 1);
        let has_unbound_pv = snap
            .unbound_pv_count
            .iter()
            .any(|r| r.storage_class == "other" && r.count == 1);
        let has_bound_pvc = snap
            .bound_pvc_count
            .iter()
            .any(|r| r.namespace == "metrics" && r.storage_class == "std" && r.count == 1);
        let has_unbound_pvc = snap
            .unbound_pvc_count
            .iter()
            .any(|r| r.namespace == "metrics" && r.storage_class == "empty-class" && r.count == 1);
        let has_total = snap.total_pv_count.iter().any(|r| {
            r.plugin_name == "kubernetes.io/csi:metrics-csi.example.com"
                && r.volume_mode == "Filesystem"
                && r.count == 1
        });
        if has_pv && has_unbound_pv && has_bound_pvc && has_unbound_pvc && has_total {
            snapshot = Some(snap);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let snapshot = snapshot.expect("PV/PVC collector snapshot");
    assert!(
        snapshot
            .total_pv_count
            .iter()
            .any(|r| r.plugin_name == format!("kubernetes.io/csi:{DRIVER}")
                && r.volume_mode == "Filesystem"
                && r.count == 1)
    );

    // A/D controller totals + attach metric.
    let pod = pod_with_claims("metrics", "app", &["bound"]);
    let _ = pod;
    // Ensure the PVC is fully bound before creating the consuming pod.
    let bound_pvc = pvc_of(&server, "metrics", "bound").expect("bound pvc");
    assert_eq!(bound_pvc.status.phase, "Bound");
    server.create_now(pod);
    let va = va_name("pv-bound", DRIVER, FAKE_NODE);
    eventually(&server, "metrics", "attachment created", || {
        attachments(&server).iter().any(|v| v.metadata.name == va)
    })
    .await;
    let attach_labels = [
        format!("kubernetes.io/csi:{DRIVER}"),
        "volume_attach".to_owned(),
        "success".to_owned(),
        "false".to_owned(),
    ];
    let attach_labels_ref: [&str; 4] = [
        &attach_labels[0],
        &attach_labels[1],
        &attach_labels[2],
        &attach_labels[3],
    ];
    let attach_hist = rk_metrics::global()
        .storage()
        .storage_operation_duration_seconds
        .get_by_labels(attach_labels_ref);
    assert!(
        attach_hist.is_some_and(|h| !h.is_empty()),
        "volume_attach storage_operation_duration_seconds recorded"
    );

    mark_attached(&server, &va);
    let mut ad_snapshot = None;
    for _ in 0..400 {
        let snap = handle.metric_snapshot();
        let plugin = format!("kubernetes.io/csi:{DRIVER}");
        let desired = snap.attachdetach_total_volumes.iter().any(|r| {
            r.plugin_name == plugin && r.state == "desired_state_of_world" && r.count >= 1
        });
        let actual = snap
            .attachdetach_total_volumes
            .iter()
            .any(|r| r.plugin_name == plugin && r.state == "actual_state_of_world" && r.count >= 1);
        if desired && actual {
            ad_snapshot = Some(snap);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ad_snapshot.is_some(),
        "A/D controller total volumes snapshot"
    );

    // Detach metric after unmount + pod deletion.
    set_in_use(&server, FAKE_NODE, &[]);
    server.delete_now::<Pod>("metrics", "app");
    eventually(&server, "metrics", "attachment detached", || {
        attachments(&server).is_empty()
    })
    .await;
    let detach_labels = [
        format!("kubernetes.io/csi:{DRIVER}"),
        "volume_detach".to_owned(),
        "success".to_owned(),
        "false".to_owned(),
    ];
    let detach_hist = rk_metrics::global()
        .storage()
        .storage_operation_duration_seconds
        .get_by_labels([
            &detach_labels[0],
            &detach_labels[1],
            &detach_labels[2],
            &detach_labels[3],
        ]);
    assert!(
        detach_hist.is_some_and(|h| !h.is_empty()),
        "volume_detach storage_operation_duration_seconds recorded"
    );
    handle.shutdown().await;
}

/// Wave 7C: PV controller records provisioning start on external hand-off and
/// observes `volume_operation_total_seconds{operation_name="provision"}` on bind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pv_controller_records_provision_operation_duration() {
    let server = FakeServer::new();
    make_ns(&server, "dynmetrics").await;
    put_node(&server, FAKE_NODE, "z1", true);
    let provisioner = "metrics-prov.example.com";
    let class_name = "metrics-dyn";
    server.create_now(class(class_name, "Immediate", provisioner));
    let pvc_obj = pvc("dynmetrics", "dyn", "1Gi", class_name);
    server.create_now(pvc_obj);
    let handle = start_storage_controllers(
        server.clone(),
        RequestContext::new(Identity::default()),
        VolumeControllersConfig::default(),
    )
    .unwrap();
    // Wait for the external hand-off annotation.
    eventually(
        &server,
        "dynmetrics",
        "PVC handed to external provisioner",
        || {
            pvc_of(&server, "dynmetrics", "dyn").is_some_and(|c| {
                c.metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get(ANN_STORAGE_PROVISIONER))
                    .map(String::as_str)
                    == Some(provisioner)
            })
        },
    )
    .await;
    // Simulate the external provisioner creating a pre-bound PV and naming it
    // on the claim; the binder completes bind() and observes the duration.
    let live_claim = pvc_of(&server, "dynmetrics", "dyn").unwrap();
    let mut new_pv = pv("dyn-pv", "1Gi", class_name, None);
    "Delete".clone_into(&mut new_pv.spec.persistent_volume_reclaim_policy);
    new_pv.spec.claim_ref = Some(Box::new(ObjectReference {
        namespace: "dynmetrics".to_owned(),
        name: "dyn".to_owned(),
        uid: live_claim.metadata.uid.clone(),
        ..ObjectReference::default()
    }));
    let mut new_pv = server.create_now(new_pv);
    "Bound".clone_into(&mut new_pv.status.phase);
    server.update_status_now(new_pv);
    let mut claimed = live_claim;
    "dyn-pv".clone_into(&mut claimed.spec.volume_name);
    claimed.metadata.annotations = Some(BTreeMap::from([(
        ANN_BIND_COMPLETED.to_owned(),
        "yes".to_owned(),
    )]));
    let claimed = server.update_now(claimed);
    let mut claimed = claimed;
    "Bound".clone_into(&mut claimed.status.phase);
    server.update_status_now(claimed);
    let mut recorded = false;
    for _ in 0..400 {
        if let Some(hist) = rk_metrics::global()
            .storage()
            .volume_operation_total_seconds
            .get_by_labels([provisioner, "provision"])
        {
            if !hist.is_empty() {
                recorded = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recorded,
        "volume_operation_total_seconds{{plugin_name={provisioner},operation_name=provision}} recorded"
    );
    handle.shutdown().await;
}

/// When `CSIDriver.spec.attachRequired` flips `true -> false` right after a
/// `VolumeAttachment` is created for a live `Pending` pod on a healthy node,
/// `AttachDetachController` holds the `VolumeAttachment` so `external-attacher`
/// and `NodeStageVolume` can finish, then deletes it as soon as the pod
/// reaches `Running` (and leaves `volumesInUse`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_required_flip_holds_while_pod_pending_then_cleans_up_on_running() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "flip-run").await;
    put_node(&server, FAKE_NODE, "z1", true);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(true),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    bound_pair(&server, "flip-run", "vol", DRIVER);
    let mut cfg = ad_config();
    cfg.non_attachable_detach_grace = Duration::from_secs(60);
    let h = start(&server, cfg).await;

    let mut p = pod_on("flip-run", "app", &["vol"], FAKE_NODE);
    "Pending".clone_into(&mut p.status.phase);
    let p = server.create_now(p);
    let mut p_st = p;
    "Pending".clone_into(&mut p_st.status.phase);
    server.update_status_now(p_st);

    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "flip-run", "VolumeAttachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;

    // Delete + recreate CSIDriver with attachRequired=false while VA is still
    // unattached and the pod is Pending (mirrors upstream csi_attach_volume.go).
    server.delete_now::<CSIDriver>("", DRIVER);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(false),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });

    consistently(
        "VolumeAttachment held while pod is still Pending",
        Duration::from_millis(300),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;

    // External attacher finishes ControllerPublishVolume and marks VA attached.
    mark_attached(&server, &name);
    let unique = csi_unique_volume_name(DRIVER, "handle-vol");
    eventually(
        &server,
        "flip-run",
        "Node.status.volumesAttached reports held attachment",
        || {
            server
                .get::<Node>("", FAKE_NODE)
                .is_some_and(|n| n.status.volumes_attached.iter().any(|v| v.name == unique))
        },
    )
    .await;
    consistently(
        "attached VolumeAttachment stays held while pod is still Pending",
        Duration::from_millis(200),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;

    // Kubelet stages & starts the pod (with attachRequired=false, so it does
    // not list the volume in volumesInUse).
    let mut running = server.get::<Pod>("flip-run", "app").unwrap();
    "Running".clone_into(&mut running.status.phase);
    server.update_status_now(running);

    eventually(
        &server,
        "flip-run",
        "VolumeAttachment deleted once pod is Running",
        || {
            !attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;
    stop(h).await;
}

/// If a pod stays `Pending` indefinitely after `CSIDriver.attachRequired`
/// flips `true -> false`, the bounded grace window expires and the stale
/// `VolumeAttachment` is still cleaned up (never leaked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_required_flip_stuck_pending_pod_cleans_up_after_grace() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "flip-grace").await;
    put_node(&server, FAKE_NODE, "z1", true);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(true),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    bound_pair(&server, "flip-grace", "vol", DRIVER);

    let clock = ManualRuntimeClock::paused();
    let mut cfg = ad_config();
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    cfg.non_attachable_detach_grace = Duration::from_secs(30);
    let h = start(&server, cfg).await;

    let mut p = pod_on("flip-grace", "stuck", &["vol"], FAKE_NODE);
    "Pending".clone_into(&mut p.status.phase);
    let p = server.create_now(p);
    let mut p_st = p;
    "Pending".clone_into(&mut p_st.status.phase);
    server.update_status_now(p_st);

    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "flip-grace", "VolumeAttachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;

    server.delete_now::<CSIDriver>("", DRIVER);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(false),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });

    consistently(
        "VolumeAttachment held before grace expires",
        Duration::from_millis(250),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;

    // Advance the injected clock past the grace window and re-trigger sync.
    clock.advance(Duration::from_secs(31));
    let va = server.get::<VolumeAttachment>("", &name).unwrap();
    server.update_now(va);

    eventually(
        &server,
        "flip-grace",
        "VolumeAttachment deleted once grace elapses",
        || {
            !attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;
    stop(h).await;
}

/// Deleting a `Pending` pod whose `CSIDriver.attachRequired` flipped to `false`
/// immediately releases the grace hold and deletes the `VolumeAttachment`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_required_flip_deleted_pod_detaches_immediately_without_grace() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "flip-del").await;
    put_node(&server, FAKE_NODE, "z1", true);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(true),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });
    bound_pair(&server, "flip-del", "vol", DRIVER);

    let mut cfg = ad_config();
    cfg.non_attachable_detach_grace = Duration::from_secs(300);
    let h = start(&server, cfg).await;

    let mut p = pod_on("flip-del", "ephemeral-pod", &["vol"], FAKE_NODE);
    "Pending".clone_into(&mut p.status.phase);
    let p = server.create_now(p);
    let mut p_st = p;
    "Pending".clone_into(&mut p_st.status.phase);
    server.update_status_now(p_st);

    let name = va_name("vol", DRIVER, FAKE_NODE);
    eventually(&server, "flip-del", "VolumeAttachment created", || {
        attachments(&server)
            .iter()
            .any(|va| va.metadata.name == name)
    })
    .await;

    server.delete_now::<CSIDriver>("", DRIVER);
    server.create_now(CSIDriver {
        metadata: meta("", DRIVER),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(false),
            ..rk_api_storage::CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    });

    consistently(
        "VolumeAttachment held while pod is still Pending",
        Duration::from_millis(200),
        || {
            attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;

    server.delete_now::<Pod>("flip-del", "ephemeral-pod");
    eventually(
        &server,
        "flip-del",
        "VolumeAttachment deleted immediately once pod is gone",
        || {
            !attachments(&server)
                .iter()
                .any(|va| va.metadata.name == name)
        },
    )
    .await;
    stop(h).await;
}
