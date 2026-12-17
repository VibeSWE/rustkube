//! End-to-end tests for the PVC protection controller's `Unused` condition
//! (`PersistentVolumeClaimUnusedSinceTime`, upstream v1.37.3
//! `pvc_protection_controller.go`) inside [`ControllerManager`] against
//! [`FakeServer`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{
    Container, EphemeralVolumeSource, PersistentVolumeClaim, PersistentVolumeClaimCondition,
    PersistentVolumeClaimSpec, PersistentVolumeClaimTemplate, PersistentVolumeClaimVolumeSource,
    Pod, Volume, VolumeSource,
};
use rk_api_meta::{OwnerReference, Time};
use rk_controller_manager::ControllerName;
use rk_controller_manager::storage::protection::{
    PVC_UNUSED_CONDITION, PVC_UNUSED_MESSAGE_NO_PODS, PVC_UNUSED_MESSAGE_POD_USING,
    PVC_UNUSED_REASON_NO_PODS, PVC_UNUSED_REASON_POD_USING,
};
use rk_controller_runtime::{ManualRuntimeClock, RuntimeClock};
use rk_volume_binding::PVC_PROTECTION_FINALIZER;

use super::fake::FakeServer;
use super::{base_config, consistently, eventually, make_ns, meta, start, stop};

const NS: &str = "unused";
const T0: i64 = 1_767_225_600;

fn claim_of(server: &FakeServer, name: &str) -> Option<PersistentVolumeClaim> {
    server.get::<PersistentVolumeClaim>(NS, name)
}

fn unused_condition(server: &FakeServer, name: &str) -> Option<PersistentVolumeClaimCondition> {
    claim_of(server, name).and_then(|c| {
        c.status
            .conditions
            .into_iter()
            .find(|c| c.type_ == PVC_UNUSED_CONDITION)
    })
}

fn create_bound_claim(server: &FakeServer, name: &str) -> PersistentVolumeClaim {
    let claim = PersistentVolumeClaim {
        metadata: meta(NS, name),
        ..PersistentVolumeClaim::default()
    };
    let created = server.create_now(claim);
    let mut st = created;
    "Bound".clone_into(&mut st.status.phase);
    server.update_status_now(st)
}

fn pod(name: &str, claim: &str, node: &str, phase: &str) -> Pod {
    let mut p = Pod {
        metadata: meta(NS, name),
        ..Pod::default()
    };
    "Node".clone_into(&mut p.spec.restart_policy);
    node.clone_into(&mut p.spec.node_name);
    phase.clone_into(&mut p.status.phase);
    p.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: "busybox".to_owned(),
        ..Container::default()
    }]);
    p.spec.volumes.push(Volume {
        name: "v".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    });
    p
}

fn create_pod(server: &FakeServer, name: &str, claim: &str, node: &str, phase: &str) -> Pod {
    let created = server.create_now(pod(name, claim, node, phase));
    if phase.is_empty() || created.status.phase == phase {
        created
    } else {
        let mut st = created;
        phase.clone_into(&mut st.status.phase);
        server.update_status_now(st)
    }
}

fn ephem_pod(name: &str, volume: &str, phase: &str) -> Pod {
    let mut p = Pod {
        metadata: meta(NS, name),
        ..Pod::default()
    };
    p.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: "busybox".to_owned(),
        ..Container::default()
    }]);
    phase.clone_into(&mut p.status.phase);
    p.spec.volumes.push(Volume {
        name: volume.to_owned(),
        volume_source: VolumeSource {
            ephemeral: Some(Box::new(EphemeralVolumeSource {
                volume_claim_template: Some(Box::new(PersistentVolumeClaimTemplate {
                    spec: PersistentVolumeClaimSpec::default(),
                    ..PersistentVolumeClaimTemplate::default()
                })),
            })),
            ..VolumeSource::default()
        },
    });
    p
}

/// Bound PVC with no pods -> `Unused=True` (`NoPodsUsingPVC`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bound_pvc_without_pods_sets_unused_true() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    create_bound_claim(&server, "data");
    let h = start(&server, base_config(&[ControllerName::PvcProtection])).await;
    eventually(
        &server,
        NS,
        "Unused=True on an unreferenced Bound PVC",
        || {
            unused_condition(&server, "data").is_some_and(|c| {
                c.status == "True"
                    && c.reason == PVC_UNUSED_REASON_NO_PODS
                    && c.message == PVC_UNUSED_MESSAGE_NO_PODS
            })
        },
    )
    .await;
    stop(h).await;
}

/// Bound PVC with an unscheduled `Pending` pod -> `Unused=False`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_unscheduled_pod_sets_unused_false() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    create_bound_claim(&server, "data");
    let p = create_pod(&server, "waiting", "data", "", "Pending");
    assert!(p.spec.node_name.is_empty());
    let h = start(&server, base_config(&[ControllerName::PvcProtection])).await;
    eventually(
        &server,
        NS,
        "Unused=False for an unscheduled Pending pod",
        || {
            unused_condition(&server, "data").is_some_and(|c| {
                c.status == "False"
                    && c.reason == PVC_UNUSED_REASON_POD_USING
                    && c.message == PVC_UNUSED_MESSAGE_POD_USING
            })
        },
    )
    .await;
    stop(h).await;
}

/// Running pod -> `Unused=False`; pod deleted -> `True`; a new pod ->
/// `False`; each status transition gets a fresh `lastTransitionTime` from the
/// controller clock, while a no-op resync writes nothing and keeps it stable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unused_condition_transitions_and_noop_resync_keeps_transition_time() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    create_bound_claim(&server, "data");
    let clock = ManualRuntimeClock::with_offsets(Duration::ZERO, T0);
    let mut cfg = base_config(&[ControllerName::PvcProtection]);
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    let h = start(&server, cfg).await;

    let at = |secs: i64| Time::from_unix_seconds(secs);
    eventually(&server, NS, "initially Unused=True", || {
        unused_condition(&server, "data")
            .is_some_and(|c| c.status == "True" && c.last_transition_time == at(T0))
    })
    .await;

    // True -> False when a running pod starts referencing the claim.
    clock.advance(Duration::from_secs(10));
    create_pod(&server, "runner", "data", "node-a", "Running");
    eventually(&server, NS, "running pod flips Unused to False", || {
        unused_condition(&server, "data").is_some_and(|c| {
            c.status == "False"
                && c.reason == PVC_UNUSED_REASON_POD_USING
                && c.last_transition_time == at(T0 + 10)
        })
    })
    .await;

    // False -> True when the pod is deleted.
    clock.advance(Duration::from_secs(10));
    server.delete_now::<Pod>(NS, "runner");
    eventually(&server, NS, "deleted pod flips Unused to True", || {
        unused_condition(&server, "data").is_some_and(|c| {
            c.status == "True"
                && c.reason == PVC_UNUSED_REASON_NO_PODS
                && c.last_transition_time == at(T0 + 20)
        })
    })
    .await;

    // A no-op resync after moving the clock must not write `/status` or
    // change `lastTransitionTime`.
    clock.advance(Duration::from_secs(30));
    let mut touched = claim_of(&server, "data").unwrap();
    touched.metadata.annotations = Some(BTreeMap::from([("touch".to_owned(), "1".to_owned())]));
    let touched = server.update_now(touched);
    let rv = touched.metadata.resource_version.clone();
    consistently(
        "no-op resync keeps Unused condition and resourceVersion",
        Duration::from_millis(500),
        || {
            claim_of(&server, "data").is_some_and(|c| {
                c.metadata.resource_version == rv
                    && c.status.conditions.iter().any(|cond| {
                        cond.type_ == PVC_UNUSED_CONDITION
                            && cond.status == "True"
                            && cond.last_transition_time == at(T0 + 20)
                    })
            })
        },
    )
    .await;
    stop(h).await;
}

/// Only terminated (`Succeeded` / `Failed`, or deleting with no running
/// container) pods reference the PVC -> `Unused=True`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminated_pods_leave_pvc_unused() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    create_bound_claim(&server, "done-claim");
    create_bound_claim(&server, "failed-claim");
    create_bound_claim(&server, "deleting-claim");
    create_pod(&server, "done", "done-claim", "node-a", "Succeeded");
    create_pod(&server, "failed", "failed-claim", "node-a", "Failed");
    let mut deleting = pod("deleting", "deleting-claim", "node-a", "Pending");
    deleting.metadata.finalizers = vec!["test/hold".to_owned()];
    server.create_now(deleting);
    server.delete_now::<Pod>(NS, "deleting");
    assert!(
        server
            .get::<Pod>(NS, "deleting")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
    );
    let h = start(&server, base_config(&[ControllerName::PvcProtection])).await;
    eventually(&server, NS, "terminated pods leave PVC Unused=True", || {
        ["done-claim", "failed-claim", "deleting-claim"]
            .iter()
            .all(|name| {
                unused_condition(&server, name)
                    .is_some_and(|c| c.status == "True" && c.reason == PVC_UNUSED_REASON_NO_PODS)
            })
    })
    .await;
    stop(h).await;
}

/// Multiple pods: stays `Unused=False` when one is deleted; transitions to
/// `Unused=True` with a new `lastTransitionTime` only when the last one is
/// gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_pods_transition_unused_only_when_last_is_deleted() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    create_bound_claim(&server, "data");
    let clock = ManualRuntimeClock::with_offsets(Duration::ZERO, T0);
    let mut cfg = base_config(&[ControllerName::PvcProtection]);
    cfg.clock = RuntimeClock::Manual(Arc::clone(&clock));
    let h = start(&server, cfg).await;
    let at = |secs: i64| Time::from_unix_seconds(secs);
    eventually(&server, NS, "initially Unused=True", || {
        unused_condition(&server, "data")
            .is_some_and(|c| c.status == "True" && c.last_transition_time == at(T0))
    })
    .await;

    clock.advance(Duration::from_secs(5));
    create_pod(&server, "first", "data", "node-a", "Running");
    create_pod(&server, "second", "data", "node-b", "Running");
    eventually(&server, NS, "two pods -> Unused=False", || {
        unused_condition(&server, "data")
            .is_some_and(|c| c.status == "False" && c.last_transition_time == at(T0 + 5))
    })
    .await;

    clock.advance(Duration::from_secs(5));
    server.delete_now::<Pod>(NS, "first");
    consistently(
        "one pod remains -> stays Unused=False with same transition time",
        Duration::from_millis(400),
        || {
            unused_condition(&server, "data")
                .is_some_and(|c| c.status == "False" && c.last_transition_time == at(T0 + 5))
        },
    )
    .await;

    clock.advance(Duration::from_secs(5));
    server.delete_now::<Pod>(NS, "second");
    eventually(&server, NS, "last pod deleted -> Unused=True", || {
        unused_condition(&server, "data").is_some_and(|c| {
            c.status == "True"
                && c.reason == PVC_UNUSED_REASON_NO_PODS
                && c.last_transition_time == at(T0 + 15)
        })
    })
    .await;
    stop(h).await;
}

/// Unbound (`Pending`) and deleting claims never get `Unused`; finalizer
/// handling for a deleting claim held by a scheduled pod is preserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unbound_and_deleting_pvcs_skip_unused_and_keep_finalizer_behavior() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    // Pending claim.
    let pending = PersistentVolumeClaim {
        metadata: meta(NS, "pending"),
        ..PersistentVolumeClaim::default()
    };
    server.create_now(pending);

    // Bound claim already terminating before the controller starts, held by a
    // scheduled pod that uses it.
    let mut dying = PersistentVolumeClaim {
        metadata: meta(NS, "dying"),
        ..PersistentVolumeClaim::default()
    };
    "Bound".clone_into(&mut dying.status.phase);
    dying.metadata.finalizers = vec![PVC_PROTECTION_FINALIZER.to_owned()];
    server.create_now(dying);
    create_pod(&server, "holder", "dying", "node-a", "Running");
    server.delete_now::<PersistentVolumeClaim>(NS, "dying");
    assert!(claim_of(&server, "dying").is_some_and(|c| {
        c.metadata.deletion_timestamp.is_some()
            && c.metadata
                .finalizers
                .iter()
                .any(|f| f == PVC_PROTECTION_FINALIZER)
    }));

    let h = start(&server, base_config(&[ControllerName::PvcProtection])).await;
    eventually(
        &server,
        NS,
        "Pending claim gets its protection finalizer",
        || {
            claim_of(&server, "pending").is_some_and(|c| {
                c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
            })
        },
    )
    .await;
    consistently(
        "no Unused condition on Pending or deleting claims; deleting claim held",
        Duration::from_millis(500),
        || {
            claim_of(&server, "pending").is_some_and(|c| {
                !c.status
                    .conditions
                    .iter()
                    .any(|x| x.type_ == PVC_UNUSED_CONDITION)
            }) && claim_of(&server, "dying").is_some_and(|c| {
                c.metadata.deletion_timestamp.is_some()
                    && c.metadata
                        .finalizers
                        .iter()
                        .any(|f| f == PVC_PROTECTION_FINALIZER)
                    && !c
                        .status
                        .conditions
                        .iter()
                        .any(|x| x.type_ == PVC_UNUSED_CONDITION)
            })
        },
    )
    .await;

    server.delete_now::<Pod>(NS, "holder");
    eventually(
        &server,
        NS,
        "deleting claim released once the using pod is deleted",
        || claim_of(&server, "dying").is_none(),
    )
    .await;
    stop(h).await;
}

/// Generic ephemeral volume references count only when the generated PVC is
/// owned by the pod; pod deletion enqueues the ephemeral claim key too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generic_ephemeral_volume_reference_and_ownership() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, NS).await;
    let owned_pod = server.create_now(ephem_pod("web", "scratch", "Running"));
    let foreign_pod = server.create_now(ephem_pod("foreign", "scratch", "Running"));
    let mut owned = PersistentVolumeClaim {
        metadata: meta(NS, "web-scratch"),
        ..PersistentVolumeClaim::default()
    };
    "Bound".clone_into(&mut owned.status.phase);
    owned.metadata.owner_references.push(OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        name: owned_pod.metadata.name.clone(),
        uid: owned_pod.metadata.uid.clone(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    });
    server.create_now(owned);
    let mut foreign = PersistentVolumeClaim {
        metadata: meta(NS, "foreign-scratch"),
        ..PersistentVolumeClaim::default()
    };
    "Bound".clone_into(&mut foreign.status.phase);
    foreign.metadata.owner_references.push(OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        name: foreign_pod.metadata.name.clone(),
        uid: "someone-else".to_owned(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    });
    server.create_now(foreign);

    let h = start(&server, base_config(&[ControllerName::PvcProtection])).await;
    eventually(
        &server,
        NS,
        "owned ephemeral claim Unused=False, foreign Unused=True",
        || {
            unused_condition(&server, "web-scratch").is_some_and(|c| c.status == "False")
                && unused_condition(&server, "foreign-scratch").is_some_and(|c| c.status == "True")
        },
    )
    .await;

    server.delete_now::<Pod>(NS, "web");
    eventually(
        &server,
        NS,
        "deleting the ephemeral pod flips its claim to Unused=True",
        || {
            unused_condition(&server, "web-scratch")
                .is_some_and(|c| c.status == "True" && c.reason == PVC_UNUSED_REASON_NO_PODS)
        },
    )
    .await;
    stop(h).await;
}
