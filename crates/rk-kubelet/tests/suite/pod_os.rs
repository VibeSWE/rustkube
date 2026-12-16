//! Pod OS kubelet admission checks (`PodOSNotSupported` and
//! `PodOSSelectorNodeLabelDoesNotMatch`), mirroring upstream
//! `pkg/kubelet/lifecycle/predicate.go:133-146,275-305` and
//! `pkg/kubelet/kubelet.go:2640-2648,2919-2931`.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Status;
use rk_client_api::ClientError;
use rk_kubelet::WorkerStage;
use rk_kubelet::fake::FakeVerb;
use rk_kubelet::runtime::{
    ContainerConfig, ContainerRunState, PodRuntime as _, SandboxConfig, container_id,
};

use crate::harness::{Harness, condition, config, container, pod, wait_until};

fn scheduled_pod(name: &str) -> v1::Pod {
    let mut p = pod(name, vec![container("app")]);
    p.status.conditions.push(v1::PodCondition {
        type_: "PodScheduled".to_owned(),
        status: "True".to_owned(),
        ..v1::PodCondition::default()
    });
    p
}

#[tokio::test(start_paused = true)]
async fn pod_os_windows_rejected_without_creating_sandbox() {
    let mut h = Harness::start().await;

    let mut win = scheduled_pod("win");
    win.spec.os = Some(Box::new(v1::PodOS {
        name: "windows".to_owned(),
    }));
    let created = h.create_pod(&win);

    wait_until(
        "win pod rejected as Failed",
        Duration::from_secs(10),
        || h.pod("win").is_some_and(|p| p.status.phase == "Failed"),
    )
    .await;

    let p = h.pod("win").expect("win pod");
    assert_eq!(p.status.phase, "Failed");
    assert_eq!(p.status.reason, "PodOSNotSupported");
    assert_eq!(
        p.status.message,
        "Pod was rejected: Failed to admit pod as the OS field doesn't match node OS"
    );
    assert_eq!(p.status.qos_class, "BestEffort");
    assert!(p.status.start_time.is_some());
    assert!(p.status.container_statuses.is_empty());
    assert!(p.status.init_container_statuses.is_empty());
    assert!(p.status.host_ip.is_empty());
    assert!(p.status.pod_ip.is_empty());
    assert_eq!(condition(&p, "PodScheduled").as_deref(), Some("True"));

    // No sandbox or container may ever be created for a rejected pod.
    assert!(
        h.rt.ops().is_empty(),
        "rejected pod must never touch runtime: {:?}",
        h.rt.ops()
    );
    assert!(h.rt.containers().is_empty());

    let evs: Vec<_> = h
        .events()
        .into_iter()
        .filter(|e| e.involved_object.uid == created.metadata.uid)
        .collect();
    assert!(
        evs.iter().any(|e| {
            e.type_ == "Warning"
                && e.reason == "PodOSNotSupported"
                && e.message == "Failed to admit pod as the OS field doesn't match node OS"
        }),
        "expected Warning PodOSNotSupported event, got {evs:?}"
    );
    let event_count_before_restart = evs.len();

    // Kubelet restart must not re-admit, create a sandbox, or re-reject an
    // already terminal Failed pod.
    h.restart_kubelet().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(
        h.ops_matching("create_sandbox").is_empty()
            && h.ops_matching("create ").is_empty()
            && h.ops_matching("start ").is_empty(),
        "restart must never create a sandbox or container for a rejected pod: {:?}",
        h.rt.ops()
    );
    let event_count_after_restart = h
        .events()
        .into_iter()
        .filter(|e| e.involved_object.uid == created.metadata.uid)
        .count();
    assert_eq!(event_count_after_restart, event_count_before_restart);

    // Deleting the rejected pod and recreating a Linux pod with the same name succeeds.
    h.api
        .delete::<v1::Pod>("default", "win", Some(1))
        .expect("delete win pod");
    wait_until("win pod deleted", Duration::from_secs(10), || {
        h.pod("win").is_none()
    })
    .await;

    let mut linux = scheduled_pod("win");
    linux.spec.os = Some(Box::new(v1::PodOS {
        name: "linux".to_owned(),
    }));
    h.create_pod(&linux);
    wait_until(
        "recreated linux pod Running",
        Duration::from_secs(15),
        || h.pod("win").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;

    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn pod_os_label_mismatch_rejected_before_os_field() {
    let h = Harness::start().await;

    // 1. Only metadata.labels["kubernetes.io/os"] mismatches.
    let mut lbl_only = scheduled_pod("lbl-only");
    lbl_only.metadata.labels = Some(BTreeMap::from([(
        "kubernetes.io/os".to_owned(),
        "windows".to_owned(),
    )]));
    let created_lbl = h.create_pod(&lbl_only);

    // 2. Both metadata label and spec.os mismatch: upstream checks OS selector first.
    let mut both = scheduled_pod("both");
    both.metadata.labels = Some(BTreeMap::from([(
        "kubernetes.io/os".to_owned(),
        "windows".to_owned(),
    )]));
    both.spec.os = Some(Box::new(v1::PodOS {
        name: "windows".to_owned(),
    }));
    h.create_pod(&both);

    for name in ["lbl-only", "both"] {
        wait_until(
            "label-mismatched pod Failed",
            Duration::from_secs(10),
            || h.pod(name).is_some_and(|p| p.status.phase == "Failed"),
        )
        .await;
        let p = h.pod(name).expect("pod");
        assert_eq!(p.status.phase, "Failed");
        assert_eq!(p.status.reason, "PodOSSelectorNodeLabelDoesNotMatch");
        assert_eq!(
            p.status.message,
            "Pod was rejected: Failed to admit pod as the `kubernetes.io/os` label doesn't match node label"
        );
    }

    assert!(
        h.rt.ops().is_empty(),
        "rejected pods must never touch runtime: {:?}",
        h.rt.ops()
    );
    assert!(h.events().iter().any(|e| {
        e.involved_object.uid == created_lbl.metadata.uid
            && e.type_ == "Warning"
            && e.reason == "PodOSSelectorNodeLabelDoesNotMatch"
            && e.message
                == "Failed to admit pod as the `kubernetes.io/os` label doesn't match node label"
    }));

    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn pod_os_linux_and_unset_admitted() {
    let h = Harness::start().await;

    let mut linux = scheduled_pod("linux-pod");
    linux.metadata.labels = Some(BTreeMap::from([(
        "kubernetes.io/os".to_owned(),
        "linux".to_owned(),
    )]));
    linux.spec.os = Some(Box::new(v1::PodOS {
        name: "linux".to_owned(),
    }));
    h.create_pod(&linux);

    let unset = scheduled_pod("unset-pod");
    h.create_pod(&unset);

    for name in ["linux-pod", "unset-pod"] {
        wait_until("pod Running", Duration::from_secs(15), || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
        })
        .await;
    }

    h.kubelet.shutdown().await;
}

/// P0 fix-forward: a pre-upgrade OS-mismatched pod that already has a running
/// container/sandbox in the runtime must go through the normal terminate path
/// (stop containers, then stop the sandbox) BEFORE publishing `Failed` or
/// reaching `Terminated`.
#[tokio::test(start_paused = true)]
async fn pod_os_pre_upgrade_running_container_stopped_before_terminated() {
    let h = Harness::build(config());

    let mut win = scheduled_pod("win-pre");
    win.spec.os = Some(Box::new(v1::PodOS {
        name: "windows".to_owned(),
    }));
    win.status.phase = "Running".to_owned();
    let created = h.create_pod(&win);
    let uid = created.metadata.uid.clone();

    // Seed pre-upgrade runtime state: live sandbox + running container.
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "win-pre".to_owned(),
        namespace: "default".to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("seed sandbox");
    let cid = container_id(&uid, "app", 0);
    h.rt.create_container(&ContainerConfig {
        pod_uid: uid.clone(),
        name: "app".to_owned(),
        id: cid.clone(),
        ..ContainerConfig::default()
    })
    .await
    .expect("seed container");
    h.rt.start_container(&cid).await.expect("start seeded");
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert!(
        h.rt.containers()
            .iter()
            .any(|c| c.id == cid && c.state == ContainerRunState::Running)
    );

    // Fail the first stop attempt so we can observe the mid-teardown state
    // while the container is still alive: the worker MUST NOT publish `Failed`
    // or reach `Terminated` until the container actually stops.
    h.rt.fail_stops("app", 1);

    h.kubelet.start().await.expect("start kubelet");

    wait_until(
        "first container stop failed",
        Duration::from_secs(30),
        || h.has_event("FailedKillPod", "error killing container app"),
    )
    .await;

    let still_running =
        h.rt.containers()
            .into_iter()
            .find(|c| c.id == cid)
            .expect("seeded container record");
    assert_eq!(
        still_running.state,
        ContainerRunState::Running,
        "container must still be Running after failed stop attempt"
    );
    let during = h.pod("win-pre").expect("win-pre pod during failed kill");
    assert_eq!(
        during.status.phase, "Running",
        "API pod phase must stay Running (not Failed) while pre-upgrade container is still running"
    );
    assert_ne!(
        h.kubelet.stage(&uid),
        Some(WorkerStage::Retained),
        "worker must not reach Retained while container is still running"
    );
    assert_ne!(
        h.kubelet.stage(&uid),
        Some(WorkerStage::Terminated),
        "worker must not reach Terminated while container is still running"
    );

    // Let the retry succeed and verify the container stops before the sandbox
    // and the pod transitions to Failed/PodOSNotSupported (non-deleting pod
    // retains its stopped sandbox and exited container record until deletion).
    wait_until(
        "pre-upgrade win pod Retained",
        Duration::from_secs(30),
        || h.kubelet.stage(&uid) == Some(WorkerStage::Retained),
    )
    .await;

    let c =
        h.rt.containers()
            .into_iter()
            .find(|c| c.id == cid)
            .expect("seeded container record");
    assert_eq!(
        c.state,
        ContainerRunState::Exited,
        "pre-upgrade running container must be stopped before Terminated"
    );
    let stop_c = h.op_index("stop app#0").expect("container stop op");
    let stop_sb = h
        .op_index(&format!("stop_sandbox {uid}"))
        .expect("sandbox stop op");
    assert!(
        stop_c < stop_sb,
        "container must stop before sandbox: {:?}",
        h.rt.ops()
    );
    assert_eq!(h.rt.sandbox_ready(&uid), Some(false));

    let p = h.pod("win-pre").expect("win-pre pod");
    assert_eq!(p.status.phase, "Failed");
    assert_eq!(p.status.reason, "PodOSNotSupported");
    assert_eq!(
        p.status.message,
        "Pod was rejected: Failed to admit pod as the OS field doesn't match node OS"
    );
    assert!(h.has_event(
        "PodOSNotSupported",
        "Failed to admit pod as the OS field doesn't match node OS"
    ));

    h.kubelet.shutdown().await;
}

/// P1 fix-forward: a deletion timestamp must not break the rejection status
/// retry loop before `Failed`/`PodOSNotSupported` is actually persisted; with
/// a finalizer holding the pod, the retained object must still reach `Failed`
/// once status writes recover.
#[tokio::test(start_paused = true)]
async fn pod_os_rejection_retries_status_while_deleting_with_finalizer() {
    let h = Harness::start().await;

    // Fail the first two UpdateStatus writes so the first happens before
    // deletion is requested and the second proves retry continues after
    // deletionTimestamp is set.
    for _ in 0..2 {
        h.api.inject_fault(
            FakeVerb::UpdateStatus,
            "pods",
            ClientError::from_status(Status::internal_error("boom")),
        );
    }

    let mut win = scheduled_pod("win-fin");
    win.metadata.finalizers = vec!["test.rustkube.io/hold".to_owned()];
    win.spec.os = Some(Box::new(v1::PodOS {
        name: "windows".to_owned(),
    }));
    win.status.phase = "Pending".to_owned();
    h.create_pod(&win);

    // F-330 r4 (R3-8): the rejection is delivered by the status publisher
    // (no FailedSync event from the worker): witness the failed write.
    wait_until(
        "first rejection status write failed",
        Duration::from_secs(10),
        || {
            h.api
                .calls()
                .iter()
                .filter(|c| c.verb == FakeVerb::UpdateStatus && c.resource == "pods")
                .count()
                >= 1
        },
    )
    .await;
    assert_eq!(
        h.pod("win-fin").expect("win-fin").status.phase,
        "Pending",
        "pod must still be Pending after initial status write failure"
    );

    // Request deletion while a finalizer retains the pod.
    h.api
        .delete::<v1::Pod>("default", "win-fin", Some(30))
        .expect("delete win-fin");
    assert!(
        h.pod("win-fin")
            .expect("retained by finalizer")
            .metadata
            .deletion_timestamp
            .is_some()
    );

    // After status writes recover (the 2 injected faults are consumed), the
    // retained pod must reach Failed/PodOSNotSupported.
    wait_until(
        "finalizer-retained pod reaches Failed",
        Duration::from_secs(30),
        || h.pod("win-fin").is_some_and(|p| p.status.phase == "Failed"),
    )
    .await;

    let p = h.pod("win-fin").expect("win-fin retained by finalizer");
    assert!(p.metadata.deletion_timestamp.is_some());
    assert_eq!(p.metadata.finalizers, vec!["test.rustkube.io/hold"]);
    assert_eq!(p.status.phase, "Failed");
    assert_eq!(p.status.reason, "PodOSNotSupported");
    assert_eq!(
        p.status.message,
        "Pod was rejected: Failed to admit pod as the OS field doesn't match node OS"
    );

    h.kubelet.shutdown().await;
}
