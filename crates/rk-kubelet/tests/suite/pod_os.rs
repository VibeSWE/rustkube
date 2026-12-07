//! Pod OS kubelet admission checks (`PodOSNotSupported` and
//! `PodOSSelectorNodeLabelDoesNotMatch`), mirroring upstream
//! `pkg/kubelet/lifecycle/predicate.go:133-146,275-305` and
//! `pkg/kubelet/kubelet.go:2640-2648,2919-2931`.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;

use crate::harness::{Harness, condition, container, pod, wait_until};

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
