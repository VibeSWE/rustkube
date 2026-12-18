use rk_api_core::{
    ContainerState, ContainerStateTerminated, ContainerStateWaiting, ContainerStatus, Pod,
};
use rk_api_meta::{OwnerReference, Time};

use super::storage::{SnapshotInventory, record_stale_pod};
use super::{Status, evaluate_stale_pods};

fn base_pod(ns: &str, name: &str, phase: &str) -> Pod {
    let mut p = Pod::default();
    p.metadata.namespace = ns.to_owned();
    p.metadata.name = name.to_owned();
    p.metadata.creation_timestamp = Time::parse("2026-01-01T00:00:00Z").unwrap();
    p.spec.node_name = "node-1".to_owned();
    p.status.phase = phase.to_owned();
    p
}

#[test]
fn real_classifier_distinguishes_healthy_terminal_unknown_and_in_progress() {
    let mut inv = SnapshotInventory::default();

    // Healthy Running and Succeeded are ignored.
    record_stale_pod(&base_pod("ns-a", "ok-run", "Running"), &mut inv);
    record_stale_pod(&base_pod("ns-a", "ok-done", "Succeeded"), &mut inv);

    // Running pod with historical lastState.terminated=ContainerStatusUnknown is ignored.
    let mut recovered = base_pod("ns-a", "recovered", "Running");
    recovered.status.container_statuses.push(ContainerStatus {
        name: "app".to_owned(),
        last_state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                reason: "ContainerStatusUnknown".to_owned(),
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    });
    record_stale_pod(&recovered, &mut inv);
    assert!(inv.stale_pods.is_empty());

    // ContainerCreating (with ownerReference).
    let mut creating = base_pod("ns-a", "pod-creating", "Pending");
    creating.metadata.owner_references.push(OwnerReference {
        kind: "ReplicaSet".to_owned(),
        name: "web-abc".to_owned(),
        ..OwnerReference::default()
    });
    creating.status.container_statuses.push(ContainerStatus {
        name: "app".to_owned(),
        state: ContainerState {
            waiting: Some(Box::new(ContainerStateWaiting {
                reason: "ContainerCreating".to_owned(),
                ..ContainerStateWaiting::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    });
    record_stale_pod(&creating, &mut inv);

    // ContainerStatusUnknown in current terminated state.
    let mut unknown = base_pod("ns-b", "pod-unknown", "Unknown");
    unknown.status.container_statuses.push(ContainerStatus {
        name: "app".to_owned(),
        state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                reason: "ContainerStatusUnknown".to_owned(),
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    });
    record_stale_pod(&unknown, &mut inv);

    // Failed pod.
    record_stale_pod(&base_pod("ns-a", "pod-failed", "Failed"), &mut inv);

    let check = evaluate_stale_pods(&inv);
    assert_eq!(check.status, Status::Warn);
    assert_eq!(check.id, "snapshot.stale_pods");
    assert_eq!(check.details["stale_count"], 3);
    assert_eq!(check.details["terminal_or_unknown_count"], 2);
    assert_eq!(check.details["in_progress_count"], 1);
    assert_eq!(check.details["by_reason"]["ContainerCreating"], 1);
    assert_eq!(check.details["by_reason"]["ContainerStatusUnknown"], 1);
    assert_eq!(check.details["by_reason"]["Failed"], 1);
    assert_eq!(check.details["truncated"], false);
    assert_eq!(check.details["samples"][0]["owner_kind"], "ReplicaSet");
    assert_eq!(check.details["samples"][0]["owner_name"], "web-abc");
    assert_eq!(
        check.details["samples"][0]["creation_timestamp"],
        "2026-01-01T00:00:00Z"
    );
}

#[test]
fn stale_pods_truncates_samples_at_twenty() {
    let mut inv = SnapshotInventory::default();
    for i in 0..25 {
        record_stale_pod(&base_pod("ns", &format!("p-{i:02}"), "Failed"), &mut inv);
    }
    let check = evaluate_stale_pods(&inv);
    assert_eq!(check.status, Status::Warn);
    assert_eq!(check.details["stale_count"], 25);
    assert_eq!(check.details["truncated"], true);
    assert_eq!(check.details["samples"].as_array().unwrap().len(), 20);
}
