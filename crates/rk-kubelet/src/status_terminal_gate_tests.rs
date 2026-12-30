use std::sync::Arc;
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Time;
use rk_client_api::RequestContext;

use super::{
    ContainerView, MESSAGE_UNKNOWN_WAS_RUNNING, PodStatusInput, REASON_STATUS_UNKNOWN,
    StatusManager, check_container_state_transition, compute_pod_status, graceful_deletion_status,
};
use crate::runtime::{ContainerInfo, ContainerRunState};

fn unknown_info(id: &str, name: &str) -> ContainerInfo {
    ContainerInfo {
        id: id.to_owned(),
        pod_uid: "uid-unk-1".to_owned(),
        name: name.to_owned(),
        attempt: 0,
        state: ContainerRunState::Unknown,
        created_ns: 0,
        started_ns: 0,
        exit: None,
        logs_drained: None,
    }
}

fn init_sidecar_pod() -> Arc<crate::api::PodObj> {
    let mut p = v1::Pod::default();
    p.metadata.name = "init-sidecar".to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.uid = "uid-defer-1".to_owned();
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![
        v1::Container {
            name: "sidecar".to_owned(),
            restart_policy: Some("Always".to_owned()),
            ..v1::Container::default()
        },
        v1::Container {
            name: "init-fail".to_owned(),
            ..v1::Container::default()
        },
    ];
    p.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        ..v1::Container::default()
    }]);
    Arc::new(crate::api::Typed(p))
}

fn init_status(
    name: &str,
    state: v1::ContainerState,
    started: bool,
    ready: bool,
) -> v1::ContainerStatus {
    v1::ContainerStatus {
        name: name.to_owned(),
        state,
        started: Some(started),
        ready,
        ..v1::ContainerStatus::default()
    }
}

#[test]
fn set_pod_status_defers_terminal_phase_while_containers_running_and_publishes_after() {
    let clock: crate::clock::SharedClock = Arc::new(crate::clock::TokioClock::new(
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
    ));
    let api = Arc::new(crate::fake::FakeApiServer::new(Arc::clone(&clock)));
    let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
    let sm = StatusManager::new(Arc::clone(&api), ctx).with_clock(clock);
    let pod = init_sidecar_pod();

    let running = || v1::ContainerState {
        running: Some(Box::default()),
        ..v1::ContainerState::default()
    };
    let terminated = |code: i32| v1::ContainerState {
        terminated: Some(Box::new(v1::ContainerStateTerminated {
            exit_code: code,
            ..v1::ContainerStateTerminated::default()
        })),
        ..v1::ContainerState::default()
    };

    let pending = v1::PodStatus {
        phase: "Pending".to_owned(),
        init_container_statuses: vec![
            init_status("sidecar", running(), true, true),
            init_status("init-fail", running(), true, false),
        ],
        ..v1::PodStatus::default()
    };
    assert!(sm.set_pod_status(&pod, &pending, false));
    assert_eq!(sm.local_status("uid-defer-1").unwrap().1.phase, "Pending");

    let init_failed_sidecar_running = v1::PodStatus {
        phase: "Failed".to_owned(),
        reason: "InitFailed".to_owned(),
        message: "init exited 1".to_owned(),
        init_container_statuses: vec![
            init_status("sidecar", running(), true, true),
            init_status("init-fail", terminated(1), false, false),
        ],
        ..v1::PodStatus::default()
    };
    assert!(sm.set_pod_status(&pod, &init_failed_sidecar_running, false));
    let (_, published) = sm.local_status("uid-defer-1").unwrap();
    assert_eq!(published.phase, "Pending");
    assert_eq!(published.reason, "");
    assert_eq!(published.message, "");
    assert_eq!(
        published.init_container_statuses[1]
            .state
            .terminated
            .as_deref()
            .map(|t| t.exit_code),
        Some(1),
        "updated container statuses must still be published while phase is gated"
    );
    assert!(published.init_container_statuses[0].state.running.is_some());

    let all_terminated = v1::PodStatus {
        phase: "Failed".to_owned(),
        reason: "InitFailed".to_owned(),
        message: "init exited 1".to_owned(),
        init_container_statuses: vec![
            init_status("sidecar", terminated(143), false, false),
            init_status("init-fail", terminated(1), false, false),
        ],
        ..v1::PodStatus::default()
    };
    assert!(sm.set_pod_status(&pod, &all_terminated, false));
    let (_, final_status) = sm.local_status("uid-defer-1").unwrap();
    assert_eq!(final_status.phase, "Failed");
    assert_eq!(final_status.reason, "InitFailed");
    assert_eq!(final_status.message, "init exited 1");
}

#[test]
fn set_pod_status_never_regresses_already_terminal_phase_even_with_running_container() {
    let clock: crate::clock::SharedClock = Arc::new(crate::clock::TokioClock::new(
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
    ));
    let api = Arc::new(crate::fake::FakeApiServer::new(Arc::clone(&clock)));
    let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("identity"));
    let sm = StatusManager::new(Arc::clone(&api), ctx).with_clock(clock);

    let mut p = v1::Pod::default();
    p.metadata.name = "terminal-api".to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.uid = "uid-sticky-1".to_owned();
    p.status.phase = "Failed".to_owned();
    p.status.reason = "Evicted".to_owned();
    p.status.message = "out of disk".to_owned();
    p.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        ..v1::Container::default()
    }]);
    let pod = Arc::new(crate::api::Typed(p));

    let status = v1::PodStatus {
        phase: "Running".to_owned(),
        container_statuses: vec![v1::ContainerStatus {
            name: "app".to_owned(),
            state: v1::ContainerState {
                running: Some(Box::default()),
                ..v1::ContainerState::default()
            },
            ..v1::ContainerStatus::default()
        }],
        ..v1::PodStatus::default()
    };
    assert!(sm.set_pod_status_gated(&pod, &status, false, true));
    let (_, published) = sm.local_status("uid-sticky-1").unwrap();
    assert_eq!(published.phase, "Failed");
    assert_eq!(published.reason, "Evicted");
    assert_eq!(published.message, "out of disk");
}

#[test]
fn unknown_container_preserves_recorded_termination_across_gated_republish() {
    let mut p = v1::Pod::default();
    p.metadata.name = "unk".to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.uid = "uid-unk-1".to_owned();
    p.spec.restart_policy = "Never".to_owned();
    p.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        ..v1::Container::default()
    }]);
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![v1::ContainerStatus {
        name: "app".to_owned(),
        container_id: "rustkube://app-0".to_owned(),
        restart_count: 1,
        state: v1::ContainerState {
            terminated: Some(Box::new(v1::ContainerStateTerminated {
                exit_code: 137,
                reason: REASON_STATUS_UNKNOWN.to_owned(),
                message: MESSAGE_UNKNOWN_WAS_RUNNING.to_owned(),
                ..v1::ContainerStateTerminated::default()
            })),
            ..v1::ContainerState::default()
        },
        ..v1::ContainerStatus::default()
    }];
    let input = PodStatusInput {
        terminating: true,
        app: vec![ContainerView {
            name: "app".to_owned(),
            current: Some(unknown_info("app-0", "app")),
            ..ContainerView::default()
        }],
        ..PodStatusInput::default()
    };
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let computed = compute_pod_status(&p, &input, now);
    assert_eq!(computed.phase, "Failed");
    let cs = &computed.container_statuses[0];
    assert_eq!(cs.restart_count, 1);
    assert_eq!(
        cs.state.terminated.as_deref().map(|t| t.reason.as_str()),
        Some(REASON_STATUS_UNKNOWN)
    );
    assert!(check_container_state_transition(&p.status, &computed, &p.spec).is_ok());
}

/// KEP-1669: graceful deletion never flips `Ready` / `ContainersReady` /
/// `containerStatuses[].ready` to `false` on a running pod (probed or
/// unprobed); it only advances `observedGeneration` when `generation`
/// moved ahead of `status.observedGeneration`.
#[test]
fn graceful_deletion_status_preserves_serving_readiness() {
    let mut pod = v1::Pod::default();
    pod.metadata.generation = 2;
    pod.metadata.deletion_timestamp = Some(Time::from_unix(1_700_000_100, 0));
    pod.status.phase = "Running".to_owned();
    pod.status.observed_generation = 1;
    pod.status.container_statuses.push(v1::ContainerStatus {
        name: "app".to_owned(),
        ready: true,
        started: Some(true),
        state: v1::ContainerState {
            running: Some(Box::new(v1::ContainerStateRunning::default())),
            ..v1::ContainerState::default()
        },
        ..v1::ContainerStatus::default()
    });
    pod.status.conditions = vec![
        v1::PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            observed_generation: 1,
            ..v1::PodCondition::default()
        },
        v1::PodCondition {
            type_: "ContainersReady".to_owned(),
            status: "True".to_owned(),
            observed_generation: 1,
            ..v1::PodCondition::default()
        },
        v1::PodCondition {
            type_: "PodScheduled".to_owned(),
            status: "True".to_owned(),
            observed_generation: 1,
            ..v1::PodCondition::default()
        },
        v1::PodCondition {
            type_: "example.com/custom-gate".to_owned(),
            status: "True".to_owned(),
            observed_generation: 1,
            ..v1::PodCondition::default()
        },
    ];

    let next = graceful_deletion_status(&pod).expect("observedGeneration update");
    assert_eq!(next.observed_generation, 2);
    assert!(next.container_statuses[0].ready);
    for ty in ["Ready", "ContainersReady", "PodScheduled"] {
        let c = next.conditions.iter().find(|c| c.type_ == ty).unwrap();
        assert_eq!(c.status, "True", "{ty} must stay True while running");
        assert_eq!(c.observed_generation, 2, "{ty} observedGeneration");
    }
    let custom = next
        .conditions
        .iter()
        .find(|c| c.type_ == "example.com/custom-gate")
        .unwrap();
    assert_eq!(custom.observed_generation, 1);

    // Once observedGeneration catches up, no extra write is emitted.
    pod.status = next;
    assert!(graceful_deletion_status(&pod).is_none());
}

#[test]
fn local_and_observed_share_single_pod_status_arc() {
    let clock: crate::clock::SharedClock = Arc::new(crate::clock::SystemClock);
    let server = crate::fake::FakeApiServer::new(Arc::clone(&clock));
    let sm = StatusManager::new(
        Arc::new(server),
        RequestContext::new(rk_client_api::Identity::node("n1").unwrap()),
    )
    .with_clock(clock);
    let mut p = v1::Pod::default();
    p.metadata.uid = "uid-shared".to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.name = "p1".to_owned();
    let pod = Arc::new(crate::api::Typed(p));
    let st = v1::PodStatus {
        phase: "Running".to_owned(),
        ..Default::default()
    };
    assert!(sm.set_pod_status(&pod, &st, false));

    let (_, local_arc) = sm.local_status_arc("uid-shared").expect("local arc");
    let observed_arc = sm
        .observed_cache()
        .lock()
        .unwrap()
        .get("uid-shared")
        .cloned()
        .expect("observed arc");
    assert!(
        Arc::ptr_eq(&local_arc, &observed_arc),
        "StatusManager::local and observed must share one Arc<PodStatus>"
    );
    let (_, gen_arc) = sm
        .status_for_generation(&pod.0)
        .expect("status_for_generation");
    assert!(
        Arc::ptr_eq(&local_arc, &gen_arc),
        "status_for_generation must reuse local Arc when API pod is not newer"
    );
}
