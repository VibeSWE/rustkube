//! F-330 (module of the single `suite` test binary): a container whose
//! previous API status was `running` but that the runtime no longer lists
//! (an imported pod whose sandbox was never created here, or a container
//! removed behind the kubelet's back) is never reported with its stale
//! `running` state and container ID. Upstream `convertToAPIContainerStatuses`
//! (`pkg/kubelet/kubelet_pods.go`, v1.37.3) reports it `waiting` with no
//! container ID, `lastState.terminated` = `ContainerStatusUnknown` / 137 and
//! `restartCount + 1` (`:2642-2677`); a previously `terminated` one keeps its
//! old status whole (`:2583-2585`). `getPhase` counts it as stopped
//! (`:1812-1814`): `Running` under `Always` / `OnFailure`, `Failed` under
//! `Never` (and a terminal phase is published before any container start,
//! `kubelet.go:2108-2123`). A container the runtime DOES list keeps its
//! running state (the managed-runtime detach + adopt path).

use std::time::{Duration, SystemTime};

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_kubelet::Kubelet;
use rk_kubelet::runtime::{ContainerInfo, ContainerRunState, PodRuntime as _};
use rk_kubelet::status::{ContainerView, PodStatusInput, compute_pod_status};

use crate::harness::{Harness, config, container, pod, status_of, wait_until};

pub const UNKNOWN: &str = "ContainerStatusUnknown";
pub const MISSING_MESSAGE: &str = "The container could not be located when the pod was deleted.  The container used to be Running";
const IMPORTED_ID: &str = "containerd://0123456789abcdef";

/// A `running` status as another kubelet (the import source) left it.
pub fn imported_running(name: &str, restart_count: i32) -> v1::ContainerStatus {
    v1::ContainerStatus {
        name: name.to_owned(),
        image: format!("registry.local/{name}:1.0"),
        image_id: "sha256:feed".to_owned(),
        container_id: IMPORTED_ID.to_owned(),
        restart_count,
        ready: true,
        started: Some(true),
        state: v1::ContainerState {
            running: Some(Box::new(v1::ContainerStateRunning {
                started_at: Time::from_unix(1_600_000_000, 0),
            })),
            ..v1::ContainerState::default()
        },
        ..v1::ContainerStatus::default()
    }
}

fn spec(name: &str) -> v1::Container {
    v1::Container {
        name: name.to_owned(),
        image: format!("registry.local/{name}:1.0"),
        ..v1::Container::default()
    }
}

/// A container the runtime does not list at all.
fn missing(name: &str) -> ContainerView {
    let container = spec(name);
    ContainerView {
        name: container.name,
        image: container.image,
        ..ContainerView::default()
    }
}

fn imported_pod(policy: &str) -> v1::Pod {
    let mut p = v1::Pod::default();
    "web".clone_into(&mut p.metadata.name);
    policy.clone_into(&mut p.spec.restart_policy);
    p.spec.containers = Some(vec![spec("app")]);
    "Running".clone_into(&mut p.status.phase);
    p.status.container_statuses = vec![imported_running("app", 2)];
    p
}

pub fn assert_reported_gone(s: &v1::ContainerStatus, restart_count: i32) {
    assert!(s.state.running.is_none(), "stale running state kept: {s:?}");
    assert!(
        s.container_id.is_empty(),
        "stale container ID kept: {:?}",
        s.container_id
    );
    assert_eq!(
        s.state.waiting.as_ref().map(|w| w.reason.as_str()),
        Some("ContainerCreating"),
        "{s:?}"
    );
    let last = s
        .last_state
        .terminated
        .as_deref()
        .expect("lastState.terminated");
    assert_eq!(
        (last.reason.as_str(), last.exit_code, last.message.as_str()),
        (UNKNOWN, 137, MISSING_MESSAGE),
        "{s:?}"
    );
    assert!(last.container_id.is_empty(), "{s:?}");
    assert_eq!(s.restart_count, restart_count, "{s:?}");
    assert_eq!(s.started, Some(false), "{s:?}");
    assert!(!s.ready, "{s:?}");
}

// ------------------------------------------------------------ pure status

#[test]
fn missing_running_container_reports_status_unknown_under_every_policy() {
    for (policy, phase) in [
        ("", "Running"),
        ("Always", "Running"),
        ("OnFailure", "Running"),
        ("Never", "Failed"),
    ] {
        let pod = imported_pod(policy);
        let input = PodStatusInput {
            app: vec![missing("app")],
            ..PodStatusInput::default()
        };
        let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
        assert_eq!(st.phase, phase, "restartPolicy {policy:?}");
        assert_reported_gone(&st.container_statuses[0], 3);
    }
}

#[test]
fn missing_running_container_of_a_deleting_pod_keeps_its_restart_count() {
    let mut pod = imported_pod("Always");
    pod.metadata.deletion_timestamp = Some(Time::from_unix(1_700_000_000, 0));
    let input = PodStatusInput {
        app: vec![missing("app")],
        terminating: true,
        ..PodStatusInput::default()
    };
    let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    assert_reported_gone(&st.container_statuses[0], 2);
    assert_eq!(st.phase, "Failed");
}

#[test]
fn reported_gone_status_is_stable_once_published() {
    let mut pod = imported_pod("Always");
    let input = PodStatusInput {
        app: vec![missing("app")],
        ..PodStatusInput::default()
    };
    let first = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    pod.status = first.clone();
    let second = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    assert_reported_gone(&second.container_statuses[0], 3);
    assert_eq!(second.container_statuses, first.container_statuses);
}

#[test]
fn missing_container_with_a_recorded_termination_keeps_it() {
    let mut pod = imported_pod("Always");
    let earlier = v1::ContainerStateTerminated {
        exit_code: 2,
        reason: "Error".to_owned(),
        container_id: "containerd://earlier".to_owned(),
        ..v1::ContainerStateTerminated::default()
    };
    pod.status.container_statuses[0].last_state.terminated = Some(Box::new(earlier.clone()));
    let input = PodStatusInput {
        app: vec![missing("app")],
        ..PodStatusInput::default()
    };
    let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    let s = &st.container_statuses[0];
    assert!(
        s.state.running.is_none() && s.container_id.is_empty(),
        "{s:?}"
    );
    assert_eq!(s.last_state.terminated.as_deref(), Some(&earlier));
    assert_eq!(s.restart_count, 2, "{s:?}");
    assert_eq!(st.phase, "Running");
}

#[test]
fn missing_terminated_container_keeps_its_previous_status_whole() {
    let mut pod = imported_pod("OnFailure");
    let old = v1::ContainerStatus {
        state: v1::ContainerState {
            terminated: Some(Box::new(v1::ContainerStateTerminated {
                exit_code: 0,
                reason: "Completed".to_owned(),
                container_id: IMPORTED_ID.to_owned(),
                ..v1::ContainerStateTerminated::default()
            })),
            ..v1::ContainerState::default()
        },
        ready: false,
        started: Some(false),
        ..imported_running("app", 1)
    };
    pod.status.container_statuses = vec![old.clone()];
    let input = PodStatusInput {
        app: vec![missing("app")],
        ..PodStatusInput::default()
    };
    let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    assert_eq!(st.container_statuses, vec![old]);
    assert_eq!(st.phase, "Succeeded");
}

#[test]
fn listed_running_container_keeps_its_running_state() {
    let pod = imported_pod("Never");
    let live = ContainerInfo {
        id: "u-app-0".to_owned(),
        pod_uid: "u".to_owned(),
        name: "app".to_owned(),
        attempt: 0,
        state: ContainerRunState::Running,
        created_ns: 1,
        started_ns: 2_000_000_000,
        exit: None,
        logs_drained: None,
    };
    let input = PodStatusInput {
        app: vec![ContainerView {
            current: Some(live),
            started: true,
            ready: true,
            ..missing("app")
        }],
        ..PodStatusInput::default()
    };
    let st = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    let s = &st.container_statuses[0];
    assert!(s.state.running.is_some(), "{s:?}");
    assert_eq!(s.container_id, "rustkube://u-app-0");
    assert!(s.last_state.terminated.is_none(), "{s:?}");
    assert_eq!(st.phase, "Running");
}

// ------------------------------------------------------------ kubelet

/// Volume setups that keep failing for the whole test (the sandbox is
/// never attempted).
pub const FAILING_SETUPS: u32 = 1_000_000;

pub fn app_status(h: &Harness, name: &str) -> Option<v1::ContainerStatus> {
    h.pod("web").and_then(|p| status_of(&p, name).cloned())
}

/// An imported `Running` pod whose sandbox can never be created here (its
/// volume setup keeps failing): the K3s container ID and `running` state
/// are dropped, the phase stays `Running` under `Always`, and the restart
/// count is bumped once — never again on later syncs.
#[tokio::test(start_paused = true)]
async fn imported_pod_without_sandbox_never_reports_its_stale_running_container() {
    let h = Harness::build(config());
    let mut p = pod("web", vec![container("app")]);
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![imported_running("app", 2)];
    h.create_pod(&p);
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet.start().await.expect("start");
    wait_until("volume setup failed", Duration::from_secs(30), || {
        h.has_event("FailedMount", "MountVolume.SetUp failed")
    })
    .await;
    wait_until("stale status replaced", Duration::from_secs(30), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let s = app_status(&h, "app").expect("status");
    assert_reported_gone(&s, 3);
    assert_eq!(
        h.pod("web").map(|p| p.status.phase),
        Some("Running".to_owned())
    );
    assert!(h.ops_matching("create_sandbox").is_empty());
    h.kubelet.shutdown().await;
}

/// Same under `restartPolicy: Never`: the pod goes `Failed` (upstream
/// computes the phase before it waits for volumes) and nothing is started.
#[tokio::test(start_paused = true)]
async fn imported_never_pod_without_sandbox_fails_instead_of_running_forever() {
    let h = Harness::build(config());
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![imported_running("app", 0)];
    h.create_pod(&p);
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet.start().await.expect("start");
    wait_until("Failed", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    assert_reported_gone(&app_status(&h, "app").expect("status"), 1);
    assert!(h.ops_matching("create app#").is_empty());
    h.kubelet.shutdown().await;
}

/// Volumes work: under `restartPolicy: Never` the vanished run-once
/// container is never started a second time — the pod goes `Failed` before
/// any container start.
#[tokio::test(start_paused = true)]
async fn imported_never_pod_with_sandbox_never_reruns_the_vanished_container() {
    let h = Harness::build(config());
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![imported_running("app", 0)];
    h.create_pod(&p);
    h.kubelet.start().await.expect("start");
    wait_until("Failed", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_reported_gone(&app_status(&h, "app").expect("status"), 1);
    assert!(
        h.ops_matching("create app#").is_empty(),
        "run-once container started again: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Kubelet restart with volume setup failing before adoption: the live
/// container the runtime still lists keeps its running state and ID (the
/// detach + adopt path), while its sibling that vanished while the kubelet
/// was down is reported gone.
#[tokio::test(start_paused = true)]
async fn kubelet_restart_keeps_the_live_container_and_drops_the_vanished_one() {
    let mut h = Harness::start().await;
    let p = pod("web", vec![container("app"), container("side")]);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("both running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            p.status.phase == "Running"
                && p.status.container_statuses.len() == 2
                && p.status
                    .container_statuses
                    .iter()
                    .all(|s| s.state.running.is_some() && !s.container_id.is_empty())
        })
    })
    .await;
    let live_id = app_status(&h, "app").expect("app").container_id;
    h.kubelet.shutdown().await;
    let side = h.containers_named(&uid, "side").pop().expect("side");
    h.rt.stop_container(&side.id, Duration::ZERO)
        .await
        .expect("stop side");
    h.rt.remove_container(&side.id).await.expect("remove side");
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("side reported gone", Duration::from_secs(60), || {
        app_status(&h, "side").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let app = app_status(&h, "app").expect("app");
    assert!(app.state.running.is_some(), "live container lost: {app:?}");
    assert_eq!(app.container_id, live_id);
    let side = app_status(&h, "side").expect("side");
    assert!(side.container_id.is_empty(), "{side:?}");
    let last = side.last_state.terminated.as_deref().expect("lastState");
    assert_eq!((last.reason.as_str(), last.exit_code), (UNKNOWN, 137));
    assert_eq!(side.restart_count, 1, "{side:?}");
    assert_eq!(
        h.pod("web").map(|p| p.status.phase),
        Some("Running".to_owned())
    );
    assert!(
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.id == live_id.trim_start_matches("rustkube://") && c.is_running())
    );
    h.kubelet.shutdown().await;
}
