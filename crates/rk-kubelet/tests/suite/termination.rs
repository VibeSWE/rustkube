//! Graceful termination: `preStop` bounded by the grace period, `SIGTERM`,
//! `SIGKILL` escalation, final status and API deletion.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::ContainerScript;

use crate::harness::{Harness, container, exec_handler, pod, wait_until};

fn with_pre_stop(mut c: v1::Container, cmd: &[&str]) -> v1::Container {
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(cmd),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    c
}

async fn running(h: &Harness, name: &str) {
    wait_until("running", Duration::from_secs(30), || {
        h.pod(name).is_some_and(|p| p.status.phase == "Running")
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn pre_stop_then_sigterm_then_sigkill_within_grace() {
    let h = Harness::start().await;
    // preStop takes 3s; the app ignores SIGTERM → SIGKILL at the deadline.
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::from_secs(3), 0, String::new())),
    );
    let mut p = pod(
        "web",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(10);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    running(&h, "web").await;

    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    let t0 = tokio::time::Instant::now();
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;

    let exec = h.ops_matching("exec app /bin/drain");
    assert_eq!(exec.len(), 1, "preStop ran exactly once");
    let stop = h.ops_matching("stop app#0");
    assert_eq!(stop.len(), 1);
    // Remaining grace after a 3s preStop out of 10s.
    assert_eq!(stop[0].op, "stop app#0 grace=7s");
    assert!(stop[0].at.duration_since(exec[0].at) >= Duration::from_secs(3));
    let kill = h.ops_matching("sigkill");
    assert_eq!(kill.len(), 1, "SIGKILL escalation");
    let killed_after = kill[0].at.duration_since(t0);
    assert!(
        killed_after >= Duration::from_secs(9) && killed_after <= Duration::from_secs(11),
        "SIGKILL at the grace deadline, got {killed_after:?}"
    );
    let exits = h.ops_matching("exited app#0");
    assert_eq!(
        exits.first().map(|o| o.op.as_str()),
        Some("exited app#0 code=137")
    );
    assert!(h.has_event("Killing", "Stopping container app"));
    assert!(h.rt.sandbox_uids().iter().all(|u| *u != uid));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn sigterm_is_enough_when_the_app_cooperates() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(30);
    h.create_pod(&p);
    running(&h, "web").await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(h.ops_matching("sigkill").is_empty());
    assert_eq!(
        h.ops_matching("exited app#0").first().map(|o| o.op.clone()),
        Some("exited app#0 code=143".to_owned())
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn hung_pre_stop_is_cut_at_the_grace_period_and_minimum_two_seconds_apply() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::from_secs(600), 0, String::new())),
    );
    let mut p = pod("web", vec![with_pre_stop(container("app"), &["/bin/hang"])]);
    p.spec.termination_grace_period_seconds = Some(5);
    h.create_pod(&p);
    running(&h, "web").await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    let t0 = tokio::time::Instant::now();
    wait_until("deleted", Duration::from_secs(30), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(h.has_event("FailedPreStopHook", "PreStopHook failed"));
    let stop = h.ops_matching("stop app#0");
    assert_eq!(
        stop.first().map(|o| o.op.as_str()),
        Some("stop app#0 grace=2s")
    );
    let kill = h.ops_matching("sigkill");
    let at = kill
        .first()
        .map(|o| o.at.duration_since(t0))
        .expect("sigkill");
    assert!(
        at >= Duration::from_secs(7) && at <= Duration::from_secs(8),
        "{at:?}"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn final_status_reports_terminated_containers_before_deletion() {
    let h = Harness::start().await;
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(4);
    h.create_pod(&p);
    running(&h, "web").await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("deleted", Duration::from_secs(30), || {
        h.pod("web").is_none()
    })
    .await;
    let history = h.api.history::<v1::Pod>("default", "web");
    let terminated = history.iter().position(|p| {
        p.status.container_statuses.iter().any(|s| {
            s.state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 137 && t.signal == 9)
        })
    });
    let deleting = history
        .iter()
        .position(|p| p.metadata.deletion_timestamp.is_some())
        .expect("graceful deletion recorded");
    let terminated = terminated.expect("final status written with exitCode 137");
    assert!(
        deleting < terminated,
        "final status is written after deletionTimestamp"
    );
    let last = history.last().expect("history");
    assert_eq!(last.metadata.deletion_grace_period_seconds, Some(4));
    h.kubelet.shutdown().await;
}
