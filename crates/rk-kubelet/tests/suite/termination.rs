//! Graceful termination: `preStop` bounded by the grace period, `SIGTERM`,
//! `SIGKILL` escalation, final status and API deletion.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::ContainerScript;

use crate::harness::{Harness, config, container, exec_handler, pod, wait_until};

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

/// F-349: a kill whose container inventory fails touched no container, so
/// its retry still owes the `preStop` hook and the full grace (upstream
/// `pod_workers.go:1288-1315,1336-1339` retries `SyncTerminatingPod` with
/// the same grace; `kuberuntime_container.go:896-897` runs the hook). The
/// pod's listing fails across at least one retry: no container is touched
/// meanwhile, then the first real kill runs the hook and gives the app the
/// whole grace, not the 2 s retry minimum.
#[tokio::test(start_paused = true)]
async fn pre_stop_and_full_grace_survive_a_failed_kill_inventory() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|_| (Duration::from_secs(3), 0, String::new())),
    );
    let mut p = pod(
        "web",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(30);
    let uid = h.create_pod(&p).metadata.uid.clone();
    running(&h, "web").await;

    let failed_before = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    // The first kill and its 1 s retry both fail to list.
    wait_until(
        "two failed kill inventories",
        Duration::from_secs(30),
        || h.rt.list_containers_failures() >= failed_before + 2,
    )
    .await;
    assert!(
        h.ops_matching("exec app /bin/drain").is_empty() && h.ops_matching("stop app#0").is_empty(),
        "a kill that could not list touched a container: {:?}",
        h.rt.ops()
    );
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;

    let exec = h.ops_matching("exec app /bin/drain");
    assert_eq!(
        exec.len(),
        1,
        "preStop skipped after a failed kill inventory: {:?}",
        h.rt.ops()
    );
    let stop = h.ops_matching("stop app#0");
    assert_eq!(stop.len(), 1, "{stop:?}");
    // The whole 30 s grace from the real kill, less the 3 s hook.
    assert_eq!(stop[0].op, "stop app#0 grace=27s");
    assert!(stop[0].at.duration_since(exec[0].at) >= Duration::from_secs(3));
    assert_eq!(
        h.ops_matching("exited app#0")
            .first()
            .map(|o| o.op.as_str()),
        Some("exited app#0 code=143")
    );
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

/// F-279 (rc9 conformance: `OutOfpods` "used: 110, capacity: 110" on a node
/// the scheduler saw with free slots): a completed pod whose containers are
/// stopped but whose volume teardown is still retrying no longer holds a pod
/// slot — upstream `filterOutInactivePods` skips it once it is known
/// terminated, and the scheduler released it when its `Succeeded` phase was
/// published. Its allocation is only released after the cleanup finished.
#[tokio::test(start_paused = true)]
async fn completed_pod_still_cleaning_up_frees_its_pod_slot() {
    let mut c = config();
    c.resources.pods = 1;
    let h = Harness::start_with(c).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(20), 0),
    );
    let mut job = pod("job", vec![container("app")]);
    job.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&job).metadata.uid;
    h.vols.fail_teardowns_of(&uid, true);
    running(&h, "job").await;

    // The cap is enforced while the job still runs.
    h.create_pod(&pod("early", vec![container("web")]));
    wait_until("early rejected", Duration::from_secs(10), || {
        h.pod("early").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let early = h.pod("early").expect("early");
    assert_eq!(early.status.reason, "OutOfpods");
    assert_eq!(
        early.status.message,
        "Pod was rejected: Node didn't have enough resource: pods, requested: 1, used: 1, \
         capacity: 1"
    );

    wait_until("job Succeeded", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    wait_until("sandbox stopped", Duration::from_secs(30), || {
        h.rt.sandbox_ready(&uid) == Some(false)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        !h.vols.teardowns().contains(&uid),
        "the job's volume teardown is still failing (cleanup in progress)"
    );
    assert!(
        h.kubelet.allocation().allocated(&uid).is_some(),
        "the job keeps its allocation until its cleanup finished"
    );

    h.create_pod(&pod("next", vec![container("web")]));
    wait_until("next settled", Duration::from_secs(30), || {
        h.pod("next")
            .is_some_and(|p| p.status.phase == "Running" || p.status.phase == "Failed")
    })
    .await;
    let next = h.pod("next").expect("next");
    assert_eq!(
        (next.status.phase.as_str(), next.status.reason.as_str()),
        ("Running", ""),
        "a stopped pod still cleaning up must not hold a pod slot: {}",
        next.status.message
    );

    h.vols.fail_teardowns_of(&uid, false);
    wait_until("job cleaned up", Duration::from_secs(120), || {
        h.kubelet.allocation().allocated(&uid).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}
