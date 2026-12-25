//! F-334: a terminating pod keeps probing readiness and publishes it while
//! its containers stop (upstream `SyncTerminatingPod`,
//! `pkg/kubelet/kubelet.go:2374-2387`). Readiness results go straight to the
//! status manager's local status (`SetContainerReadiness`,
//! `kubelet.go:2813-2815`) and its publisher delivers them, retrying and
//! reconciling unsynced or uncertain writes (`status_manager.go:215`,
//! `:1212-1228`, `:1276-1300`), independently of the pod worker's kill.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::node_shutdown::{ChannelShutdownSource, NodeShutdownConfig, NodeShutdownPhase};

use crate::harness::{
    Harness, condition, config, container, exec_handler, exec_probe, pod, status_of, wait_until,
};

const GATE: &str = "example.com/drain-gate";

fn boom() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::internal_error("boom"))
}

/// `app`: `/bin/ready` follows `healthy`, `/bin/live` follows `live`, every
/// other exec (the `preStop` hook) sleeps 60 s.
fn script(h: &Harness, healthy: &Arc<AtomicBool>, live: &Arc<AtomicBool>) {
    let (ready_ok, live_ok) = (Arc::clone(healthy), Arc::clone(live));
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |argv| {
            let ok = |b: &AtomicBool| i32::from(!b.load(Ordering::SeqCst));
            match argv.first().map(String::as_str) {
                Some("/bin/ready") => (Duration::ZERO, ok(&ready_ok), String::new()),
                Some("/bin/live") => (Duration::ZERO, ok(&live_ok), String::new()),
                _ => (Duration::from_secs(60), 0, String::new()),
            }
        }),
    );
}

fn flags() -> (Arc<AtomicBool>, Arc<AtomicBool>) {
    (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(true)),
    )
}

fn probed_container(liveness: bool) -> v1::Container {
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["/bin/ready"], 1, 1));
    if liveness {
        c.liveness_probe = Some(exec_probe(&["/bin/live"], 1, 1000));
    }
    c
}

fn draining_pod(liveness: bool) -> v1::Pod {
    let mut c = probed_container(liveness);
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["/bin/drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod("web", vec![c]);
    p.spec.termination_grace_period_seconds = Some(90);
    p
}

fn cond(h: &Harness, ty: &str) -> Option<String> {
    h.pod("web").and_then(|p| condition(&p, ty))
}

fn ready(h: &Harness) -> Option<String> {
    cond(h, "Ready")
}

/// Latest committed `Ready` condition from the fake API's write log — never
/// goes through `RkClient` and never consumes injected faults.
fn committed_ready(h: &Harness) -> Option<String> {
    h.api
        .history::<v1::Pod>("default", "web")
        .last()
        .and_then(|p| condition(p, "Ready"))
}

async fn wait_ready(h: &Harness, want: &str, what: &str) {
    wait_until(what, Duration::from_secs(15), || {
        ready(h).as_deref() == Some(want)
    })
    .await;
}

/// Asserts `Ready` stays `want` for `d`.
async fn hold_ready(h: &Harness, want: &str, d: Duration, what: &str) {
    let until = tokio::time::Instant::now() + d;
    while tokio::time::Instant::now() < until {
        let now = ready(h);
        assert_eq!(now.as_deref(), Some(want), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Deletes `web` once ready and waits until its `preStop` hook runs.
async fn delete_once_ready(h: &Harness) {
    wait_ready(h, "True", "ready").await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("preStop running", Duration::from_secs(10), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
}

async fn wait_removed(h: &Harness) {
    wait_until("removed", Duration::from_secs(180), || {
        h.pod("web").is_none()
    })
    .await;
}

/// Audit F334-1: on a runtime without an event stream, a failed status
/// write publishing a terminating pod's readiness failure is retried with
/// nothing else waking anything, and the recovery follows.
#[tokio::test(start_paused = true)]
async fn readiness_survives_a_failed_write_without_events() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    h.create_pod(&draining_pod(false));
    h.rt.mute_events(true);
    delete_once_ready(&h).await;

    h.api.inject_fault(FakeVerb::PatchStatus, "pods", boom());
    healthy.store(false, Ordering::SeqCst);
    wait_ready(&h, "False", "unready after one failed write").await;
    let p = h.pod("web").expect("still terminating");
    assert!(!status_of(&p, "app").expect("app").ready);
    assert_eq!(p.status.phase, "Running");

    healthy.store(true, Ordering::SeqCst);
    wait_ready(&h, "True", "ready again").await;
    // Still in `preStop`: the container was never stopped.
    assert!(h.ops_matching("stop app#0").is_empty());
    wait_removed(&h).await;
    h.kubelet.shutdown().await;
}

/// Audit F334-R2-1: the write publishing the recovery commits but its
/// response is lost, the retry fails too (its live read), and the probe
/// fails again before any retry succeeds. The kubelet cannot tell what the
/// API holds, so it reconciles against the live object instead of trusting
/// its last acknowledged write (`Ready=False`, the same as the new local
/// status): the API ends `Ready=False` and stays there.
#[tokio::test(start_paused = true)]
async fn a_committed_write_whose_response_was_lost_is_reconciled() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    h.create_pod(&draining_pod(false));
    h.rt.mute_events(true);
    delete_once_ready(&h).await;
    healthy.store(false, Ordering::SeqCst);
    wait_ready(&h, "False", "acknowledged Ready=False").await;

    let get_faults_before = h.api.faults_taken(FakeVerb::Get, "pods");
    let get_calls_before = h
        .api
        .calls()
        .iter()
        .filter(|c| c.verb == FakeVerb::Get && c.resource == "pods" && c.name == "web")
        .count();
    h.api
        .lose_next_response(FakeVerb::PatchStatus, "pods", boom());
    // Armed with the lost response itself: the next retries fail on their
    // live read, and the probe reverses before any of them could succeed.
    for _ in 0..3 {
        h.api
            .fault_after_lost_response(FakeVerb::Get, "pods", boom());
    }
    healthy.store(true, Ordering::SeqCst);
    wait_until(
        "recovery committed (response lost)",
        Duration::from_secs(15),
        || committed_ready(&h).as_deref() == Some("True"),
    )
    .await;
    // Confirm a real publisher retry GET failed before reversing the probe
    // (the test's own snapshot reads committed history and consumes no fault).
    wait_until(
        "publisher retry GET failed before reversal",
        Duration::from_secs(5),
        || h.api.faults_taken(FakeVerb::Get, "pods") > get_faults_before,
    )
    .await;
    assert!(
        h.api
            .calls()
            .iter()
            .filter(|c| c.verb == FakeVerb::Get && c.resource == "pods" && c.name == "web")
            .count()
            > get_calls_before,
        "publisher never issued a retry GET before reversal"
    );
    assert_eq!(committed_ready(&h).as_deref(), Some("True"));

    healthy.store(false, Ordering::SeqCst);
    wait_until(
        "Ready=False after a lost response",
        Duration::from_secs(15),
        || committed_ready(&h).as_deref() == Some("False"),
    )
    .await;
    assert_eq!(
        h.api.faults_taken(FakeVerb::Get, "pods"),
        get_faults_before + 3,
        "all three publisher retry GET faults should have been taken"
    );
    hold_ready(&h, "False", Duration::from_secs(5), "Ready flipped back").await;
    assert!(h.ops_matching("stop app#0").is_empty(), "still in preStop");
    wait_removed(&h).await;
    h.kubelet.shutdown().await;
}

/// Audit F334-R2-2: a container whose stop keeps failing still runs, so
/// its readiness keeps being published during the cleanup back-off. Six
/// failed stops (back-off now 30 s) on a runtime without events, then a
/// readiness failure and recovery both reach the API inside that one
/// back-off, and no stop is retried early.
#[tokio::test(start_paused = true)]
async fn readiness_is_published_during_a_failed_stop_backoff() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    let mut p = pod("web", vec![probed_container(false)]);
    p.spec.termination_grace_period_seconds = Some(5);
    h.create_pod(&p);
    wait_ready(&h, "True", "ready").await;
    h.rt.mute_events(true);
    h.rt.fail_stops("app", 6);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("six failed stops", Duration::from_secs(90), || {
        h.ops_matching("stop_failed app#0").len() == 6
    })
    .await;
    let sixth = h.ops_matching("stop_failed app#0")[5].at;
    let stops = h.ops_matching("stop app#0").len();
    assert_eq!(ready(&h).as_deref(), Some("True"));

    healthy.store(false, Ordering::SeqCst);
    wait_ready(&h, "False", "unready during the stop back-off").await;
    healthy.store(true, Ordering::SeqCst);
    wait_ready(&h, "True", "ready again during the stop back-off").await;
    assert!(
        sixth.elapsed() < Duration::from_secs(25),
        "not inside one back-off"
    );
    assert_eq!(
        h.ops_matching("stop app#0").len(),
        stops,
        "stop retried before its back-off ended"
    );
    wait_removed(&h).await;
    h.kubelet.shutdown().await;
}

/// Waits until `/bin/ready` ran twice more (the probe saw the new result).
async fn probe_observed(h: &Harness, what: &str) {
    let probed = h.ops_matching("exec app /bin/ready").len();
    wait_until(what, Duration::from_secs(10), || {
        h.ops_matching("exec app /bin/ready").len() >= probed + 2
    })
    .await;
}

/// Audit F334-R2-3: status I/O never delays a kill. With every pod `GET`
/// (the status publisher's live read) stalled for 60 s and a readiness
/// change already pending, deletion starts the `preStop` hook at once; a
/// second readiness change is pending when a node shutdown arrives mid-hook,
/// and the hook starts over at once, now within the shorter 20 s group grace.
#[tokio::test(start_paused = true)]
async fn status_io_never_delays_the_kill_or_its_shutdown_cap() {
    let mut cfg = config();
    cfg.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10));
    let h = Harness::start_with(cfg).await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    h.create_pod(&draining_pod(false));
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(30), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;
    wait_ready(&h, "True", "ready").await;

    let reads = h.api.delay_pod_status_retry("web", Duration::from_secs(60));
    healthy.store(false, Ordering::SeqCst);
    probe_observed(&h, "readiness failure observed").await;
    wait_until(
        "publisher retry is reading live status",
        Duration::from_secs(3),
        || {
            h.api.faults_taken(FakeVerb::PatchStatus, "pods") > 0
                && h.api.count(FakeVerb::Get, "pods") > reads
        },
    )
    .await;
    let deleted = tokio::time::Instant::now();
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("preStop running", Duration::from_secs(90), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
    let hook = h.ops_matching("exec app /bin/drain")[0].at;
    assert!(
        hook.duration_since(deleted) < Duration::from_secs(2),
        "kill waited on status I/O: preStop after {:?}",
        hook.duration_since(deleted)
    );

    healthy.store(true, Ordering::SeqCst);
    probe_observed(&h, "readiness recovery observed").await;
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until("capped re-kill", Duration::from_secs(90), || {
        h.ops_matching("exec app /bin/drain").len() == 2
    })
    .await;
    let rekill = h.ops_matching("exec app /bin/drain")[1].at;
    assert!(
        rekill.duration_since(announced) < Duration::from_secs(1),
        "shutdown cap waited on status I/O: re-kill after {:?}",
        rekill.duration_since(announced)
    );
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    let stop = h.ops_matching("stop app#0")[0].at;
    let ran = stop.duration_since(rekill).as_secs();
    assert!(
        (19..=21).contains(&ran),
        "the 60 s hook ran {ran} s, want the 20 s shutdown cap"
    );
    h.api.delay_gets("pods", Duration::ZERO);
    h.kubelet.shutdown().await;
}

/// Sets the `GATE` condition of `web` to `status`, as its controller would.
fn set_gate(h: &Harness, status: &str) {
    let mut p = h.pod("web").expect("pod");
    p.status.conditions.retain(|c| c.type_ != GATE);
    p.status.conditions.push(v1::PodCondition {
        type_: GATE.to_owned(),
        status: status.to_owned(),
        ..v1::PodCondition::default()
    });
    h.api.force_update_status(&p).expect("gate");
}

/// Audit F334-R2-4: readiness gates are evaluated from the conditions being
/// published (upstream `status/generate.go:124-160`,
/// `status_manager.go:575-577`). A gate true at deletion turns false during
/// `preStop`, flipping `Ready=False` on its own while `ContainersReady=True`;
/// a subsequent probe failure and recovery then leave `ContainersReady=True`
/// and `Ready=False`.
#[tokio::test(start_paused = true)]
async fn probe_recovery_never_overrides_a_false_readiness_gate() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    let mut p = draining_pod(false);
    p.spec.readiness_gates = vec![v1::PodReadinessGate {
        condition_type: GATE.to_owned(),
    }];
    h.create_pod(&p);
    wait_until("running", Duration::from_secs(30), || {
        cond(&h, "ContainersReady").as_deref() == Some("True")
    })
    .await;
    set_gate(&h, "True");
    delete_once_ready(&h).await;

    set_gate(&h, "False");
    wait_ready(&h, "False", "gate alone flips Ready=False during preStop").await;
    assert_eq!(cond(&h, "ContainersReady").as_deref(), Some("True"));

    healthy.store(false, Ordering::SeqCst);
    wait_until("containers unready", Duration::from_secs(15), || {
        cond(&h, "ContainersReady").as_deref() == Some("False")
    })
    .await;
    assert_eq!(ready(&h).as_deref(), Some("False"));
    healthy.store(true, Ordering::SeqCst);
    wait_until("containers ready again", Duration::from_secs(15), || {
        cond(&h, "ContainersReady").as_deref() == Some("True")
    })
    .await;
    hold_ready(
        &h,
        "False",
        Duration::from_secs(5),
        "Ready=True alongside a false readiness gate",
    )
    .await;
    assert_eq!(cond(&h, GATE).as_deref(), Some("False"));
    wait_removed(&h).await;
    h.kubelet.shutdown().await;
}

/// Starts `web` with a liveness probe and waits until it is being probed.
/// Returns the id of `app`.
async fn liveness_probed_pod(h: &Harness) -> String {
    let uid = h.create_pod(&draining_pod(true)).metadata.uid;
    wait_until("liveness probed", Duration::from_secs(30), || {
        h.ops_matching("exec app /bin/live").len() >= 2
    })
    .await;
    h.containers_named(&uid, "app")
        .first()
        .expect("app container")
        .id
        .clone()
}

/// Asserts no liveness exec runs for 10 s while `live` fails (no
/// `Unhealthy` event either), readiness keeps its worker while `app` still
/// runs (`readiness_kept`), and no worker of the pod survives its removal.
async fn assert_liveness_quiet_until_removed(
    h: &Harness,
    live: &AtomicBool,
    id: &str,
    readiness_kept: bool,
) {
    live.store(false, Ordering::SeqCst);
    let probed = h.ops_matching("exec app /bin/live").len();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        h.ops_matching("exec app /bin/live").len(),
        probed,
        "liveness probed after deletion"
    );
    assert!(!h.has_event("Unhealthy", "Liveness"));
    if readiness_kept {
        assert!(h.kubelet.probes().is_probing(id), "readiness worker gone");
    }
    wait_removed(h).await;
    assert!(!h.kubelet.probes().is_probing(id));
}

/// Upstream `SyncTerminatingPod` stops liveness / startup before `killPod`
/// (`kubelet.go:2374`): a liveness handler that starts failing during
/// `preStop` is never run again, readiness keeps probing, and no probe
/// worker of the pod survives its removal (audit F334-4).
#[tokio::test(start_paused = true)]
async fn liveness_stops_when_termination_starts() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    let id = liveness_probed_pod(&h).await;
    delete_once_ready(&h).await;
    assert_liveness_quiet_until_removed(&h, &live, &id, true).await;
    h.kubelet.shutdown().await;
}

/// Audit F334-4: stopping liveness / startup needs no runtime listing (by
/// pod identity), so a listing that fails right when termination starts
/// leaves no liveness probing behind while F-349 still preserves `preStop`
/// and readiness probing on the retry.
#[tokio::test(start_paused = true)]
async fn liveness_stops_without_a_runtime_listing() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    let id = liveness_probed_pod(&h).await;
    wait_ready(&h, "True", "ready").await;
    let failures = h.rt.list_containers_failures();
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    h.rt.fail_list_containers(1);
    wait_until("listing failed", Duration::from_secs(10), || {
        h.rt.list_containers_failures() == failures + 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_liveness_quiet_until_removed(&h, &live, &id, true).await;
    h.kubelet.shutdown().await;
}

/// A positive probe during preStop still reports actual serving health.
/// The EndpointSlice controller derives ready=false from the deletion timestamp.
#[tokio::test(start_paused = true)]
async fn deletion_does_not_invent_a_readiness_failure_during_pre_stop() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    h.create_pod(&draining_pod(false));
    delete_once_ready(&h).await;
    hold_ready(
        &h,
        "True",
        Duration::from_secs(5),
        "healthy probe lost during graceful deletion",
    )
    .await;
    let pod = h.pod("web").expect("still draining");
    assert_eq!(pod.status.phase, "Running");
    assert!(pod.metadata.deletion_timestamp.is_some());
    assert!(status_of(&pod, "app").unwrap().ready);
    assert_eq!(condition(&pod, "ContainersReady").as_deref(), Some("True"));
    healthy.store(false, Ordering::SeqCst);
    wait_ready(&h, "False", "probe fails during drain").await;
    healthy.store(true, Ordering::SeqCst);
    wait_ready(&h, "True", "probe recovers during drain").await;
    wait_removed(&h).await;
    h.kubelet.shutdown().await;
}

/// KEP-1669: without a readiness probe, a gracefully deleting pod stays
/// `Ready=True` / `ContainersReady=True` (`containerStatuses[].ready=true`)
/// while its container is still running (including before a slow runtime list
/// and during `preStop` / graceful shutdown), so the EndpointSlice controller
/// publishes `{ready: false, serving: true, terminating: true}` for fallback
/// routing. Readiness only flips to `False` once the container stops.
#[tokio::test(start_paused = true)]
async fn deletion_without_readiness_probes_keeps_serving_ready_until_container_stops() {
    use rk_kubelet::fake::ListingStep;
    let h = Harness::start().await;
    let (healthy, live) = flags();
    script(&h, &healthy, &live);
    let mut p = draining_pod(false);
    let app = p.spec.containers.as_mut().unwrap().first_mut().unwrap();
    app.readiness_probe = None;
    let uid = h.create_pod(&p).metadata.uid;
    wait_ready(&h, "True", "initial ready").await;
    let id = status_of(&h.pod("web").unwrap(), "app")
        .unwrap()
        .container_id
        .clone();
    h.rt.script_container_listing(&uid, &[ListingStep::Slow(Duration::from_secs(12))]);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    hold_ready(
        &h,
        "True",
        Duration::from_secs(3),
        "unprobed terminating pod must stay Ready=True while still running (KEP-1669)",
    )
    .await;
    assert!(h.ops_matching("exec app /bin/drain").is_empty());
    let pod = h.pod("web").expect("still draining");
    assert_eq!(pod.status.phase, "Running");
    assert!(pod.metadata.deletion_timestamp.is_some());
    let c = status_of(&pod, "app").unwrap();
    assert_eq!(c.container_id, id);
    assert!(c.state.running.is_some() && c.ready);
    for ty in ["Ready", "ContainersReady"] {
        let cond = pod
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == ty)
            .unwrap();
        assert_eq!(cond.status, "True");
    }
    wait_until(
        "hook starts after runtime list",
        Duration::from_secs(20),
        || !h.ops_matching("exec app /bin/drain").is_empty(),
    )
    .await;
    hold_ready(
        &h,
        "True",
        Duration::from_secs(3),
        "unprobed terminating pod stays Ready=True during preStop drain",
    )
    .await;
    wait_removed(&h).await;
    let history = h.api.history::<v1::Pod>("default", "web");
    let final_pod = history.last().expect("final pod status before delete");
    assert_eq!(condition(final_pod, "Ready").as_deref(), Some("False"));
    assert_eq!(
        condition(final_pod, "ContainersReady").as_deref(),
        Some("False")
    );
    h.kubelet.shutdown().await;
}

/// Upstream `[NodeConformance]`: "should execute readiness probe while in
/// preStop, but not liveness" — on liveness failure restart, only liveness
/// and startup probes for that exact container ID stop before `preStop`;
/// readiness keeps probing and updating pod status during `preStop`, then
/// stops and flips `ready = false` once `stop_container` confirms exit.
#[tokio::test(start_paused = true)]
async fn liveness_failure_keeps_readiness_probing_during_pre_stop_without_liveness() {
    let h = Harness::start().await;
    let (healthy, live) = flags();
    let (ready_ok, live_ok) = (Arc::clone(&healthy), Arc::clone(&live));
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |argv| {
            let ok = |b: &AtomicBool| i32::from(!b.load(Ordering::SeqCst));
            match argv.first().map(String::as_str) {
                Some("/bin/ready") => (Duration::ZERO, ok(&ready_ok), String::new()),
                Some("/bin/live") => (Duration::ZERO, ok(&live_ok), String::new()),
                _ => (Duration::from_secs(20), 0, String::new()),
            }
        }),
    );

    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["/bin/ready"], 1, 1));
    c.liveness_probe = Some(exec_probe(&["/bin/live"], 1, 1));
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["/bin/drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod("web", vec![c]);
    p.spec.termination_grace_period_seconds = Some(30);
    h.create_pod(&p);
    wait_ready(&h, "True", "initial ready").await;

    // Trigger liveness failure (readiness still healthy): preStop starts.
    live.store(false, Ordering::SeqCst);
    wait_until("preStop running", Duration::from_secs(15), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
    let live_execs_at_pre_stop = h.ops_matching("exec app /bin/live").len();

    // Readiness continues probing and updating pod status while in preStop.
    healthy.store(false, Ordering::SeqCst);
    wait_ready(&h, "False", "unready during liveness-triggered preStop").await;
    assert!(
        !status_of(&h.pod("web").expect("pod"), "app")
            .expect("app")
            .ready
    );
    assert!(
        h.ops_matching("stop app#0").is_empty(),
        "container must still be in preStop"
    );

    healthy.store(true, Ordering::SeqCst);
    wait_ready(&h, "True", "ready again during liveness-triggered preStop").await;
    assert!(
        status_of(&h.pod("web").expect("pod"), "app")
            .expect("app")
            .ready
    );
    assert!(
        h.ops_matching("stop app#0").is_empty(),
        "container must still be in preStop"
    );
    assert_eq!(
        h.ops_matching("exec app /bin/live").len(),
        live_execs_at_pre_stop,
        "liveness probe must NOT fire during preStop"
    );

    // Restore liveness before restart so attempt #1 comes up healthy.
    live.store(true, Ordering::SeqCst);
    wait_until("attempt #0 stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    wait_until(
        "restarted attempt #1 ready",
        Duration::from_secs(30),
        || {
            h.pod("web")
                .and_then(|p| status_of(&p, "app").cloned())
                .is_some_and(|s| s.restart_count == 1 && s.ready)
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

/// Container-ID-scoped `stop_liveness_and_startup_for_id` halts only the
/// targeted attempt's liveness/startup workers while keeping its readiness
/// worker running, and never touches another attempt of the same
/// `(pod_uid, container_name)`.
#[tokio::test(start_paused = true)]
async fn stop_liveness_and_startup_for_id_is_scoped_to_exact_container_id() {
    use rk_kubelet::fake::{FakeImages, FakeRuntime};
    use rk_kubelet::probes::{ProbeKind, ProbeManager, ProbeState, ProbeTarget};
    use rk_kubelet::runtime::{ContainerConfig, PodRuntime, SandboxConfig, container_id};

    let healthy = Arc::new(AtomicBool::new(true));
    let clock: rk_kubelet::clock::SharedClock = Arc::new(rk_kubelet::clock::SystemClock);
    let rt = Arc::new(FakeRuntime::new(clock));
    {
        let h = Arc::clone(&healthy);
        rt.script(
            "app",
            ContainerScript::default().with_exec(move |_| {
                let code = i32::from(!h.load(Ordering::SeqCst));
                (Duration::ZERO, code, String::new())
            }),
        );
    }
    rt.create_sandbox(&SandboxConfig {
        pod_uid: "uid-1".to_owned(),
        name: "p".to_owned(),
        namespace: "ns".to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    let id0 = rt.start_container_out_of_band("uid-1", "p", "ns", "app", "busybox");
    let id1 = container_id("uid-1", "app", 1);
    rt.create_container(&ContainerConfig {
        pod_uid: "uid-1".to_owned(),
        pod_name: "p".to_owned(),
        pod_namespace: "ns".to_owned(),
        name: "app".to_owned(),
        attempt: 1,
        id: id1.clone(),
        image: FakeImages::image_ref("busybox"),
        argv: vec!["/bin/entry".to_owned()],
        working_dir: "/".to_owned(),
        log_path: "/fake/logs/uid-1/app-1.log".to_owned(),
        ..ContainerConfig::default()
    })
    .await
    .expect("create attempt 1");
    rt.start_container(&id1).await.expect("start attempt 1");
    assert_ne!(id0, id1);

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let m = ProbeManager::new(tx);
    let mut c = container("app");
    c.liveness_probe = Some(exec_probe(&["live"], 1, 1));
    c.readiness_probe = Some(exec_probe(&["ready"], 1, 1));
    let mk_target = |id: &str| ProbeTarget {
        pod_uid: "uid-1".to_owned(),
        container_id: id.to_owned(),
        container_name: Arc::from("app"),
        host: "127.0.0.1".to_owned(),
        running_for: Duration::ZERO,
        seed_started: false,
        seed_ready: false,
    };
    m.start(&rt, &c, mk_target(&id0));
    m.start(&rt, &c, mk_target(&id1));
    wait_until("both attempts healthy", Duration::from_secs(15), || {
        m.state(&id0, ProbeKind::Readiness) == Some(ProbeState::Success)
            && m.state(&id1, ProbeKind::Readiness) == Some(ProbeState::Success)
            && m.state(&id0, ProbeKind::Liveness) == Some(ProbeState::Success)
            && m.state(&id1, ProbeKind::Liveness) == Some(ProbeState::Success)
    })
    .await;

    m.stop_liveness_and_startup_for_id(&id0);
    m.stop_liveness_and_startup_for_id(&id0);
    m.stop_liveness_and_startup_for_id("nonexistent-id");
    assert_eq!(m.running_kinds(&id0), vec![ProbeKind::Readiness]);
    let id1_kinds = m.running_kinds(&id1);
    assert!(
        id1_kinds.contains(&ProbeKind::Liveness) && id1_kinds.contains(&ProbeKind::Readiness),
        "sibling attempt must remain untouched: {id1_kinds:?}"
    );
    while rx.try_recv().is_ok() {}

    healthy.store(false, Ordering::SeqCst);
    wait_until(
        "id0 unready and id1 liveness failed",
        Duration::from_secs(15),
        || {
            m.state(&id0, ProbeKind::Readiness) == Some(ProbeState::Failure)
                && m.state(&id1, ProbeKind::Liveness) == Some(ProbeState::Failure)
        },
    )
    .await;
    assert_eq!(
        m.state(&id0, ProbeKind::Liveness),
        Some(ProbeState::Success)
    );
    assert_eq!(m.unhealthy(&id0), None);
    assert_eq!(m.unhealthy(&id1), Some(ProbeKind::Liveness));
    let mut id0_evs = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if ev.container_id == id0 {
            id0_evs.push(ev);
        }
    }
    assert!(
        !id0_evs.is_empty() && id0_evs.iter().all(|e| e.kind == ProbeKind::Readiness),
        "only readiness events should fire for id0: {id0_evs:?}"
    );

    healthy.store(true, Ordering::SeqCst);
    wait_until("id0 readiness recovers", Duration::from_secs(15), || {
        m.state(&id0, ProbeKind::Readiness) == Some(ProbeState::Success)
    })
    .await;
    m.stop_all();
}
