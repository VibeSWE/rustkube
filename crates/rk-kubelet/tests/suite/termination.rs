//! Graceful termination: `preStop` bounded by the grace period, `SIGTERM`,
//! `SIGKILL` escalation, final status and API deletion.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{ContainerScript, ListingStep};
use rk_kubelet::node_shutdown::{
    ChannelShutdownSource, NodeShutdownConfig, NodeShutdownHandle, NodeShutdownPhase,
};
use tokio::sync::mpsc;

use crate::harness::{Harness, config, container, exec_handler, pod, wait_until};

pub fn with_pre_stop(mut c: v1::Container, cmd: &[&str]) -> v1::Container {
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(cmd),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    c
}

pub async fn running(h: &Harness, name: &str) {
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
/// its retry still owes the `preStop` hook and gets the full grace (upstream
/// `pod_workers.go:1288-1315,1336-1339` retries `SyncTerminatingPod` with
/// the current effective grace; `kuberuntime_container.go:889-915` runs
/// the hook and deducts its time). The pod's listing fails across at least
/// one retry: no container is touched meanwhile, then the first real kill
/// runs the hook and gives the app the whole grace less the hook, not the
/// 2 s retry minimum.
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
    // The attempt's full 30 s grace less the 3 s hook — never the 2 s
    // retry minimum.
    assert_eq!(stop_grace(&stop[0].op), 27, "{:?}", stop[0]);
    assert!(stop[0].at.duration_since(exec[0].at) >= Duration::from_secs(3));
    assert_eq!(
        h.ops_matching("exited app#0")
            .first()
            .map(|o| o.op.as_str()),
        Some("exited app#0 code=143")
    );
    h.kubelet.shutdown().await;
}

pub type Armed = (Harness, String, NodeShutdownHandle, mpsc::Sender<bool>);

/// A kubelet with graceful node shutdown armed (30 s, 10 s for critical
/// pods: regular pods get a 20 s group grace), running `web` (one `app`
/// container ignoring `SIGTERM` whose `preStop` takes 1 s) with `grace`.
pub async fn shutdown_armed_web(grace: i64) -> Armed {
    let mut p = pod(
        "web",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(grace);
    shutdown_armed(&p, &[("app", 1)]).await
}

/// `SIGTERM` ignored, every exec taking `secs`.
pub fn draining(secs: u64) -> ContainerScript {
    ContainerScript::default()
        .ignoring_sigterm()
        .with_exec(move |_| (Duration::from_secs(secs), 0, String::new()))
}

/// [`shutdown_armed_web`] for pod `p` (named `web`), each `(container,
/// seconds)` of `hooks` scripted with [`draining`].
pub async fn shutdown_armed(p: &v1::Pod, hooks: &[(&str, u64)]) -> Armed {
    let scripts = hooks
        .iter()
        .map(|&(name, secs)| (name, draining(secs)))
        .collect();
    shutdown_armed_with(
        p,
        scripts,
        NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10)),
    )
    .await
}

/// [`shutdown_armed`] with explicit container `scripts` and shutdown config.
pub async fn shutdown_armed_with(
    p: &v1::Pod,
    scripts: Vec<(&str, ContainerScript)>,
    shutdown: NodeShutdownConfig,
) -> Armed {
    let mut cfg = config();
    cfg.node_shutdown = shutdown;
    let h = Harness::start_with(cfg).await;
    for (name, script) in scripts {
        h.rt.script(name, script);
    }
    let uid = h.create_pod(p).metadata.uid.clone();
    running(&h, "web").await;
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    wait_until("shutdown armed", Duration::from_secs(30), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;
    (h, uid, handle, tx)
}

/// Grace seconds of a `stop <name> grace=<n>s` op.
pub fn stop_grace(op: &str) -> u64 {
    op.rsplit("grace=")
        .next()
        .and_then(|g| g.strip_suffix('s'))
        .and_then(|g| g.parse().ok())
        .expect("a stop op carries its grace")
}

fn untouched(h: &Harness) -> bool {
    h.ops_matching("exec app /bin/drain").is_empty() && h.ops_matching("stop app#0").is_empty()
}

/// Audit F349-1: a node shutdown replacing a deletion kill that is still
/// waiting on its container inventory keeps the `preStop` obligation (no
/// hook was dispatched), also when the replacement's inventory fails too.
/// Once listing recovers the hook runs once, before the stop, which gets
/// the full 20 s group grace less the hook's 1 s.
#[tokio::test(start_paused = true)]
async fn a_shutdown_replacing_a_kill_still_waiting_on_its_inventory_keeps_the_hook() {
    let (h, uid, _handle, tx) = shutdown_armed_web(300).await;
    let failed = h.rt.list_containers_failures();
    h.rt.script_container_listing(
        &uid,
        &[
            ListingStep::Fail,
            ListingStep::Pending(Duration::from_secs(120)),
            ListingStep::Fail,
        ],
    );
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("retried inventory pending", Duration::from_secs(30), || {
        h.rt.list_containers_failures() >= failed + 2
    })
    .await;
    assert!(untouched(&h), "{:?}", h.rt.op_names());
    tx.send(true).await.expect("announce");
    wait_until(
        "replacement inventory failed",
        Duration::from_secs(10),
        || h.rt.list_containers_failures() >= failed + 3,
    )
    .await;
    assert!(untouched(&h), "{:?}", h.rt.op_names());

    wait_until("stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    let exec = h.ops_matching("exec app /bin/drain");
    assert_eq!(
        exec.len(),
        1,
        "preStop skipped after a shutdown replaced a kill waiting on its inventory: {:?}",
        h.rt.op_names()
    );
    let stop = h.ops_matching("stop app#0");
    assert!(exec[0].at <= stop[0].at);
    assert_eq!(
        stop_grace(&stop[0].op),
        19,
        "want the 20 s group grace less the hook: {:?}",
        stop[0]
    );
    h.kubelet.shutdown().await;
}

/// Audit F349-1, the other side: a shutdown arriving while the hook already
/// runs re-kills with the group grace and never runs it again.
#[tokio::test(start_paused = true)]
async fn a_shutdown_during_pre_stop_never_reruns_the_hook() {
    let (h, _uid, _handle, tx) = shutdown_armed_web(300).await;
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::from_secs(60), 0, String::new())),
    );
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("preStop running", Duration::from_secs(10), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
    tx.send(true).await.expect("announce");
    wait_until("capped re-kill", Duration::from_secs(10), || {
        h.op_index("stop app#0 grace=20s").is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        h.ops_matching("exec app /bin/drain").len(),
        1,
        "hook re-run: {:?}",
        h.rt.op_names()
    );
    assert_eq!(h.ops_matching("stop app#0").len(), 1);
    h.kubelet.shutdown().await;
}

/// Audit F349-2: a retried disruption kill takes the effective grace
/// computed at its dispatch (upstream `pod_workers.go:1000-1039`). A node
/// shutdown's kill (20 s group grace) fails its inventory; a DELETE with an
/// 8 s grace arrives during the back-off and is observed while listing
/// still fails. After recovery the hook runs once and the stop gets the 8 s
/// less the hook, not the shutdown's 20 s.
#[tokio::test(start_paused = true)]
async fn a_shorter_delete_grace_bounds_a_retried_disruption_kill() {
    let (h, uid, _handle, tx) = shutdown_armed_web(60).await;
    let failed = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    tx.send(true).await.expect("announce");
    wait_until(
        "shutdown kill inventory failed",
        Duration::from_secs(10),
        || h.rt.list_containers_failures() > failed,
    )
    .await;
    h.api
        .delete::<v1::Pod>("default", "web", Some(8))
        .expect("delete");
    let seen = h.rt.list_containers_failures();
    wait_until(
        "retry failed after the DELETE",
        Duration::from_secs(10),
        || h.rt.list_containers_failures() > seen,
    )
    .await;
    assert!(untouched(&h), "{:?}", h.rt.op_names());
    h.rt.fail_container_listing_of(&uid, false);

    wait_until("stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(
        h.ops_matching("exec app /bin/drain").len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    let stop = &h.ops_matching("stop app#0")[0];
    let g = stop_grace(&stop.op);
    assert_eq!(
        g, 7,
        "the stop grace uses the newer, shorter DELETE grace computed at dispatch: {stop:?}"
    );
    h.kubelet.shutdown().await;
}

/// `web` with containers `a` (`preStop` `/bin/drain-a`) and `b`
/// (`/bin/drain-b`), with `grace`.
fn two_app_pod(grace: i64) -> v1::Pod {
    let mut p = pod(
        "web",
        vec![
            with_pre_stop(container("a"), &["/bin/drain-a"]),
            with_pre_stop(container("b"), &["/bin/drain-b"]),
        ],
    );
    p.spec.termination_grace_period_seconds = Some(grace);
    p
}

/// Audit F349-R2-1: `preStop` is owed per container. Two apps with a 300 s
/// grace are deleted with `b`'s `Killing` event write held: since F-349
/// r4 the event never delays a kill, so both hooks are dispatched at once
/// (`a`'s long, `b`'s short). A 20 s node shutdown then replaces the kill,
/// optionally after its own inventory failed: neither hook runs again;
/// each runs exactly once, before its stop (upstream evaluates each
/// running container separately, `kuberuntime_container.go:895-898,
/// 932-961`; the claim is per container ID in the worker).
async fn each_container_keeps_its_own_hook(replacement_inventory_fails: bool) {
    let (h, uid, _handle, tx) = shutdown_armed(&two_app_pod(300), &[("a", 60), ("b", 1)]).await;
    h.api
        .hold_event_create("Stopping container b", Duration::from_secs(120));
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("both hooks dispatched", Duration::from_secs(10), || {
        !h.ops_matching("exec a /bin/drain-a").is_empty()
            && !h.ops_matching("exec b /bin/drain-b").is_empty()
    })
    .await;
    assert!(
        h.ops_matching("stop a#0").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    if replacement_inventory_fails {
        h.rt.script_container_listing(&uid, &[ListingStep::Fail]);
    }
    tx.send(true).await.expect("announce");
    wait_until("both stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop a#0").is_empty() && !h.ops_matching("stop b#0").is_empty()
    })
    .await;
    if replacement_inventory_fails {
        assert_eq!(h.rt.listing_steps_left(&uid), 0);
    }
    for name in ["a", "b"] {
        let exec = h.ops_matching(&format!("exec {name} /bin/drain-{name}"));
        assert_eq!(
            exec.len(),
            1,
            "preStop of {name} ran {} times: {:?}",
            exec.len(),
            h.rt.op_names()
        );
        let stop = h.ops_matching(&format!("stop {name}#0"));
        assert!(exec[0].at <= stop[0].at, "{name}: hook after its stop");
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_kill_runs_each_owed_hook_once() {
    each_container_keeps_its_own_hook(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_kill_whose_inventory_failed_runs_each_owed_hook_once() {
    each_container_keeps_its_own_hook(true).await;
}

/// Audit F349-R2-2: the grace of a retried kill is computed at dispatch,
/// after its inventory succeeded. A drain's kill (20 s group grace) of a
/// 60 s pod fails its inventory; the retry's inventory takes 2 s, during
/// which a DELETE with `delete_grace` reaches the kubelet. Returns the
/// `preStop` runs and the stop grace.
async fn grace_of_a_retry_after_a_slow_inventory(
    delete_grace: i64,
    finalizer: bool,
) -> (usize, u64) {
    let (h, uid, _handle, tx) = shutdown_armed_web(60).await;
    if finalizer {
        let mut p = h.pod("web").expect("pod");
        p.metadata.finalizers.push("example.com/hold".to_owned());
        h.api.force_update(&p).expect("finalizer");
    }
    h.rt.script_container_listing(
        &uid,
        &[ListingStep::Fail, ListingStep::Slow(Duration::from_secs(2))],
    );
    tx.send(true).await.expect("announce");
    wait_until("retried inventory pending", Duration::from_secs(10), || {
        h.rt.listing_steps_left(&uid) == 0
    })
    .await;
    assert!(untouched(&h), "{:?}", h.rt.op_names());
    h.api
        .delete::<v1::Pod>("default", "web", Some(delete_grace))
        .expect("delete");
    wait_until("stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    let out = (
        h.ops_matching("exec app /bin/drain").len(),
        stop_grace(&h.ops_matching("stop app#0")[0].op),
    );
    h.kubelet.shutdown().await;
    out
}

#[tokio::test(start_paused = true)]
async fn a_delete_during_a_slow_retry_inventory_sets_the_dispatched_grace() {
    assert_eq!(
        grace_of_a_retry_after_a_slow_inventory(5, false).await,
        (1, 4),
        "want one preStop and the 5 s DELETE grace less the 1 s hook"
    );
}

#[tokio::test(start_paused = true)]
async fn a_zero_grace_delete_during_a_slow_retry_inventory_skips_the_hook() {
    assert_eq!(
        grace_of_a_retry_after_a_slow_inventory(0, true).await,
        (0, 2),
        "want no preStop and the 2 s stop minimum"
    );
}

/// Audit F349-R2-3: whether a hook ran is kept apart from whether a stop
/// was sent. A 20 s node shutdown replaces a deletion kill during `preStop`
/// (before any stop) and the replacement's inventory fails: after the 1 s
/// back-off the retry stops `app` with the full 20 s group grace, without
/// rerunning the hook, and no `SIGKILL` comes early.
#[tokio::test(start_paused = true)]
async fn a_failed_replacement_inventory_after_pre_stop_keeps_the_shutdown_grace() {
    let (h, uid, _handle, tx) = shutdown_armed_web(300).await;
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::from_secs(60), 0, String::new())),
    );
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("preStop running", Duration::from_secs(10), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
    h.rt.script_container_listing(&uid, &[ListingStep::Fail]);
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(h.rt.listing_steps_left(&uid), 0);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        h.ops_matching("exec app /bin/drain").len(),
        1,
        "hook re-run: {:?}",
        h.rt.op_names()
    );
    let stop = &h.ops_matching("stop app#0")[0];
    let g = stop_grace(&stop.op);
    assert!(
        (18..=20).contains(&g),
        "stop grace {g}s after a failed replacement inventory, want the 20 s group grace: {stop:?}"
    );
    let early = h
        .ops_matching("sigkill")
        .iter()
        .any(|o| o.at.duration_since(announced) < Duration::from_secs(15));
    assert!(
        !early,
        "SIGKILL before the shutdown grace: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Audit F349-R2-5: a positive grace always offers an owed hook its attempt
/// (upstream `kuberuntime_container.go:784-810,895-898`). A deletion with a
/// 1 s grace whose first inventory fails: the retry (after the 1 s
/// back-off) still runs the immediate hook once, before the stop.
#[tokio::test(start_paused = true)]
async fn a_one_second_grace_still_runs_the_hook_after_a_failed_inventory() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|_| (Duration::ZERO, 0, String::new())),
    );
    let mut p = pod(
        "web",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid.clone();
    running(&h, "web").await;
    h.rt.script_container_listing(&uid, &[ListingStep::Fail]);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(h.rt.listing_steps_left(&uid), 0);
    let exec = h.ops_matching("exec app /bin/drain");
    assert_eq!(
        exec.len(),
        1,
        "preStop skipped for a positive 1 s grace after a failed inventory: {:?}",
        h.rt.op_names()
    );
    let stop = &h.ops_matching("stop app#0")[0];
    assert!(exec[0].at <= stop.at);
    assert_eq!(stop.op, "stop app#0 grace=2s");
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
