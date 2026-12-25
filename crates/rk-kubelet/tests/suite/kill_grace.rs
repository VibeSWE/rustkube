//! F-349 r4: a termination's kill attempts take upstream's effective grace
//! (`pod_workers.go:1000-1039`): a DURATION folded at dispatch from the
//! deletion grace, the eviction override and the node-shutdown override
//! (group grace capped by the spec grace, `nodeshutdown_manager.go:150-159`);
//! a strictly shorter one replaces a pending inventory or a running kill
//! and interrupts the inventory back-off for one prompt attempt; the
//! `Killing` event never delays a kill; and a container's `preStop` runs to
//! its end at most once across every graceful kill of its worker (one cut
//! off by a shorter grace starts over, upstream v1.38).

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::WorkerStage;
use rk_kubelet::fake::{ContainerScript, ListingStep};
use rk_kubelet::node_shutdown::NodeShutdownConfig;

use crate::harness::{Harness, container, pod, wait_until};
use crate::termination::{
    blocking_once, running, shutdown_armed, shutdown_armed_web, shutdown_armed_with, stop_grace,
    with_pre_stop,
};

/// Every exec (the `preStop` hook) returns at once; `SIGTERM` is honoured.
fn immediate() -> ContainerScript {
    ContainerScript::default().with_exec(|_| (Duration::ZERO, 0, String::new()))
}

fn web(grace: i64) -> v1::Pod {
    let mut p = pod(
        "web",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(grace);
    p
}

/// Audit F349-R3-1: the `Killing` event is delivered off the kill path
/// (upstream's recorder queues it), so a slow event write never eats the
/// hook's budget, which starts when the kill is dispatched. A 1 s grace,
/// one failed inventory and a `Killing` event write held for 2 s: the
/// immediate hook still runs once, before the 2 s minimum stop.
#[tokio::test(start_paused = true)]
async fn a_slow_killing_event_never_eats_the_hook_grace() {
    let h = Harness::start().await;
    h.rt.script("app", immediate());
    let uid = h.create_pod(&web(1)).metadata.uid.clone();
    running(&h, "web").await;
    h.api
        .hold_event_create("Stopping container app", Duration::from_secs(2));
    h.rt.script_container_listing(&uid, &[ListingStep::Fail]);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    let exec = h.ops_matching("exec app /bin/drain");
    assert_eq!(
        exec.len(),
        1,
        "preStop lost to a slow Killing event: {:?}",
        h.rt.op_names()
    );
    let stop = &h.ops_matching("stop app#0")[0];
    assert!(exec[0].at <= stop.at);
    assert_eq!(stop.op, "stop app#0 grace=2s");
    h.kubelet.shutdown().await;
}

/// Audit F349-R3-2: a strictly shorter grace replaces a pending inventory
/// whatever time it already took (durations, not deadlines). A 25 s pod's
/// retried inventory hangs; 6 s later a 20 s node shutdown arrives: the
/// kubelet lists again at once and stops `app` with 20 s less the 1 s hook.
#[tokio::test(start_paused = true)]
async fn a_late_shorter_shutdown_replaces_a_pending_inventory() {
    let (h, uid, _handle, tx) = shutdown_armed(&web(25), &[("app", 1)]).await;
    h.rt.script_container_listing(
        &uid,
        &[
            ListingStep::Fail,
            ListingStep::Pending(Duration::from_secs(90)),
        ],
    );
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("retried inventory pending", Duration::from_secs(10), || {
        h.rt.listing_steps_left(&uid) == 0
    })
    .await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(
        h.ops_matching("exec app ").is_empty() && h.ops_matching("stop app#0").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until(
        "stopped promptly after the shorter shutdown",
        Duration::from_secs(10),
        || !h.ops_matching("stop app#0").is_empty(),
    )
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(stop_grace(&stop.op), 19, "{stop:?}");
    assert!(stop.at.duration_since(announced) < Duration::from_secs(3));
    h.kubelet.shutdown().await;
}

/// Audit F349-R3-3: a newly accepted shutdown interrupts the inventory
/// back-off for one prompt attempt. A 300 s deletion fails six
/// inventories (back-off now 30 s); the runtime recovers and a 10 s
/// shutdown group starts: the immediate hook and the stop come within the
/// group, not after the 30 s back-off.
#[tokio::test(start_paused = true)]
async fn a_shutdown_interrupts_a_long_inventory_backoff() {
    let (h, uid, _handle, tx) = shutdown_armed_with(
        &web(300),
        vec![("app", immediate())],
        NodeShutdownConfig::new(Duration::from_secs(20), Duration::from_secs(10)),
    )
    .await;
    h.rt.script_container_listing(&uid, &[ListingStep::Fail; 6]);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("six failed inventories", Duration::from_secs(60), || {
        h.rt.listing_steps_left(&uid) == 0
    })
    .await;
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until(
        "stopped within the 10 s shutdown group",
        Duration::from_secs(10),
        || !h.ops_matching("stop app#0").is_empty(),
    )
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(stop.op, "stop app#0 grace=10s");
    assert!(stop.at.duration_since(announced) < Duration::from_secs(10));
    h.kubelet.shutdown().await;
}

/// Audit F349-R3-4: a finished Job whose native sidecar is still being torn
/// down takes a shutdown cap (upstream `pod_workers.go:886-933`,
/// `nodeshutdown_manager.go:150-163`) and keeps its result. The sidecar's
/// 60 s `preStop` runs (300 s grace) when a 20 s shutdown arrives: it is
/// killed again with 20 s at once, the cut-off hook starts over, and the pod
/// stays `Succeeded`.
#[tokio::test(start_paused = true)]
async fn a_finished_jobs_sidecar_takes_a_shutdown_cap() {
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![with_pre_stop(
        v1::Container {
            restart_policy: Some("Always".to_owned()),
            ..container("proxy")
        },
        &["/bin/drain"],
    )];
    p.spec.termination_grace_period_seconds = Some(300);
    let (h, _uid, _handle, tx) = shutdown_armed_with(
        &p,
        vec![
            (
                "app",
                ContainerScript::exits_after(Duration::from_secs(10), 0),
            ),
            ("proxy", blocking_once()),
        ],
        NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10)),
    )
    .await;
    wait_until("sidecar preStop running", Duration::from_secs(30), || {
        !h.ops_matching("exec proxy /bin/drain").is_empty()
    })
    .await;
    tx.send(true).await.expect("announce");
    wait_until("capped sidecar re-kill", Duration::from_secs(10), || {
        h.op_index("stop proxy#0 grace=19s").is_some()
    })
    .await;
    assert_eq!(
        h.ops_matching("exec proxy /bin/drain").len(),
        2,
        "{:?}",
        h.rt.op_names()
    );
    wait_until("teardown done", Duration::from_secs(60), || {
        h.op_index("stop_sandbox").is_some()
    })
    .await;
    let p = h.pod("web").expect("a finished Job is kept");
    assert_eq!(p.status.phase, "Succeeded", "{:?}", p.status);
    h.kubelet.shutdown().await;
}

/// Audit F349-R3-5: the shutdown override is the group grace capped by the
/// SPEC grace, independently of a longer DELETE grace, and the kill takes
/// the minimum (upstream `nodeshutdown_manager.go:150-159`,
/// `pod_workers.go:1014-1029`). A 5 s pod deleted with 60 s fails its
/// inventories while a 20 s shutdown arrives: min(60, 20, 5) less the 1 s
/// hook = 4 s.
#[tokio::test(start_paused = true)]
async fn a_longer_delete_never_lifts_the_spec_cap_of_a_shutdown() {
    let (h, uid, _handle, tx) = shutdown_armed_web(5).await;
    let failed = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    h.api
        .delete::<v1::Pod>("default", "web", Some(60))
        .expect("delete");
    wait_until("first inventory failed", Duration::from_secs(10), || {
        h.rt.list_containers_failures() > failed
    })
    .await;
    tx.send(true).await.expect("announce");
    // Two more failed attempts: the worker has taken the shutdown request.
    let seen = h.rt.list_containers_failures();
    wait_until("shutdown observed", Duration::from_secs(30), || {
        h.rt.list_containers_failures() >= seen + 2
    })
    .await;
    assert!(
        h.ops_matching("exec app ").is_empty() && h.ops_matching("stop app#0").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(
        stop_grace(&stop.op),
        4,
        "want min(60 s DELETE, 20 s group, 5 s spec) less the 1 s hook: {stop:?}"
    );
    h.kubelet.shutdown().await;
}

/// Audit F349-R3-6: one hook claim per container ID across every graceful
/// kill of the worker. An image change restarts `app` (3 s `preStop`) but
/// its stop fails; a DELETE arrives during the hook and the termination's
/// first inventory fails. The termination never runs `app#0`'s hook again.
#[tokio::test(start_paused = true)]
async fn a_failed_restart_stop_never_reruns_the_hook_at_termination() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|_| (Duration::from_secs(3), 0, String::new())),
    );
    let uid = h.create_pod(&web(30)).metadata.uid.clone();
    running(&h, "web").await;
    h.rt.fail_stops("app", 1);
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("image change");
    wait_until("restart preStop running", Duration::from_secs(30), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
    h.rt.script_container_listing(
        &uid,
        &[
            ListingStep::Slow(Duration::ZERO),
            ListingStep::Slow(Duration::ZERO),
            ListingStep::Fail,
        ],
    );
    h.api
        .delete::<v1::Pod>("default", "web", Some(30))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    let ops = h.rt.op_names();
    // Only `app#0`'s hooks: a started `app#1` would own its own.
    let cut = ops
        .iter()
        .position(|o| o.starts_with("start app#1"))
        .unwrap_or(ops.len());
    let hooks = ops
        .iter()
        .take(cut)
        .filter(|o| o.starts_with("exec app /bin/drain"))
        .count();
    assert_eq!(
        hooks, 1,
        "app#0's preStop re-run after its failed restart stop: {ops:?}"
    );
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-1: a newly consumed shutdown request gets a failed kill
/// one prompt retry even when its effective grace is unchanged (upstream
/// queues the new kill, `pod_workers.go:988-1003,1240-1248,1550-1565`). A
/// 5 s pod already deleting fails six inventories (back-off now 30 s); the
/// runtime recovers and the default 20 s shutdown group (capped to the 5 s
/// spec grace) starts: the hook and the 5 s stop come at once.
#[tokio::test(start_paused = true)]
async fn a_shutdown_retries_a_failed_kill_at_once_with_an_unchanged_grace() {
    let (h, uid, _handle, tx) = shutdown_armed_with(
        &web(5),
        vec![("app", immediate())],
        NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10)),
    )
    .await;
    h.rt.script_container_listing(&uid, &[ListingStep::Fail; 6]);
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("six failed inventories", Duration::from_secs(60), || {
        h.rt.listing_steps_left(&uid) == 0
    })
    .await;
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until(
        "stopped well inside the 20 s shutdown group",
        Duration::from_secs(10),
        || !h.ops_matching("stop app#0").is_empty(),
    )
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(stop.op, "stop app#0 grace=5s");
    assert!(stop.at.duration_since(announced) < Duration::from_secs(3));
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-2: a failed `preStop` never waits on the event sink
/// before `SIGTERM` (the warning is queued, upstream
/// `client-go/tools/record/event.go:460-478`; the stop budget counts hook
/// time only, `kuberuntime_container.go:895-915`). A 10 s shutdown kill of
/// a 30 s pod fails its first inventory; its hook then exits 1 at once
/// while the `FailedPreStopHook` write is held 15 s: the stop still comes
/// promptly with the whole 10 s.
#[tokio::test(start_paused = true)]
async fn a_slow_failed_hook_event_never_delays_sigterm() {
    let (h, uid, _handle, tx) = shutdown_armed_with(
        &web(30),
        vec![(
            "app",
            ContainerScript::default().with_exec(|_| (Duration::ZERO, 1, String::new())),
        )],
        NodeShutdownConfig::new(Duration::from_secs(20), Duration::from_secs(10)),
    )
    .await;
    h.rt.script_container_listing(&uid, &[ListingStep::Fail]);
    h.api
        .hold_event_create("PreStopHook failed", Duration::from_secs(15));
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until("stopped", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(
        stop.op, "stop app#0 grace=10s",
        "SIGTERM waited on a slow FailedPreStopHook write: {stop:?}"
    );
    assert!(stop.at.duration_since(announced) < Duration::from_secs(5));
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-4: events are correlated and written serially in call
/// order (upstream `client-go/tools/record/event.go:281-286,399-428`), so
/// a delayed repeat never lands after a later one. Two failed stops make
/// three `Killing` events for `app`; the count-2 patch is held 5 s while
/// the count-3 repeat comes 4 s after it: the stored event ends at 3.
#[tokio::test(start_paused = true)]
async fn delayed_killing_repeats_never_move_the_event_count_backwards() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(1);
    h.create_pod(&p);
    running(&h, "web").await;
    h.rt.fail_stops("app", 2);
    h.api.hold_event_patch(
        &["{\"count\":2,", "Stopping container app"],
        Duration::from_secs(5),
    );
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.ops_matching("stop_failed app#0").len(), 2);
    let ev = h
        .events()
        .into_iter()
        .find(|e| e.reason == "Killing" && e.message == "Stopping container app")
        .expect("Killing event");
    assert_eq!(ev.count, 3, "Killing count moved backwards: {ev:?}");
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-4, ordering: a `FailedPreStopHook` warning is never
/// stored before the `Killing` event of the same kill. The `Killing`
/// create is held 5 s and the hook fails at once.
#[tokio::test(start_paused = true)]
async fn a_failed_pre_stop_hook_event_never_precedes_its_killing() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|_| (Duration::ZERO, 1, String::new())),
    );
    h.create_pod(&web(30));
    running(&h, "web").await;
    h.api
        .hold_event_create("Stopping container app", Duration::from_secs(5));
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let evs = h.events();
    let rv = |reason: &str| {
        evs.iter()
            .find(|e| e.reason == reason && e.involved_object.name == "web")
            .and_then(|e| e.metadata.resource_version.parse::<u64>().ok())
    };
    let (killing, failed) = (rv("Killing"), rv("FailedPreStopHook"));
    assert!(killing.is_some() && failed.is_some(), "{evs:?}");
    assert!(
        killing < failed,
        "FailedPreStopHook stored before its Killing: {evs:?}"
    );
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-5: a termination replacing a partly dispatched restart
/// still owes every hook not yet run. Two apps; only `a`'s image changes;
/// `a`'s restart hook runs but its stop fails; the DELETE arrives during
/// that hook and the termination's inventories fail at first. Once listing
/// recovers, `b`'s hook runs once and `a`'s never again, each before its
/// stop.
#[tokio::test(start_paused = true)]
async fn a_partly_dispatched_restart_hands_each_owed_hook_to_the_termination() {
    let h = Harness::start().await;
    for name in ["a", "b"] {
        h.rt.script(
            name,
            ContainerScript::default().with_exec(|_| (Duration::from_secs(3), 0, String::new())),
        );
    }
    let mut p = pod(
        "web",
        vec![
            with_pre_stop(container("a"), &["/bin/drain-a"]),
            with_pre_stop(container("b"), &["/bin/drain-b"]),
        ],
    );
    p.spec.termination_grace_period_seconds = Some(30);
    let uid = h.create_pod(&p).metadata.uid.clone();
    running(&h, "web").await;
    h.rt.fail_stops("a", 1);
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/a:2.0".to_owned();
    }
    h.api.force_update(&p).expect("image change");
    wait_until(
        "a's restart preStop running",
        Duration::from_secs(30),
        || !h.ops_matching("exec a /bin/drain-a").is_empty(),
    )
    .await;
    // Listing fails from now on: the restart's own relist and the
    // termination's first inventories.
    h.rt.fail_container_listing_of(&uid, true);
    h.api
        .delete::<v1::Pod>("default", "web", Some(30))
        .expect("delete");
    wait_until("terminating", Duration::from_secs(120), || {
        h.kubelet.stage(&uid) == Some(WorkerStage::Terminating)
    })
    .await;
    let base = h.rt.list_containers_failures();
    wait_until(
        "a termination inventory failed",
        Duration::from_secs(60),
        || h.rt.list_containers_failures() > base,
    )
    .await;
    assert!(
        h.ops_matching("exec b ").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    let ops = h.rt.op_names();
    let cut = ops
        .iter()
        .position(|o| o.starts_with("start a#1"))
        .unwrap_or(ops.len());
    for name in ["a", "b"] {
        let hook = format!("exec {name} /bin/drain-{name}");
        let hooks: Vec<usize> = ops
            .iter()
            .enumerate()
            .take(cut)
            .filter(|(_, o)| o.starts_with(&hook))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(hooks.len(), 1, "preStop of {name}: {ops:?}");
        let stop = format!("stop {name}#0");
        let last_stop = ops.iter().rposition(|o| o.starts_with(&stop));
        assert!(
            last_stop.is_some_and(|s| hooks[0] < s),
            "{name}: hook after its stop: {ops:?}"
        );
    }
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-5, the other side: a successful restart's new incarnation
/// gets its own hook when the pod is deleted.
#[tokio::test(start_paused = true)]
async fn a_restarted_incarnation_gets_its_own_hook_on_deletion() {
    let h = Harness::start().await;
    h.rt.script("app", immediate());
    h.create_pod(&web(30));
    running(&h, "web").await;
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("image change");
    wait_until("restarted", Duration::from_secs(60), || {
        h.op_index("start app#1").is_some()
    })
    .await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    let ops = h.rt.op_names();
    let started = h.op_index("start app#1").expect("app#1");
    let hooks: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| o.starts_with("exec app /bin/drain"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hooks.len(), 2, "one hook per incarnation: {ops:?}");
    let stop1 = ops
        .iter()
        .position(|o| o.starts_with("stop app#1"))
        .expect("app#1 stopped");
    assert!(
        hooks[1] > started && hooks[1] < stop1,
        "app#1's own hook: {ops:?}"
    );
    h.kubelet.shutdown().await;
}
