//! F-349 r4: a termination's kill attempts take upstream's effective grace
//! (`pod_workers.go:1000-1039`): a DURATION folded at dispatch from the
//! deletion grace, the eviction override and the node-shutdown override
//! (group grace capped by the spec grace, `nodeshutdown_manager.go:150-159`);
//! a strictly shorter one replaces a pending inventory or a running kill
//! and interrupts the inventory back-off for one prompt attempt; the
//! `Killing` event never delays a kill; and a container's `preStop` runs at
//! most once across every graceful kill of its worker.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{ContainerScript, ListingStep};
use rk_kubelet::node_shutdown::NodeShutdownConfig;

use crate::harness::{Harness, container, pod, wait_until};
use crate::termination::{
    draining, running, shutdown_armed, shutdown_armed_web, shutdown_armed_with, stop_grace,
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
/// re-stopped with 20 s at once, the hook is not re-run, and the pod stays
/// `Succeeded`.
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
            ("proxy", draining(60)),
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
        h.op_index("stop proxy#0 grace=20s").is_some()
    })
    .await;
    assert_eq!(
        h.ops_matching("exec proxy /bin/drain").len(),
        1,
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
