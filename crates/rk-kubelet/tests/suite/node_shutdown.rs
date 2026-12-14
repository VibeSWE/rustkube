//! Graceful node shutdown (KEP-2000): upstream `nodeshutdown_manager_linux_test.go`
//! / e2e_node `node_shutdown_linux_test.go` behaviour over a channel-fed
//! shutdown source.

use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::WorkerStage;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::node_shutdown::{
    ADMIT_MESSAGE, ADMIT_REASON, ChannelShutdownSource, EVENT_UNAVAILABLE, NOT_READY_MESSAGE,
    NodeShutdownConfig, NodeShutdownHandle, NodeShutdownPhase, POD_MESSAGE, POD_REASON,
    SYSTEM_CRITICAL_PRIORITY,
};

use crate::harness::{Harness, NODE, NS, condition, config, container, pod, wait_until};

fn shutdown_config() -> rk_kubelet::KubeletConfig {
    let mut c = config();
    c.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10));
    c
}

fn shutdown_pod(name: &str, priority: Option<i32>, grace: i64) -> v1::Pod {
    let mut p = pod(name, vec![container(name)]);
    p.spec.priority = priority;
    p.spec.termination_grace_period_seconds = Some(grace);
    p
}

async fn ready(h: &Harness, name: &str) {
    wait_until("pod Ready", Duration::from_secs(60), || {
        h.pod(name)
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
}

fn node_ready(h: &Harness) -> Option<(String, String)> {
    let node = h.api.get::<v1::Node>("", NODE)?;
    node.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .map(|c| (c.status.clone(), c.message.clone()))
}

async fn phase_is(handle: &NodeShutdownHandle, what: &str, f: impl Fn(&NodeShutdownPhase) -> bool) {
    wait_until(what, Duration::from_secs(120), || f(&handle.phase())).await;
}

fn assert_shutdown_failed(h: &Harness, name: &str) {
    let p = h.pod(name).expect("pod");
    assert_eq!(
        (
            p.status.phase.as_str(),
            p.status.reason.as_str(),
            p.status.message.as_str()
        ),
        ("Failed", POD_REASON, POD_MESSAGE),
        "{name}"
    );
    let d = p
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionTarget")
        .expect("DisruptionTarget");
    assert_eq!(
        (d.status.as_str(), d.reason.as_str(), d.message.as_str()),
        ("True", "TerminationByKubelet", POD_MESSAGE)
    );
}

/// `PrepareForShutdown(true)`: `Ready=False` first, regular pods (capped at
/// `period - critical`, or their own shorter grace) before critical pods
/// (capped at `critical`), every pod `Failed`/`Terminated` with a
/// `DisruptionTarget`, new pods rejected, the lock released once drained;
/// `PrepareForShutdown(false)` re-arms and the node is Ready again.
#[tokio::test(start_paused = true)]
async fn prepare_for_shutdown_drains_regular_then_critical_pods_and_cancel_rearms() {
    let h = Harness::start_with(shutdown_config()).await;
    h.create_pod(&shutdown_pod("regular", None, 30));
    h.create_pod(&shutdown_pod("short", Some(100), 5));
    h.create_pod(&shutdown_pod(
        "critical",
        Some(SYSTEM_CRITICAL_PRIORITY),
        30,
    ));
    for name in ["regular", "short", "critical"] {
        ready(&h, name).await;
    }
    let (source, tx) = ChannelShutdownSource::pair();
    let inhibits = source.inhibit_count();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    phase_is(&handle, "armed", |p| {
        matches!(p, NodeShutdownPhase::Armed(_))
    })
    .await;
    assert_eq!(inhibits.load(Ordering::SeqCst), 1);
    assert!(handle.lock().is_held());
    assert!(!handle.started());

    tx.send(true).await.expect("announce");
    wait_until("node NotReady", Duration::from_secs(30), || {
        node_ready(&h) == Some(("False".to_owned(), NOT_READY_MESSAGE.to_owned()))
    })
    .await;
    phase_is(&handle, "drained", |p| *p == NodeShutdownPhase::Drained).await;
    assert!(handle.started());
    for name in ["regular", "short", "critical"] {
        assert_shutdown_failed(&h, name);
    }
    let names = h.rt.op_names();
    let regular = h
        .op_index("stop regular#0 grace=20s")
        .expect("regular: 20s");
    let short = h
        .op_index("stop short#0 grace=5s")
        .expect("short: its own 5s");
    let critical = h
        .op_index("stop critical#0 grace=10s")
        .expect("critical: 10s");
    assert!(regular < critical && short < critical, "{names:?}");
    assert!(!handle.lock().is_held(), "released after the drain");
    assert!(h.has_event("NodeShutdown", "Node is shutting down"));

    // Admission is closed while the node shuts down.
    h.create_pod(&shutdown_pod("late", None, 30));
    wait_until("late rejected", Duration::from_secs(30), || {
        h.pod("late").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let late = h.pod("late").expect("late");
    assert_eq!(
        (late.status.reason.as_str(), late.status.message.as_str()),
        (
            ADMIT_REASON,
            format!("Pod was rejected: {ADMIT_MESSAGE}").as_str()
        )
    );
    let sandbox = format!("create_sandbox {}", late.metadata.uid);
    assert!(h.ops_matching(&sandbox).is_empty(), "{:?}", h.rt.op_names());

    // Cancelled: Ready again, lock re-taken, pods admitted again.
    tx.send(false).await.expect("cancel");
    phase_is(&handle, "re-armed", |p| {
        matches!(p, NodeShutdownPhase::Armed(_))
    })
    .await;
    assert_eq!(inhibits.load(Ordering::SeqCst), 2);
    assert!(handle.lock().is_held());
    assert!(!handle.started());
    wait_until("node Ready", Duration::from_secs(30), || {
        node_ready(&h).is_some_and(|(s, _)| s == "True")
    })
    .await;
    h.create_pod(&shutdown_pod("after-cancel", None, 30));
    ready(&h, "after-cancel").await;
}

/// F-182 (Savant S-24): upstream `GetActivePods` keeps pods that are
/// already terminating, and a node-shutdown kill with a shorter grace
/// re-kills an in-flight termination. A pod being deleted with a 300 s grace
/// (its container ignores SIGTERM) is re-stopped with the regular group's
/// 20 s cap the moment shutdown is announced, and its same-name successor
/// (gated behind it, never started) ends `Failed` / `DisruptionTarget` by
/// the shutdown rather than as an admission rejection.
#[tokio::test(start_paused = true)]
async fn shutdown_drains_terminating_and_gated_pods_with_the_group_grace() {
    let h = Harness::start_with(shutdown_config()).await;
    h.rt.script("slow", ContainerScript::default().ignoring_sigterm());
    let old_uid = h.create_pod(&shutdown_pod("slow", None, 300)).metadata.uid;
    ready(&h, "slow").await;
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    phase_is(&handle, "armed", |p| {
        matches!(p, NodeShutdownPhase::Armed(_))
    })
    .await;

    h.api.delete::<v1::Pod>(NS, "slow", None).expect("delete");
    wait_until("300 s stop in flight", Duration::from_secs(30), || {
        h.op_index("stop slow#0 grace=300s").is_some()
    })
    .await;
    assert_eq!(h.kubelet.stage(&old_uid), Some(WorkerStage::Terminating));
    // Force-removed from the API: a same-name successor waits behind it.
    h.api.delete::<v1::Pod>(NS, "slow", Some(0)).expect("force");
    let new_uid = h.create_pod(&shutdown_pod("slow", None, 30)).metadata.uid;
    wait_until("successor gated", Duration::from_secs(30), || {
        h.kubelet.stage(&new_uid) == Some(WorkerStage::Gated)
    })
    .await;

    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    phase_is(&handle, "drained", |p| *p == NodeShutdownPhase::Drained).await;
    let rekill = h.ops_matching("stop slow#0 grace=20s");
    let first = rekill.first().unwrap_or_else(|| {
        panic!(
            "terminating pod not re-killed with the group grace: {:?}",
            h.rt.op_names()
        )
    });
    assert!(
        first.at.duration_since(announced) < Duration::from_secs(1),
        "re-killed at once"
    );
    assert!(
        announced.elapsed() <= Duration::from_secs(21),
        "drain bounded by the 20 s group grace, not the pod's 300 s"
    );
    wait_until("successor failed", Duration::from_secs(30), || {
        h.pod("slow")
            .is_some_and(|p| p.metadata.uid == new_uid && p.status.phase == "Failed")
    })
    .await;
    assert_shutdown_failed(&h, "slow");
    assert!(
        h.ops_matching(&format!("create_sandbox {new_uid}"))
            .is_empty(),
        "{:?}",
        h.rt.op_names()
    );
}

/// Only the announcement drains: a kubelet stop / restart with an armed
/// manager leaves every pod running (the lock just goes away).
#[tokio::test(start_paused = true)]
async fn kubelet_restart_never_drains() {
    let mut h = Harness::start_with(shutdown_config()).await;
    h.create_pod(&shutdown_pod("keep", None, 30));
    ready(&h, "keep").await;
    let (source, _tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), false)
        .expect("enabled");
    phase_is(&handle, "armed", |p| {
        matches!(p, NodeShutdownPhase::Armed(_))
    })
    .await;
    h.restart_kubelet().await;
    ready(&h, "keep").await;
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(
        h.ops_matching("stop keep").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    assert_eq!(h.pod("keep").expect("pod").status.phase, "Running");
    assert!(!handle.started());
}

/// No logind (containers, nspawn): the feature turns itself off with a Node
/// event; with the default (zero) config it is never started at all.
#[tokio::test(start_paused = true)]
async fn an_unavailable_source_turns_the_feature_off_with_a_node_event() {
    let h = Harness::start_with(shutdown_config()).await;
    let handle = h
        .kubelet
        .start_node_shutdown(
            Box::new(ChannelShutdownSource::unavailable("no logind here")),
            true,
        )
        .expect("enabled");
    phase_is(
        &handle,
        "unavailable",
        |p| matches!(p, NodeShutdownPhase::Unavailable(why) if why == "no logind here"),
    )
    .await;
    wait_until("event", Duration::from_secs(30), || {
        h.has_event(EVENT_UNAVAILABLE, "no logind here")
    })
    .await;
    assert!(!handle.lock().is_held());

    let off = Harness::start().await;
    let (source, _tx) = ChannelShutdownSource::pair();
    assert!(
        off.kubelet
            .start_node_shutdown(Box::new(source), true)
            .is_none()
    );
}

/// A running pod with `terminationGracePeriodSeconds = i64::MAX` and a
/// three-second `preStop` hook, never deleted.
fn max_grace_hooked_pod(name: &str, priority: Option<i32>) -> v1::Pod {
    let mut c = container(name);
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: crate::harness::exec_handler(&["flush"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod(name, vec![c]);
    p.spec.priority = priority;
    p.spec.termination_grace_period_seconds = Some(i64::MAX);
    p
}

/// Drains `h` (one pod `name`, armed + announced) and checks the pod got
/// its group's whole window: the `preStop` hook ran first and the stop
/// that followed carries the rest of the `group` seconds (3 s spent in the
/// hook), not the two-second stop of a wrapped grace.
async fn assert_group_window_held(h: &Harness, name: &str, group: u64) {
    ready(h, name).await;
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    phase_is(&handle, "armed", |p| {
        matches!(p, NodeShutdownPhase::Armed(_))
    })
    .await;
    tx.send(true).await.expect("announce");
    phase_is(&handle, "drained", |p| *p == NodeShutdownPhase::Drained).await;
    let hook = h.op_index(&format!("exec {name} flush"));
    let stop = h.op_index(&format!("stop {name}#0 grace="));
    let ops = h.rt.op_names();
    assert!(
        hook.is_some(),
        "{name}: preStop skipped under a {group} s group window: {ops:?}"
    );
    let want = [
        format!("stop {name}#0 grace={}s", group - 3),
        format!("stop {name}#0 grace={}s", group - 4),
    ];
    let got = stop.and_then(|i| ops.get(i)).cloned().unwrap_or_default();
    assert!(
        hook < stop && want.contains(&got),
        "{name}: expected the stop after the hook with the group's rest: {ops:?}"
    );
    assert_shutdown_failed(h, name);
}

/// F-332 (R4-4): the group grace caps the pod's RAW seconds before any
/// conversion (`nodeshutdown_manager.go:150-159`): an undeleted
/// `i64::MAX`-grace pod in the regular group (30 s - 10 s = 20 s) keeps its
/// `preStop` and the 20 s window.
#[tokio::test(start_paused = true)]
async fn max_grace_pod_gets_the_regular_group_window_and_its_pre_stop() {
    let h = Harness::start_with(shutdown_config()).await;
    h.rt.script(
        "maxg",
        ContainerScript::default()
            .with_exec(|_cmd: &[String]| (Duration::from_secs(3), 0, String::new())),
    );
    h.create_pod(&max_grace_hooked_pod("maxg", None));
    assert_group_window_held(&h, "maxg", 20).await;
}

/// F-332 (R4-4): the same in a priority-configured group (15 s).
#[tokio::test(start_paused = true)]
async fn max_grace_pod_gets_its_priority_group_window_and_its_pre_stop() {
    let mut c = config();
    c.node_shutdown = NodeShutdownConfig::from_flags(
        None,
        None,
        Some(rk_kubelet::node_shutdown::parse_by_pod_priority("0=15,1000000=5").expect("groups")),
    )
    .expect("valid");
    let h = Harness::start_with(c).await;
    h.rt.script(
        "maxp",
        ContainerScript::default()
            .with_exec(|_cmd: &[String]| (Duration::from_secs(3), 0, String::new())),
    );
    h.create_pod(&max_grace_hooked_pod("maxp", Some(10)));
    assert_group_window_held(&h, "maxp", 15).await;
}

/// F-332 × F-349 (D1): a priority group of `i64::MAX` or `i64::MAX - 1`
/// seconds given to the kubelet's public config directly (embedders need not
/// go through `from_flags`, which refuses budgets over a year) drains
/// without overflowing the group's `Instant + grace` deadline: it saturates,
/// and the pod is stopped with its own five-second spec grace.
#[tokio::test(start_paused = true)]
async fn huge_group_grace_drains_without_overflow() {
    for secs in [i64::MAX, i64::MAX - 1] {
        let mut c = config();
        c.node_shutdown = NodeShutdownConfig {
            grace_period: Duration::ZERO,
            grace_period_critical_pods: Duration::ZERO,
            by_pod_priority: vec![rk_kubelet::node_shutdown::PriorityGrace {
                priority: 0,
                grace: Duration::from_secs(u64::try_from(secs).expect("positive")),
            }],
        };
        let h = Harness::start_with(c).await;
        h.create_pod(&shutdown_pod("huge", None, 5));
        ready(&h, "huge").await;
        let (source, tx) = ChannelShutdownSource::pair();
        let handle = h
            .kubelet
            .start_node_shutdown(Box::new(source), true)
            .expect("enabled");
        phase_is(&handle, "armed", |p| {
            matches!(p, NodeShutdownPhase::Armed(_))
        })
        .await;
        tx.send(true).await.expect("announce");
        phase_is(&handle, "drained", |p| *p == NodeShutdownPhase::Drained).await;
        let ops = h.rt.op_names();
        assert!(
            ops.iter()
                .any(|o| o == "stop huge#0 grace=5s" || o == "stop huge#0 grace=4s"),
            "{secs}: the pod's own grace caps the group's: {ops:?}"
        );
        assert_shutdown_failed(&h, "huge");
    }
}
