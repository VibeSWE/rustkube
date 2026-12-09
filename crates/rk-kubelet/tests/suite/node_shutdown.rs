//! Graceful node shutdown (KEP-2000): upstream `nodeshutdown_manager_linux_test.go`
//! / e2e_node `node_shutdown_linux_test.go` behaviour over a channel-fed
//! shutdown source.

use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::node_shutdown::{
    ADMIT_MESSAGE, ADMIT_REASON, ChannelShutdownSource, EVENT_UNAVAILABLE, NOT_READY_MESSAGE,
    NodeShutdownConfig, NodeShutdownHandle, NodeShutdownPhase, POD_MESSAGE, POD_REASON,
    SYSTEM_CRITICAL_PRIORITY,
};

use crate::harness::{Harness, NODE, condition, config, container, pod, wait_until};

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
