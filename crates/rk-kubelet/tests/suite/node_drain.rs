//! Drain while staying connected, and rejoin (`rk_kubelet::node_drain`), on
//! top of the graceful-node-shutdown pod groups.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::node_drain::{ADMIT_MESSAGE, CordonState, DRAINED_ANNOTATION, POD_MESSAGE};
use rk_kubelet::node_shutdown::{
    ADMIT_REASON, ChannelShutdownSource, LeaveMode, NOT_READY_MESSAGE, NodeShutdownConfig,
    NodeShutdownPhase, POD_REASON, SYSTEM_CRITICAL_PRIORITY,
};

use crate::harness::{Harness, NODE, condition, config, container, pod, wait_until};

fn budget() -> NodeShutdownConfig {
    NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10))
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

/// `(spec.unschedulable, our annotation)` of the Node.
fn cordon(h: &Harness) -> (bool, bool) {
    let node = h.api.get::<v1::Node>("", NODE).expect("node");
    let ours = node
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(DRAINED_ANNOTATION));
    (node.spec.unschedulable, ours)
}

fn assert_drained(p: &v1::Pod) {
    assert_eq!(
        (
            p.status.phase.as_str(),
            p.status.reason.as_str(),
            p.status.message.as_str()
        ),
        ("Failed", POD_REASON, POD_MESSAGE),
        "{}",
        p.metadata.name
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

/// A drain cordons the node, terminates its pods and rejects new ones while
/// the node stays `Ready`; a rejoin lifts the cordon and admits pods again.
#[tokio::test(start_paused = true)]
async fn drain_cordons_and_stays_ready_then_rejoin_reopens() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![container("web")]));
    ready(&h, "web").await;

    let report = h.kubelet.drain(&budget()).await.expect("drain");
    assert_eq!(
        (report.requested, report.terminated, report.cordon),
        (1, 1, CordonState::Done),
        "{report:?}"
    );
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));
    assert_drained(&h.pod("web").expect("web"));
    assert_eq!(cordon(&h), (true, true));
    assert!(h.has_event("NodeDrain", "cordoned"));

    // Still a healthy, connected node: several status cycles stay Ready.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(node_ready(&h).map(|(s, _)| s).as_deref(), Some("True"));

    h.create_pod(&pod("late", vec![container("late")]));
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

    let back = h.kubelet.rejoin().await.expect("rejoin");
    assert!(back.was_draining);
    assert_eq!(back.cordon, CordonState::Done);
    assert_eq!(h.kubelet.leave_mode(), None);
    assert_eq!(cordon(&h), (false, false));
    // Events are delivered off the caller's path (queued, `events` docs).
    wait_until("NodeRejoin event", Duration::from_secs(10), || {
        h.has_event("NodeRejoin", "admitting pods again")
    })
    .await;
    h.create_pod(&pod("after", vec![container("after")]));
    ready(&h, "after").await;
    // The drained pod stays terminated (its controller replaced it).
    assert_eq!(h.pod("web").expect("web").status.phase, "Failed");

    // Off / invalid budgets are refused up front.
    assert!(
        h.kubelet
            .drain(&NodeShutdownConfig::default())
            .await
            .is_err()
    );
    let backwards = NodeShutdownConfig::new(Duration::from_secs(5), Duration::from_secs(9));
    assert!(h.kubelet.drain(&backwards).await.is_err());
    assert_eq!(h.kubelet.leave_mode(), None);
    h.kubelet.shutdown().await;
}

/// A drain while the API is unreachable (a lid closing as the Wi-Fi drops)
/// still terminates the pods locally; the cordon is written by the
/// node-status loop once the API answers. Same for the rejoin's uncordon
/// right after a resume.
#[tokio::test(start_paused = true)]
async fn cordon_written_offline_converges_when_the_api_returns() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![container("web")]));
    ready(&h, "web").await;
    let unavailable = || ClientError::transport("apiserver unreachable");
    // Only cordon writes `PUT` the Node (status goes to `nodes/status`).
    h.api.inject_fault(FakeVerb::Update, "nodes", unavailable());
    h.api.inject_fault(FakeVerb::Update, "nodes", unavailable());

    let report = h.kubelet.drain(&budget()).await.expect("drain");
    assert_eq!(report.cordon, CordonState::Pending, "{report:?}");
    assert_eq!(report.terminated, 1, "{report:?}");
    assert_eq!(h.kubelet.cordon_state(), Some((true, CordonState::Pending)));
    wait_until("cordon retried", Duration::from_secs(60), || {
        cordon(&h) == (true, true)
    })
    .await;
    wait_until("cordon state", Duration::from_secs(5), || {
        h.kubelet.cordon_state() == Some((true, CordonState::Done))
    })
    .await;

    h.api.inject_fault(FakeVerb::Update, "nodes", unavailable());
    let back = h.kubelet.rejoin().await.expect("rejoin");
    assert_eq!(back.cordon, CordonState::Pending);
    assert_eq!(h.kubelet.leave_mode(), None, "admission reopens at once");
    wait_until("uncordon retried", Duration::from_secs(60), || {
        cordon(&h) == (false, false)
    })
    .await;
    h.kubelet.shutdown().await;
}

/// A host shutdown announced while drained takes over (`Ready=False`),
/// refuses a rejoin and a new drain; once cancelled the drain is still in
/// effect and a rejoin ends it.
#[tokio::test(start_paused = true)]
async fn a_host_shutdown_overrides_a_drain() {
    let mut c = config();
    c.node_shutdown = budget();
    let h = Harness::start_with(c).await;
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(60), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;
    let _drained = h.kubelet.drain(&budget()).await.expect("drain");
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));

    tx.send(true).await.expect("announce");
    wait_until("node NotReady", Duration::from_secs(30), || {
        node_ready(&h) == Some(("False".to_owned(), NOT_READY_MESSAGE.to_owned()))
    })
    .await;
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Shutdown));
    assert!(h.kubelet.rejoin().await.is_err());
    assert!(h.kubelet.drain(&budget()).await.is_err());

    tx.send(false).await.expect("cancel");
    wait_until("re-armed", Duration::from_secs(60), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));
    assert_eq!(cordon(&h), (true, true), "still drained");
    let back = h.kubelet.rejoin().await.expect("rejoin");
    assert!(back.was_draining);
    assert_eq!(cordon(&h), (false, false));
    h.kubelet.shutdown().await;
}

/// `PrepareForSleep(true)` (a lid close): the node drains and cordons
/// itself, stays `Ready`, and releases the lock so the host can suspend;
/// `PrepareForSleep(false)` rejoins and re-takes the lock.
#[tokio::test(start_paused = true)]
async fn sleep_drains_and_releases_the_lock_then_resume_rejoins() {
    let mut c = config();
    c.node_shutdown = budget();
    let h = Harness::start_with(c).await;
    h.create_pod(&pod("web", vec![container("web")]));
    ready(&h, "web").await;
    let (source, _shutdown_tx) = ChannelShutdownSource::pair();
    let inhibits = source.inhibit_count();
    let (source, sleep_tx) = source.with_sleep();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), false)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(60), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;
    assert!(handle.lock().is_held());

    sleep_tx.send(true).await.expect("sleep");
    wait_until("lock released", Duration::from_secs(60), || {
        !handle.lock().is_held()
    })
    .await;
    assert!(
        matches!(handle.phase(), NodeShutdownPhase::Armed(ref d) if d.starts_with("sleeping")),
        "{:?}",
        handle.phase()
    );
    assert!(!handle.started(), "a sleep is not a shutdown");
    assert_drained(&h.pod("web").expect("web"));
    assert_eq!(cordon(&h), (true, true));
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));
    assert_eq!(node_ready(&h).map(|(s, _)| s).as_deref(), Some("True"));

    sleep_tx.send(false).await.expect("resume");
    wait_until("re-armed", Duration::from_secs(60), || {
        handle.lock().is_held()
    })
    .await;
    assert_eq!(inhibits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        matches!(handle.phase(), NodeShutdownPhase::Armed(ref d) if !d.starts_with("sleeping"))
    );
    assert_eq!(h.kubelet.leave_mode(), None);
    wait_until("uncordoned", Duration::from_secs(30), || {
        cordon(&h) == (false, false)
    })
    .await;
    h.create_pod(&pod("after", vec![container("after")]));
    ready(&h, "after").await;
    h.kubelet.shutdown().await;
}

/// A node drained on purpose before the lid closed stays drained after the
/// resume (only `rustkube agent rejoin` brings it back).
#[tokio::test(start_paused = true)]
async fn a_manual_drain_survives_a_sleep() {
    let mut c = config();
    c.node_shutdown = budget();
    let h = Harness::start_with(c).await;
    let (source, _shutdown_tx) = ChannelShutdownSource::pair();
    let (source, sleep_tx) = source.with_sleep();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), false)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(60), || handle.lock().is_held()).await;
    let _drained = h.kubelet.drain(&budget()).await.expect("drain");
    sleep_tx.send(true).await.expect("sleep");
    wait_until("lock released", Duration::from_secs(60), || {
        !handle.lock().is_held()
    })
    .await;
    sleep_tx.send(false).await.expect("resume");
    wait_until("re-armed", Duration::from_secs(60), || {
        handle.lock().is_held()
    })
    .await;
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));
    assert_eq!(cordon(&h), (true, true));
    let back = h.kubelet.rejoin().await.expect("rejoin");
    assert!(back.was_draining);
    h.kubelet.shutdown().await;
}

/// F-212 (rc6 RC6-SLEEP-REJOIN): a logind sleep drain runs in the shutdown
/// manager, not in the socket-owned task a rejoin aborts. While it waits out
/// the regular group (a pod ignoring SIGTERM), `rustkube agent rejoin`
/// reopens admission; the sleep drain must then queue no kill for the
/// critical group, and the critical pod keeps running.
#[tokio::test(start_paused = true)]
async fn a_rejoin_ends_an_in_flight_sleep_drain() {
    let mut c = config();
    c.node_shutdown = budget();
    let h = Harness::start_with(c).await;
    h.rt.script("slow", ContainerScript::default().ignoring_sigterm());
    let mut slow = pod("slow", vec![container("slow")]);
    slow.spec.termination_grace_period_seconds = Some(30);
    h.create_pod(&slow);
    let mut crit = pod("crit", vec![container("crit")]);
    crit.spec.priority = Some(SYSTEM_CRITICAL_PRIORITY);
    h.create_pod(&crit);
    ready(&h, "slow").await;
    ready(&h, "crit").await;
    let (source, _shutdown_tx) = ChannelShutdownSource::pair();
    let (source, sleep_tx) = source.with_sleep();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), false)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(60), || handle.lock().is_held()).await;

    sleep_tx.send(true).await.expect("sleep");
    // The regular group (20 s cap) is in flight; the critical one is next.
    wait_until("regular group stopping", Duration::from_secs(10), || {
        h.op_index("stop slow#0 grace=20s").is_some()
    })
    .await;
    assert_eq!(h.kubelet.leave_mode(), Some(LeaveMode::Drain));
    let back = h.kubelet.rejoin().await.expect("rejoin");
    assert!(back.was_draining);
    assert_eq!(h.kubelet.leave_mode(), None, "admission reopened");

    // The sleep drain ends instead of moving on to the critical group, and
    // says so (F-222: not "pods drained").
    wait_until("lock released", Duration::from_secs(60), || {
        !handle.lock().is_held()
    })
    .await;
    assert!(
        matches!(handle.phase(), NodeShutdownPhase::Armed(ref d)
            if d.starts_with("sleeping") && d.contains("superseded by a rejoin")),
        "{:?}",
        handle.phase()
    );
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        h.ops_matching("stop crit").is_empty(),
        "critical group killed after the rejoin: {:?}",
        h.rt.op_names()
    );
    let p = h.pod("crit").expect("crit");
    assert_eq!(p.status.phase, "Running");
    assert_eq!(condition(&p, "Ready").as_deref(), Some("True"));
    assert_eq!(h.kubelet.leave_mode(), None, "still admitting");
    h.create_pod(&pod("after", vec![container("after")]));
    ready(&h, "after").await;
    h.kubelet.shutdown().await;
}

/// Resuming from host sleep forces an immediate `Node.status` heartbeat so a
/// node marked `Ready=Unknown` (`NodeStatusUnknown`) by the cluster while
/// suspended flips back to `Ready=True` promptly instead of waiting out the
/// 5-minute `nodeStatusReportFrequency` (which also freezes during macOS sleep).
#[tokio::test(start_paused = true)]
async fn resume_from_sleep_forces_immediate_node_status_heartbeat() {
    let mut c = config();
    c.node_shutdown = budget();
    c.node_status_update_frequency = Duration::from_secs(10);
    c.node_status_report_frequency = Duration::from_secs(300);
    let h = Harness::start_with(c).await;
    let (source, _shutdown_tx) = ChannelShutdownSource::pair();
    let (source, sleep_tx) = source.with_sleep();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), false)
        .expect("enabled");
    wait_until("armed", Duration::from_secs(60), || handle.lock().is_held()).await;

    sleep_tx.send(true).await.expect("sleep");
    wait_until("lock released", Duration::from_secs(60), || {
        !handle.lock().is_held()
    })
    .await;

    // Simulate the cluster's node-lifecycle controller marking the suspended
    // node `Ready=Unknown` while heartbeats were paused during sleep.
    let mut node = h.api.get::<v1::Node>("", NODE).expect("node");
    for cond in &mut node.status.conditions {
        if cond.type_ == "Ready" {
            cond.status = "Unknown".to_owned();
            cond.reason = "NodeStatusUnknown".to_owned();
            cond.message = "Kubelet stopped posting node status.".to_owned();
        }
    }
    h.api
        .force_update_status(&node)
        .expect("mark Ready=Unknown");
    assert_eq!(node_ready(&h).map(|(s, _)| s).as_deref(), Some("Unknown"));

    sleep_tx.send(false).await.expect("resume");
    wait_until(
        "Ready=True refreshed immediately on wake",
        Duration::from_secs(2),
        || node_ready(&h).map(|(s, _)| s).as_deref() == Some("True"),
    )
    .await;
    h.kubelet.shutdown().await;
}
