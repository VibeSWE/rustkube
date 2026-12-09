//! Graceful node shutdown ("graceful leave", `rk_kubelet::node_shutdown`):
//! the kubelet against fakes on paused tokio time. Ports the observable
//! behaviour of upstream `pkg/kubelet/nodeshutdown` (`TestManager`, e2e_node
//! `node_shutdown_linux_test.go`): `Ready=False`, admission rejection,
//! priority-ordered kills and the `Terminated` / `DisruptionTarget` status.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::eviction::SYSTEM_CRITICAL_PRIORITY;
use rk_kubelet::node_shutdown::{NODE_SHUTDOWN_MESSAGE, ShutdownGracePeriods};

use crate::harness::{Harness, NODE, condition, config, container, pod, wait_until};

fn periods() -> ShutdownGracePeriods {
    ShutdownGracePeriods::new(Duration::from_secs(30), Duration::from_secs(10)).expect("periods")
}

async fn ready(h: &Harness, name: &str) {
    wait_until("Ready", Duration::from_secs(60), || {
        h.pod(name)
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
}

fn node_ready(h: &Harness) -> Option<(String, String, String)> {
    let node = h.api.get::<v1::Node>("", NODE)?;
    let c = node.status.conditions.iter().find(|c| c.type_ == "Ready")?;
    Some((c.status.clone(), c.reason.clone(), c.message.clone()))
}

fn assert_terminated_for_shutdown(p: &v1::Pod) {
    assert_eq!(p.status.phase, "Failed", "{}", p.metadata.name);
    assert_eq!(p.status.reason, "Terminated");
    assert_eq!(p.status.message, NODE_SHUTDOWN_MESSAGE);
    let d = p
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionTarget")
        .expect("DisruptionTarget");
    assert_eq!(
        (d.status.as_str(), d.reason.as_str(), d.message.as_str()),
        ("True", "TerminationByKubelet", NODE_SHUTDOWN_MESSAGE)
    );
}

/// A leaving node: `Ready=False` ("node is shutting down") is published,
/// regular pods are killed before critical ones with their group's grace
/// (capped by the pod's own), every pod ends `Failed` / `Terminated` with
/// `DisruptionTarget` (so its controller replaces it at once), and a pod
/// bound afterwards is rejected with `NodeShutdown`.
#[tokio::test(start_paused = true)]
async fn graceful_shutdown_kills_by_priority_and_rejects_new_pods() {
    let h = Harness::start().await;
    let mut web = pod("web", vec![container("web")]);
    web.spec.termination_grace_period_seconds = Some(60);
    let mut short = pod("short", vec![container("short")]);
    short.spec.termination_grace_period_seconds = Some(5);
    let mut dns = pod("dns", vec![container("dns")]);
    dns.spec.priority = Some(SYSTEM_CRITICAL_PRIORITY);
    for p in [&web, &short, &dns] {
        h.create_pod(p);
    }
    for name in ["web", "short", "dns"] {
        ready(&h, name).await;
    }
    wait_until("node Ready", Duration::from_secs(30), || {
        node_ready(&h).is_some_and(|(s, _, _)| s == "True")
    })
    .await;

    let report = h.kubelet.graceful_shutdown(periods()).await;
    assert_eq!(report.requested, 3, "{report:?}");
    assert_eq!(report.terminated, 3, "{report:?}");
    assert!(report.timed_out.is_empty(), "{report:?}");

    for name in ["web", "short", "dns"] {
        assert_terminated_for_shutdown(&h.pod(name).expect("pod"));
    }
    // Regular group: `total - critical` = 20s, lowered to the pod's own 5s.
    // Critical group last, with `critical` = 10s.
    let web_stop = h.op_index("stop web#0 grace=20s");
    let short_stop = h.op_index("stop short#0 grace=5s");
    let dns_stop = h.op_index("stop dns#0 grace=10s");
    let ops = h.rt.op_names();
    let (Some(web_stop), Some(short_stop), Some(dns_stop)) = (web_stop, short_stop, dns_stop)
    else {
        panic!("missing stop ops: {ops:?}");
    };
    assert!(web_stop < dns_stop && short_stop < dns_stop, "{ops:?}");
    assert!(h.has_event("Shutdown", "terminating pods within 30s"));
    // `restartPolicy: Always` never brings a terminated pod back.
    let web_uid = h.pod("web").expect("web").metadata.uid;
    assert_eq!(h.containers_named(&web_uid, "web").len(), 1);

    wait_until("node NotReady", Duration::from_secs(30), || {
        node_ready(&h).is_some_and(|(s, _, _)| s == "False")
    })
    .await;
    assert_eq!(
        node_ready(&h),
        Some((
            "False".to_owned(),
            "KubeletNotReady".to_owned(),
            "node is shutting down".to_owned()
        ))
    );
    assert!(!h.kubelet.health().snapshot().ready());

    h.create_pod(&pod("late", vec![container("late")]));
    wait_until("late rejected", Duration::from_secs(30), || {
        h.pod("late").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let late = h.pod("late").expect("late");
    assert_eq!(late.status.reason, "NodeShutdown");
    assert_eq!(
        late.status.message,
        "Pod was rejected: the node is shutting down."
    );
    assert!(h.containers_named(&late.metadata.uid, "late").is_empty());
    h.kubelet.shutdown().await;
}

/// The node goes away mid-leave (power / network gone before a pod's
/// cleanup finished): the kill decision is checkpointed, so the kubelet
/// that comes back (the node rejoining) finishes the termination and
/// publishes `Failed` / `Terminated` — it never restarts the pod — and
/// the rejoined node reports `Ready=True` again.
#[tokio::test(start_paused = true)]
async fn leave_interrupted_mid_kill_resumes_on_rejoin() {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    let mut h = Harness::start_with(cfg).await;
    h.create_pod(&pod("web", vec![container("web")]));
    ready(&h, "web").await;
    let uid = h.pod("web").expect("web").metadata.uid;

    // The container ignores the kill: cleanup can not finish in time.
    h.rt.fail_stops("web", u32::MAX);
    let report = h.kubelet.graceful_shutdown(periods()).await;
    assert_eq!(report.requested, 1);
    assert_eq!(report.timed_out, std::slice::from_ref(&uid));
    assert_ne!(h.pod("web").expect("web").status.phase, "Failed");

    h.rt.fail_stops("web", 0);
    h.restart_kubelet().await;
    wait_until("terminated after rejoin", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    assert_terminated_for_shutdown(&h.pod("web").expect("web"));
    assert_eq!(
        h.containers_named(&uid, "web").len(),
        1,
        "never restarted: {:?}",
        h.rt.op_names()
    );
    wait_until("node Ready after rejoin", Duration::from_secs(30), || {
        node_ready(&h).is_some_and(|(s, _, _)| s == "True")
    })
    .await;
    h.create_pod(&pod("after", vec![container("after")]));
    ready(&h, "after").await;
    h.kubelet.shutdown().await;
}
