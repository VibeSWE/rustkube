//! F-312: a container the runtime refuses to start or create is retried on
//! upstream's CrashLoopBackOff (`10 s`, doubling, `5 min` cap), never in a
//! tight loop driven by the runtime events of its own failed attempts
//! (before the fix: ~6 000 `StartContainer` calls per second).

use std::time::Duration;

use rk_kubelet::error::ErrorKind;
use rk_kubelet::fake::{ContainerScript, RuntimeOp};
use tokio::time::Instant;

use crate::harness::{Harness, container, pod, wait_until, waiting_reason};

/// Whole seconds between consecutive ops.
fn gaps(ops: &[RuntimeOp]) -> Vec<u64> {
    ops.iter()
        .zip(ops.iter().skip(1))
        .map(|(a, b)| b.at.duration_since(a.at).as_secs())
        .collect()
}

#[tokio::test]
async fn an_always_refused_start_is_tried_at_most_five_times_in_30s_real_time() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    tokio::time::sleep(Duration::from_secs(30)).await;
    let n = h.ops_matching("start_failed app").len();
    h.kubelet.shutdown().await;
    assert!((2..=5).contains(&n), "{n} StartContainer calls in 30 s");
}

#[tokio::test(start_paused = true)]
async fn refused_starts_back_off_10s_doubling_to_5min() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", u32::MAX);
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    tokio::time::sleep(Duration::from_secs(700)).await;
    let fails = h.ops_matching("start_failed app");
    assert_eq!(gaps(&fails), [10, 20, 40, 80, 160, 300], "{fails:?}");
    let w = h
        .pod("web")
        .and_then(|p| {
            p.status
                .container_statuses
                .iter()
                .find(|s| s.name == "app")
                .and_then(|s| s.state.waiting.clone())
        })
        .expect("waiting");
    assert_eq!(w.reason, "CrashLoopBackOff");
    assert_eq!(
        w.message,
        format!("back-off 5m0s restarting failed container=app pod=web_default({uid})")
    );
    assert!(h.has_event("BackOff", "Back-off restarting failed container app"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn refused_creates_back_off_and_keep_their_reason() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript {
            create_error: Some(ErrorKind::Runtime),
            ..ContainerScript::default()
        },
    );
    h.create_pod(&pod("web", vec![container("app")]));
    tokio::time::sleep(Duration::from_secs(60)).await;
    let creates = h.ops_matching("create app#");
    assert_eq!(gaps(&creates), [10, 20], "{creates:?}");
    assert_eq!(
        h.pod("web")
            .and_then(|p| waiting_reason(&p, "app"))
            .as_deref(),
        Some("CreateContainerError")
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn one_refused_start_then_runs_after_the_first_back_off() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", 1);
    let t0 = Instant::now();
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let failed = h.ops_matching("start_failed app");
    let started = h.ops_matching("start app#");
    assert_eq!((failed.len(), started.len()), (1, 1));
    let (f, s) = (
        failed.first().expect("failed"),
        started.first().expect("started"),
    );
    assert_eq!(s.at.duration_since(f.at).as_secs(), 10);
    assert!(s.at.duration_since(t0) < Duration::from_secs(12));
    h.kubelet.shutdown().await;
}
