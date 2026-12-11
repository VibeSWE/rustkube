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

/// A single runtime restart recovers immediately. A sandbox which becomes
/// ready and then dies on every attempt must not reset its own backoff.
#[tokio::test(start_paused = true)]
async fn repeated_sandbox_loss_backs_off_until_stable() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("initial start", Duration::from_secs(5), || {
        h.ops_matching("start app#").len() == 1
    })
    .await;

    for (i, delay) in [0, 10, 20, 40, 80, 160, 300, 300].into_iter().enumerate() {
        let lost = Instant::now();
        h.rt.lose_sandbox(&uid);
        wait_until(
            "replacement started",
            Duration::from_secs(delay + 2),
            || h.ops_matching("start app#").len() == i + 2,
        )
        .await;
        let creates = h.ops_matching("create_sandbox");
        assert_eq!(creates.len(), i + 2);
        let elapsed = creates.last().expect("replacement").at.duration_since(lost);
        assert_eq!(elapsed.as_secs(), delay, "loss {i}: {elapsed:?}");
    }

    tokio::time::sleep(Duration::from_secs(601)).await;
    h.rt.lose_sandbox(&uid);
    wait_until(
        "fast recovery after stability",
        Duration::from_secs(2),
        || h.ops_matching("start app#").len() == 10,
    )
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn refused_replacement_counts_once_per_attempt() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("first start", Duration::from_secs(5), || {
        h.ops_matching("start app#").len() == 1
    })
    .await;
    let app = h.containers_named(&uid, "app").pop().expect("app");
    h.rt.fail_starts("app", 3);
    h.rt.crash(&app.id, 1);
    wait_until("replacement started", Duration::from_secs(80), || {
        h.ops_matching("start app#").len() == 2
    })
    .await;
    assert_eq!(gaps(&h.ops_matching("start_failed app")), [10, 20]);
    assert_eq!(gaps(&h.ops_matching("create app#1")), [10, 20, 40]);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn sandbox_backoff_does_not_delay_cleanup_or_deletion() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    for starts in 1..=2 {
        wait_until("app running", Duration::from_secs(2), || {
            h.ops_matching("start app#").len() == starts
        })
        .await;
        if starts == 2 {
            h.net.fail_teardowns_midway(1);
        }
        h.rt.lose_sandbox(&uid);
    }
    wait_until(
        "cleanup retried during backoff",
        Duration::from_secs(2),
        || h.ops_matching("remove_sandbox").len() == 2 && h.net.deleting().is_empty(),
    )
    .await;
    h.api
        .delete::<rk_api_core::core_v1::Pod>(crate::harness::NS, "web", Some(1))
        .expect("delete");
    wait_until("deleted during backoff", Duration::from_secs(3), || {
        h.pod("web").is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(h.ops_matching("create_sandbox").len(), 2);
    h.kubelet.shutdown().await;
}
