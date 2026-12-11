//! DO-NOT-LAND (F-312 measurement): how often an always-refused
//! `StartContainer` is retried. Each test panics with its summary so the
//! numbers are printed.

use std::time::Duration;

use crate::harness::{Harness, container, pod, waiting_reason};

fn summary(h: &Harness, label: &str, real: Duration) -> String {
    let fails = h.ops_matching("start_failed app");
    let creates = h.ops_matching("create app#");
    let first = fails.first().map(|o| o.at);
    let gaps: Vec<u128> = fails
        .windows(2)
        .map(|w| w[1].at.duration_since(w[0].at).as_millis())
        .collect();
    let offsets: Vec<u128> = fails
        .iter()
        .take(40)
        .map(|o| first.map_or(0, |f| o.at.duration_since(f).as_millis()))
        .collect();
    format!(
        "F312 {label}: real {real:?}, start_failed={} create={} waiting={:?} total_ops={} \
         offsets_ms(first 40)={offsets:?} gaps_ms(first 40)={:?}",
        fails.len(),
        creates.len(),
        h.pod("web").and_then(|p| waiting_reason(&p, "app")),
        h.rt.ops().len(),
        gaps.iter().take(40).collect::<Vec<_>>()
    )
}

#[tokio::test]
async fn f312_real_time_30s() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    let t0 = std::time::Instant::now();
    for s in 1..=30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        println!(
            "F312 real t={s}s start_failed={}",
            h.ops_matching("start_failed app").len()
        );
    }
    let msg = summary(&h, "real-time 30s", t0.elapsed());
    h.kubelet.shutdown().await;
    panic!("{msg}");
}

#[tokio::test(start_paused = true)]
async fn f312_paused_10min() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    let t0 = std::time::Instant::now();
    for s in 1..=600 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if s % 30 == 0 {
            println!(
                "F312 paused t={s}s start_failed={} real={:?}",
                h.ops_matching("start_failed app").len(),
                t0.elapsed()
            );
        }
    }
    let msg = summary(&h, "paused 600s", t0.elapsed());
    h.kubelet.shutdown().await;
    panic!("{msg}");
}

fn sandbox_summary(h: &Harness, label: &str, real: Duration) -> String {
    let creates = h.ops_matching("create_sandbox");
    let first = creates.first().map(|o| o.at);
    let offsets: Vec<u128> = creates
        .iter()
        .take(40)
        .map(|o| first.map_or(0, |f| o.at.duration_since(f).as_millis()))
        .collect();
    format!(
        "F312 {label}: real {real:?}, create_sandbox={} start_app={} total_ops={} offsets_ms(first 40)={offsets:?}",
        creates.len(),
        h.ops_matching("start app#").len(),
        h.rt.ops().len()
    )
}

#[tokio::test]
async fn f312_sandbox_refused_real_time_30s() {
    let h = Harness::start().await;
    h.rt.fail_sandbox_creates(u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    let t0 = std::time::Instant::now();
    for s in 1..=30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        println!(
            "F312 sandbox-refused t={s}s create_sandbox={}",
            h.ops_matching("create_sandbox").len()
        );
    }
    let msg = sandbox_summary(&h, "sandbox refused 30s", t0.elapsed());
    h.kubelet.shutdown().await;
    panic!("{msg}");
}

#[tokio::test]
async fn f312_sandbox_dies_after_create_real_time_30s() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    let rt = std::sync::Arc::clone(&h.rt);
    let killer_uid = uid.clone();
    let killer = tokio::spawn(async move {
        loop {
            if rt.sandbox_ready(&killer_uid) == Some(true) {
                rt.lose_sandbox(&killer_uid);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let t0 = std::time::Instant::now();
    for s in 1..=30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        println!(
            "F312 sandbox-dies t={s}s create_sandbox={}",
            h.ops_matching("create_sandbox").len()
        );
    }
    killer.abort();
    let msg = sandbox_summary(&h, "sandbox dies 30s", t0.elapsed());
    h.kubelet.shutdown().await;
    panic!("{msg}");
}
