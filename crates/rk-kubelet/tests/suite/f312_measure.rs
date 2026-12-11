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
