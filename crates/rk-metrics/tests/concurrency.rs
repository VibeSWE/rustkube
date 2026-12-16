//! Multi-threaded concurrency stress tests verifying monotonic histogram consistency
//! (`_bucket` prefix sums non-decreasing and `le="+Inf" == _count`) during concurrent
//! writes and scrapes, plus exact totals and duplicate-free concurrent registration.

#![allow(clippy::expect_used)]
#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rk_metrics::{
    APISERVER_DURATION_BUCKETS, ApiRequestLabels, ApiVerb, Counter, DEFAULT_SCHEDULER_PROFILE,
    EtcdOp, FastHistogram, Histogram64, HttpCode, LabeledTable, MetricsEncoder, MetricsRegistry,
    RequestScope, ScheduleResult, ShardedCounter,
};

#[test]
fn concurrent_observations_and_scrapes_preserve_monotonic_histogram_invariants() {
    let registry = Arc::new(MetricsRegistry::new());
    let shared_counter = Arc::new(Counter::new());
    let sharded_counter = Arc::new(ShardedCounter::<4>::new());
    let standalone_hist = Arc::new(Histogram64::<23>::new());
    let fast_hist = Arc::new(FastHistogram::<23>::new());
    let done = Arc::new(AtomicBool::new(false));

    const WRITERS: usize = 6;
    const ITERS_PER_WRITER: usize = 10_000;

    let mut scrapes_checked = 0usize;

    thread::scope(|outer| {
        // Concurrent scraper thread continuously encoding `/metrics` and asserting every
        // histogram snapshot is monotonically non-decreasing with `+Inf == _count`.
        let reg_scrape = Arc::clone(&registry);
        let hist_scrape = Arc::clone(&standalone_hist);
        let fast_scrape = Arc::clone(&fast_hist);
        let done_scrape = Arc::clone(&done);
        let scraper = outer.spawn(move || {
            let mut enc = MetricsEncoder::new();
            let mut buf = String::with_capacity(64 * 1024);
            let mut count = 0usize;
            while !done_scrape.load(Ordering::Acquire) || count < 5 {
                // Direct Histogram64 snapshot check.
                let snap = hist_scrape.snapshot();
                let mut prev = 0u64;
                for b in snap.cumulative_buckets {
                    assert!(
                        b >= prev,
                        "concurrent histogram snapshot non-monotonic: {b} < {prev}"
                    );
                    prev = b;
                }
                assert!(
                    snap.count >= prev,
                    "concurrent histogram count < last finite bucket: {} < {prev}",
                    snap.count
                );

                // Direct FastHistogram snapshot check.
                let fsnap = fast_scrape.snapshot_estimated(&APISERVER_DURATION_BUCKETS);
                let mut fprev = 0u64;
                for b in fsnap.cumulative_buckets {
                    assert!(
                        b >= fprev,
                        "concurrent fast histogram snapshot non-monotonic: {b} < {fprev}"
                    );
                    fprev = b;
                }
                assert!(fsnap.count >= fprev);

                // Full streaming `/metrics` encode check.
                let text = enc.encode_to_string(&reg_scrape, &mut buf);
                assert_encoded_histograms_monotonic(text);
                count += 1;
            }
            count
        });

        // Inner scope joins all writers before signaling `done` to the scraper.
        thread::scope(|writers| {
            for tid in 0..WRITERS {
                let reg = Arc::clone(&registry);
                let cnt = Arc::clone(&shared_counter);
                let sharded = Arc::clone(&sharded_counter);
                let hist = Arc::clone(&standalone_hist);
                let fast = Arc::clone(&fast_hist);
                writers.spawn(move || {
                    let resources = ["pods", "services", "configmaps", "deployments"];
                    for i in 0..ITERS_PER_WRITER {
                        cnt.inc();
                        sharded.inc(tid);
                        let dur_us = ((tid * 997 + i * 31) % 2_000_000) as u64;
                        let dur = Duration::from_micros(dur_us);
                        let res = resources[(tid + i) % resources.len()];

                        hist.observe_duration(&APISERVER_DURATION_BUCKETS, dur);
                        fast.observe_duration(&APISERVER_DURATION_BUCKETS, dur);
                        reg.apiserver().record_request(
                            ApiRequestLabels::new(
                                ApiVerb::Get,
                                "",
                                "v1",
                                res,
                                RequestScope::Resource,
                            ),
                            HttpCode::Ok,
                            dur,
                        );
                        reg.etcd().observe_request(EtcdOp::Get, "", "pods", dur);
                        reg.scheduler().observe_attempt(
                            ScheduleResult::Scheduled,
                            DEFAULT_SCHEDULER_PROFILE,
                            dur,
                        );
                        reg.kubelet().observe_pleg_relist(dur);
                    }
                });
            }
        });

        done.store(true, Ordering::Release);
        scrapes_checked = scraper.join().expect("scraper thread panicked");
    });

    assert!(
        scrapes_checked >= 5,
        "scraper should run while writers are active"
    );

    // Exact post-quiesce totals across all writers.
    let expected_total = (WRITERS * ITERS_PER_WRITER) as u64;
    assert_eq!(shared_counter.get(), expected_total);
    assert_eq!(sharded_counter.get(), expected_total);
    assert_eq!(standalone_hist.snapshot().count, expected_total);
    assert_eq!(fast_hist.snapshot_buckets().count, expected_total);
    assert_eq!(
        registry
            .kubelet()
            .pleg_relist_duration_seconds
            .snapshot()
            .count,
        expected_total
    );
    assert_eq!(
        registry
            .etcd()
            .request_duration_seconds
            .get_by_labels(["get", "", "pods"])
            .expect("etcd get pods hist")
            .snapshot()
            .count,
        expected_total
    );
    assert_eq!(
        registry
            .scheduler()
            .schedule_attempts_total
            .get_by_labels(["scheduled", DEFAULT_SCHEDULER_PROFILE])
            .expect("scheduler attempts counter")
            .get(),
        expected_total
    );
}

#[test]
fn concurrent_labeled_table_registration_never_duplicates_series() {
    let table = Arc::new(LabeledTable::<Counter, 2>::new(["verb", "resource"], 64));
    const THREADS: usize = 8;
    const RESOURCES: [&str; 12] = [
        "pods",
        "services",
        "endpoints",
        "nodes",
        "deployments",
        "replicasets",
        "statefulsets",
        "daemonsets",
        "configmaps",
        "secrets",
        "namespaces",
        "events",
    ];

    thread::scope(|s| {
        for _ in 0..THREADS {
            let t = Arc::clone(&table);
            s.spawn(move || {
                for _round in 0..500 {
                    for &res in &RESOURCES {
                        if let Some(c) = t.get_or_register(["GET", res], Counter::new) {
                            c.inc();
                        }
                    }
                }
            });
        }
    });

    assert_eq!(table.len(), RESOURCES.len());
    assert_eq!(table.dropped_count(), 0);
    for &res in &RESOURCES {
        let c = table
            .get_by_labels(["GET", res])
            .expect("registered resource missing");
        assert_eq!(c.get(), (THREADS * 500) as u64);
    }
}

fn assert_encoded_histograms_monotonic(text: &str) {
    let mut last_le_count: Option<u64> = None;
    let mut last_inf_count: Option<u64> = None;

    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            last_le_count = None;
            last_inf_count = None;
            continue;
        }
        if let Some((metric_part, val_str)) = line.rsplit_once(' ') {
            if metric_part.contains("_bucket{") {
                let count: u64 = val_str.parse().expect("bucket count u64");
                if metric_part.contains("le=\"+Inf\"") {
                    if let Some(prev) = last_le_count {
                        assert!(
                            count >= prev,
                            "+Inf {count} < prev finite bucket {prev}: {line}"
                        );
                    }
                    last_inf_count = Some(count);
                    last_le_count = None;
                } else {
                    if let Some(prev) = last_le_count {
                        assert!(count >= prev, "bucket {count} < prev {prev}: {line}");
                    }
                    last_le_count = Some(count);
                }
            } else if metric_part.contains("_count") {
                let count: u64 = val_str.parse().expect("_count u64");
                if let Some(inf) = last_inf_count.take() {
                    assert_eq!(
                        inf, count,
                        "+Inf bucket ({inf}) != _count ({count}) on line: {line}"
                    );
                }
            }
        }
    }
}
