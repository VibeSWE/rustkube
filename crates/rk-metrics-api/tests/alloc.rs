//! Allocation probes of the per-scrape data path (every node, every
//! scrape interval): the kubelet `/metrics/resource` parser and one
//! steady-state refresh round (store ingest under the store write lock);
//! plus per-request reads: `Table` rendering and pod-list assembly.
//!
//! Counted per thread on a current-thread runtime, so libtest's other
//! threads never pollute a measurement. The budgets are pinned by the
//! owner from measured values.

// `absurd_extreme_comparisons`: a budget is `usize::MAX` until the owner
// pins it from a measurement.
#![allow(clippy::unwrap_used, clippy::panic, clippy::absurd_extreme_comparisons)]

use core::fmt::Write as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_metrics_api::prom::{ContainerKey, ContainerPoint, UsagePoint};
use rk_metrics_api::{
    BoxFuture, ManualClock, MetricsApi, MetricsConfig, MetricsSource, ParseLimits, ResourceSample,
    parse_resource_metrics,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// `CountingAlloc`, counted per thread.
struct CountingAlloc;

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording
// per-thread allocation counts via re-entrancy-safe TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn allocs_of(f: impl FnOnce()) -> usize {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
    f();
    COUNTING.with(|on| on.set(false));
    ALLOCS.with(Cell::get)
}

const S: u64 = 1_000_000_000;
const T0: u64 = 1_796_464_800 * S; // 2026-12-05T10:00:00Z
const PODS: usize = 50;
const PER_POD: usize = 4;

fn namespace(p: usize) -> String {
    format!("team-{}", p % 5)
}

fn pod(p: usize) -> String {
    format!("web-5d8f7c9b4-{p:05}")
}

fn container(c: usize) -> String {
    format!("app-{c}")
}

/// A kubelet-shaped `/metrics/resource` exposition of `PODS × PER_POD`
/// containers (series grouped by metric, as the kubelet writes them).
fn exposition() -> String {
    let mut out = String::new();
    out.push_str("# HELP container_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the container in core-seconds\n");
    out.push_str("# TYPE container_cpu_usage_seconds_total counter\n");
    for p in 0..PODS {
        for c in 0..PER_POD {
            writeln!(
                out,
                "container_cpu_usage_seconds_total{{container=\"{}\",namespace=\"{}\",pod=\"{}\"}} {}.{:09} 1796464800000",
                container(c),
                namespace(p),
                pod(p),
                p + c,
                p * 7 + c
            )
            .unwrap();
        }
    }
    out.push_str("# HELP container_memory_working_set_bytes [STABLE] Current working set of the container in bytes\n");
    out.push_str("# TYPE container_memory_working_set_bytes gauge\n");
    for p in 0..PODS {
        for c in 0..PER_POD {
            writeln!(
                out,
                "container_memory_working_set_bytes{{container=\"{}\",namespace=\"{}\",pod=\"{}\"}} {} 1796464800000",
                container(c),
                namespace(p),
                pod(p),
                (p + 1) * 1_048_576 + c * 4096
            )
            .unwrap();
        }
    }
    out.push_str("# HELP container_start_time_seconds [STABLE] Start time of the container since unix epoch in seconds\n");
    out.push_str("# TYPE container_start_time_seconds gauge\n");
    for p in 0..PODS {
        for c in 0..PER_POD {
            writeln!(
                out,
                "container_start_time_seconds{{container=\"{}\",namespace=\"{}\",pod=\"{}\"}} 1.7964648e+09 1796464800000",
                container(c),
                namespace(p),
                pod(p)
            )
            .unwrap();
        }
    }
    out.push_str("node_cpu_usage_seconds_total 357.35491 1796464800000\n");
    out.push_str("node_memory_working_set_bytes 1.616273408e+09 1796464800000\n");
    out.push_str("scrape_error 0\n");
    out
}

/// Allocations of parsing one kubelet exposition (runs on every scrape of
/// every node).
#[test]
fn parse_allocations_per_scrape() {
    let text = exposition();
    let limits = ParseLimits::default();
    let warm = parse_resource_metrics(text.as_bytes(), &limits).unwrap();
    assert_eq!(warm.containers.len(), PODS * PER_POD);
    assert!(!warm.truncated);
    let n = allocs_of(|| {
        let parsed = parse_resource_metrics(text.as_bytes(), &limits);
        drop(parsed);
    });
    const PARSE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= PARSE_ALLOCS_BUDGET, "PARSE_ALLOCS measured {n}");
}

/// A source handing out pre-built samples (no parsing, no I/O), so a
/// round measures the engine + store ingest only.
struct Prebuilt {
    node: String,
    samples: Mutex<Vec<ResourceSample>>,
}

impl MetricsSource for Prebuilt {
    fn node_name(&self) -> &str {
        &self.node
    }

    fn scrape(&self) -> BoxFuture<'_, rk_metrics_api::Result<ResourceSample>> {
        let sample = self.samples.lock().unwrap().pop().unwrap_or_default();
        Box::pin(async move { Ok(sample) })
    }
}

/// Scrape `round`: every counter one CPU-second further than the last.
fn sample(round: u64) -> ResourceSample {
    let mut containers = BTreeMap::new();
    for p in 0..PODS {
        for c in 0..PER_POD {
            let key = ContainerKey {
                namespace: namespace(p),
                pod: pod(p),
                container: container(c),
            };
            let point = ContainerPoint {
                usage: UsagePoint {
                    cpu_ns: Some(round * S + u64::try_from(p * 10 + c).unwrap()),
                    cpu_ts_ns: None,
                    memory_bytes: Some(1 << 20),
                },
                start_ns: Some(1_700_000_000 * S),
            };
            containers.insert(key, point);
        }
    }
    ResourceSample {
        scrape_error: false,
        node: UsagePoint {
            cpu_ns: Some(round * 4 * S),
            cpu_ts_ns: None,
            memory_bytes: Some(1 << 30),
        },
        containers,
        truncated: false,
    }
}

/// Allocations of one steady-state forced refresh round of one node with
/// `PODS × PER_POD` already-tracked containers (engine overhead + store
/// ingest; the sample itself is pre-built).
#[test]
fn steady_state_scrape_round_allocations() {
    const ROUNDS: u64 = 4;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let clock = ManualClock::at(T0);
    let src = Arc::new(Prebuilt {
        node: "node-a".to_owned(),
        samples: Mutex::new((0..ROUNDS).rev().map(sample).collect()),
    });
    let api = MetricsApi::new(MetricsConfig::default())
        .with_clock(clock.clone())
        .with_source(src);
    for _ in 1..ROUNDS {
        clock.advance(Duration::from_secs(10));
        rt.block_on(Box::pin(api.scrape_now()));
    }
    assert_eq!(api.tracked(), (1, PODS * PER_POD));
    clock.advance(Duration::from_secs(10));
    let round = Box::pin(api.scrape_now());
    let n = allocs_of(|| rt.block_on(round));
    assert_eq!(api.scrape_rounds(), ROUNDS);
    assert_eq!(api.tracked(), (1, PODS * PER_POD));
    assert_eq!(api.pods(None).len(), PODS);
    const SCRAPE_ROUND_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SCRAPE_ROUND_ALLOCS_BUDGET,
        "SCRAPE_ROUND_ALLOCS measured {n}"
    );
}

/// Allocations of rendering node + pod `Table`s with the default
/// `includeObject=Metadata` (`PODS` nodes, `PODS × PER_POD` containers).
#[test]
fn metadata_table_allocations() {
    use rk_metrics_api::wire::{self, IncludeObject};
    use rk_metrics_api::{ContainerUsage, Labeled, NodeUsage, PodUsage, Usage};
    let usage = Usage {
        cpu_nanocores: 142_931_447,
        memory_bytes: 16_207_872,
        timestamp_ns: T0,
        window_ns: 15 * S,
    };
    let labels: BTreeMap<String, String> = [("app", "web"), ("tier", "front")]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let nodes: Vec<_> = (0..PODS)
        .map(|i| {
            let n = Labeled {
                item: NodeUsage {
                    name: format!("node-{i:03}"),
                    usage,
                },
                labels: labels.clone(),
            };
            wire::node_metrics(&n, T0)
        })
        .collect();
    let pods: Vec<_> = (0..PODS)
        .map(|p| {
            let pod = Labeled {
                item: PodUsage {
                    namespace: namespace(p),
                    name: pod(p),
                    timestamp_ns: T0,
                    window_ns: 15 * S,
                    containers: (0..PER_POD)
                        .map(|c| ContainerUsage {
                            name: container(c),
                            usage,
                        })
                        .collect(),
                },
                labels: labels.clone(),
            };
            (wire::pod_metrics(&pod, T0), pod.item.totals())
        })
        .collect();
    let n = allocs_of(|| {
        let node_table = wire::node_table(&nodes, IncludeObject::Metadata, "meta.k8s.io/v1");
        let pod_table = wire::pod_table(&pods, IncludeObject::Metadata, "meta.k8s.io/v1");
        drop((node_table, pod_table));
    });
    const TABLE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= TABLE_ALLOCS_BUDGET, "TABLE_ALLOCS measured {n}");
}

/// An engine whose one node has `PODS × PER_POD` containers, all with a
/// rate after `rounds` (>= 2) forced refreshes 10 s apart.
fn warmed(rounds: u64) -> MetricsApi {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let clock = ManualClock::at(T0);
    let src = Arc::new(Prebuilt {
        node: "node-a".to_owned(),
        samples: Mutex::new((0..rounds).rev().map(sample).collect()),
    });
    let api = MetricsApi::new(MetricsConfig::default())
        .with_clock(clock.clone())
        .with_source(src);
    for _ in 0..rounds {
        clock.advance(Duration::from_secs(10));
        rt.block_on(Box::pin(api.scrape_now()));
    }
    api
}

/// Allocations of one pod list read with an inventory (`PodMetricsList`
/// / HPA path before rendering): store pod assembly + label enrichment.
#[test]
fn pod_list_allocations() {
    use rk_metrics_api::{ObjectInfo, Selector};
    let api = warmed(3);
    let inventory: Vec<ObjectInfo> = (0..PODS)
        .map(|p| ObjectInfo {
            namespace: namespace(p),
            name: pod(p),
            labels: BTreeMap::new(),
        })
        .collect();
    let sel = Selector::everything();
    let warm = api.select_pods(None, Some(inventory.as_slice()), &sel);
    assert_eq!(warm.len(), PODS);
    assert!(warm.iter().all(|p| p.item.containers.len() == PER_POD));
    let n = allocs_of(|| {
        let pods = api.select_pods(None, Some(inventory.as_slice()), &sel);
        drop(pods);
    });
    const POD_LIST_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= POD_LIST_ALLOCS_BUDGET, "POD_LIST_ALLOCS measured {n}");
}
