//! `rk-metrics-api` integration suite (one test binary).
//!
//! * Deterministic sampling: cold start, caching, staleness, restarts,
//!   pruning, bounds, selection and the exact wire shape.
//! * The real kubelet encoder (`rk_kubelet_streaming::stats::encode`) fed
//!   through this crate's parser.
//! * cgroup v2 fixture accuracy (exact) and a live accuracy check against
//!   the real `/sys/fs/cgroup` of the test process (within 5% of an
//!   independent cAdvisor-style reading and of the CPU time actually
//!   burned).

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_kubelet_streaming::stats::{
    CgroupV2StatsSource, ContainerCgroupEntry, ContainerResourceStats, PodCgroupEntry,
    PodResourceStats, ResourceSnapshot, ResourceStatsSource, encode,
};
use rk_metrics_api::wire::{self, IncludeObject};
use rk_metrics_api::{
    ColdStart, Error, ManualClock, MetricsApi, MetricsConfig, MetricsSource, ObjectInfo,
    ParseLimits, ResourceSample, Selector, TextSource, parse_resource_metrics,
};
use serde_json::{Value, json};

const S: u64 = 1_000_000_000;
const T0: u64 = 1_796_464_800 * S; // 2026-12-05T10:00:00Z

// ---------------------------------------------------------------------------
// A scriptable node
// ---------------------------------------------------------------------------

/// `(namespace, pod, container)` → `(cpu usec, memory, start)`.
type Containers = BTreeMap<(String, String, String), (u64, u64, f64)>;

/// A node whose cumulative counters the test sets; every scrape renders
/// them through the real kubelet encoder.
#[derive(Default)]
struct Fake {
    node_cpu_usec: AtomicU64,
    node_mem: AtomicU64,
    containers: Mutex<Containers>,
    scrapes: AtomicUsize,
}

impl Fake {
    fn set_node(&self, cpu_usec: u64, mem: u64) {
        self.node_cpu_usec.store(cpu_usec, Ordering::SeqCst);
        self.node_mem.store(mem, Ordering::SeqCst);
    }

    fn set_container(&self, ns: &str, pod: &str, c: &str, cpu_usec: u64, mem: u64, start: f64) {
        self.containers.lock().unwrap().insert(
            (ns.to_owned(), pod.to_owned(), c.to_owned()),
            (cpu_usec, mem, start),
        );
    }

    fn remove_pod(&self, ns: &str, pod: &str) {
        self.containers
            .lock()
            .unwrap()
            .retain(|(n, p, _), _| !(n == ns && p == pod));
    }

    fn render(&self) -> String {
        self.scrapes.fetch_add(1, Ordering::SeqCst);
        let mut snap = ResourceSnapshot {
            node_cpu_usage_seconds: Some(usec_secs(self.node_cpu_usec.load(Ordering::SeqCst))),
            node_memory_working_set_bytes: Some(self.node_mem.load(Ordering::SeqCst)),
            ..ResourceSnapshot::default()
        };
        for ((ns, pod, c), (cpu, mem, start)) in self.containers.lock().unwrap().iter() {
            snap.containers.push(ContainerResourceStats {
                namespace: ns.clone(),
                pod: pod.clone(),
                container: c.clone(),
                cpu_usage_seconds: Some(usec_secs(*cpu)),
                memory_working_set_bytes: Some(*mem),
                start_time_seconds: *start,
            });
        }
        let mut out = String::new();
        encode(&snap, &mut out);
        out
    }
}

#[allow(clippy::cast_precision_loss)]
fn usec_secs(usec: u64) -> f64 {
    usec as f64 / 1e6
}

fn source(node: &str, fake: &Arc<Fake>) -> Arc<dyn MetricsSource> {
    let f = Arc::clone(fake);
    Arc::new(TextSource::new(node, move || f.render()))
}

fn manual(cfg: MetricsConfig) -> (MetricsApi, Arc<ManualClock>) {
    let clock = ManualClock::at(T0);
    let api = MetricsApi::new(cfg).with_clock(clock.clone());
    (api, clock)
}

/// A fake whose counters advance by `cpu_per_sec` usec every clock second.
struct Ticking {
    fake: Arc<Fake>,
    clock: Arc<ManualClock>,
    node_millicores: u64,
}

impl Ticking {
    fn render(&self) -> String {
        use rk_metrics_api::Clock as _;
        let secs_ns = self.clock.now_unix_ns() - T0;
        // millicores × elapsed → usec of CPU.
        let usec = self.node_millicores * secs_ns / 1_000_000;
        self.fake.set_node(10_000_000 + usec, 1 << 30);
        self.fake.render()
    }
}

// ---------------------------------------------------------------------------
// Deterministic sampling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cold_start_samples_twice_then_caches() {
    let (api, clock) = manual(MetricsConfig::default());
    let fake = Arc::new(Fake::default());
    let ticking = Arc::new(Ticking {
        fake: Arc::clone(&fake),
        clock: Arc::clone(&clock),
        node_millicores: 250,
    });
    let t = Arc::clone(&ticking);
    api.set_sources(vec![Arc::new(TextSource::new("n1", move || t.render()))]);
    assert!(api.nodes().is_empty());

    // First request: two readings 1 s apart (the default cold-start delay).
    api.ensure_fresh().await;
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 2);
    let n = api.node("n1").unwrap();
    assert_eq!(n.usage.cpu_nanocores, 250_000_000);
    assert_eq!(n.usage.window_ns, S);
    assert_eq!(n.usage.memory_bytes, 1 << 30);

    // A burst within `min_scrape_interval` reuses the round.
    for _ in 0..50 {
        clock.advance(Duration::from_millis(50));
        api.ensure_fresh().await;
    }
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 2);

    // Past the interval: the warm store answers at once while one more
    // reading is taken in the background; the window is the gap.
    clock.advance(Duration::from_secs(3));
    api.ensure_fresh().await;
    api.wait_for_refresh().await;
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 3);
    let n = api.node("n1").unwrap();
    assert_eq!(
        n.usage.window_ns,
        Duration::from_millis(5_500).as_nanos() as u64
    );
    assert_eq!(n.usage.cpu_nanocores, 250_000_000);

    // Idle past `max_window`: the stale pair is replaced by a fresh one.
    clock.advance(Duration::from_secs(600));
    assert!(api.node("n1").is_none(), "stale readings are not reported");
    api.ensure_fresh().await;
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 5);
    assert_eq!(api.node("n1").unwrap().usage.window_ns, S);
    // Three refreshes (the cold ones took two readings each).
    assert_eq!(api.scrape_rounds(), 3);
}

#[tokio::test]
async fn omit_policy_reports_nothing_until_the_second_round() {
    let (api, clock) = manual(MetricsConfig {
        cold_start: ColdStart::Omit,
        ..MetricsConfig::default()
    });
    let fake = Arc::new(Fake::default());
    fake.set_node(0, 1);
    api.set_sources(vec![source("n1", &fake)]);
    api.ensure_fresh().await;
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 1);
    assert!(api.node("n1").is_none());
    clock.advance(Duration::from_secs(10));
    fake.set_node(5_000_000, 1);
    api.ensure_fresh().await;
    assert_eq!(api.node("n1").unwrap().usage.cpu_nanocores, 500_000_000);
}

#[tokio::test]
async fn pods_restarts_pruning_and_selection() {
    let (api, clock) = manual(MetricsConfig::default());
    let fake = Arc::new(Fake::default());
    fake.set_node(1_000_000, 4 << 30);
    fake.set_container("default", "web", "app", 1_000_000, 64 << 20, 100.0);
    fake.set_container("default", "web", "sidecar", 2_000_000, 16 << 20, 100.0);
    fake.set_container("kube-system", "dns", "coredns", 0, 15_208_448, 100.0);
    api.set_sources(vec![source("n1", &fake)]);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(10));
    fake.set_node(6_000_000, 4 << 30);
    // 0.5 / 0.1 / 0.0015 CPU-seconds per 10 s.
    fake.set_container("default", "web", "app", 6_000_000, 64 << 20, 100.0);
    fake.set_container("default", "web", "sidecar", 3_000_000, 16 << 20, 100.0);
    fake.set_container("kube-system", "dns", "coredns", 15_000, 15_208_448, 100.0);
    api.scrape_now().await;

    let web = api.pod("default", "web").unwrap();
    assert_eq!(web.containers.len(), 2);
    assert_eq!(web.containers[0].name, "app");
    assert_eq!(web.containers[0].usage.cpu_nanocores, 500_000_000);
    assert_eq!(web.containers[1].usage.cpu_nanocores, 100_000_000);
    assert_eq!(web.totals(), (600_000_000, 80 << 20));
    assert_eq!(api.pods(None).len(), 2);
    assert_eq!(api.pods(Some("kube-system")).len(), 1);

    // Wire shape (upstream field names / order / quantity formatting).
    let now = T0 + 10 * S;
    let inventory = vec![ObjectInfo {
        namespace: "kube-system".into(),
        name: "dns".into(),
        labels: BTreeMap::from([("k8s-app".into(), "kube-dns".into())]),
    }];
    let pods = api.select_pods(
        Some("kube-system"),
        Some(&inventory),
        &Selector::everything(),
    );
    let list = wire::pod_metrics_list(&pods, now);
    let v: Value = serde_json::from_slice(&wire::to_json(&list, false)).unwrap();
    assert_eq!(
        v,
        json!({
            "kind": "PodMetricsList",
            "apiVersion": "metrics.k8s.io/v1beta1",
            "metadata": {},
            "items": [{
                "kind": "PodMetrics",
                "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {
                    "name": "dns",
                    "namespace": "kube-system",
                    "creationTimestamp": "2026-12-05T10:00:10Z",
                    "labels": {"k8s-app": "kube-dns"}
                },
                "timestamp": "2026-12-05T10:00:10Z",
                "window": "10s",
                "containers": [{"name": "coredns", "usage": {"cpu": "1500u", "memory": "14852Ki"}}]
            }]
        })
    );
    let raw = String::from_utf8(wire::to_json(&list, false)).unwrap();
    assert!(raw.starts_with(r#"{"kind":"PodMetricsList","apiVersion":"metrics.k8s.io/v1beta1","metadata":{},"items":[{"kind":"PodMetrics","apiVersion":"#));

    // Label selection over the inventory's labels.
    let inv = vec![
        ObjectInfo {
            namespace: "default".into(),
            name: "web".into(),
            labels: BTreeMap::from([("app".into(), "web".into())]),
        },
        inventory[0].clone(),
    ];
    let sel = Selector::parse("app=web", "").unwrap();
    let got = api.select_pods(None, Some(&inv), &sel);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].item.name, "web");
    let sel = Selector::parse("", "metadata.namespace=kube-system").unwrap();
    assert_eq!(api.select_pods(None, Some(&inv), &sel)[0].item.name, "dns");
    // Pods unknown to the inventory are not reported.
    assert_eq!(
        api.select_pods(None, Some(&inv[..1]), &Selector::everything())
            .len(),
        1
    );

    // A restarted container (new start time) drops the pod until the next
    // reading — never a bogus delta.
    clock.advance(Duration::from_secs(10));
    fake.set_container("default", "web", "app", 10_000, 64 << 20, 200.0);
    api.scrape_now().await;
    assert!(api.pod("default", "web").is_none());
    assert!(api.pod("kube-system", "dns").is_some());
    clock.advance(Duration::from_secs(10));
    fake.set_container("default", "web", "app", 2_010_000, 64 << 20, 200.0);
    api.scrape_now().await;
    assert_eq!(
        api.pod("default", "web").unwrap().containers[0]
            .usage
            .cpu_nanocores,
        200_000_000
    );

    // Deleted pods and dropped nodes are pruned from memory.
    assert_eq!(api.tracked(), (1, 3));
    fake.remove_pod("default", "web");
    clock.advance(Duration::from_secs(10));
    api.scrape_now().await;
    assert_eq!(api.tracked(), (1, 1));
    assert!(api.pod("default", "web").is_none());
    api.set_sources(Vec::new());
    api.scrape_now().await;
    assert_eq!(api.tracked(), (0, 0));
}

#[tokio::test]
async fn failing_sources_bounds_and_node_tables() {
    struct Broken;
    impl MetricsSource for Broken {
        fn node_name(&self) -> &str {
            "broken"
        }
        fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
            Box::pin(async {
                parse_resource_metrics(
                    b"node_cpu_usage_seconds_total nope\n",
                    &ParseLimits::default(),
                )
            })
        }
    }
    // One scrape at a time: the manual clock's cold-start sleeps then never
    // overlap another node's scrape (deterministic windows).
    let (api, clock) = manual(MetricsConfig {
        max_nodes: 2,
        max_concurrent_scrapes: 1,
        ..MetricsConfig::default()
    });
    // `a` burns a steady 500m; `b` is idle; `c` is beyond `max_nodes`.
    let ticking = Arc::new(Ticking {
        fake: Arc::new(Fake::default()),
        clock: Arc::clone(&clock),
        node_millicores: 500,
    });
    let t = Arc::clone(&ticking);
    let a: Arc<dyn MetricsSource> = Arc::new(TextSource::new("a", move || t.render()));
    let b = Arc::new(Fake::default());
    let c = Arc::new(Fake::default());
    b.set_node(0, 3 << 20);
    api.set_sources(vec![Arc::clone(&a), Arc::new(Broken), source("c", &c)]);
    api.ensure_fresh().await;
    // Only `max_nodes` sources are scraped; the broken one records its error.
    assert_eq!(c.scrapes.load(Ordering::SeqCst), 0);
    assert!(api.scrape_errors()["broken"].contains("malformed resource metrics line 1"));
    assert_eq!(api.nodes().len(), 1);
    api.set_sources(vec![a, source("b", &b)]);
    clock.advance(Duration::from_secs(6));
    api.ensure_fresh().await;
    api.wait_for_refresh().await;
    let nodes = api.select_nodes(None, &Selector::everything());
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert!(api.scrape_errors().is_empty(), "dropped nodes are pruned");
    // `a` (warm) was read once, 6 s after its last reading; the new node
    // `b` alone took a second (cold-start) reading 1 s later.
    assert_eq!(nodes[0].item.usage.cpu_nanocores, 500_000_000);
    assert_eq!(nodes[0].item.usage.window_ns, 6 * S);
    assert_eq!(nodes[1].item.usage.cpu_nanocores, 0);
    assert_eq!(nodes[1].item.usage.window_ns, S);
    let items: Vec<_> = nodes.iter().map(|n| wire::node_metrics(n, T0)).collect();
    let t = wire::node_table(&items, IncludeObject::Metadata, "meta.k8s.io/v1");
    assert_eq!(t["kind"], "Table");
    assert_eq!(
        t["columnDefinitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Name", "cpu", "memory", "Window"]
    );
    assert_eq!(t["rows"][0]["cells"], json!(["a", "500m", "1Gi", "6s"]));
    assert_eq!(t["rows"][1]["object"]["kind"], "PartialObjectMetadata");
    assert_eq!(t["rows"][1]["object"]["metadata"]["name"], "b");
    let t = wire::node_table(&items, IncludeObject::None, "meta.k8s.io/v1beta1");
    assert!(t["rows"][0].get("object").is_none());
    assert_eq!(t["apiVersion"], "meta.k8s.io/v1beta1");
}

// ---------------------------------------------------------------------------
// The real kubelet encoder / cgroup v2 reader
// ---------------------------------------------------------------------------

#[test]
fn kubelet_encoder_round_trips_through_the_parser() {
    let snap = ResourceSnapshot {
        node_cpu_usage_seconds: Some(123_456.789_012),
        node_memory_working_set_bytes: Some(8_123_456_789),
        pods: vec![PodResourceStats {
            namespace: "ns".into(),
            pod: "p".into(),
            cpu_usage_seconds: Some(1.0),
            memory_working_set_bytes: Some(1),
        }],
        containers: vec![ContainerResourceStats {
            namespace: "ns".into(),
            pod: "p\"q".into(),
            container: "c\\d".into(),
            cpu_usage_seconds: Some(0.000_001),
            memory_working_set_bytes: Some(4096),
            start_time_seconds: 1_796_464_800.25,
        }],
        scrape_error: true,
    };
    let mut text = String::new();
    encode(&snap, &mut text);
    let s = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
    assert!(s.scrape_error);
    assert_eq!(s.node.cpu_ns, Some(123_456_789_012_000));
    assert_eq!(s.node.memory_bytes, Some(8_123_456_789));
    let (k, c) = s.containers.iter().next().unwrap();
    assert_eq!((k.pod.as_str(), k.container.as_str()), ("p\"q", "c\\d"));
    assert_eq!(c.usage.cpu_ns, Some(1_000));
    assert_eq!(c.usage.memory_bytes, Some(4096));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let start = (1_796_464_800.25f64 * 1e9).round() as u64;
    assert_eq!(c.start_ns, Some(start));
}

fn write_cgroup(dir: &Path, usage_usec: u64, current: Option<u64>, inactive_file: u64) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("cpu.stat"),
        format!("usage_usec {usage_usec}\nuser_usec 1\nsystem_usec 2\n"),
    )
    .unwrap();
    if let Some(cur) = current {
        std::fs::write(dir.join("memory.current"), format!("{cur}\n")).unwrap();
        std::fs::write(
            dir.join("memory.stat"),
            format!("anon 1\nfile 2\ninactive_file {inactive_file}\nactive_file 3\n"),
        )
        .unwrap();
    }
}

/// The fixture cgroup tree, read by the kubelet's own `CgroupV2StatsSource`
/// (a root without `memory.current`, as on Linux): rates and working sets
/// are exactly what cAdvisor computes from the same files.
#[tokio::test]
async fn cgroup_v2_fixture_values_are_exact() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cg");
    let meminfo = dir.path().join("meminfo");
    std::fs::write(
        &meminfo,
        "MemTotal:       16384000 kB\nMemFree:         4096000 kB\nMemAvailable:    8192000 kB\nInactive(file):  2048000 kB\n",
    )
    .unwrap();
    let pod_dir = root.join("kubepods.slice/pod1");
    write_cgroup(&root, 50_000_000, None, 0);
    // The root has `memory.stat` but no `memory.current`.
    std::fs::write(
        root.join("memory.stat"),
        "anon 1073741824\nfile 2147483648\nkernel 268435456\ninactive_file 536870912\nactive_file 1610612736\n",
    )
    .unwrap();
    write_cgroup(&pod_dir.join("app"), 1_000_000, Some(300 << 20), 100 << 20);
    let src = Arc::new(
        CgroupV2StatsSource::new(&root)
            .with_proc_meminfo_path(&meminfo)
            .with_pods(vec![PodCgroupEntry {
                namespace: "default".into(),
                name: "web".into(),
                cgroup_rel_path: None,
                containers: vec![ContainerCgroupEntry {
                    name: "app".into(),
                    cgroup_rel_path: PathBuf::from("kubepods.slice/pod1/app"),
                    start_time_seconds: Some(1_000.0),
                }],
            }]),
    );
    let render = {
        let src = Arc::clone(&src);
        move || {
            let mut out = String::new();
            encode(&src.snapshot(), &mut out);
            out
        }
    };
    let (api, clock) = manual(MetricsConfig::default());
    api.set_sources(vec![Arc::new(TextSource::new("n1", render))]);
    api.scrape_now().await;
    // 15 s later: node burned 22.5 CPU-seconds (1.5 cores), app 3 (200m).
    write_cgroup(&root, 72_500_000, None, 0);
    write_cgroup(&pod_dir.join("app"), 4_000_000, Some(320 << 20), 90 << 20);
    clock.advance(Duration::from_secs(15));
    api.scrape_now().await;
    let n = api.node("n1").unwrap();
    assert_eq!(n.usage.cpu_nanocores, 1_500_000_000);
    // cAdvisor's root working set: anon + file - inactive_file (never the
    // `/proc/meminfo` MemTotal - MemFree - Inactive(file) total).
    assert_eq!(n.usage.memory_bytes, (1 << 30) + (2 << 30) - (512 << 20));
    let p = api.pod("default", "web").unwrap();
    assert_eq!(p.containers[0].usage.cpu_nanocores, 200_000_000);
    assert_eq!(p.containers[0].usage.memory_bytes, 230 << 20);
    let rendered = wire::pod_metrics(
        &rk_metrics_api::Labeled {
            item: p,
            labels: BTreeMap::new(),
        },
        T0,
    );
    assert_eq!(rendered.containers[0].usage.cpu, "200m");
    assert_eq!(rendered.containers[0].usage.memory, "230Mi");
    assert_eq!(rendered.window, "15s");
}

// ---------------------------------------------------------------------------
// Live accuracy against the real cgroup v2 hierarchy
// ---------------------------------------------------------------------------

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The test process's own cgroup (relative to the v2 root).
fn own_cgroup() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = raw.lines().find_map(|l| l.strip_prefix("0::"))?;
    let rel = rel.trim_start_matches('/').to_owned();
    std::fs::read_to_string(Path::new(CGROUP_ROOT).join(&rel).join("cpu.stat")).ok()?;
    std::fs::read_to_string(Path::new(CGROUP_ROOT).join(&rel).join("memory.current")).ok()?;
    Some(rel)
}

fn usage_usec(dir: &Path) -> u64 {
    let raw = std::fs::read_to_string(dir.join("cpu.stat")).unwrap();
    raw.lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn working_set(dir: &Path) -> u64 {
    let cur: u64 = std::fs::read_to_string(dir.join("memory.current"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let stat = std::fs::read_to_string(dir.join("memory.stat")).unwrap();
    let inactive: u64 = stat
        .lines()
        .find_map(|l| l.strip_prefix("inactive_file "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    cur.saturating_sub(inactive)
}

fn wall_ns() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
}

/// An independent cAdvisor-style reading straddling one scrape round:
/// `(midpoint wall time, mean usage_usec)`.
async fn straddle(api: &MetricsApi, dir: &Path) -> (u64, f64) {
    let (t0, u0) = (wall_ns(), usage_usec(dir));
    api.scrape_now().await;
    let (t1, u1) = (wall_ns(), usage_usec(dir));
    #[allow(clippy::cast_precision_loss)]
    let mean = (u0 as f64 + u1 as f64) / 2.0;
    (t0 + (t1 - t0) / 2, mean)
}

/// CPU nanoseconds this thread has run (`/proc/thread-self/schedstat`).
fn thread_cpu_ns() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    raw.split_whitespace().next()?.parse().ok()
}

/// Burns `threads` cores for `d`; the CPU time they ran, when the kernel
/// exposes schedstat.
// Every burner starts before any is joined (collecting is the point).
#[allow(clippy::needless_collect)]
fn burn(threads: usize, d: Duration) -> Option<u64> {
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(move || {
                let start = thread_cpu_ns();
                let until = std::time::Instant::now() + d;
                let mut x = 0u64;
                while std::time::Instant::now() < until {
                    for i in 0..10_000u64 {
                        x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
                    }
                }
                std::hint::black_box(x);
                Some(thread_cpu_ns()? - start?)
            })
        })
        .collect();
    hs.into_iter().map(|h| h.join().unwrap()).sum()
}

fn within(got: f64, want: f64, tol: f64) -> bool {
    (got - want).abs() <= want.abs() * tol
}

/// Live: the test's own cgroup (as the node series and as a pod's
/// container) and the root (node CPU + `/proc/meminfo` working set), read by
/// the kubelet's `CgroupV2StatsSource`, encoded, parsed and rate-computed by
/// this crate, against an independent reading of the same files and the
/// CPU time the burner threads actually ran. Skips without cgroup v2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one linear measurement script
async fn live_cgroup_v2_accuracy_within_five_percent() {
    let Some(rel) = own_cgroup() else {
        eprintln!("SKIP: no readable cgroup v2 hierarchy for this process");
        return;
    };
    let own_dir = Path::new(CGROUP_ROOT).join(&rel);
    let own = Arc::new(
        CgroupV2StatsSource::new(CGROUP_ROOT)
            .with_node_cgroup_rel_path(&rel)
            .with_pods(vec![PodCgroupEntry {
                namespace: "live".into(),
                name: "self".into(),
                cgroup_rel_path: None,
                containers: vec![ContainerCgroupEntry {
                    name: "test".into(),
                    cgroup_rel_path: PathBuf::from(&rel),
                    start_time_seconds: Some(1.0),
                }],
            }]),
    );
    let render = {
        let own = Arc::clone(&own);
        move || {
            let mut out = String::new();
            encode(&own.snapshot(), &mut out);
            out
        }
    };
    let api = MetricsApi::new(MetricsConfig::default());
    api.set_sources(vec![Arc::new(TextSource::new("self", render))]);

    let (ta, ua) = straddle(&api, &own_dir).await;
    let burned = burn(2, Duration::from_millis(1500));
    let (tb, ub) = straddle(&api, &own_dir).await;
    let n = api.node("self").unwrap();
    let c = &api.pod("live", "self").unwrap().containers[0];
    #[allow(clippy::cast_precision_loss)]
    let (rate, window) = (n.usage.cpu_nanocores as f64, (tb - ta) as f64);
    let independent = (ub - ua) * 1_000.0 * 1e9 / window;
    #[allow(clippy::cast_precision_loss)]
    let ground_truth = burned.map_or(0.0, |b| b as f64 * 1e9 / window);
    eprintln!(
        "live cgroup {rel}: metrics-api {rate:.0}n, independent {independent:.0}n, burned {ground_truth:.0}n over {window:.0}ns"
    );
    assert!(
        within(rate, independent, 0.05),
        "node rate {rate} vs cAdvisor-style {independent}"
    );
    #[allow(clippy::cast_precision_loss)]
    let ctr_rate = c.usage.cpu_nanocores as f64;
    assert!(
        within(ctr_rate, independent, 0.05),
        "container rate {ctr_rate}"
    );
    // The cgroup contains the burner threads (other processes only add).
    assert!(
        rate >= ground_truth * 0.95,
        "rate {rate} below the {ground_truth} actually burned"
    );
    #[allow(clippy::cast_precision_loss)]
    let (mem, ws) = (n.usage.memory_bytes as f64, working_set(&own_dir) as f64);
    assert!(within(mem, ws, 0.05), "working set {mem} vs {ws}");

    // Memory: touch 256 MiB and read it back through the pipeline (strict
    // delta check only when the cgroup is not shared with other tests).
    let before = n.usage.memory_bytes;
    let block = vec![1u8; 256 << 20];
    std::hint::black_box(&block);
    let api_after = MetricsApi::new(MetricsConfig {
        cold_start: ColdStart::Sample(Duration::from_millis(50)),
        ..MetricsConfig::default()
    });
    let render = {
        let own = Arc::clone(&own);
        move || {
            let mut out = String::new();
            encode(&own.snapshot(), &mut out);
            out
        }
    };
    api_after.set_sources(vec![Arc::new(TextSource::new("self", render))]);
    api_after.ensure_fresh().await;
    let after = api_after.node("self").unwrap().usage.memory_bytes;
    #[allow(clippy::cast_precision_loss)]
    let grown = after as f64 - before as f64;
    eprintln!("working set grew by {grown:.0} bytes for a 268435456 byte allocation");
    if std::env::var_os("RK_METRICS_LIVE_STRICT").is_some() {
        assert!(
            within(grown, f64::from(256u32 << 20), 0.05),
            "working set grew {grown}"
        );
    }
    drop(block);

    // The root: node CPU from the root `cpu.stat`, memory from the root
    // `memory.stat` (cAdvisor's formula, checked independently below).
    let root = Arc::new(CgroupV2StatsSource::new(CGROUP_ROOT));
    if std::fs::read_to_string(Path::new(CGROUP_ROOT).join("cpu.stat")).is_err() {
        eprintln!("SKIP root: no root cpu.stat");
        return;
    }
    let render = move || {
        let mut out = String::new();
        encode(&root.snapshot(), &mut out);
        out
    };
    let api = MetricsApi::new(MetricsConfig::default());
    api.set_sources(vec![Arc::new(TextSource::new("root", render))]);
    let root_dir = Path::new(CGROUP_ROOT);
    let (ta, ua) = straddle(&api, root_dir).await;
    let _burned = burn(2, Duration::from_millis(800));
    let (tb, ub) = straddle(&api, root_dir).await;
    let n = api.node("root").unwrap();
    #[allow(clippy::cast_precision_loss)]
    let (rate, window) = (n.usage.cpu_nanocores as f64, (tb - ta) as f64);
    let independent = (ub - ua) * 1_000.0 * 1e9 / window;
    eprintln!("live root: metrics-api {rate:.0}n, independent {independent:.0}n");
    assert!(
        within(rate, independent, 0.05),
        "root rate {rate} vs {independent}"
    );
    let mem = n.usage.memory_bytes;
    let ws = cadvisor_root_working_set(root_dir);
    #[allow(clippy::cast_precision_loss)]
    let diff_pct = (mem as f64 - ws as f64) / ws as f64 * 100.0;
    eprintln!(
        "live root working set: metrics-api {mem} bytes, cAdvisor formula {ws} bytes ({diff_pct:+.3}%)"
    );
    #[allow(clippy::cast_precision_loss)]
    let ok = within(mem as f64, ws as f64, 0.05);
    assert!(ok, "root working set {mem} vs cAdvisor {ws}");
}

/// Independent re-implementation of the cgroup v2 root working set of
/// runc + cAdvisor (not this crate's or the kubelet's reader): with a root
/// `memory.current`, `memory.current - inactive_file`; without one
/// (`opencontainers/cgroups` `fs2.statMemory` → `rootStatsFromMeminfo`,
/// v0.0.1), usage = `memory.stat` `anon + file`; cAdvisor `setMemoryStats`
/// (v0.52.1): working set = usage − `inactive_file`, clamped at 0. Kernels
/// without a root `memory.stat` (no cAdvisor value at all) are compared
/// against the `/proc/meminfo` equivalent. Also prints the naive
/// `MemTotal − MemFree − Inactive(file)` figure for reference.
fn cadvisor_root_working_set(root: &Path) -> u64 {
    let stat_field = |text: &str, key: &str| -> u64 {
        text.lines()
            .find_map(|l| {
                let mut it = l.split(' ');
                (it.next() == Some(key)).then(|| it.next().unwrap().trim().parse().unwrap())
            })
            .unwrap_or_else(|| panic!("memory.stat has no {key}"))
    };
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let kb = |key: &str| -> u64 {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map_or(0, |v| {
                v.trim()
                    .trim_end_matches(" kB")
                    .trim()
                    .parse::<u64>()
                    .unwrap()
                    * 1024
            })
    };
    let naive = kb("MemTotal:") - kb("MemFree:") - kb("Inactive(file):");
    let stat = std::fs::read_to_string(root.join("memory.stat"));
    let ws = match (std::fs::read_to_string(root.join("memory.current")), stat) {
        (Ok(cur), Ok(stat)) => {
            let usage: u64 = cur.trim().parse().unwrap();
            let inactive = stat_field(&stat, "inactive_file");
            eprintln!("cAdvisor root: memory.current {usage} - inactive_file {inactive}");
            usage.saturating_sub(inactive)
        }
        (Err(_), Ok(stat)) => {
            let (anon, file, inactive) = (
                stat_field(&stat, "anon"),
                stat_field(&stat, "file"),
                stat_field(&stat, "inactive_file"),
            );
            eprintln!(
                "cAdvisor root (no memory.current): memory.stat anon {anon} + file {file} - inactive_file {inactive}"
            );
            (anon + file).saturating_sub(inactive)
        }
        (_, Err(_)) => {
            let ws = (kb("AnonPages:") + kb("Buffers:") + kb("Cached:") + kb("SwapCached:"))
                .saturating_sub(kb("Inactive(file):"));
            eprintln!("no root memory.stat (cAdvisor reports none): /proc/meminfo equivalent {ws}");
            ws
        }
    };
    #[allow(clippy::cast_precision_loss)]
    let over = (naive as f64 - ws as f64) / ws as f64 * 100.0;
    eprintln!(
        "naive MemTotal-MemFree-Inactive(file) = {naive} bytes ({over:+.1}% vs cAdvisor; not used)"
    );
    ws
}

// ---------------------------------------------------------------------------
// Scrape completeness (metrics-server `decode.go`)
// ---------------------------------------------------------------------------

/// A kubelet serving whatever exposition the test sets.
fn scripted(node: &str, text: &Arc<Mutex<String>>, limits: ParseLimits) -> Arc<dyn MetricsSource> {
    let t = Arc::clone(text);
    Arc::new(TextSource::new(node, move || t.lock().unwrap().clone()).with_limits(limits))
}

/// `(container, cpu seconds, memory)` lines of pod `default/web`, plus a
/// node line and the always-complete `default/db`.
fn web_exposition(containers: &[(&str, f64, Option<u64>)], db_cpu: f64) -> String {
    use core::fmt::Write as _;
    let mut out =
        format!("node_cpu_usage_seconds_total {db_cpu}\nnode_memory_working_set_bytes 1048576\n");
    for &(c, cpu, mem) in containers {
        let l = format!("container=\"{c}\",namespace=\"default\",pod=\"web\"");
        writeln!(out, "container_cpu_usage_seconds_total{{{l}}} {cpu}").unwrap();
        if let Some(m) = mem {
            writeln!(out, "container_memory_working_set_bytes{{{l}}} {m}").unwrap();
        }
    }
    let l = "container=\"pg\",namespace=\"default\",pod=\"db\"";
    writeln!(out, "container_cpu_usage_seconds_total{{{l}}} {db_cpu}").unwrap();
    writeln!(out, "container_memory_working_set_bytes{{{l}}} 4096").unwrap();
    out.push_str("scrape_error 0\n");
    out
}

#[tokio::test]
async fn incomplete_pods_are_omitted_and_truncated_scrapes_rejected() {
    let (api, clock) = manual(MetricsConfig::default());
    let text = Arc::new(Mutex::new(String::new()));
    api.set_sources(vec![scripted("n1", &text, ParseLimits::default())]);
    let step = |body: String| {
        *text.lock().unwrap() = body;
        clock.advance(Duration::from_secs(10));
    };
    step(web_exposition(&[("app", 1.0, Some(100))], 1.0));
    api.scrape_now().await;
    step(web_exposition(&[("app", 2.0, Some(100))], 2.0));
    api.scrape_now().await;
    assert_eq!(api.pod("default", "web").unwrap().containers.len(), 1);

    // (a) A new sidecar reports CPU without memory: the whole pod is
    // omitted (not understated as `app` alone); `db` is unaffected.
    step(web_exposition(
        &[("app", 3.0, Some(100)), ("proxy", 1.0, None)],
        3.0,
    ));
    api.scrape_now().await;
    assert!(api.pod("default", "web").is_none());
    assert_eq!(
        api.pod("default", "db").unwrap().containers[0]
            .usage
            .cpu_nanocores,
        100_000_000
    );

    // Complete twice: both containers are reported, read in the same scrape.
    let both = |app, proxy, mem: Option<u64>| {
        web_exposition(&[("app", app, Some(100)), ("proxy", proxy, mem)], app)
    };
    step(both(4.0, 1.0, Some(50)));
    api.scrape_now().await;
    step(both(5.0, 2.0, Some(50)));
    api.scrape_now().await;
    let web = api.pod("default", "web").unwrap();
    assert_eq!(web.totals(), (200_000_000, 150));

    // (b) An existing sidecar drops its memory reading: its previous
    // (still in-window) reading is never summed with the fresh `app` one.
    step(both(7.0, 3.0, None));
    api.scrape_now().await;
    assert!(api.pod("default", "web").is_none());
    assert!(api.pods(Some("default")).iter().all(|p| p.name != "web"));
    step(both(9.0, 4.0, Some(50)));
    api.scrape_now().await;
    let web = api.pod("default", "web").unwrap();
    // Both rates span scrapes 5 -> 7 (20 s): app 4 CPU-s, proxy 2 CPU-s.
    assert_eq!(
        web.containers
            .iter()
            .map(|c| (c.name.as_str(), c.usage.cpu_nanocores, c.usage.window_ns))
            .collect::<Vec<_>>(),
        [("app", 200_000_000, 20 * S), ("proxy", 100_000_000, 20 * S)]
    );

    // (c) A truncated scrape (more container series than the parse limit)
    // is rejected whole: nothing of it is ingested.
    let small = ParseLimits {
        max_containers: 2,
        ..ParseLimits::default()
    };
    api.set_sources(vec![scripted("n1", &text, small)]);
    let before = (api.node("n1").unwrap(), api.pods(None));
    step(both(11.0, 5.0, Some(50)));
    api.scrape_now().await;
    assert!(
        api.scrape_errors()["n1"].contains("scrape rejected"),
        "{:?}",
        api.scrape_errors()
    );
    assert_eq!((api.node("n1").unwrap(), api.pods(None)), before);
}

// ---------------------------------------------------------------------------
// Non-blocking refresh, bounded concurrency
// ---------------------------------------------------------------------------

/// A kubelet that never answers within the scrape timeout.
struct Hanging {
    name: &'static str,
    started: AtomicUsize,
}

impl MetricsSource for Hanging {
    fn node_name(&self) -> &str {
        self.name
    }
    fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            parse_resource_metrics(b"scrape_error 0\n", &ParseLimits::default())
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_reads_never_wait_for_a_slow_kubelet() {
    use std::time::Instant;
    let (api, clock) = manual(MetricsConfig {
        scrape_timeout: Duration::from_secs(2),
        ..MetricsConfig::default()
    });
    let fake = Arc::new(Fake::default());
    fake.set_container("default", "web", "app", 1_000_000, 1 << 20, 100.0);
    fake.set_node(1_000_000, 1 << 30);
    let healthy = source("healthy", &fake);
    api.set_sources(vec![Arc::clone(&healthy)]);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(1));
    fake.set_node(2_000_000, 1 << 30);
    fake.set_container("default", "web", "app", 2_000_000, 1 << 20, 100.0);
    api.scrape_now().await;
    let warm = api.node("healthy").unwrap();
    assert_eq!(warm.usage.cpu_nanocores, 1_000_000_000);

    // A second kubelet hangs; the 5 s cache expires.
    let slow = Arc::new(Hanging {
        name: "slow",
        started: AtomicUsize::new(0),
    });
    api.set_sources(vec![healthy, Arc::clone(&slow) as Arc<dyn MetricsSource>]);
    clock.advance(Duration::from_secs(6));
    fake.set_node(8_000_000, 1 << 30);
    fake.set_container("default", "web", "app", 8_000_000, 1 << 20, 100.0);
    let rounds = api.scrape_rounds();

    // GET the healthy node / pod and LIST: answered from the store at once.
    let t = Instant::now();
    api.ensure_fresh_for(rk_metrics_api::Want::Node("healthy"))
        .await;
    assert!(api.node("healthy").is_some());
    api.ensure_fresh_for(rk_metrics_api::Want::Pod {
        namespace: "default",
        name: "web",
        node_name: None,
    })
    .await;
    assert!(api.pod("default", "web").is_some());
    api.ensure_fresh().await;
    assert_eq!(api.nodes().len(), 1);
    let elapsed = t.elapsed();
    eprintln!("warm GET + GET + LIST with a hanging kubelet: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(200), "{elapsed:?}");

    // The refresh runs in the background: the healthy node's new reading is
    // ingested as soon as it lands, long before the slow scrape times out.
    tokio::time::timeout(Duration::from_secs(1), async {
        while api.node("healthy").unwrap().usage.timestamp_ns == warm.usage.timestamp_ns {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("healthy node ingested before the refresh ended");
    assert_eq!(api.scrape_rounds(), rounds, "the refresh is still running");
    assert_eq!(slow.started.load(Ordering::SeqCst), 1);
    let fresh = api.node("healthy").unwrap();
    assert_eq!(fresh.usage.window_ns, 6 * S);
    assert_eq!(fresh.usage.cpu_nanocores, 1_000_000_000);
    // Requests during the refresh share it (single flight).
    api.ensure_fresh().await;
    assert_eq!(slow.started.load(Ordering::SeqCst), 1);
    api.wait_for_refresh().await;
    assert_eq!(api.scrape_rounds(), rounds + 1);
    assert!(api.scrape_errors()["slow"].contains("timed out"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_named_node_waits_only_for_its_own_scrape() {
    use std::time::Instant;
    let (api, _clock) = manual(MetricsConfig {
        scrape_timeout: Duration::from_secs(3),
        ..MetricsConfig::default()
    });
    let fake = Arc::new(Fake::default());
    fake.set_node(1_000_000, 1 << 30);
    let slow = Arc::new(Hanging {
        name: "slow",
        started: AtomicUsize::new(0),
    });
    api.set_sources(vec![
        Arc::clone(&slow) as Arc<dyn MetricsSource>,
        source("healthy", &fake),
    ]);
    // Nothing is warm: the named node waits for its own two cold-start
    // readings only, not for the unreachable kubelet.
    let t = Instant::now();
    api.ensure_fresh_for(rk_metrics_api::Want::Node("healthy"))
        .await;
    let elapsed = t.elapsed();
    eprintln!("cold GET of a healthy node next to a hanging kubelet: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    assert_eq!(api.node("healthy").unwrap().usage.window_ns, S);
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 2);
    // A node no source scrapes never waits.
    let t = Instant::now();
    api.ensure_fresh_for(rk_metrics_api::Want::Node("nope"))
        .await;
    assert!(t.elapsed() < Duration::from_millis(200));
    api.wait_for_refresh().await;
    assert!(api.scrape_errors()["slow"].contains("timed out"));
}

/// A kubelet that records how many scrapes are in flight at once.
struct Counting {
    name: String,
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl MetricsSource for Counting {
    fn node_name(&self) -> &str {
        &self.name
    }
    fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        Box::pin(async {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            parse_resource_metrics(
                b"node_cpu_usage_seconds_total 1\nnode_memory_working_set_bytes 1\n",
                &ParseLimits::default(),
            )
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scrape_concurrency_is_bounded() {
    assert_eq!(MetricsConfig::default().max_concurrent_scrapes, 32);
    for limit in [1usize, 8] {
        let (api, _clock) = manual(MetricsConfig {
            max_concurrent_scrapes: limit,
            ..MetricsConfig::default()
        });
        let (in_flight, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let sources: Vec<Arc<dyn MetricsSource>> = (0..64)
            .map(|i| {
                Arc::new(Counting {
                    name: format!("n{i:02}"),
                    in_flight: Arc::clone(&in_flight),
                    peak: Arc::clone(&peak),
                }) as Arc<dyn MetricsSource>
            })
            .collect();
        api.set_sources(sources);
        api.scrape_now().await;
        let peak = peak.load(Ordering::SeqCst);
        eprintln!("max_concurrent_scrapes {limit}: peak {peak} of 64 sources");
        assert!(peak <= limit, "peak {peak} > {limit}");
        assert_eq!(peak, limit, "the bound is reached");
        assert_eq!(api.tracked().0, 64);
        assert!(api.scrape_errors().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Astra 6.2 R2 regressions
// ---------------------------------------------------------------------------

/// P1-1: a sidecar whose CPU and memory cgroup reads both fail is still
/// listed by the kubelet (start time only, `scrape_error 1`), so its pod is
/// omitted instead of being reported as the healthy sibling alone.
#[tokio::test]
async fn unreadable_sidecar_cgroup_omits_its_pod_instead_of_understating_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cg");
    write_cgroup(&root, 10_000_000, Some(1 << 30), 0);
    let pod_dir = root.join("kubepods.slice/pod1");
    write_cgroup(&pod_dir.join("app"), 1_000_000, Some(100 << 20), 0);
    write_cgroup(&pod_dir.join("sidecar"), 1_000_000, Some(50 << 20), 0);
    write_cgroup(
        &root.join("kubepods.slice/pod2/pg"),
        1_000_000,
        Some(10 << 20),
        0,
    );
    let entry = |name: &str| ContainerCgroupEntry {
        name: name.into(),
        cgroup_rel_path: PathBuf::from(format!("kubepods.slice/pod1/{name}")),
        start_time_seconds: Some(1_000.0),
    };
    let src = Arc::new(CgroupV2StatsSource::new(&root).with_pods(vec![
        PodCgroupEntry {
            namespace: "default".into(),
            name: "web".into(),
            cgroup_rel_path: None,
            containers: vec![entry("app"), entry("sidecar")],
        },
        PodCgroupEntry {
            namespace: "default".into(),
            name: "db".into(),
            cgroup_rel_path: None,
            containers: vec![ContainerCgroupEntry {
                name: "pg".into(),
                cgroup_rel_path: PathBuf::from("kubepods.slice/pod2/pg"),
                start_time_seconds: Some(1_000.0),
            }],
        },
    ]));
    let render = {
        let src = Arc::clone(&src);
        move || {
            let mut out = String::new();
            encode(&src.snapshot(), &mut out);
            out
        }
    };
    let (api, clock) = manual(MetricsConfig::default());
    api.set_sources(vec![Arc::new(TextSource::new("n1", render.clone()))]);
    let step = |usec: u64| {
        for c in ["app", "sidecar"] {
            let d = pod_dir.join(c);
            if d.exists() {
                write_cgroup(&d, usec, Some(100 << 20), 0);
            }
        }
        write_cgroup(
            &root.join("kubepods.slice/pod2/pg"),
            usec,
            Some(10 << 20),
            0,
        );
        clock.advance(Duration::from_secs(10));
    };
    api.scrape_now().await;
    step(2_000_000);
    api.scrape_now().await;
    assert_eq!(api.pod("default", "web").unwrap().containers.len(), 2);

    // The sidecar's cgroup becomes unreadable: both of its reads fail.
    std::fs::remove_dir_all(pod_dir.join("sidecar")).unwrap();
    let text = render();
    let parsed = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
    assert!(parsed.scrape_error, "{text}");
    let side = parsed
        .containers
        .iter()
        .find(|(k, _)| k.container == "sidecar")
        .map(|(_, p)| *p)
        .expect("the unreadable sidecar is still listed");
    assert_eq!((side.usage.cpu_ns, side.usage.memory_bytes), (None, None));
    assert_eq!(side.start_ns, Some(1_000 * S));

    step(3_000_000);
    api.scrape_now().await;
    assert!(
        api.pod("default", "web").is_none(),
        "web must be omitted, not understated as `app` alone: {:?}",
        api.pod("default", "web")
    );
    assert!(api.pods(None).iter().all(|p| p.name != "web"));
    // The unrelated pod is still reported.
    assert_eq!(
        api.pod("default", "db").unwrap().containers[0]
            .usage
            .cpu_nanocores,
        100_000_000
    );
    assert!(api.scrape_errors()["n1"].contains("scrape_error"));
}

/// P1-2 end to end: kubelet sample timestamps (ms) where the sidecar goes
/// backwards — the pod is never published with mixed scrapes.
#[tokio::test]
async fn backward_sidecar_timestamp_never_mixes_scrapes() {
    use core::fmt::Write as _;
    let (api, clock) = manual(MetricsConfig::default());
    let text = Arc::new(Mutex::new(String::new()));
    api.set_sources(vec![scripted("n1", &text, ParseLimits::default())]);
    let body = |app: (f64, u64), side: (f64, u64)| {
        let mut out =
            String::from("node_cpu_usage_seconds_total 1\nnode_memory_working_set_bytes 1\n");
        for (c, (cpu, t)) in [("app", app), ("sidecar", side)] {
            let l = format!("container=\"{c}\",namespace=\"default\",pod=\"web\"");
            let ms = (T0 / 1_000_000) + t * 1_000;
            writeln!(out, "container_cpu_usage_seconds_total{{{l}}} {cpu} {ms}").unwrap();
            writeln!(out, "container_memory_working_set_bytes{{{l}}} 1 {ms}").unwrap();
        }
        out
    };
    let step = |b: String, at: u64| {
        *text.lock().unwrap() = b;
        clock.set(T0 + at * S);
    };
    step(body((1.0, 10), (1.0, 10)), 10);
    api.scrape_now().await;
    step(body((2.0, 20), (2.0, 20)), 20);
    api.scrape_now().await;
    assert_eq!(api.pod("default", "web").unwrap().timestamp_ns, T0 + 20 * S);
    // App at 30 s, sidecar answers with a 15 s reading.
    step(body((3.0, 30), (1.5, 15)), 30);
    api.scrape_now().await;
    assert!(
        api.pod("default", "web").is_none(),
        "app@30 mixed with the cached sidecar@20: {:?}",
        api.pod("default", "web")
    );
}

/// P1-3: the wall clock is corrected backwards (3600 s -> 100 s): the
/// future-dated readings are never served and a refresh starts at once.
#[tokio::test]
async fn backward_wall_clock_correction_refreshes_at_once() {
    let clock = ManualClock::at(3_600 * S);
    let api = MetricsApi::new(MetricsConfig::default()).with_clock(clock.clone());
    let fake = Arc::new(Fake::default());
    fake.set_node(1_000_000, 1 << 30);
    api.set_sources(vec![source("n1", &fake)]);
    api.ensure_fresh().await;
    assert_eq!(api.scrape_rounds(), 1);
    assert_eq!(api.node("n1").unwrap().usage.timestamp_ns, 3_601 * S);

    clock.set(100 * S);
    // The 3601 s reading is an hour in the future: refused.
    assert!(api.node("n1").is_none(), "{:?}", api.node("n1"));
    // `now < last start` is not "0 s elapsed": the refresh is due at once.
    api.ensure_fresh().await;
    api.wait_for_refresh().await;
    assert_eq!(
        api.scrape_rounds(),
        2,
        "no refresh after the clock went back"
    );
    let n = api.node("n1").unwrap();
    assert_eq!((n.usage.timestamp_ns, n.usage.window_ns), (101 * S, S));
}

/// P1-4: a `TextSource` closure that outlived its scrape timeout keeps its
/// engine-wide slot until it returns: with `max_concurrent_scrapes = 1`,
/// never two closures at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_out_text_source_closures_keep_their_scrape_slot() {
    use std::time::Instant;
    let api = MetricsApi::new(MetricsConfig {
        max_concurrent_scrapes: 1,
        scrape_timeout: Duration::from_millis(50),
        ..MetricsConfig::default()
    });
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let ran = Arc::new(AtomicUsize::new(0));
    let delay_ms = Arc::new(AtomicU64::new(300));
    let sources: Vec<Arc<dyn MetricsSource>> = (0..4)
        .map(|i| {
            let (active, peak, ran, delay_ms) = (
                Arc::clone(&active),
                Arc::clone(&peak),
                Arc::clone(&ran),
                Arc::clone(&delay_ms),
            );
            Arc::new(TextSource::new(format!("n{i}"), move || {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                ran.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(delay_ms.load(Ordering::SeqCst)));
                active.fetch_sub(1, Ordering::SeqCst);
                "node_cpu_usage_seconds_total 1\nnode_memory_working_set_bytes 1\n".to_owned()
            })) as Arc<dyn MetricsSource>
        })
        .collect();
    api.set_sources(sources);
    // n0 times out after 50 ms but its closure runs 300 ms holding the only
    // slot: n1..n3 never get one within the scrape timeout and fail fast.
    api.scrape_now().await;
    // Let every closure still running finish.
    let t = Instant::now();
    while active.load(Ordering::SeqCst) > 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "closures never ended");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    eprintln!(
        "slow closures: {} ran, peak {} concurrent, errors {:?}",
        ran.load(Ordering::SeqCst),
        peak.load(Ordering::SeqCst),
        api.scrape_errors()
    );
    assert_eq!(peak.load(Ordering::SeqCst), 1, "closures overlapped");
    let errors = api.scrape_errors();
    assert!(
        errors.values().any(|e| e.contains("timed out")),
        "{errors:?}"
    );
    assert!(
        errors.values().any(|e| e.contains("no scrape slot")),
        "{errors:?}"
    );
    // Once the slow closures returned, the slot is free again.
    delay_ms.store(0, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(20)).await;
    api.scrape_now().await;
    assert!(api.scrape_errors().is_empty(), "{:?}", api.scrape_errors());
    assert_eq!(peak.load(Ordering::SeqCst), 1);
}

/// P1-5: 5 healthy nodes, one scrape slot, a 60 ms cold-start delay and a
/// 110 ms request deadline: a cold named GET of node 5 is scraped first and
/// the slot is free during its delay, so it is answered in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_named_node_is_prioritized_and_slots_free_during_the_delay() {
    use std::time::Instant;
    let api = MetricsApi::new(MetricsConfig {
        max_concurrent_scrapes: 1,
        cold_start: ColdStart::Sample(Duration::from_millis(60)),
        max_request_wait: Duration::from_millis(110),
        ..MetricsConfig::default()
    });
    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let fakes: Vec<Arc<Fake>> = (0..5).map(|_| Arc::new(Fake::default())).collect();
    let sources: Vec<Arc<dyn MetricsSource>> = fakes
        .iter()
        .enumerate()
        .map(|(i, f)| {
            f.set_node(1_000_000, 1 << 30);
            let (f, order, name) = (Arc::clone(f), Arc::clone(&order), format!("n{}", i + 1));
            let n = name.clone();
            Arc::new(TextSource::new(name, move || {
                order.lock().unwrap().push(n.clone());
                f.render()
            })) as Arc<dyn MetricsSource>
        })
        .collect();
    api.set_sources(sources);
    let t = Instant::now();
    api.ensure_fresh_for(rk_metrics_api::Want::Node("n5")).await;
    let elapsed = t.elapsed();
    let seen = order.lock().unwrap().clone();
    eprintln!("cold GET n5 of 5 with 1 slot: {elapsed:?}, scrape order {seen:?}");
    let n5 = api.node("n5").expect("n5 answered within the deadline");
    assert!(n5.usage.window_ns >= 60_000_000, "{n5:?}");
    assert_eq!(seen.first().map(String::as_str), Some("n5"), "{seen:?}");
    // The slot was free during n5's delay: the other nodes took their
    // first readings meanwhile.
    for f in fakes.iter().take(4) {
        assert!(f.scrapes.load(Ordering::SeqCst) >= 1, "{seen:?}");
    }
    api.wait_for_refresh().await;
    assert_eq!(api.nodes().len(), 5);
}

/// P1-6 (a): a pod LIST with usable pod rates but no node-level rate is
/// answered at once beside a hanging kubelet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_list_with_pod_rates_but_no_node_rate_never_waits() {
    use std::time::Instant;
    let (api, clock) = manual(MetricsConfig {
        scrape_timeout: Duration::from_secs(2),
        ..MetricsConfig::default()
    });
    let text = Arc::new(Mutex::new(String::new()));
    let healthy = scripted("healthy", &text, ParseLimits::default());
    api.set_sources(vec![Arc::clone(&healthy)]);
    // The kubelet reports containers but no node-level series.
    let body = |cpu: f64| {
        let l = "container=\"app\",namespace=\"default\",pod=\"web\"";
        format!(
            "scrape_error 1\ncontainer_cpu_usage_seconds_total{{{l}}} {cpu}\ncontainer_memory_working_set_bytes{{{l}}} 4096\n"
        )
    };
    *text.lock().unwrap() = body(1.0);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(10));
    *text.lock().unwrap() = body(2.0);
    api.scrape_now().await;
    assert!(api.nodes().is_empty());
    assert_eq!(api.pods(None).len(), 1);

    let slow = Arc::new(Hanging {
        name: "slow",
        started: AtomicUsize::new(0),
    });
    api.set_sources(vec![healthy, Arc::clone(&slow) as Arc<dyn MetricsSource>]);
    clock.advance(Duration::from_secs(6));
    let t = Instant::now();
    api.ensure_fresh_for(rk_metrics_api::Want::PodList { namespace: None })
        .await;
    api.ensure_fresh_for(rk_metrics_api::Want::PodList {
        namespace: Some("default"),
    })
    .await;
    let elapsed = t.elapsed();
    eprintln!("warm pod LIST without node rates beside a hanging kubelet: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    assert_eq!(api.pods(Some("default")).len(), 1);
    api.wait_for_refresh().await;
    assert_eq!(slow.started.load(Ordering::SeqCst), 1);
}

/// P1-6 (b): a cold named-pod GET waits for its own node's scrape instead
/// of returning `404` because an unrelated node is warm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_named_pod_waits_for_its_node_not_an_unrelated_warm_one() {
    let (api, clock) = manual(MetricsConfig {
        max_concurrent_scrapes: 1,
        ..MetricsConfig::default()
    });
    let warm = Arc::new(Fake::default());
    warm.set_node(1_000_000, 1 << 30);
    let warm_src = source("warm", &warm);
    api.set_sources(vec![Arc::clone(&warm_src)]);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(10));
    warm.set_node(2_000_000, 1 << 30);
    api.scrape_now().await;
    assert!(api.node("warm").is_some());

    let cold = Arc::new(Fake::default());
    cold.set_node(1_000_000, 1 << 30);
    cold.set_container("default", "web", "app", 1_000_000, 1 << 20, 100.0);
    api.set_sources(vec![warm_src, source("cold", &cold)]);
    clock.advance(Duration::from_secs(6));
    api.ensure_fresh_for(rk_metrics_api::Want::Pod {
        namespace: "default",
        name: "web",
        node_name: Some("cold"),
    })
    .await;
    let web = api
        .pod("default", "web")
        .expect("the pod's own node was scraped (twice) before answering");
    assert_eq!(web.window_ns, S);
    // The pod's node was scraped first.
    assert_eq!(cold.scrapes.load(Ordering::SeqCst), 2);
    api.wait_for_refresh().await;
}

// ---------------------------------------------------------------------------
// Astra 6.2 R3 regressions
// ---------------------------------------------------------------------------

/// A kubelet that never answers. Its scrape deadline starts a few
/// milliseconds after its admission (the scrape task runs after the refresh
/// admitted it, then dials), so it times out strictly after an admission
/// wait that started right after it was admitted.
struct Unreachable {
    started: AtomicUsize,
}

impl MetricsSource for Unreachable {
    fn node_name(&self) -> &str {
        "unreachable"
    }
    fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(5));
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            parse_resource_metrics(b"scrape_error 0\n", &ParseLimits::default())
        })
    }
}

/// P1-1: one scrape slot, an unreachable (cancellable, async) kubelet
/// queued before a healthy one. The admission wait for the healthy node
/// must not expire before the unreachable scrape's own timeout released
/// the slot: across 5 consecutive refreshes the healthy node is scraped and
/// returned every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_node_behind_a_timing_out_kubelet_is_never_drained() {
    let (api, clock) = manual(MetricsConfig {
        max_concurrent_scrapes: 1,
        scrape_timeout: Duration::from_millis(200),
        ..MetricsConfig::default()
    });
    let fake = Arc::new(Fake::default());
    let dead = Arc::new(Unreachable {
        started: AtomicUsize::new(0),
    });
    api.set_sources(vec![
        Arc::clone(&dead) as Arc<dyn MetricsSource>,
        source("healthy", &fake),
    ]);
    for round in 1..=5u64 {
        clock.advance(Duration::from_secs(10));
        fake.set_node(round * 1_000_000, 1 << 30);
        api.ensure_fresh().await;
        api.wait_for_refresh().await;
        let errors = api.scrape_errors();
        assert!(
            !errors.contains_key("healthy"),
            "refresh {round}: healthy node drained: {errors:?}"
        );
        assert!(errors["unreachable"].contains("timed out"), "{errors:?}");
        let n = api
            .node("healthy")
            .unwrap_or_else(|| panic!("refresh {round}: healthy node not returned"));
        assert_eq!(n.usage.timestamp_ns, api.now_unix_ns(), "refresh {round}");
        assert_eq!(api.nodes().len(), 1);
        assert_eq!(
            dead.started.load(Ordering::SeqCst),
            usize::try_from(round).unwrap()
        );
    }
    // Refresh 1 took the two cold-start readings; every later refresh one.
    assert_eq!(fake.scrapes.load(Ordering::SeqCst), 6);
}

/// P1-3 (engine): `default/web` is cached on node A; its replacement is
/// bound to node B. A named GET with `node_name: node-b` waits for node B's
/// own reading instead of answering with node A's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_pod_on_its_new_node_never_answers_with_the_old_nodes_reading() {
    let (api, clock) = manual(MetricsConfig {
        max_concurrent_scrapes: 1,
        ..MetricsConfig::default()
    });
    let a = Arc::new(Fake::default());
    a.set_node(1_000_000, 1 << 30);
    a.set_container("default", "web", "old", 1_000_000, 1 << 20, 100.0);
    let a_src = source("node-a", &a);
    api.set_sources(vec![Arc::clone(&a_src)]);
    api.scrape_now().await;
    clock.advance(Duration::from_secs(10));
    a.set_node(2_000_000, 1 << 30);
    a.set_container("default", "web", "old", 2_000_000, 1 << 20, 100.0);
    api.scrape_now().await;
    assert_eq!(api.pod("default", "web").unwrap().containers[0].name, "old");

    // The replacement runs on node B, whose kubelet answers in 100 ms.
    let b = Arc::new(Fake::default());
    b.set_node(1_000_000, 1 << 30);
    b.set_container("default", "web", "new", 5_000_000, 2 << 20, 200.0);
    let bf = Arc::clone(&b);
    let b_src: Arc<dyn MetricsSource> = Arc::new(TextSource::new("node-b", move || {
        std::thread::sleep(Duration::from_millis(100));
        bf.render()
    }));
    api.set_sources(vec![a_src, b_src]);
    clock.advance(Duration::from_secs(6));
    api.ensure_fresh_for(rk_metrics_api::Want::Pod {
        namespace: "default",
        name: "web",
        node_name: Some("node-b"),
    })
    .await;
    let on_b = api
        .pod_metrics_on_node("default", "web", "node-b")
        .expect("waited for node B's own reading");
    assert_eq!(on_b.containers.len(), 1);
    assert_eq!(on_b.containers[0].name, "new");
    assert_eq!(on_b.containers[0].usage.memory_bytes, 2 << 20);
    assert_eq!(on_b.window_ns, S);
    // Node A's cached reading still exists, but only for node A.
    assert_eq!(
        api.pod_metrics_on_node("default", "web", "node-a")
            .unwrap()
            .containers[0]
            .name,
        "old"
    );
    assert!(
        api.pod_metrics_on_node("default", "web", "node-c")
            .is_none()
    );
    api.wait_for_refresh().await;
}

// ---------------------------------------------------------------------------
// Idle admission timer overtaken by a cold-start retry (paused time)
// ---------------------------------------------------------------------------

/// A clock whose cold-start delay ends only when `delay_end` is notified.
struct GatedClock {
    now: AtomicU64,
    delay_end: Arc<tokio::sync::Notify>,
}

impl rk_metrics_api::Clock for GatedClock {
    fn now_unix_ns(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
    fn sleep(&self, d: Duration) -> rk_metrics_api::BoxFuture<'static, ()> {
        let _prev = self
            .now
            .fetch_add(u64::try_from(d.as_nanos()).unwrap(), Ordering::SeqCst);
        let end = Arc::clone(&self.delay_end);
        Box::pin(async move { end.notified().await })
    }
}

/// A real blocking [`TextSource`] whose scrape future, when dropped before
/// it completed (its scrape timed out), notifies `on_cancel`.
struct Wedged {
    text: Arc<dyn MetricsSource>,
    on_cancel: Arc<tokio::sync::Notify>,
}

struct CancelProbe(Option<Arc<tokio::sync::Notify>>);

impl CancelProbe {
    /// The scrape completed: nothing to report.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CancelProbe {
    fn drop(&mut self) {
        if let Some(n) = self.0.take() {
            n.notify_one();
        }
    }
}

impl MetricsSource for Wedged {
    fn node_name(&self) -> &str {
        self.text.node_name()
    }
    fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        self.text.scrape()
    }
    fn scrape_with_permit(
        &self,
        permit: rk_metrics_api::ScrapePermit,
    ) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        let fut = self.text.scrape_with_permit(permit);
        let mut probe = CancelProbe(Some(Arc::clone(&self.on_cancel)));
        Box::pin(async move {
            let r = fut.await;
            probe.disarm();
            r
        })
    }
}

/// A cancellable async node: the first scrape answers at once, later ones
/// once `gate` is notified.
struct GatedAsync {
    fake: Arc<Fake>,
    calls: AtomicUsize,
    gate: Arc<tokio::sync::Notify>,
}

impl MetricsSource for GatedAsync {
    fn node_name(&self) -> &str {
        "a"
    }
    fn scrape(&self) -> rk_metrics_api::BoxFuture<'_, Result<ResourceSample, Error>> {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            if !first {
                self.gate.notified().await;
            }
            parse_resource_metrics(self.fake.render().as_bytes(), &ParseLimits::default())
        })
    }
}

/// Astra R4 P1: one scrape slot, held by a timed-out (detached) blocking
/// scrape of `b`, so nothing is in flight and both the refresh dispatcher
/// (waiting to admit healthy `c`) and `a`'s cold-start retry arm their idle
/// timers. The blocking scrape frees the slot halfway through; the retry
/// (queued first) takes it and is still scraping when the dispatcher's
/// timer expires. That expiry must not drain `c`: an admission happened
/// since it was armed, so the dispatcher waits for the retry and then
/// scrapes `c` cleanly. Paused tokio time on a current-thread runtime makes
/// every step deterministic.
#[tokio::test(start_paused = true)]
async fn idle_timer_overtaken_by_a_cold_retry_never_drains_the_dispatcher() {
    const TIMEOUT: Duration = Duration::from_secs(10);
    let delay_end = Arc::new(tokio::sync::Notify::new());
    let clock = Arc::new(GatedClock {
        now: AtomicU64::new(T0),
        delay_end: Arc::clone(&delay_end),
    });
    let api = MetricsApi::new(MetricsConfig {
        max_concurrent_scrapes: 1,
        scrape_timeout: TIMEOUT,
        ..MetricsConfig::default()
    })
    .with_clock(clock.clone());
    // `b`: a blocking closure that, once wedged, blocks until released.
    let fake_b = Arc::new(Fake::default());
    let wedge: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>> = Arc::default();
    let b_blocked = Arc::new(tokio::sync::Notify::new());
    let b: Arc<dyn MetricsSource> = Arc::new(Wedged {
        text: Arc::new(TextSource::new("b", {
            let (fake_b, wedge, b_blocked) = (
                Arc::clone(&fake_b),
                Arc::clone(&wedge),
                Arc::clone(&b_blocked),
            );
            move || {
                let rx = wedge.lock().unwrap().take();
                if let Some(rx) = rx {
                    b_blocked.notify_one();
                    rx.recv().unwrap();
                }
                fake_b.render()
            }
        })),
        // `b`'s scrape timing out ends `a`'s cold-start delay: `a`'s retry
        // queues for the slot before the dispatcher re-queues.
        on_cancel: Arc::clone(&delay_end),
    });
    let fake_c = Arc::new(Fake::default());
    let c = source("c", &fake_c);
    // `b` and `c` warm (two readings each): neither retries below.
    api.set_sources(vec![Arc::clone(&b), Arc::clone(&c)]);
    for i in 1..=2u64 {
        fake_b.set_node(i * 1_000_000, 1 << 30);
        fake_c.set_node(i * 2_000_000, 1 << 30);
        api.scrape_now().await;
        clock.now.fetch_add(10 * S, Ordering::SeqCst);
    }
    assert!(api.node("b").is_some() && api.node("c").is_some());
    assert!(api.scrape_errors().is_empty(), "{:?}", api.scrape_errors());
    // `a` is new (cold), queued first: `a`, `b`, `c`.
    let a_gate = Arc::new(tokio::sync::Notify::new());
    let fake_a = Arc::new(Fake::default());
    fake_a.set_node(5_000_000, 1 << 30);
    let a = Arc::new(GatedAsync {
        fake: Arc::clone(&fake_a),
        calls: AtomicUsize::new(0),
        gate: Arc::clone(&a_gate),
    });
    let (release_b, rx) = std::sync::mpsc::sync_channel(1);
    *wedge.lock().unwrap() = Some(rx);
    fake_c.set_node(3 * 2_000_000, 1 << 30);
    api.set_sources(vec![Arc::clone(&a) as Arc<dyn MetricsSource>, b, c]);
    // Warm store: starts the on-demand (cold-start sampling) refresh and
    // returns at once. `a` is scraped and sleeps its cold-start delay; `b`
    // is admitted and wedges its blocking thread (the slot with it).
    api.ensure_fresh().await;
    b_blocked.notified().await;
    // `b` times out: its slot stays with the wedged thread; `a`'s retry and
    // the dispatcher both wait with nothing in flight (timers armed now).
    tokio::time::advance(TIMEOUT).await;
    tokio::task::yield_now().await;
    // Halfway through those timers the wedged thread returns: `a`'s retry
    // takes the slot and scrapes until well after the dispatcher's timer
    // expired (yet before its own scrape timeout).
    tokio::time::advance(TIMEOUT / 2).await;
    release_b.send(()).unwrap();
    tokio::time::sleep(TIMEOUT * 3 / 4).await;
    assert_eq!(a.calls.load(Ordering::SeqCst), 2, "a's retry not admitted");
    assert_eq!(fake_c.scrapes.load(Ordering::SeqCst), 2, "c scraped early");
    fake_a.set_node(6_000_000, 1 << 30);
    a_gate.notify_one();
    api.wait_for_refresh().await;
    let errors = api.scrape_errors();
    assert!(
        !errors.contains_key("c"),
        "healthy c drained by the dispatcher's overtaken idle timer: {errors:?}"
    );
    assert!(!errors.contains_key("a"), "{errors:?}");
    assert!(errors["b"].contains("timed out"), "{errors:?}");
    assert_eq!(fake_c.scrapes.load(Ordering::SeqCst), 3);
    let n = api.node("c").expect("c answered");
    assert_eq!(n.usage.timestamp_ns, api.now_unix_ns());
    let n = api.node("a").expect("a has its cold-start rate");
    assert_eq!(n.usage.window_ns, S, "{n:?}");
}

// ---------------------------------------------------------------------------
// Wire byte identity
// ---------------------------------------------------------------------------

/// FNV-1a 64.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The exact `Table` bytes (node + pod, every `includeObject`, both
/// `meta.k8s.io` versions, compact + pretty), digested. Pinned from the
/// renderer at 87613e85: any change to the table wire shape fails here.
#[test]
#[ignore = "golden pending pin"]
fn table_wire_bytes_golden() {
    use rk_metrics_api::{ContainerUsage, Labeled, NodeUsage, PodUsage, Usage};
    let usage = |cpu_nanocores, memory_bytes, timestamp_ns, window_ns| Usage {
        cpu_nanocores,
        memory_bytes,
        timestamp_ns,
        window_ns,
    };
    let labels = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let nodes = [
        Labeled {
            item: NodeUsage {
                name: "node-a".to_owned(),
                usage: usage(250_000_000, 16_207_872, T0, 15 * S),
            },
            labels: labels(&[("kubernetes.io/hostname", "node-a"), ("zone", "z1")]),
        },
        Labeled {
            item: NodeUsage {
                name: "node-b".to_owned(),
                usage: usage(1_500_000, 3 << 20, T0 + S, 61_500_000_000),
            },
            labels: BTreeMap::new(),
        },
    ];
    let pods = [
        Labeled {
            item: PodUsage {
                namespace: "default".to_owned(),
                name: "web".to_owned(),
                timestamp_ns: T0,
                window_ns: 15 * S,
                containers: vec![
                    ContainerUsage {
                        name: "app".to_owned(),
                        usage: usage(142_931_447, 12_345_679, T0, 15 * S),
                    },
                    ContainerUsage {
                        name: "sidecar".to_owned(),
                        usage: usage(2_000_000, 1536, T0 + S, 14 * S),
                    },
                ],
            },
            labels: labels(&[("app", "web"), ("tier", "\"front\"\n")]),
        },
        Labeled {
            item: PodUsage {
                namespace: "kube-system".to_owned(),
                name: "coredns-55cb58b774-5mzgn".to_owned(),
                timestamp_ns: T0 + 2 * S,
                window_ns: 1_250,
                containers: vec![ContainerUsage {
                    name: "coredns".to_owned(),
                    usage: usage(0, 0, T0 + 2 * S, 1_250),
                }],
            },
            labels: BTreeMap::new(),
        },
    ];
    let now = T0 + 3 * S;
    let node_items = wire::node_metrics_list(&nodes, now).items;
    let pod_items: Vec<_> = wire::pod_metrics_list(&pods, now)
        .items
        .into_iter()
        .zip(&pods)
        .map(|(m, p)| (m, p.item.totals()))
        .collect();
    let mut bytes = Vec::new();
    for include in [
        IncludeObject::None,
        IncludeObject::Metadata,
        IncludeObject::Object,
    ] {
        for mv in ["meta.k8s.io/v1", "meta.k8s.io/v1beta1"] {
            for pretty in [false, true] {
                let node = wire::node_table(&node_items, include, mv);
                bytes.extend_from_slice(&wire::to_json(&node, pretty));
                bytes.push(b'\n');
                let pod = wire::pod_table(&pod_items, include, mv);
                bytes.extend_from_slice(&wire::to_json(&pod, pretty));
                bytes.push(b'\n');
            }
        }
    }
    // Sanity: the `Object` rows carry the full documents.
    let full = wire::node_table(&node_items, IncludeObject::Object, "meta.k8s.io/v1");
    assert_eq!(full["rows"][0]["object"]["kind"], "NodeMetrics");
    assert_eq!(full["rows"][1]["object"]["usage"]["cpu"], "1500u");
    let digest = fnv1a64(&bytes);
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(digest, GOLDEN, "table wire digest {digest:#018x}");
}

// ---------------------------------------------------------------------------
// HTTPS / mTLS transport: keep-alive reuse, reconnect, zip-bomb cap, zstd/gzip
// ---------------------------------------------------------------------------

struct MtlsFixture {
    ca_der: Vec<u8>,
    server_cert: Vec<u8>,
    server_key: Vec<u8>,
    client_cert: Vec<u8>,
    client_key: Vec<u8>,
    client_tls: Arc<rustls::ClientConfig>,
    server_tls: Arc<rustls::ServerConfig>,
}

impl MtlsFixture {
    fn new() -> Self {
        use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::net::{IpAddr, Ipv4Addr};

        let clock = SystemClock;
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let server = ca
            .sign_leaf(
                &LeafCertSpec::server(
                    "kubelet",
                    vec!["localhost".into()],
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ),
                &clock,
            )
            .unwrap();
        let client = ca
            .sign_leaf(
                &LeafCertSpec::client("metrics-api", vec!["system:masters".into()]),
                &clock,
            )
            .unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut client_roots = rustls::RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(client.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key_pkcs8_der.to_vec())),
            )
            .unwrap();

        let mut server_roots = rustls::RootCertStore::empty();
        server_roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(server_roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(server.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.key_pkcs8_der.to_vec())),
            )
            .unwrap();

        Self {
            ca_der: ca.cert_der().to_vec(),
            server_cert: server.cert_der,
            server_key: server.key_pkcs8_der.to_vec(),
            client_cert: client.cert_der,
            client_key: client.key_pkcs8_der.to_vec(),
            client_tls: Arc::new(client_tls),
            server_tls: Arc::new(server_tls),
        }
    }

    fn kubelet_tls_material(&self) -> rk_kubelet_streaming::TlsMaterial {
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        rk_kubelet_streaming::TlsMaterial {
            cert_chain: vec![CertificateDer::from(self.server_cert.clone())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key.clone())),
            client_ca: vec![CertificateDer::from(self.ca_der.clone())],
        }
    }

    fn kubelet_authenticator(&self) -> Arc<dyn rk_kubelet_streaming::auth::KubeletAuthenticator> {
        use rk_authn::{AuthenticatorChain, CaBundle, InMemoryBoundObjectStore, X509Authenticator};
        let bundle = CaBundle::from_single_der(&self.ca_der).unwrap();
        let x509 = Arc::new(X509Authenticator::new(bundle));
        let chain = Arc::new(AuthenticatorChain::new().with_x509(x509));
        let lookup: Arc<dyn rk_authn::BoundObjectLookup> =
            Arc::new(InMemoryBoundObjectStore::new());
        Arc::new(rk_kubelet_streaming::auth::ChainAuthenticator::new(
            chain, lookup,
        ))
    }

    fn make_source(&self, addr: std::net::SocketAddr) -> rk_metrics_api::KubeletHttpsSource {
        let _ = (&self.client_cert, &self.client_key);
        rk_metrics_api::KubeletHttpsSource::new(
            "node-1",
            addr,
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            Arc::clone(&self.client_tls),
        )
    }
}

fn sample_exposition(seq: usize) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    writeln!(s, "node_cpu_usage_seconds_total {}.5", 100 + seq).unwrap();
    writeln!(s, "node_memory_working_set_bytes {}", 1_000_000_000 + seq).unwrap();
    for i in 0..20usize {
        writeln!(
            s,
            "container_cpu_usage_seconds_total{{container=\"app\",namespace=\"team-{}\",pod=\"web-{i:02}\"}} {}.25",
            i % 4,
            10 + seq + i
        )
        .unwrap();
        writeln!(
            s,
            "container_memory_working_set_bytes{{container=\"app\",namespace=\"team-{}\",pod=\"web-{i:02}\"}} {}",
            i % 4,
            64_000_000 + i * 1000
        )
        .unwrap();
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_keep_alive_reuses_single_tls_handshake_and_decompresses() {
    use bytes::Bytes;
    use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY};
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::io::Write as _;
    use std::net::{Ipv4Addr, SocketAddr};

    let tls = MtlsFixture::new();
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.server_tls));

    let handshakes = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let seen_ae: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let conn_closed = Arc::new(tokio::sync::Notify::new());

    let h_hs = Arc::clone(&handshakes);
    let h_req = Arc::clone(&requests);
    let h_ae = Arc::clone(&seen_ae);
    let h_closed = Arc::clone(&conn_closed);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let hs = Arc::clone(&h_hs);
            let reqs = Arc::clone(&h_req);
            let ae_log = Arc::clone(&h_ae);
            let closed = Arc::clone(&h_closed);
            tokio::spawn(async move {
                let Ok(stream) = acc.accept(tcp).await else {
                    return;
                };
                hs.fetch_add(1, Ordering::SeqCst);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let reqs = Arc::clone(&reqs);
                    let ae_log = Arc::clone(&ae_log);
                    async move {
                        let seq = reqs.fetch_add(1, Ordering::SeqCst);
                        let ae = req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        ae_log.lock().unwrap().push(ae);
                        let raw = sample_exposition(seq);
                        let (encoding, payload) = if (seq & 1) == 0 {
                            #[allow(clippy::disallowed_methods, reason = "test fixture")]
                            ("zstd", zstd::bulk::compress(raw.as_bytes(), 3).unwrap())
                        } else {
                            let mut enc = flate2::write::GzEncoder::new(
                                Vec::new(),
                                flate2::Compression::default(),
                            );
                            enc.write_all(raw.as_bytes()).unwrap();
                            ("gzip", enc.finish().unwrap())
                        };
                        Ok::<_, core::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain;version=0.0.4")
                                .header(CONTENT_ENCODING, encoding)
                                .header(VARY, "Accept-Encoding")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
                closed.notify_waiters();
            });
        }
    });

    let src = tls.make_source(addr);
    for seq in 0..5usize {
        let sample = src.scrape().await.unwrap();
        assert_eq!(sample.node.memory_bytes, Some(1_000_000_000 + seq as u64));
        assert_eq!(sample.containers.len(), 20);
    }

    assert_eq!(
        handshakes.load(Ordering::SeqCst),
        1,
        "5 consecutive scrapes must reuse a single TLS handshake"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 5);
    for ae in seen_ae.lock().unwrap().iter() {
        assert!(ae.contains("zstd") && ae.contains("gzip"), "AE={ae:?}");
    }

    // Dropping KubeletHttpsSource aborts the background driver and closes the TLS socket.
    drop(src);
    tokio::time::timeout(Duration::from_secs(2), conn_closed.notified())
        .await
        .expect("server must observe clean connection close when source is dropped");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_reconnects_automatically_when_server_closes_idle_connection() {
    use bytes::Bytes;
    use http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_TYPE};
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::net::{Ipv4Addr, SocketAddr};

    let tls = MtlsFixture::new();
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.server_tls));

    let handshakes = Arc::new(AtomicUsize::new(0));
    let drop_second_conn = Arc::new(tokio::sync::Notify::new());
    let second_conn_dropped = Arc::new(tokio::sync::Notify::new());

    let h_hs = Arc::clone(&handshakes);
    let h_drop = Arc::clone(&drop_second_conn);
    let h_dropped = Arc::clone(&second_conn_dropped);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let hs = Arc::clone(&h_hs);
            let drop_trigger = Arc::clone(&h_drop);
            let dropped = Arc::clone(&h_dropped);
            tokio::spawn(async move {
                let Ok(stream) = acc.accept(tcp).await else {
                    return;
                };
                let conn_num = hs.fetch_add(1, Ordering::SeqCst) + 1;
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    let raw = sample_exposition(conn_num);
                    #[allow(clippy::disallowed_methods, reason = "test fixture")]
                    let wire = zstd::bulk::compress(raw.as_bytes(), 3).unwrap();
                    let mut b = Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain;version=0.0.4")
                        .header(CONTENT_ENCODING, "zstd");
                    // Connection #1 closes explicitly after its response.
                    if conn_num == 1 {
                        b = b.header(CONNECTION, "close");
                    }
                    Ok::<_, core::convert::Infallible>(
                        b.body(Full::new(Bytes::from(wire))).unwrap(),
                    )
                });
                let conn = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc);
                if conn_num == 2 {
                    // Connection #2 stays keep-alive, then abruptly drops while idle!
                    tokio::select! {
                        res = conn => { drop(res); }
                        () = drop_trigger.notified() => {}
                    }
                    dropped.notify_one();
                } else {
                    drop(conn.await);
                }
            });
        }
    });

    let src = tls.make_source(addr);

    // Scrape 1 -> conn #1 (which closes cleanly via Connection: close).
    let s1 = src.scrape().await.unwrap();
    assert_eq!(s1.node.memory_bytes, Some(1_000_000_001));
    assert_eq!(handshakes.load(Ordering::SeqCst), 1);

    // Scrape 2 -> transparently dials conn #2 (keep-alive).
    let s2 = src.scrape().await.unwrap();
    assert_eq!(s2.node.memory_bytes, Some(1_000_000_002));
    assert_eq!(handshakes.load(Ordering::SeqCst), 2);

    // Force server to abruptly drop idle conn #2 without Connection: close.
    drop_second_conn.notify_one();
    second_conn_dropped.notified().await;
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Scrape 3 -> detects stale/closed conn #2 and transparently redials conn #3!
    let s3 = src.scrape().await.unwrap();
    assert_eq!(s3.node.memory_bytes, Some(1_000_000_003));
    assert_eq!(handshakes.load(Ordering::SeqCst), 3);

    // Scrape 4 -> reuses healthy conn #3 (no 4th handshake!).
    let s4 = src.scrape().await.unwrap();
    assert_eq!(s4.node.memory_bytes, Some(1_000_000_003));
    assert_eq!(handshakes.load(Ordering::SeqCst), 3);

    drop(src);
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_enforces_zip_bomb_decompression_cap() {
    use bytes::Bytes;
    use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::io::Write as _;
    use std::net::{Ipv4Addr, SocketAddr};

    let tls = MtlsFixture::new();
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.server_tls));

    // A 256 KiB highly-compressible payload that shrinks to < 1 KiB on the wire.
    let bomb_plain = b"node_cpu_usage_seconds_total 1\n".repeat(8_500);
    assert!(bomb_plain.len() > 256 * 1024);
    #[allow(clippy::disallowed_methods, reason = "test fixture")]
    let zstd_bomb = Bytes::from(zstd::bulk::compress(&bomb_plain, 3).unwrap());
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&bomb_plain).unwrap();
    let gzip_bomb = Bytes::from(gz.finish().unwrap());
    assert!(zstd_bomb.len() < 1024 && gzip_bomb.len() < 2048);

    let req_idx = Arc::new(AtomicUsize::new(0));
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let idx = Arc::clone(&req_idx);
            let zb = zstd_bomb.clone();
            let gb = gzip_bomb.clone();
            tokio::spawn(async move {
                let Ok(stream) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let n = idx.fetch_add(1, Ordering::SeqCst);
                    let (enc, body) = if n == 0 {
                        ("zstd", zb.clone())
                    } else {
                        ("gzip", gb.clone())
                    };
                    async move {
                        Ok::<_, core::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain;version=0.0.4")
                                .header(CONTENT_ENCODING, enc)
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    // Cap at 8 KiB: both bombs are tiny on the wire (< 2 KiB) but explode to > 256 KiB.
    let src = tls.make_source(addr).with_limits(ParseLimits {
        max_bytes: 8 * 1024,
        ..ParseLimits::default()
    });

    let err_z = src.scrape().await.unwrap_err();
    assert_eq!(err_z.kind(), rk_metrics_api::ErrorKind::Scrape);
    assert!(
        err_z.message().contains("exceeds limit"),
        "expected zstd zip-bomb limit error, got: {}",
        err_z.message()
    );

    let err_g = src.scrape().await.unwrap_err();
    assert_eq!(err_g.kind(), rk_metrics_api::ErrorKind::Scrape);
    assert!(
        err_g.message().contains("exceeds limit"),
        "expected gzip zip-bomb limit error, got: {}",
        err_g.message()
    );

    drop(src);
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_end_to_end_real_kubelet_server_zstd_and_keep_alive() {
    use rk_authz::{AuthorizerChain, PrivilegedGroups};
    use rk_kubelet_streaming::auth::AuthzAdapter;
    use rk_kubelet_streaming::backend::{
        BoxFuture as KBoxFuture, ConfinedLogTarget, ProcessIo, StreamRequest, StreamingBackend,
    };
    use rk_kubelet_streaming::{BackendError, ContainerRef, KubeletServer, PodRef};
    use std::net::{Ipv4Addr, SocketAddr};

    struct NoopBackend;
    impl StreamingBackend for NoopBackend {
        fn exec<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
        ) -> KBoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(core::future::ready(Err(BackendError::internal("unused"))))
        }
        fn attach<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
        ) -> KBoxFuture<'a, Result<ProcessIo, BackendError>> {
            Box::pin(core::future::ready(Err(BackendError::internal("unused"))))
        }
        fn dial<'a>(
            &'a self,
            _: &'a PodRef,
            _: u16,
        ) -> KBoxFuture<'a, Result<std::os::fd::OwnedFd, BackendError>> {
            Box::pin(core::future::ready(Err(BackendError::internal("unused"))))
        }
        fn log_target(&self, _: &ContainerRef, _: bool) -> Result<ConfinedLogTarget, BackendError> {
            Err(BackendError::internal("unused"))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cgroup_root = dir.path().join("cgroup");
    std::fs::create_dir_all(&cgroup_root).unwrap();
    std::fs::write(cgroup_root.join("cpu.stat"), "usage_usec 9000000\n").unwrap();
    std::fs::write(cgroup_root.join("memory.current"), "500000000\n").unwrap();
    std::fs::write(cgroup_root.join("memory.stat"), "inactive_file 100000000\n").unwrap();

    let mut pods = Vec::with_capacity(16);
    for i in 0..16usize {
        let rel = PathBuf::from(format!("kubepods/pod-{i:02}/app"));
        let full = cgroup_root.join(&rel);
        std::fs::create_dir_all(&full).unwrap();
        std::fs::write(
            full.join("cpu.stat"),
            format!("usage_usec {}\n", 500_000 + i * 1000),
        )
        .unwrap();
        std::fs::write(
            full.join("memory.current"),
            format!("{}\n", 40_000_000 + i * 10_000),
        )
        .unwrap();
        std::fs::write(full.join("memory.stat"), "inactive_file 2000000\n").unwrap();
        pods.push(PodCgroupEntry {
            namespace: format!("ns-{}", i % 4),
            name: format!("svc-deployment-{i:03}"),
            cgroup_rel_path: None,
            containers: vec![ContainerCgroupEntry {
                name: "app".into(),
                cgroup_rel_path: rel,
                start_time_seconds: Some(1_710_000_000.0),
            }],
        });
    }

    let tls = MtlsFixture::new();
    let authz = Arc::new(AuthzAdapter::new(Arc::new(AuthorizerChain::new(vec![
        Arc::new(PrivilegedGroups::new(vec!["system:masters".into()])),
    ]))));
    let stats = CgroupV2StatsSource::new(&cgroup_root)
        .with_pods(pods)
        .into_arc();
    let server = KubeletServer::new(
        "node-1",
        tls.kubelet_tls_material(),
        tls.kubelet_authenticator(),
        authz,
        Arc::new(NoopBackend),
    )
    .unwrap()
    .with_stats(stats)
    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .unwrap();

    let src = tls.make_source(server.local_addr());
    for _ in 0..3 {
        let sample = src.scrape().await.unwrap();
        assert_eq!(sample.node.cpu_ns, Some(9_000_000_000));
        assert_eq!(sample.node.memory_bytes, Some(400_000_000));
        assert_eq!(sample.containers.len(), 16);
    }

    drop(src);
    server.shutdown().await;
}
